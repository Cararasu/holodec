package tests

import "core:fmt"
import "core:strings"
import "core:testing"
import "../src/arch"
import "../src/avr"
import "../src/facts"

@(private = "file")
user_ok :: proc(t: ^testing.T, fs: ^facts.Store, kind: facts.Kind, subject: facts.Subject, v: facts.Value, note := "", loc := #caller_location) -> facts.Fact_Id {
	id, err := facts.set_user(fs, facts.make_key(kind, subject), v, note)
	testing.expectf(t, err == .None, "set_user failed: %v", err, loc = loc)
	return id
}

@(private = "file")
values_equal :: proc(a, b: facts.Value) -> bool {
	switch x in a {
	case facts.Entry_Info:
		y, ok := b.(facts.Entry_Info)
		return ok && x.is_entry == y.is_entry && x.name == y.name && x.size == y.size
	case facts.No_Return_Info:
		y, ok := b.(facts.No_Return_Info)
		return ok && x == y
	case facts.Targets:
		y, ok := b.(facts.Targets)
		if !ok || x.complete != y.complete || len(x.addrs) != len(y.addrs) do return false
		for addr, i in x.addrs do if addr != y.addrs[i] do return false
		return true
	case facts.Const_Value:
		y, ok := b.(facts.Const_Value)
		return ok && x == y
	case facts.Stack_Delta_Info:
		y, ok := b.(facts.Stack_Delta_Info)
		return ok && x == y
	case facts.Contract_Placeholder:
		_, ok := b.(facts.Contract_Placeholder)
		return ok
	}
	return b == nil
}

// Same user facts (key, value, note, state), suppressions and disabled sources. A fact of
// `a` without a note comes back with facts.PROJECT_NOTE.
@(private = "file")
expect_same_project :: proc(t: ^testing.T, a, b: ^facts.Store, loc := #caller_location) {
	ua := facts.user_facts(a)
	defer delete(ua)
	ub := facts.user_facts(b)
	defer delete(ub)
	testing.expect_value(t, len(ub), len(ua), loc = loc)
	for i in 0 ..< min(len(ua), len(ub)) {
		fa, _ := facts.get(a, ua[i])
		fb, _ := facts.get(b, ub[i])
		testing.expectf(t, fa.key == fb.key, "fact %d: key %v vs %v", i, fa.key, fb.key, loc = loc)
		testing.expectf(t, values_equal(fa.value, fb.value), "fact %d: value %v vs %v", i, fa.value, fb.value, loc = loc)
		want_note := fa.note != "" ? fa.note : facts.PROJECT_NOTE
		testing.expectf(t, fb.note == want_note, "fact %d: note %q vs %q", i, want_note, fb.note, loc = loc)
		testing.expectf(t, fa.state == fb.state, "fact %d: state %v vs %v", i, fa.state, fb.state, loc = loc)
		testing.expect_value(t, fb.source, facts.Source.User, loc = loc)
	}
	sa := facts.suppressions(a)
	defer delete(sa)
	sb := facts.suppressions(b)
	defer delete(sb)
	testing.expect_value(t, len(sb), len(sa), loc = loc)
	for i in 0 ..< min(len(sa), len(sb)) {
		testing.expectf(t, sa[i] == sb[i], "suppression %d: %v vs %v", i, sa[i], sb[i], loc = loc)
	}
	testing.expect_value(t, b.disabled_sources, a.disabled_sources, loc = loc)
}

@(private = "file")
reload :: proc(t: ^testing.T, data: []byte, loc := #caller_location) -> (fs: facts.Store) {
	facts.store_init(&fs)
	err := facts.project_from_json(&fs, data, avr.architecture())
	testing.expectf(t, err.kind == .None, "project_from_json: %v", err, loc = loc)
	return
}

@(test)
project_round_trip :: proc(t: ^testing.T) {
	a := avr.architecture()
	r1, _ := arch.find_register(a, "r1")
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)

	user_ok(t, &fs, .Function_Entry, facts.code(0x28), facts.Entry_Info{is_entry = true, name = "fib \"rec\"", size = 0x20}, "from the listing")
	user_ok(t, &fs, .Function_Entry, facts.code(0x04), facts.Entry_Info{is_entry = false})
	user_ok(t, &fs, .No_Return, facts.function(0x106), facts.No_Return_Info{no_return = true})
	user_ok(t, &fs, .No_Return, facts.function(0x28), facts.No_Return_Info{no_return = false})
	user_ok(t, &fs, .Jump_Targets, facts.code(0x200), facts.Targets{addrs = {0x210, 0x2000}, complete = false})
	user_ok(t, &fs, .Call_Target, facts.call_site(0x300), facts.Targets{addrs = {}, complete = true})
	user_ok(t, &fs, .Location_Value, facts.global(facts.register_loc(r1)), facts.Const_Value{0}, "avr-gcc ABI")
	user_ok(t, &fs, .Location_Value, facts.code(0x40, facts.memory_loc(avr.DMEM, 0x60, 2)), facts.Const_Value{0xFFFF_FFFF_FFFF_FFFF})
	user_ok(t, &fs, .Stack_Delta, facts.call_site(0x100), facts.Stack_Delta_Info{-2})
	// The ends of the ranges: a size above max(i64) is a string, a delta the lowest JSON integer.
	user_ok(t, &fs, .Function_Entry, facts.code(0x60), facts.Entry_Info{is_entry = true, size = max(u64)})
	user_ok(t, &fs, .Stack_Delta, facts.call_site(0x102), facts.Stack_Delta_Info{min(i64)})
	disabled := user_ok(t, &fs, .Stack_Delta, facts.function(0x28), facts.Stack_Delta_Info{0}, "disabled for now")
	testing.expect_value(t, facts.disable(&fs, disabled), facts.Error.None)
	// Replaced, so retracted: not saved.
	user_ok(t, &fs, .Function_Entry, facts.code(0x50), facts.Entry_Info{is_entry = true, name = "old"})
	user_ok(t, &fs, .Function_Entry, facts.code(0x50), facts.Entry_Info{is_entry = true, name = "new"})
	testing.expect_value(t, facts.suppress(&fs, facts.make_key(.Function_Entry, facts.code(0x08)), .Heuristic), facts.Error.None)
	facts.set_source_enabled(&fs, .Calling_Convention, false)

	data, err := facts.project_to_json(&fs, a)
	defer delete(data)
	testing.expectf(t, err.kind == .None, "project_to_json: %v", err)
	text := string(data)
	testing.expect(t, strings.contains(text, `"reg": "r1"`), text)
	testing.expect(t, strings.contains(text, `"space": "dmem"`), text)
	testing.expect(t, strings.contains(text, `"disabled": true`), text)
	testing.expect(t, strings.contains(text, `"size": "0x20"`), text)
	testing.expect(t, strings.contains(text, `"size": "0xffffffffffffffff"`), text)
	testing.expect(t, strings.contains(text, `"delta": -9223372036854775808`), text)
	testing.expect(t, !strings.contains(text, `"old"`), text)
	testing.expect(t, strings.has_suffix(text, "}\n"), text)

	back := reload(t, data)
	defer facts.store_destroy(&back)
	expect_same_project(t, &fs, &back)
	f, _ := facts.peek(&back, facts.make_key(.Stack_Delta, facts.call_site(0x100)))
	testing.expect_value(t, f.value.(facts.Stack_Delta_Info).delta, -2)
	f, _ = facts.peek(&back, facts.make_key(.Function_Entry, facts.code(0x60)))
	testing.expect_value(t, f.value.(facts.Entry_Info).size, max(u64))

	again, err2 := facts.project_to_json(&back, a)
	defer delete(again)
	testing.expect_value(t, err2.kind, facts.Project_Error_Kind.None)
	testing.expect_value(t, string(again), text)

	// The same store saved twice gives the same bytes too.
	twice, _ := facts.project_to_json(&fs, a)
	defer delete(twice)
	testing.expect_value(t, string(twice), text)
}

@(test)
project_saves_only_user_facts :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	k4 := facts.make_key(.Function_Entry, facts.code(4))
	facts.add(&fs, k4, facts.Entry_Info{is_entry = true}, .Heuristic, "vector slot 2")
	facts.add(&fs, facts.make_key(.Function_Entry, facts.code(0)), facts.Entry_Info{is_entry = true}, .Binary_Metadata, "reset vector")
	facts.add(&fs, facts.make_key(.No_Return, facts.function(0x106)), facts.No_Return_Info{true}, .Proven)
	user_ok(t, &fs, .Function_Entry, facts.code(4), facts.Entry_Info{is_entry = false})

	data, err := facts.project_to_json(&fs, avr.architecture())
	defer delete(data)
	testing.expect_value(t, err.kind, facts.Project_Error_Kind.None)
	text := string(data)
	for word in ([?]string{"vector", "reset", "Heuristic", "Binary_Metadata", "Proven", "No_Return"}) {
		testing.expectf(t, !strings.contains(text, word), "%q in %s", word, text)
	}

	back := reload(t, data)
	defer facts.store_destroy(&back)
	testing.expect_value(t, len(back.facts), 1)
	f, _ := facts.peek(&back, k4)
	testing.expect_value(t, f.source, facts.Source.User)
	testing.expect_value(t, f.value.(facts.Entry_Info).is_entry, false)
}

// `{"holodec_project": 1, "facts": [` with `levels` arrays nested inside the facts array.
@(private = "file")
nested_facts :: proc(levels: int) -> string {
	b := strings.builder_make()
	strings.write_string(&b, `{"holodec_project": 1, "facts": [`)
	for _ in 0 ..< levels do strings.write_byte(&b, '[')
	for _ in 0 ..< levels do strings.write_byte(&b, ']')
	strings.write_string(&b, `]}`)
	return strings.to_string(b)
}

@(test)
project_rejects_bad_files :: proc(t: ^testing.T) {
	Case :: struct {
		name:    string,
		doc:     string,
		kind:    facts.Project_Error_Kind,
		section: facts.Project_Section,
		index:   int,
		field:   string,
		fact:    facts.Error,
	}
	GOOD :: `{"kind": "Function_Entry", "subject": "code", "addr": "0x10", "entry": true}`
	// The top-level object and the facts array are two levels.
	at_limit := nested_facts(facts.PROJECT_DEPTH_MAX - 2)
	defer delete(at_limit)
	over_limit := nested_facts(facts.PROJECT_DEPTH_MAX - 1)
	defer delete(over_limit)
	// The parser recurses once per level and would overflow the stack.
	deep := nested_facts(100_000)
	defer delete(deep)
	cases := [?]Case{
		{"unknown kind", `{"holodec_project": 1, "facts": [` + GOOD + `, {"kind": "Entry_Point", "subject": "code", "addr": "0x10", "entry": true}]}`, .Unknown_Kind, .Facts, 1, "kind", .None},
		{"unknown subject", `{"holodec_project": 1, "facts": [` + GOOD + `, {"kind": "Function_Entry", "subject": "codee", "addr": "0x12", "entry": true}]}`, .Unknown_Subject, .Facts, 1, "subject", .None},
		{"bad address", `{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": "0xZZ", "entry": true}]}`, .Bad_Address, .Facts, 0, "addr", .None},
		{"unknown register", `{"holodec_project": 1, "facts": [{"kind": "Location_Value", "subject": "global", "reg": "r99", "value": "0x0"}]}`, .Unknown_Register, .Facts, 0, "reg", .None},
		{"missing value field", `{"holodec_project": 1, "facts": [` + GOOD + `, {"kind": "No_Return", "subject": "function", "addr": "0x106"}]}`, .Missing_Field, .Facts, 1, "no_return", .None},
		{"wrong version", `{"holodec_project": 2, "facts": [` + GOOD + `]}`, .Bad_Version, .Document, 0, "holodec_project", .None},
		{"no version", `{"facts": [` + GOOD + `]}`, .Bad_Version, .Document, 0, "holodec_project", .None},
		{"not JSON", `this is not json`, .Not_Json, .Document, 0, "", .None},
		{"text after the document", `{"holodec_project": 1} {}`, .Not_Json, .Document, 0, "", .None},
		{"not an object", `[1]`, .Not_A_Project, .Document, 0, "", .None},
		{"unknown top-level field", `{"holodec_project": 1, "fatcs": []}`, .Unknown_Field, .Document, 0, "", .None},
		{"unknown fact field", `{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": "0x10", "entry": true, "nmae": "x"}]}`, .Unknown_Field, .Facts, 0, "", .None},
		{"field of another kind", `{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": "0x10", "entry": true, "no_return": true}]}`, .Unexpected_Field, .Facts, 0, "no_return", .None},
		{"wrong field type", `{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": 16, "entry": true}]}`, .Wrong_Type, .Facts, 0, "addr", .None},
		{"address too big", `{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": "0x10000000000000000", "entry": true}]}`, .Bad_Address, .Facts, 0, "addr", .None},
		{"bad target", `{"holodec_project": 1, "facts": [{"kind": "Jump_Targets", "subject": "code", "addr": "0x10", "targets": ["0x20", "x"], "complete": true}]}`, .Bad_Address, .Facts, 0, "targets", .None},
		{"global with an address", `{"holodec_project": 1, "facts": [{"kind": "Location_Value", "subject": "global", "addr": "0x10", "reg": "r1", "value": "0"}]}`, .Unexpected_Field, .Facts, 0, "addr", .None},
		{"register and memory", `{"holodec_project": 1, "facts": [{"kind": "Location_Value", "subject": "global", "reg": "r1", "space": "dmem", "loc_addr": "0x60", "loc_size": 1, "value": "0"}]}`, .Unexpected_Field, .Facts, 0, "space", .None},
		{"memory without size", `{"holodec_project": 1, "facts": [{"kind": "Location_Value", "subject": "global", "space": "dmem", "loc_addr": "0x60", "value": "0"}]}`, .Missing_Field, .Facts, 0, "loc_size", .None},
		{"unknown space", `{"holodec_project": 1, "facts": [{"kind": "Location_Value", "subject": "global", "space": "eeprom", "loc_addr": "0x60", "loc_size": 1, "value": "0"}]}`, .Unknown_Space, .Facts, 0, "space", .None},
		{"wrong subject for kind", `{"holodec_project": 1, "facts": [{"kind": "No_Return", "subject": "code", "addr": "0x10", "no_return": true}]}`, .Bad_Fact, .Facts, 0, "", .Bad_Subject},
		{"reserved kind", `{"holodec_project": 1, "facts": [{"kind": "Call_Contract", "subject": "function", "addr": "0x10"}]}`, .Bad_Fact, .Facts, 0, "", .Reserved_Kind},
		{"duplicate fact", `{"holodec_project": 1, "facts": [` + GOOD + `, {"kind": "Function_Entry", "subject": "code", "addr": "16", "entry": false}]}`, .Duplicate_Fact, .Facts, 1, "", .None},
		{"unknown suppressed source", `{"holodec_project": 1, "suppressed": [{"kind": "Function_Entry", "subject": "code", "addr": "0x4", "source": "Guess"}]}`, .Unknown_Source, .Suppressed, 0, "source", .None},
		{"suppressed user", `{"holodec_project": 1, "suppressed": [{"kind": "Function_Entry", "subject": "code", "addr": "0x4", "source": "User"}]}`, .Bad_Fact, .Suppressed, 0, "source", .User_Suppression},
		{"suppression with a value", `{"holodec_project": 1, "suppressed": [{"kind": "Function_Entry", "subject": "code", "addr": "0x4", "source": "Heuristic", "entry": true}]}`, .Unexpected_Field, .Suppressed, 0, "entry", .None},
		{"unknown disabled source", `{"holodec_project": 1, "disabled_sources": ["Heuristic", "Guess"]}`, .Unknown_Source, .Disabled_Sources, 1, "", .None},
		{"facts not an array", `{"holodec_project": 1, "facts": {}}`, .Wrong_Type, .Document, 0, "facts", .None},
		// The parser frees what it built on a syntax error deep inside the document.
		{"nested syntax error", `{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "name": "aaaa"}], "x": }`, .Not_Json, .Document, 0, "", .None},
		{"duplicate fact field", `{"holodec_project": 1, "facts": [` + GOOD + `, {"kind": "Function_Entry", "subject": "code", "addr": "0x12", "addr": "0x14", "entry": true}]}`, .Duplicate_Field, .Facts, 1, "addr", .None},
		{"duplicate section", `{"holodec_project": 1, "facts": [], "facts": []}`, .Duplicate_Field, .Document, 0, "facts", .None},
		{"duplicate key deeper", `{"holodec_project": 1, "facts": [{"kind": "Jump_Targets", "subject": "code", "addr": "0x10", "targets": [{"a": 1, "a": 2}], "complete": true}]}`, .Duplicate_Field, .Document, 0, "", .None},
		{"leading zero", `{"holodec_project": 1, "facts": [{"kind": "Stack_Delta", "subject": "call_site", "addr": "0x100", "delta": 01}]}`, .Not_Json, .Document, 0, "", .None},
		{"names without commas", `{"holodec_project": 1, "a": 1, "a": "b": "c": 2}`, .Not_Json, .Document, 0, "", .None},
		{"NUL after the document", "{\"holodec_project\": 1}\x00{", .Not_Json, .Document, 0, "", .None},
		{"delta above i64", `{"holodec_project": 1, "facts": [` + GOOD + `, {"kind": "Stack_Delta", "subject": "call_site", "addr": "0x100", "delta": 18446744073709551614}]}`, .Bad_Number, .Facts, 1, "delta", .None},
		{"delta below i64", `{"holodec_project": 1, "facts": [{"kind": "Stack_Delta", "subject": "call_site", "addr": "0x100", "delta": -9223372036854775809}]}`, .Bad_Number, .Facts, 0, "delta", .None},
		{"loc_size above i64", `{"holodec_project": 1, "facts": [{"kind": "Location_Value", "subject": "global", "space": "dmem", "loc_addr": "0x60", "loc_size": 18446744073709551617, "value": "0"}]}`, .Bad_Number, .Facts, 0, "loc_size", .None},
		{"integer in a section", `{"holodec_project": 1, "disabled_sources": ["Heuristic", 9223372036854775808]}`, .Bad_Number, .Disabled_Sources, 1, "", .None},
		{"size above u64", `{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": "0x10", "entry": true, "size": "0x10000000000000000"}]}`, .Bad_Number, .Facts, 0, "size", .None},
		{"size as a number", `{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": "0x10", "entry": true, "size": 32}]}`, .Wrong_Type, .Facts, 0, "size", .None},
		{"version above i64", `{"holodec_project": 18446744073709551617, "facts": [` + GOOD + `]}`, .Bad_Version, .Document, 0, "holodec_project", .None},
		// An older parser asserts on this instead of failing.
		{"invalid UTF-8 in a note", "{\"holodec_project\": 1, \"facts\": [{\"kind\": \"No_Return\", \"subject\": \"function\", \"addr\": \"0x10\", \"no_return\": true, \"note\": \"M\xfcller\"}]}", .Not_Json, .Document, 0, "", .None},
		{"wrong version and invalid UTF-8", "{\"holodec_project\": 2, \"x\": \"\xff\"}", .Not_Json, .Document, 0, "", .None},
		// The parser drops empty keys.
		{"empty top-level field", `{"holodec_project": 1, "": 5}`, .Unknown_Field, .Document, 0, "", .None},
		{"empty fact field", `{"holodec_project": 1, "facts": [` + GOOD + `, {"kind": "Function_Entry", "subject": "code", "addr": "0x12", "entry": true, "": 1}]}`, .Unknown_Field, .Facts, 1, "", .None},
		{"empty field and wrong version", `{"": 5, "holodec_project": 2}`, .Bad_Version, .Document, 0, "holodec_project", .None},
		{"nesting at the limit", at_limit, .Wrong_Type, .Facts, 0, "", .None},
		{"nesting over the limit", over_limit, .Not_Json, .Document, 0, "", .None},
		{"deep nesting", deep, .Not_Json, .Document, 0, "", .None},
		// The parser stops unquoting at a bad escape without an error, cutting the string short.
		{"bad \\u in an address", `{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": "0x10\uzzzz", "entry": true}]}`, .Not_Json, .Document, 0, "", .None},
		{"bad \\u in a name", `{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": "0x10", "entry": true, "name": "fib\uzzzz junk"}]}`, .Not_Json, .Document, 0, "", .None},
		{"bad \\u as a key", `{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": "0x10", "entry": true, "\uqqqq": 5}]}`, .Not_Json, .Document, 0, "", .None},
		{"bad \\u in a field name", `{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": "0x10", "entry": true, "name\uzzzz": "x"}]}`, .Not_Json, .Document, 0, "", .None},
		{"short \\u", `{"holodec_project": 1, "facts": [{"kind": "No_Return", "subject": "function", "addr": "0x10", "no_return": true, "note": "x\u12"}]}`, .Not_Json, .Document, 0, "", .None},
		{"escape JSON does not have", `{"holodec_project": 1, "facts": [{"kind": "No_Return", "subject": "function", "addr": "0x10", "no_return": true, "note": "it\'s"}]}`, .Not_Json, .Document, 0, "", .None},
		{"bad \\u and wrong version", `{"holodec_project": 2, "x": "\uzzzz"}`, .Not_Json, .Document, 0, "", .None},
		// A lone surrogate would become U+FFFD.
		{"lone high surrogate", `{"holodec_project": 1, "facts": [{"kind": "No_Return", "subject": "function", "addr": "0x10", "no_return": true, "note": "\ud800"}]}`, .Not_Json, .Document, 0, "", .None},
		{"high surrogate before a letter", `{"holodec_project": 1, "facts": [{"kind": "No_Return", "subject": "function", "addr": "0x10", "no_return": true, "note": "\ud800x"}]}`, .Not_Json, .Document, 0, "", .None},
		{"high surrogate before another escape", `{"holodec_project": 1, "facts": [{"kind": "No_Return", "subject": "function", "addr": "0x10", "no_return": true, "note": "\uDBFF\n"}]}`, .Not_Json, .Document, 0, "", .None},
		{"high surrogate before a non-surrogate", `{"holodec_project": 1, "facts": [{"kind": "No_Return", "subject": "function", "addr": "0x10", "no_return": true, "note": "\ud800\u0041"}]}`, .Not_Json, .Document, 0, "", .None},
		{"two high surrogates", `{"holodec_project": 1, "facts": [{"kind": "No_Return", "subject": "function", "addr": "0x10", "no_return": true, "note": "\ud800\ud800\udc00"}]}`, .Not_Json, .Document, 0, "", .None},
		{"lone low surrogate", `{"holodec_project": 1, "facts": [{"kind": "No_Return", "subject": "function", "addr": "0x10", "no_return": true, "note": "\udc00"}]}`, .Not_Json, .Document, 0, "", .None},
		// With a duplicate key the parser returns no document; the version is still checked first.
		{"duplicate section and wrong version", `{"holodec_project": 2, "facts": [], "facts": []}`, .Bad_Version, .Document, 0, "holodec_project", .None},
		{"duplicate section and no version", `{"facts": [], "facts": []}`, .Bad_Version, .Document, 0, "holodec_project", .None},
		{"duplicate key in an array", `[{"a": 1, "a": 2}]`, .Not_A_Project, .Document, 0, "", .None},
		{"duplicate version", `{"holodec_project": 1, "holodec_project": 2}`, .Duplicate_Field, .Document, 0, "holodec_project", .None},
		// Keys are compared as the parser unquotes them.
		{"escaped duplicate section", `{"holodec_\u0070roject": 1, "facts": [], "f\u0061cts": []}`, .Duplicate_Field, .Document, 0, "facts", .None},
		{"escaped duplicate fact field", `{"holodec_project": 1, "facts": [` + GOOD + `, {"kind": "Function_Entry", "subject": "code", "addr": "0x12", "\u0061ddr": "0x14", "entry": true}]}`, .Duplicate_Field, .Facts, 1, "addr", .None},
	}

	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	h, _ := facts.add(&fs, facts.make_key(.Function_Entry, facts.code(0x10)), facts.Entry_Info{is_entry = true}, .Heuristic)
	user_ok(t, &fs, .No_Return, facts.function(0x106), facts.No_Return_Info{true})
	facts.suppress(&fs, facts.make_key(.Function_Entry, facts.code(8)), .Heuristic)

	before, _ := facts.project_to_json(&fs, avr.architecture())
	defer delete(before)
	generation := fs.generation
	kind_version := fs.kind_version
	n := len(fs.facts)

	for c in cases {
		err := facts.project_from_json(&fs, transmute([]byte)c.doc, avr.architecture())
		testing.expectf(t, err.kind == c.kind && err.section == c.section && err.index == c.index && err.field == c.field && err.fact == c.fact,
			"%s: got %v %v[%d] field %q fact %v, want %v %v[%d] field %q fact %v",
			c.name, err.kind, err.section, err.index, err.field, err.fact, c.kind, c.section, c.index, c.field, c.fact)
		testing.expectf(t, fs.generation == generation && fs.kind_version == kind_version && len(fs.facts) == n, "%s: store changed", c.name)
		testing.expectf(t, facts.winner(&fs, facts.make_key(.Function_Entry, facts.code(0x10))) == h, "%s: winner changed", c.name)
		after, _ := facts.project_to_json(&fs, avr.architecture())
		testing.expectf(t, string(after) == string(before), "%s: saved state changed", c.name)
		delete(after)

		sb := strings.builder_make()
		facts.write_project_error(&sb, err)
		testing.expectf(t, strings.builder_len(sb) > 0, "%s: empty message", c.name)
		strings.builder_destroy(&sb)
	}
}

// `first`, then `part` until there are `size` bytes, then `last`. The caller owns it.
@(private = "file")
repeated :: proc(first, part, last: string, size: int) -> string {
	b := strings.builder_make()
	strings.write_string(&b, first)
	for strings.builder_len(b) < size do strings.write_string(&b, part)
	strings.write_string(&b, last)
	return strings.to_string(b)
}

// A valid document with exactly `n` values, most of them targets of one jump.
@(private = "file")
doc_with_values :: proc(n: int) -> string {
	b := strings.builder_make()
	strings.write_string(&b, `{"holodec_project":1,"facts":[{"kind":"Jump_Targets","subject":"code","addr":"0x10","complete":true,"targets":["1"`)
	for _ in 0 ..< n - 10 do strings.write_string(&b, `,"1"`)
	strings.write_string(&b, `]}]}`)
	return strings.to_string(b)
}

@(private = "file")
load_kind :: proc(doc: string) -> facts.Project_Error_Kind {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	return facts.project_from_json(&fs, transmute([]byte)doc, avr.architecture()).kind
}

// Small values take many times their size in memory, so their number is limited before parsing.
@(test)
project_refuses_too_many_values :: proc(t: ^testing.T) {
	MB :: 1 << 20
	START :: `{"holodec_project":1,"facts":[`
	names := strings.builder_make()
	defer strings.builder_destroy(&names)
	strings.write_string(&names, `{"holodec_project":1`)
	for i in 0 ..< facts.PROJECT_VALUES_MAX do fmt.sbprintf(&names, `,"%d":0`, i)
	strings.write_string(&names, "}")
	docs := [?]string{
		repeated(START, `{"a":[0]},`, `0]}`, 2 * MB),
		repeated(START, `{"a":0},`, `0]}`, 2 * MB),
		repeated(START, `[0],`, `0]}`, 2 * MB),
		// A valid entry, too: the shape does not matter. (That it is the same fact is found later.)
		repeated(START, `{"kind":"No_Return","subject":"function","addr":"0x10","no_return":true},`, `0]}`, 5 * MB),
		repeated("", "[", "", MB), // no JSON, but the count comes first
	}
	defer for doc in docs do delete(doc)
	for doc, i in docs do testing.expectf(t, load_kind(doc) == .Too_Many_Values, "document %d: %v", i, load_kind(doc))
	testing.expect_value(t, load_kind(strings.to_string(names)), facts.Project_Error_Kind.Too_Many_Values)

	sb := strings.builder_make()
	defer strings.builder_destroy(&sb)
	facts.write_project_error(&sb, {kind = .Too_Many_Values})
	testing.expect_value(t, strings.to_string(sb), "too many values (at most 262144)")
}

@(test)
project_values_at_the_limit :: proc(t: ^testing.T) {
	at_limit, above := doc_with_values(facts.PROJECT_VALUES_MAX), doc_with_values(facts.PROJECT_VALUES_MAX + 1)
	defer delete(at_limit)
	defer delete(above)
	testing.expect(t, !facts.too_many_values(transmute([]byte)at_limit))
	testing.expect(t, facts.too_many_values(transmute([]byte)above))
	testing.expect_value(t, load_kind(at_limit), facts.Project_Error_Kind.None)
	testing.expect_value(t, load_kind(above), facts.Project_Error_Kind.Too_Many_Values)
	testing.expect(t, !facts.too_many_values(nil))

	// Inside of strings nothing counts, also after an escaped quote or backslash. What follows does.
	Case :: struct { note: string, more: bool }
	for c in ([?]Case{{`,[{`, false}, {`\",[{\"`, false}, {`\\`, false}, {`\\",0,"`, true}}) {
		doc := strings.concatenate({at_limit[:len(at_limit) - 3], `,"note":"`, c.note, `"}]}`})
		defer delete(doc)
		// The note itself is one value, so one target less.
		less, _ := strings.replace(doc, `,"1"`, "", 1)
		defer delete(less)
		testing.expectf(t, facts.too_many_values(transmute([]byte)less) == c.more, "note %s", c.note)
		testing.expectf(t, load_kind(less) == (c.more ? .Too_Many_Values : .None), "note %s: %v", c.note, load_kind(less))
	}
}

// What is written can be read again: one value more is an error of the writer.
@(test)
project_to_json_refuses_too_many_values :: proc(t: ^testing.T) {
	// The fact has 9 values without its targets, as in doc_with_values, and an empty list counts as two.
	FIT :: facts.PROJECT_VALUES_MAX - 9 - 4
	addrs := make([]u64, FIT + 1)
	defer delete(addrs)
	for &addr, i in addrs do addr = u64(i)
	for n in ([?]int{FIT, FIT + 1}) {
		fs: facts.Store
		facts.store_init(&fs)
		defer facts.store_destroy(&fs)
		user_ok(t, &fs, .Jump_Targets, facts.code(0x10), facts.Targets{addrs = addrs[:n], complete = true})
		data, err := facts.project_to_json(&fs, avr.architecture())
		defer delete(data)
		if n == FIT {
			testing.expect_value(t, err.kind, facts.Project_Error_Kind.None)
			back := reload(t, data)
			defer facts.store_destroy(&back)
			expect_same_project(t, &fs, &back)
		} else {
			testing.expect_value(t, err.kind, facts.Project_Error_Kind.Too_Many_Values)
			testing.expect(t, data == nil)
		}
	}
}

@(test)
project_reads_string_escapes :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	doc := `{"holodec_\u0070roject": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": "0x1\u0030", "entry": true, ` +
		`"n\u0061me": "f\u00FCb \ud83d\ude00 \"q\" \\ \/ \b\f\n\r\t", "note": "\uDBFF\uDFFF"}]}`
	err := facts.project_from_json(&fs, transmute([]byte)doc, avr.architecture())
	testing.expectf(t, err.kind == .None, "project_from_json: %v", err)
	f, ok := facts.peek(&fs, facts.make_key(.Function_Entry, facts.code(0x10)))
	testing.expect(t, ok)
	testing.expect_value(t, f.value.(facts.Entry_Info).name, "f\u00fcb \U0001F600 \"q\" \\ / \b\f\n\r\t")
	testing.expect_value(t, f.note, "\U0010FFFF")
}

@(test)
project_notes_on_load_and_save :: proc(t: ^testing.T) {
	// Formatted as project_to_json writes it, so a re-save can be compared byte for byte.
	doc := project_doc_with_notes()
	defer delete(doc)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	testing.expect_value(t, facts.project_from_json(&fs, transmute([]byte)doc, avr.architecture()).kind, facts.Project_Error_Kind.None)
	f, _ := facts.peek(&fs, facts.make_key(.Function_Entry, facts.code(0x10)))
	testing.expect_value(t, f.note, facts.PROJECT_NOTE)
	f, _ = facts.peek(&fs, facts.make_key(.No_Return, facts.function(0x28)))
	testing.expect_value(t, f.note, facts.CLI_NOTE)

	again, err := facts.project_to_json(&fs, avr.architecture())
	defer delete(again)
	testing.expect_value(t, err.kind, facts.Project_Error_Kind.None)
	testing.expect_value(t, string(again), doc)
	testing.expect(t, !strings.contains(string(again), facts.PROJECT_NOTE), string(again))
}

// A document with a fact without a note and one with the -noreturn note, in the writer's
// own format (taken from the writer, so the test does not pin its whitespace).
@(private = "file")
project_doc_with_notes :: proc() -> string {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	facts.set_user(&fs, facts.make_key(.Function_Entry, facts.code(0x10)), facts.Entry_Info{is_entry = true}, "")
	facts.set_user(&fs, facts.make_key(.No_Return, facts.function(0x28)), facts.No_Return_Info{no_return = true}, facts.CLI_NOTE)
	data, _ := facts.project_to_json(&fs, avr.architecture())
	return string(data)
}

// The reader refuses invalid UTF-8, so the writer must not produce it.
@(test)
project_to_json_refuses_invalid_utf8 :: proc(t: ^testing.T) {
	Case :: struct {
		name, note, field: string,
	}
	cases := [?]Case{
		{"M\xfcller", "", "name"},
		{"fib", "from M\xfcller", "note"},
	}
	for c in cases {
		fs: facts.Store
		facts.store_init(&fs)
		defer facts.store_destroy(&fs)
		user_ok(t, &fs, .Function_Entry, facts.code(0x10), facts.Entry_Info{is_entry = true, name = "ok"})
		user_ok(t, &fs, .Function_Entry, facts.code(0x20), facts.Entry_Info{is_entry = true, name = c.name}, c.note)
		data, err := facts.project_to_json(&fs, avr.architecture())
		testing.expect(t, data == nil)
		delete(data)
		testing.expectf(t, err.kind == .Encode_Failed && err.section == .Facts && err.index == 1 && err.field == c.field,
			"%s: got %v %v[%d] field %q", c.field, err.kind, err.section, err.index, err.field)
	}
}

@(test)
project_suppression_survives_reload :: proc(t: ^testing.T) {
	k := facts.make_key(.Function_Entry, facts.code(4))
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	h, _ := facts.add(&fs, k, facts.Entry_Info{is_entry = true}, .Heuristic, "vector slot 2")
	testing.expect_value(t, facts.disable(&fs, h), facts.Error.None)
	facts.set_source_enabled(&fs, .Calling_Convention, false)

	data, err := facts.project_to_json(&fs, avr.architecture())
	defer delete(data)
	testing.expect_value(t, err.kind, facts.Project_Error_Kind.None)
	back := reload(t, data)
	defer facts.store_destroy(&back)
	h2, _ := facts.add(&back, k, facts.Entry_Info{is_entry = true}, .Heuristic, "vector slot 2")
	f, _ := facts.get(&back, h2)
	testing.expect_value(t, f.state, facts.Fact_State.Disabled)
	testing.expect_value(t, facts.winner(&back, k), facts.Fact_Id(0))
	testing.expect(t, !facts.source_enabled(&back, .Calling_Convention))
}

@(test)
project_error_names_unknown_field :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	docs := [?]string{
		`{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": "0x10", "entry": true, "nmae": "x", "zzz": 1}]}`,
		`{"holodec_project": 1, "fatcs": []}`,
		`{"holodec_project": 1, "a_field_name_much_longer_than_the_buffer_holds": []}`,
		// 31 ASCII bytes, then a two-byte rune across the cut: the whole rune goes.
		`{"holodec_project": 1, "field_name_with_thirty_one_byte\u00fcx": []}`,
		"{\"holodec_project\": 1, \"field_name_with_thirty_one_byte\u00fcx\": []}",
	}
	want := [?]string{"nmae", "fatcs", "a_field_name_much_longer_than_th", "field_name_with_thirty_one_byte", "field_name_with_thirty_one_byte"}
	messages := [?]string{
		`facts[0]: unknown field "nmae"`,
		`unknown field "fatcs"`,
		`unknown field "a_field_name_much_longer_than_th"`,
		`unknown field "field_name_with_thirty_one_byte"`,
		`unknown field "field_name_with_thirty_one_byte"`,
	}
	for doc, i in docs {
		err := facts.project_from_json(&fs, transmute([]byte)doc, avr.architecture())
		testing.expect_value(t, err.kind, facts.Project_Error_Kind.Unknown_Field)
		testing.expect_value(t, facts.project_error_name(&err), want[i])
		sb := strings.builder_make()
		defer strings.builder_destroy(&sb)
		facts.write_project_error(&sb, err)
		testing.expect_value(t, strings.to_string(sb), messages[i])
	}
	testing.expect_value(t, len(fs.facts), 0)
}
