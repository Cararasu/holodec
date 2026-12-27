package tests

import "core:fmt"
import "core:log"
import "core:math/rand"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"
import "../src/arch"
import "../src/avr"
import "../src/export"
import "../src/facts"
import "../src/functions"
import "../src/session"
import "../src/ssa"
import "../src/tables"

// Jump tables in a session: tables.update on made-up AVR programs and on the corpus. What `find` answers for one
// form is in tables_test.odin.

@(private = "file")
RET :: u16(0x9508)
@(private = "file")
IJMP :: u16(0x9409)
@(private = "file")
INC :: u16(0x9403 | 24 << 4) // inc r24
@(private = "file")
R1 :: arch.Reg_Id(1)

// --- a small assembler --------------------------------------------------------------------------

@(private = "file")
Fix_Kind :: enum u8 {
	Relative, // rjmp, rcall
	Low,      // subi and sbci with the negative word address
	High,
}

@(private = "file")
Fix :: struct {
	at:    int,
	label: string,
	kind:  Fix_Kind,
}

// A program at 0. All in the temporary allocator.
@(private = "file")
Asm :: struct {
	words:  [dynamic]u16,
	labels: map[string]u64,
	fixes:  [dynamic]Fix,
}

@(private = "file")
asm_make :: proc() -> (a: Asm) {
	a.words = make([dynamic]u16, context.temp_allocator)
	a.labels = make(map[string]u64, context.temp_allocator)
	a.fixes = make([dynamic]Fix, context.temp_allocator)
	return
}

@(private = "file")
put :: proc(a: ^Asm, words: ..u16) { append(&a.words, ..words) }
@(private = "file")
mark :: proc(a: ^Asm, label: string) { a.labels[label] = u64(2 * len(a.words)) }
@(private = "file")
put_fix :: proc(a: ^Asm, word: u16, label: string, kind := Fix_Kind.Relative) {
	append(&a.fixes, Fix{len(a.words), label, kind})
	append(&a.words, word)
}
@(private = "file")
go :: proc(a: ^Asm, label: string) { put_fix(a, 0xC000, label) }
@(private = "file")
call :: proc(a: ^Asm, label: string) { put_fix(a, 0xD000, label) }
// A new value in r24, from data memory.
@(private = "file")
fetch :: proc(a: ^Asm) { put(a, 0x9180, 0x0100) }
// Goes to `other` if r24 >= n.
@(private = "file")
check :: proc(a: ^Asm, n: u16, other: string) {
	put(a, enc_ri(CPI, 24, n), 0xF008) // brcs over the next one
	go(a, other)
}
// Goes to `other` if r24 >= r22. Nobody knows what r22 is. The branch is at the label `name`.
@(private = "file")
check_r22 :: proc(a: ^Asm, name, other: string) {
	put(a, enc_rr(0x1400, 24, 22))
	mark(a, name)
	put(a, 0xF008)
	go(a, other)
}
// Puts the word address `table` + r24 into Z. With `zero` its high byte starts from r1, which only then has to be 0.
@(private = "file")
point :: proc(a: ^Asm, table: string, zero := false) {
	put(a, enc_rr(0x2C00, 30, 24)) // mov
	put(a, zero ? enc_rr(0x2C00, 31, 1) : enc_ri(LDI, 31, 0))
	put_fix(a, SUBI | (30 - 16) << 4, table, .Low)
	put_fix(a, 0x4000 | (31 - 16) << 4, table, .High) // sbci
}
@(private = "file")
dispatch :: proc(a: ^Asm, table: string, zero := false) {
	point(a, table, zero)
	mark(a, fmt.tprintf("%s.j", table))
	put(a, IJMP)
}
// A table of rjmp.
@(private = "file")
entries :: proc(a: ^Asm, table: string, cases: ..string) {
	mark(a, table)
	for c in cases do go(a, c)
}
@(private = "file")
switch_on :: proc(a: ^Asm, table, other: string, cases: ..string) {
	check(a, u16(len(cases)), other)
	dispatch(a, table)
	entries(a, table, ..cases)
}

@(private = "file")
asm_words :: proc(a: ^Asm) -> []u16 {
	for f in a.fixes {
		to, known := a.labels[f.label]
		assert(known, f.label)
		w := &a.words[f.at]
		minus := -u16(to / 2)
		switch f.kind {
		case .Relative: w^ |= u16(i64(to / 2) - i64(f.at) - 1) & 0xFFF
		case .Low:      w^ |= minus & 0xF0 << 4 | minus & 0xF
		case .High:     w^ |= minus >> 8 & 0xF0 << 4 | minus >> 8 & 0xF
		}
	}
	clear(&a.fixes)
	return a.words[:]
}

@(private = "file")
hex_of :: proc(words: []u16) -> []u8 {
	sb := strings.builder_make(context.temp_allocator)
	for at := 0; at < len(words); at += 8 {
		part := words[at:min(at + 8, len(words))]
		sum := u8(2 * len(part)) + u8(2 * at) + u8(2 * at >> 8)
		fmt.sbprintf(&sb, ":%02X%04X00", 2 * len(part), 2 * at)
		for w in part {
			fmt.sbprintf(&sb, "%02X%02X", u8(w), u8(w >> 8))
			sum += u8(w) + u8(w >> 8)
		}
		fmt.sbprintf(&sb, "%02X\n", -sum)
	}
	strings.write_string(&sb, ":00000001FF\n")
	return sb.buf[:]
}

// --- sessions -----------------------------------------------------------------------------------

@(private = "file")
open_data :: proc(t: ^testing.T, o: session.Open_Options, loc := #caller_location) -> ^session.Session {
	s, err := session.open(o)
	defer session.error_destroy(&err)
	testing.expectf(t, s != nil, "open failed: %s", err.text, loc = loc)
	return s
}

// The program in a session, with results.
@(private = "file")
start :: proc(t: ^testing.T, a: ^Asm, loc := #caller_location) -> ^session.Session {
	s := open_data(t, {binary = hex_of(asm_words(a))}, loc)
	if s != nil do settle(t, s, loc)
	return s
}

// Updates, and checks what must always hold afterwards.
@(private = "file")
settle :: proc(t: ^testing.T, s: ^session.Session, loc := #caller_location) {
	forms := ssa.live_functions
	testing.expect_value(t, session.update(s), functions.Update_Error{}, loc = loc)
	testing.expect(t, ssa.live_functions <= forms, "a form was not freed", loc = loc)
	expect_facts_agree(t, s, loc = loc)
}

@(private = "file")
targets_key :: proc(jump: u64) -> facts.Key { return facts.make_key(.Jump_Targets, facts.code(jump)) }

// The fact that the session has found for the jump, also one that is switched off.
@(private = "file")
found_fact :: proc(s: ^session.Session, jump: u64) -> (fact: facts.Fact, ok: bool) {
	for id in facts.facts_of(&s.fs, targets_key(jump)) {
		f := facts.get(&s.fs, id) or_continue
		if f.producer == s.tables.producer && f.state != .Retracted do return f, true
	}
	return
}

// Every fact there is must be what `find` says about the final functions, all of them that have the jump. This is
// written without the code of tables.update.
@(private = "file")
expect_facts_agree :: proc(t: ^testing.T, s: ^session.Session, name := "", loc := #caller_location) -> (count: int) {
	seen := make(map[u64]bool, context.temp_allocator)
	for fact in s.fs.facts {
		if fact.producer != s.tables.producer || fact.state == .Retracted do continue
		jump := fact.key.subject.addr
		testing.expectf(t, jump not_in seen, "%s: two facts for 0x%x", name, jump, loc = loc)
		seen[jump] = true
		count += 1
		all := make([dynamic]u64, context.temp_allocator)
		source := facts.Source.Calling_Convention
		Number :: struct {
			reg:   arch.Reg_Id,
			value: u64,
		}
		places := make(map[Number]bit_set[tables.Assumed_Place], context.temp_allocator)
		left_out := make([dynamic]u64, context.temp_allocator)
		only_type := false
		for m in functions.owners(&s.analysis.fns, jump) {
			fn := &s.analysis.fns.list[m.fn]
			f, err := ssa.build(&s.code, fn)
			defer ssa.destroy(f)
			if !testing.expect_value(t, err.kind, ssa.Build_Error_Kind.None, loc = loc) do return
			rs: facts.Read_Set
			facts.read_set_init(&rs, context.temp_allocator)
			r := tables.find(f, &s.code, &s.fs, &rs, jump, context.temp_allocator)
			testing.expectf(t, r.refusal == .None, "%s: 0x%x in the function at 0x%x has a fact, but %v", name, jump, fn.entry, r.refusal, loc = loc)
			append(&all, ..r.targets)
			source = min(source, r.source)
			for x in r.assumed do places[{x.reg, x.value}] += x.places
			append(&left_out, ..r.left_out)
			only_type ||= r.only_type
			testing.expect(t, !r.unknown_ways || strings.contains(fact.note, "no way back"), fact.note, loc = loc)
		}
		// The note names each number once, with all places where one of them needs it.
		testing.expectf(t, strings.count(fact.note, " = ") == len(places), "%s: %s, but it is %v", name, fact.note, places, loc = loc)
		for number, at in places {
			where_ := at == {.Entry} ? "" : at == {.After_Calls} ? " after calls" : " also after calls"
			text := fmt.tprintf(", %s = %d%s,", s.fe.arch.registers[number.reg].name, number.value, where_)
			testing.expectf(t, strings.contains(fmt.tprintf("%s,", fact.note), text), "%s: %s does not say %s", name, fact.note, text, loc = loc)
		}
		// So does it each check that one of them does without.
		slice.sort(left_out[:])
		checks := strings.builder_make(context.temp_allocator)
		for at, i in slice.unique(left_out[:]) do fmt.sbprintf(&checks, i == 0 ? " 0x%04x" : ", 0x%04x", at)
		if len(left_out) == 0 do testing.expectf(t, !strings.contains(fact.note, "leaves out"), "%s: %s", name, fact.note, loc = loc)
		else do testing.expectf(t, source == .Heuristic && strings.contains(fact.note, strings.to_string(checks)), "%s: %s does not say %s", name, fact.note, strings.to_string(checks), loc = loc)
		testing.expectf(t, strings.count(fact.note, "nothing but the type of its index") == int(only_type) && (!only_type || source == .Heuristic), "%s: %s", name, fact.note, loc = loc)
		slice.sort(all[:])
		list := slice.unique(all[:])
		value := fact.value.(facts.Targets)
		testing.expectf(t, slice.equal(value.addrs, list) && value.complete, "%s: 0x%x has %x, want %x", name, jump, value.addrs, list, loc = loc)
		testing.expect_value(t, fact.source, source, loc = loc)
	}
	return
}

@(private = "file")
NOTE :: "jump table, assumes its index is limited to its length"

// The fact of `table`, and its targets are the first `n` entries.
@(private = "file")
expect_table :: proc(t: ^testing.T, s: ^session.Session, a: ^Asm, table: string, n: int, note := NOTE, source := facts.Source.Calling_Convention, loc := #caller_location) {
	f, ok := found_fact(s, a.labels[fmt.tprintf("%s.j", table)])
	if !testing.expectf(t, ok, "no fact for %s", table, loc = loc) do return
	expect_entries(t, f, a, {{table, n}}, loc)
	testing.expect_value(t, f.source, source, loc = loc)
	testing.expect_value(t, f.note, note, loc = loc)
}

@(private = "file")
Entries :: struct {
	table: string,
	n:     int,
}

@(private = "file")
expect_entries :: proc(t: ^testing.T, f: facts.Fact, a: ^Asm, list: []Entries, loc := #caller_location) {
	want := make([dynamic]u64, context.temp_allocator)
	for e in list do for i in 0 ..< e.n do append(&want, a.labels[e.table] + 2 * u64(i))
	slice.sort(want[:])
	got := f.value.(facts.Targets).addrs
	testing.expectf(t, slice.equal(got, want[:]), "0x%x: %x, want %x", f.key.subject.addr, got, want, loc = loc)
}

// The jump of `table` has no fact, and the listing and the lines of the functions say that it is unknown.
@(private = "file")
expect_unknown :: proc(t: ^testing.T, s: ^session.Session, a: ^Asm, table: string, loc := #caller_location) {
	jump := a.labels[fmt.tprintf("%s.j", table)]
	f, ok := found_fact(s, jump)
	testing.expectf(t, !ok, "%s: %v", table, f, loc = loc)
	expect_reported(t, s, jump, loc)
}

@(private = "file")
expect_reported :: proc(t: ^testing.T, s: ^session.Session, jump: u64, loc := #caller_location) {
	owners := functions.owners(&s.analysis.fns, jump)
	testing.expect(t, len(owners) > 0, "nothing leads to the jump", loc = loc)
	for m in owners do testing.expect(t, s.analysis.fns.list[m.fn].unknown_exit, "the function looks closed", loc = loc)
	sb := strings.builder_make(context.temp_allocator)
	session.write_listing(&sb, s, false)
	functions.write_functions(&sb, &s.analysis, &s.code, &s.fs, s.names)
	text := strings.to_string(sb)
	testing.expect(t, strings.contains(text, "unresolved") && strings.contains(text, "may continue in unknown code"), "not reported", loc = loc)
}

@(private = "file")
is_closed :: proc(s: ^session.Session, entry: u64) -> bool {
	at, ok := s.analysis.fns.index[entry]
	return ok && !s.analysis.fns.list[at].unknown_exit
}

@(private = "file")
has_code :: proc(s: ^session.Session, entry, addr: u64) -> bool {
	for m in functions.owners(&s.analysis.fns, addr) do if s.analysis.fns.list[m.fn].entry == entry do return true
	return false
}

// Everything that has been found, without history and ids. Which of two functions has guessed an entry may differ
// from a fresh session, see session.update.
@(private = "file")
all_text :: proc(t: ^testing.T, s: ^session.Session) -> string {
	context.allocator = context.temp_allocator
	sb := strings.builder_make()
	listing := strings.builder_make()
	session.write_listing(&listing, s, true)
	text := strings.to_string(listing)
	for line in strings.split_lines_iterator(&text) {
		if strings.has_prefix(line, "; project: ") do continue
		counts := strings.index(line, " instructions lifted") // also those of earlier results
		fmt.sbprintln(&sb, counts < 0 ? line : line[:strings.last_index(line[:counts], ",")])
	}
	functions.write_functions(&sb, &s.analysis, &s.code, &s.fs, s.names)
	err := session.write_ssa(&sb, s, .Complete)
	testing.expectf(t, err.kind == .None, "%s", err.text)
	lines := make([dynamic]string)
	for f in s.fs.facts do if f.state != .Retracted {
		append(&lines, fmt.aprintf("%v %v: %v %v %v %s", f.key.kind, f.key.subject, f.source, f.state, f.value, f.note))
	}
	slice.sort(lines[:])
	for line in lines do fmt.sbprintln(&sb, line)
	out := strings.builder_make()
	rest := strings.to_string(sb)
	GUESS :: "tail call from 0x"
	for {
		at := strings.index(rest, GUESS)
		if at < 0 do break
		strings.write_string(&out, rest[:at])
		rest = rest[at + len(GUESS):]
		for len(rest) > 0 && strings.contains_rune("0123456789abcdef", rune(rest[0])) do rest = rest[1:]
	}
	strings.write_string(&out, rest)
	return strings.to_string(out)
}

@(private = "file")
expect_same :: proc(t: ^testing.T, got, want, name: string, loc := #caller_location) -> bool {
	if got == want do return true
	g, w := got, want
	for {
		gl, g_more := strings.split_lines_iterator(&g)
		wl, w_more := strings.split_lines_iterator(&w)
		if gl == wl && g_more && w_more do continue
		testing.expectf(t, false, "%s: differs, first here:\n  got  %s\n  want %s", name, gl, wl, loc = loc)
		return false
	}
}

// The session is what a new one with the same decisions gives.
@(private = "file")
expect_like_fresh :: proc(t: ^testing.T, s: ^session.Session, binary: []u8, name: string, loc := #caller_location) -> bool {
	decisions, json_err := session.decisions_to_json(s, context.temp_allocator)
	defer session.error_destroy(&json_err)
	fresh := open_data(t, {binary = binary, device = s.device}, loc)
	if fresh == nil do return false
	defer session.close(fresh)
	import_err := session.import_decisions(fresh, decisions)
	defer session.error_destroy(&import_err)
	testing.expect(t, json_err.kind == .None && import_err.kind == .None, "the decisions cannot be copied", loc = loc)
	fresh.analysis.no_guesses = s.analysis.no_guesses
	fresh.tables.max_rounds, fresh.tables.max_shared = s.tables.max_rounds, s.tables.max_shared
	testing.expect_value(t, session.update(fresh), s.analysis.outcome, loc = loc)
	return expect_same(t, all_text(t, s), all_text(t, fresh), name, loc)
}

// --- single programs ----------------------------------------------------------------------------

@(private = "file")
one_switch :: proc() -> (a: Asm) {
	a = asm_make()
	switch_on(&a, "t", "end", "a", "b", "a")
	mark(&a, "a")
	put(&a, INC)
	go(&a, "end")
	mark(&a, "b")
	fetch(&a)
	mark(&a, "end")
	put(&a, RET)
	return
}

@(test)
tables_session_one_switch :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := one_switch()
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	jump := a.labels["t.j"]
	expect_table(t, s, &a, "t", 3)
	testing.expect(t, is_closed(s, 0) && has_code(s, 0, a.labels["b"]), "the cases are not in the function")
	testing.expect_value(t, s.tables.runs, 2)
	testing.expect_value(t, s.tables.forms, 2) // to find it, and to check it
	known := all_text(t, s)

	// Nothing has changed.
	testing.expect_value(t, session.update(s), functions.Update_Error{})
	testing.expect_value(t, s.tables.runs, 2)
	testing.expect_value(t, len(s.analysis.built), 0)

	// Switched off by its key, and by its source. It stays to be seen.
	for by_key in ([]bool{true, false}) {
		if by_key do testing.expect_value(t, session.set_fact_enabled(s, targets_key(jump), .Calling_Convention, false), facts.Error.None)
		else do session.set_source_enabled(s, .Calling_Convention, false)
		settle(t, s)
		expect_table(t, s, &a, "t", 3)
		f, _ := found_fact(s, jump)
		testing.expect_value(t, f.state, by_key ? facts.Fact_State.Disabled : .Active)
		expect_reported(t, s, jump)
		testing.expect(t, !has_code(s, 0, a.labels["b"]), "the cases are still there")
		expect_like_fresh(t, s, hex_of(asm_words(&a)), "switched off")
		if by_key do testing.expect_value(t, session.set_fact_enabled(s, targets_key(jump), .Calling_Convention, true), facts.Error.None)
		else do session.set_source_enabled(s, .Calling_Convention, true)
		settle(t, s)
		expect_same(t, all_text(t, s), known, "switched on again")
	}

	// Somebody else takes it back: it is found again.
	f, _ := found_fact(s, jump)
	facts.retract(&s.fs, f.id)
	settle(t, s)
	expect_same(t, all_text(t, s), known, "taken back")

	// The user knows better, even if the list is not complete. Nobody looks at the jump then.
	for complete in ([]bool{true, false}) {
		forms := s.tables.forms
		testing.expect_value(t, session.set_fact(s, targets_key(jump), facts.Targets{addrs = {a.labels["b"]}, complete = complete}), facts.Error.None)
		settle(t, s)
		_, ours := found_fact(s, jump)
		testing.expect(t, !ours && has_code(s, 0, a.labels["b"]) && !has_code(s, 0, a.labels["a"]))
		testing.expect_value(t, is_closed(s, 0), complete)
		testing.expect_value(t, s.tables.forms, forms)
		// As long as that counts.
		testing.expect_value(t, session.set_fact_enabled(s, targets_key(jump), .User, false), facts.Error.None)
		settle(t, s)
		expect_table(t, s, &a, "t", 3)
	}
	testing.expect_value(t, session.remove_fact(s, targets_key(jump)), facts.Error.None)
	settle(t, s)
	expect_same(t, all_text(t, s), known, "without the user's fact")
}

// Without a computed jump that nobody has given targets there is no more to do than without package tables.
@(test)
tables_session_costs_nothing_without_a_jump :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	s := open_data(t, {binary = transmute([]u8)string(MEDIA_UNIT_FW)})
	if s == nil do return
	defer session.close(s)
	settle(t, s)
	testing.expect_value(t, s.tables.forms, 0)
	testing.expect_value(t, s.tables.runs, 1)
	testing.expect_value(t, session.update(s), functions.Update_Error{})
	testing.expect_value(t, s.tables.runs, 1)
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Function_Entry, facts.code(0x3270)), facts.Entry_Info{is_entry = true}), facts.Error.None)
	settle(t, s)
	testing.expect_value(t, s.tables.forms, 0)
	testing.expect_value(t, s.tables.runs, 2)
}

@(private = "file")
chain :: proc(n: int) -> (a: Asm) {
	a = asm_make()
	for i in 0 ..< n {
		mark(&a, fmt.tprintf("s%d", i))
		fetch(&a)
		// A case of the one before leads here.
		switch_on(&a, fmt.tprintf("t%d", i), "end", "end", i + 1 < n ? fmt.tprintf("s%d", i + 1) : "end")
	}
	mark(&a, "end")
	put(&a, RET)
	return
}

@(test)
tables_session_several_switches :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	{
		// One after the other. While the second is unknown, the answer about the first one assumes something.
		a := asm_make()
		switch_on(&a, "t", "next", "a", "next")
		mark(&a, "a")
		put(&a, INC)
		mark(&a, "next")
		fetch(&a)
		switch_on(&a, "u", "end", "end", "b")
		mark(&a, "b")
		put(&a, INC)
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		expect_table(t, s, &a, "t", 2)
		expect_table(t, s, &a, "u", 2)
		testing.expect(t, is_closed(s, 0) && has_code(s, 0, a.labels["b"]))
		known := all_text(t, s)

		// One is switched off: now the answer about the other one keeps its assumption.
		testing.expect_value(t, session.set_fact_enabled(s, targets_key(a.labels["u.j"]), .Calling_Convention, false), facts.Error.None)
		settle(t, s)
		expect_table(t, s, &a, "t", 2, NOTE + ", no way back from unknown code")
		expect_table(t, s, &a, "u", 2)
		expect_reported(t, s, a.labels["u.j"])
		testing.expect_value(t, session.set_fact_enabled(s, targets_key(a.labels["u.j"]), .Calling_Convention, true), facts.Error.None)
		settle(t, s)
		expect_same(t, all_text(t, s), known, "switched on again")

		// -no-proven leaves jump tables alone. The source that they have switches all of them off.
		for source in ([]facts.Source{.Proven, .Calling_Convention}) {
			off := source == .Calling_Convention
			session.set_source_enabled(s, source, false)
			settle(t, s)
			for table in ([]string{"t", "u"}) {
				expect_table(t, s, &a, table, 2, off ? NOTE + ", no way back from unknown code" : NOTE)
				if off do expect_reported(t, s, a.labels[fmt.tprintf("%s.j", table)])
			}
			testing.expect_value(t, is_closed(s, 0), !off)
			testing.expect_value(t, has_code(s, 0, a.labels["b"]), !off)
			expect_like_fresh(t, s, hex_of(asm_words(&a)), "without a source")
			session.set_source_enabled(s, source, true)
			settle(t, s)
			expect_same(t, all_text(t, s), known, "with the source again")
		}
	}
	{
		// In a case, and so on.
		LENGTH :: 6
		a := chain(LENGTH)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		for i in 0 ..< LENGTH do expect_table(t, s, &a, fmt.tprintf("t%d", i), 2)
		testing.expect(t, is_closed(s, 0))
	}
}

@(test)
tables_session_gives_up :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := chain(6)
	binary := hex_of(asm_words(&a))
	s := open_data(t, {binary = binary})
	if s == nil do return
	defer session.close(s)
	s.tables.max_rounds = 3
	want := functions.Update_Error{kind = .Tables_Not_Converged}
	testing.expect_value(t, session.update(s), want)
	testing.expect_value(t, s.analysis.outcome, want)
	for i in 0 ..< 6 {
		_, ok := found_fact(s, a.labels[fmt.tprintf("t%d.j", i)])
		testing.expectf(t, !ok, "table %d", i)
	}
	expect_unknown(t, s, &a, "t0")

	// The results are those of functions.update alone.
	x: Fixture
	defer fixture_destroy(&x)
	testing.expect(t, fixture_init_hex(&x, string(binary)))
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	testing.expect_value(t, session.add_seeds(&fs, &x.bin, &x.cfg), facts.Error.None)
	alone: functions.Analysis
	functions.analysis_init(&alone, &fs)
	defer functions.analysis_destroy(&alone)
	testing.expect_value(t, functions.update(&alone, &x.store, &fs), functions.Update_Error{})
	got, all := strings.builder_make(context.temp_allocator), strings.builder_make(context.temp_allocator)
	functions.write_functions(&got, &s.analysis, &s.code, &s.fs, s.names)
	functions.write_functions(&all, &alone, &x.store, &fs, nil)
	testing.expect_value(t, strings.to_string(got), strings.to_string(all))

	// The same again, without a new search.
	runs := s.tables.runs
	testing.expect_value(t, session.update(s), want)
	testing.expect_value(t, s.tables.runs, runs)
	expect_like_fresh(t, s, binary, "given up")

	json, err := export.to_json(s, {}, context.temp_allocator)
	testing.expect(t, err == nil && strings.contains(string(json), "the targets of the computed jumps kept changing"), "no warning in the JSON")
	text := strings.builder_make(context.temp_allocator)
	functions.write_update_error(&text, want)
	testing.expect_value(t, strings.to_string(text), "warning: the targets of the computed jumps kept changing; continuing without any jump table")

	s.tables.max_rounds = tables.MAX_ROUNDS
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Stack_Delta, facts.function(0)), facts.Stack_Delta_Info{}), facts.Error.None)
	settle(t, s)
	for i in 0 ..< 6 do expect_table(t, s, &a, fmt.tprintf("t%d", i), 2)
}

// A case that leads back to before the jump. An answer that did not know that way must not stay.
@(test)
tables_session_ways_back :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	Case :: struct {
		name: string,
		n:    int, // entries, 0: unknown
		make: proc(a: ^Asm),
	}
	cases := []Case{
		{"to the check", 2, proc(a: ^Asm) {
			mark(a, "back")
			switch_on(a, "t", "end", "a", "end")
			mark(a, "a")
			put(a, INC)
			go(a, "back")
		}},
		{"behind the check, with the same index", 2, proc(a: ^Asm) {
			check(a, 2, "end")
			mark(a, "back")
			dispatch(a, "t")
			entries(a, "t", "a", "end")
			mark(a, "a")
			put(a, enc_ri(LDI, 25, 0))
			go(a, "back")
		}},
		{"behind the check, with another index", 0, proc(a: ^Asm) {
			check(a, 2, "end")
			mark(a, "back")
			dispatch(a, "t")
			entries(a, "t", "a", "end")
			mark(a, "a")
			put(a, INC)
			go(a, "back")
		}},
		{"behind the first of two checks", 4, proc(a: ^Asm) {
			// Two entries at first. The first one leads back to where only the second check counts.
			check(a, 2, "end")
			mark(a, "back")
			switch_on(a, "t", "end", "a", "end", "end", "end")
			mark(a, "a")
			put(a, INC)
			go(a, "back")
		}},
		{"around the check, through a second switch", 0, proc(a: ^Asm) {
			check(a, 2, "end")
			mark(a, "back")
			dispatch(a, "t")
			entries(a, "t", "a", "end")
			mark(a, "a")
			fetch(a)
			switch_on(a, "u", "end", "back", "end")
		}},
	}
	for c in cases {
		a := asm_make()
		c.make(&a)
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		if c.n > 0 {
			expect_table(t, s, &a, "t", c.n)
			testing.expectf(t, is_closed(s, 0), "%s: it is not closed", c.name)
		} else {
			expect_unknown(t, s, &a, "t")
			testing.expectf(t, s.tables.runs > 2, "%s: there was no answer at first, so this tests nothing", c.name)
			testing.expectf(t, !has_code(s, 0, a.labels["a"]), "%s: a case is left", c.name)
		}
		expect_like_fresh(t, s, hex_of(asm_words(&a)), c.name)
	}
}

// Two or three functions that go to one jump.
@(private = "file")
shared_jump :: proc(third: bool) -> (a: Asm) {
	a = asm_make()
	call(&a, "f")
	call(&a, "g")
	if third do call(&a, "h")
	put(&a, RET)
	mark(&a, "f")
	check(&a, 2, "end")
	point(&a, "t")
	go(&a, "jump")
	entries(&a, "t", "end", "a")
	mark(&a, "g")
	check(&a, 3, "end")
	point(&a, "u", zero = true)
	go(&a, "jump")
	entries(&a, "u", "b", "end", "b")
	mark(&a, "h") // nothing says how long the table is
	point(&a, "t")
	mark(&a, "jump")
	put(&a, IJMP)
	mark(&a, "a")
	put(&a, INC)
	mark(&a, "end")
	put(&a, RET)
	mark(&a, "b")
	put(&a, RET)
	return
}

@(test)
tables_session_shared_jump :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := shared_jump(false)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	jump := a.labels["jump"]
	testing.expect_value(t, len(functions.owners(&s.analysis.fns, jump)), 2)
	f, ok := found_fact(s, jump)
	if !testing.expect(t, ok, "no fact") do return
	expect_entries(t, f, &a, {{"t", 2}, {"u", 3}})
	// Only one of them needs r1, but the fact names it.
	testing.expect_value(t, f.source, facts.Source.Calling_Convention)
	testing.expect_value(t, f.note, NOTE + ", r1 = 0")
	testing.expect(t, is_closed(s, a.labels["f"]) && is_closed(s, a.labels["g"]))

	// A third function goes there without a check.
	entry := facts.make_key(.Function_Entry, facts.code(a.labels["h"]))
	known := all_text(t, s)
	testing.expect_value(t, session.set_fact(s, entry, facts.Entry_Info{is_entry = true}), facts.Error.None)
	settle(t, s)
	testing.expect_value(t, len(functions.owners(&s.analysis.fns, jump)), 3)
	_, ok = found_fact(s, jump)
	testing.expect(t, !ok, "a list without the entries of the third function")
	expect_reported(t, s, jump)
	testing.expect_value(t, session.remove_fact(s, entry), facts.Error.None)
	settle(t, s)
	expect_same(t, all_text(t, s), known, "without the third function")

	// r1 has another value in one of them. The answer is about another table then, or there is none.
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Location_Value, facts.function(a.labels["g"], facts.register_loc(R1))), facts.Const_Value{1}), facts.Error.None)
	settle(t, s)
	_, ok = found_fact(s, jump)
	testing.expect(t, !ok, "r1 = 1 leads out of the file")

	b := shared_jump(true)
	with_all := start(t, &b)
	if with_all == nil do return
	defer session.close(with_all)
	_, ok = found_fact(with_all, b.labels["jump"])
	testing.expect(t, !ok, "a list without the entries of the third function")
	expect_reported(t, with_all, b.labels["jump"])
}

// Functions that share a jump and need r1 in different places. The note has every number once, in one order.
@(test)
tables_session_shared_jump_after_calls :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	r1_of :: proc(entry: u64) -> facts.Key { return facts.make_key(.Location_Value, facts.function(entry, facts.register_loc(R1))) }
	// The first function calls something before its switch, the other one does not. In both orders.
	for calls_first in ([]bool{true, false}) {
		a := asm_make()
		call(&a, "f")
		call(&a, "g")
		put(&a, RET)
		for name, i in ([]string{"f", "g"}) {
			mark(&a, name)
			if (i == 0) == calls_first do call(&a, "end")
			fetch(&a)
			check(&a, 2, "end")
			point(&a, "t", zero = true)
			go(&a, "jump")
		}
		mark(&a, "jump")
		put(&a, IJMP)
		entries(&a, "t", "end", "a")
		mark(&a, "a")
		put(&a, INC)
		mark(&a, "end")
		put(&a, RET)
		for len(a.words) < int(a.labels["t"] / 2) + 0x100 do put(&a, RET)
		entries(&a, "with_1", "a", "end", "end") // what t is with r1 = 1
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		jump := a.labels["jump"]
		look :: proc(t: ^testing.T, s: ^session.Session, a: ^Asm, jump: u64, note: string, list: []Entries, source := facts.Source.Calling_Convention, loc := #caller_location) {
			f, ok := found_fact(s, jump)
			if !testing.expect(t, ok, "no fact", loc = loc) do return
			expect_entries(t, f, a, list, loc)
			testing.expect_value(t, f.note, note, loc = loc)
			testing.expect_value(t, f.source, source, loc = loc)
		}
		testing.expect_value(t, len(functions.owners(&s.analysis.fns, jump)), 2)
		look(t, s, &a, jump, NOTE + ", r1 = 0 also after calls", {{"t", 2}})
		known := all_text(t, s)

		after, before := a.labels[calls_first ? "f" : "g"], a.labels[calls_first ? "g" : "f"]
		// The one that needs its entry value has another: both numbers are named, the one for the entry first.
		testing.expect_value(t, session.set_fact(s, r1_of(before), facts.Const_Value{1}, "test"), facts.Error.None)
		settle(t, s)
		look(t, s, &a, jump, NOTE + ", r1 = 1, r1 = 0 after calls", {{"t", 2}, {"with_1", 2}})
		expect_like_fresh(t, s, hex_of(asm_words(&a)), "two numbers")
		testing.expect_value(t, session.remove_fact(s, r1_of(before)), facts.Error.None)
		// The one that calls has another at its entry: it does not follow the convention, and one refusal is enough.
		testing.expect_value(t, session.set_fact(s, r1_of(after), facts.Const_Value{1}), facts.Error.None)
		settle(t, s)
		_, ok := found_fact(s, jump)
		testing.expect(t, !ok, "nobody knows what a call leaves there")
		expect_reported(t, s, jump)
		testing.expect_value(t, session.remove_fact(s, r1_of(after)), facts.Error.None)
		// 0 at its entry, by a weak fact, says nothing about calls. The other one gets the weak source.
		for entry in ([]u64{after, before}) {
			id, err := facts.add(&s.fs, r1_of(entry), facts.Const_Value{0}, .Heuristic)
			testing.expect_value(t, err, facts.Error.None)
			settle(t, s)
			look(t, s, &a, jump, NOTE + ", r1 = 0 also after calls", {{"t", 2}}, entry == after ? .Calling_Convention : .Heuristic)
			facts.retract(&s.fs, id)
		}
		// A global one is about both.
		all_r1 := facts.make_key(.Location_Value, facts.global(facts.register_loc(R1)))
		testing.expect_value(t, session.set_fact(s, all_r1, facts.Const_Value{1}), facts.Error.None)
		settle(t, s)
		look(t, s, &a, jump, NOTE + ", r1 = 1 also after calls", {{"with_1", 2}})
		testing.expect_value(t, session.remove_fact(s, all_r1), facts.Error.None)
		settle(t, s)
		expect_same(t, all_text(t, s), known, "without facts about r1")
	}
}

// A case that leads back to before the switch, over a call or over a change of r1. The first form does not know that way.
@(test)
tables_session_zeros_on_the_way_back :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	mul, clear := enc_rr(MUL, 22, 23), enc_rr(EOR, 1, 1)
	for way in 0 ..< 4 {
		a := asm_make()
		put(&a, INC) // else the way back would be a tail call
		mark(&a, "back")
		fetch(&a)
		check(&a, 2, "end")
		dispatch(&a, "t", zero = true)
		entries(&a, "t", "end", "a")
		mark(&a, "a")
		switch way {
		case 0: call(&a, "end")
		case 1: put(&a, mul, clear)
		case 2: put(&a, mul)
		case 3:
			put(&a, mul)
			call(&a, "end")
		}
		go(&a, "back")
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		testing.expect(t, s.tables.runs > (way == 2 ? 2 : 1), "there was no answer at first")
		if way == 2 do expect_unknown(t, s, &a, "t")
		else do expect_table(t, s, &a, "t", 2, way == 1 ? NOTE + ", r1 = 0" : NOTE + ", r1 = 0 also after calls")
		expect_like_fresh(t, s, hex_of(asm_words(&a)), "way back")
	}
}

// The only way for a source to change: g needs r1 = 0, which here only a weak fact says, and what that gives is switched
// off for this jump. g is found through a case of the jump. So with the fact g is there and the fact does not count, and
// without g it does. The loop gives up on it, and not on everything.
@(test)
tables_session_source_that_takes_turns :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	call(&a, "own")
	put(&a, RET)
	mark(&a, "f")
	check(&a, 2, "end")
	point(&a, "t")
	go(&a, "jump")
	entries(&a, "t", "end", "more")
	mark(&a, "more")
	call(&a, "g")
	put(&a, RET)
	mark(&a, "g")
	fetch(&a)
	check(&a, 2, "end")
	point(&a, "t", zero = true)
	mark(&a, "jump")
	put(&a, IJMP)
	mark(&a, "own")
	switch_on(&a, "u", "end", "end", "end")
	mark(&a, "end")
	put(&a, RET)
	s := open_data(t, {binary = hex_of(asm_words(&a))})
	if s == nil do return
	defer session.close(s)
	jump := a.labels["jump"]
	_, err := facts.add(&s.fs, facts.make_key(.Location_Value, facts.global(facts.register_loc(R1))), facts.Const_Value{0}, .Heuristic)
	testing.expect_value(t, err, facts.Error.None)
	for off in ([]bool{false, true}) {
		if off do testing.expect_value(t, session.set_fact_enabled(s, targets_key(jump), .Heuristic, false), facts.Error.None)
		settle(t, s)
		f, ok := found_fact(s, jump)
		testing.expect_value(t, ok, !off)
		if off do expect_reported(t, s, jump)
		else do testing.expect_value(t, f.source, facts.Source.Heuristic)
		expect_table(t, s, &a, "u", 2)
	}
}

// if (x < y) in front of a switch over x. Without heuristics there is no list, but it is there to be seen.
@(test)
tables_session_check_left_out :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	check_r22(&a, "check", "end")
	switch_on(&a, "t", "end", "a", "b", "a")
	mark(&a, "a")
	put(&a, INC)
	go(&a, "end")
	mark(&a, "b")
	fetch(&a)
	switch_on(&a, "u", "end", "end", "a")
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	binary := hex_of(asm_words(&a))
	jump := a.labels["t.j"]
	note := fmt.tprintf("%s, leaves out the check at 0x%04x", NOTE, a.labels["check"])
	expect_table(t, s, &a, "t", 3, note, .Heuristic)
	expect_table(t, s, &a, "u", 2)
	testing.expect(t, is_closed(s, 0))
	known := all_text(t, s)
	expect_like_fresh(t, s, binary, "left out")
	for by_key in ([]bool{true, false}) {
		if by_key do testing.expect_value(t, session.set_fact_enabled(s, targets_key(jump), .Heuristic, false), facts.Error.None)
		else do session.set_source_enabled(s, .Heuristic, false)
		settle(t, s)
		expect_table(t, s, &a, "t", 3, note, .Heuristic)
		expect_reported(t, s, jump)
		testing.expect(t, !has_code(s, 0, a.labels["b"]) && !is_closed(s, 0), "the cases are still there")
		expect_like_fresh(t, s, binary, "switched off")
		if by_key do testing.expect_value(t, session.set_fact_enabled(s, targets_key(jump), .Heuristic, true), facts.Error.None)
		else do session.set_source_enabled(s, .Heuristic, true)
		settle(t, s)
		expect_same(t, all_text(t, s), known, "switched on again")
	}
	// Whoever takes the convention away keeps this one.
	session.set_source_enabled(s, .Calling_Convention, false)
	settle(t, s)
	expect_table(t, s, &a, "t", 3, fmt.tprintf("%s, no way back from unknown code", note), .Heuristic) // that of the other switch
	testing.expect(t, has_code(s, 0, a.labels["b"]) && !is_closed(s, 0))
}

// Functions that share a jump. The fact is as weak as the weakest list, and names the checks of all.
@(test)
tables_session_shared_jump_with_checks_left_out :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for weaker in 1 ..= 3 { // f, g or both
		a := asm_make()
		call(&a, "g")
		call(&a, "f")
		put(&a, RET)
		for name, i in ([]string{"f", "g"}) {
			mark(&a, name)
			if weaker & (1 << uint(i)) != 0 do check_r22(&a, fmt.tprintf("check %s", name), "end")
			check(&a, 2, "end")
			table := fmt.tprintf("t%s", name)
			point(&a, table, zero = i == 1)
			go(&a, "jump")
			entries(&a, table, "end", fmt.tprintf("c%s", name))
			mark(&a, fmt.tprintf("c%s", name))
			put(&a, INC, RET)
		}
		mark(&a, "jump")
		put(&a, IJMP)
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		jump := a.labels["jump"]
		notes := []string{
			fmt.tprintf("the check at 0x%04x", a.labels["check f"]), fmt.tprintf("the check at 0x%04x", a.labels["check g"]),
			fmt.tprintf("the checks at 0x%04x, 0x%04x", a.labels["check f"], a.labels["check g"]),
		}
		f, ok := found_fact(s, jump)
		if !testing.expect(t, ok, "no fact") do return
		expect_entries(t, f, &a, {{"tf", 2}, {"tg", 2}})
		testing.expect_value(t, f.source, facts.Source.Heuristic)
		testing.expect_value(t, f.note, fmt.tprintf("%s, r1 = 0, leaves out %s", NOTE, notes[weaker - 1]))
		testing.expect(t, is_closed(s, a.labels["f"]) && is_closed(s, a.labels["g"]))
		known := all_text(t, s)
		// Without heuristics neither has a case, also the one with only a check that is known: the jump has one fact.
		session.set_source_enabled(s, .Heuristic, false)
		settle(t, s)
		expect_reported(t, s, jump)
		testing.expect(t, !is_closed(s, a.labels["f"]) && !is_closed(s, a.labels["g"]))
		expect_like_fresh(t, s, hex_of(asm_words(&a)), "shared, switched off")
		// Such a list adds no code, so it does not count for the limit. It goes only if others are too much.
		s.tables.max_shared = 0
		testing.expect_value(t, session.set_fact(s, facts.make_key(.Stack_Delta, facts.function(0)), facts.Stack_Delta_Info{}, "test"), facts.Error.None)
		settle(t, s)
		_, ok = found_fact(s, jump)
		testing.expect(t, ok && !s.tables.too_much_shared, "a list that is switched off counts for the limit")
		s.tables.max_shared = tables.MAX_SHARED
		testing.expect_value(t, session.remove_fact(s, facts.make_key(.Stack_Delta, facts.function(0))), facts.Error.None)
		session.set_source_enabled(s, .Heuristic, true)
		settle(t, s)
		expect_same(t, all_text(t, s), known, "switched on again")
	}
}

// The same with a list that ends where the type of its index does. Another function can leave out a check, and both are in the note.
@(test)
tables_session_shared_jump_with_an_end_of_the_type :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for by_type in 1 ..= 3 do for with_r22 in ([]bool{false, true}) { // f, g or both end by type
		a := asm_make()
		call(&a, "g")
		call(&a, "f")
		put(&a, RET)
		leaves_out := with_r22 && by_type != 3
		for name, i in ([]string{"f", "g"}) {
			mark(&a, name)
			table, other := fmt.tprintf("t%s", name), fmt.tprintf("c%s", name)
			cases := make([dynamic]string, context.temp_allocator)
			append(&cases, "end", other)
			if by_type & (1 << uint(i)) != 0 {
				put(&a, enc_ri(CPI, 24, 1), 0xF40C) // brge over the next one: 1 to 127
				go(&a, "end")
				for len(cases) < 128 do append(&cases, len(cases) % 2 == 0 ? "end" : other)
			} else {
				if leaves_out do check_r22(&a, "check", "end")
				check(&a, 2, "end")
			}
			point(&a, table)
			go(&a, "jump")
			entries(&a, table, ..cases[:])
			mark(&a, other)
			put(&a, INC, RET)
		}
		mark(&a, "jump")
		put(&a, IJMP)
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		jump := a.labels["jump"]
		f, ok := found_fact(s, jump)
		if !testing.expect(t, ok, "no fact") do return
		testing.expect_value(t, f.source, facts.Source.Heuristic)
		check := leaves_out ? fmt.tprintf(", leaves out the check at 0x%04x", a.labels["check"]) : ""
		testing.expect_value(t, f.note, fmt.tprintf("%s%s, nothing but the type of its index may limit it", NOTE, check))
		testing.expect_value(t, len(f.value.(facts.Targets).addrs), by_type == 3 ? 254 : 129)
		testing.expect(t, is_closed(s, a.labels["f"]) && is_closed(s, a.labels["g"]))
		known := all_text(t, s)
		session.set_source_enabled(s, .Heuristic, false)
		settle(t, s)
		expect_reported(t, s, jump)
		testing.expect(t, !is_closed(s, a.labels["f"]) && !is_closed(s, a.labels["g"]))
		expect_like_fresh(t, s, hex_of(asm_words(&a)), "end of the type, switched off")
		session.set_source_enabled(s, .Heuristic, true)
		settle(t, s)
		expect_same(t, all_text(t, s), known, "switched on again")
	}
}

// The checks are in the note once and by address: one is in the code that both functions share, and that of the first function comes last.
@(test)
tables_session_order_of_checks_left_out :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	call(&a, "g")
	put(&a, RET)
	mark(&a, "f")
	go(&a, "in f")
	mark(&a, "g")
	check_r22(&a, "check g", "end")
	check(&a, 2, "end")
	point(&a, "t")
	mark(&a, "jump")
	check_r22(&a, "check of both", "end")
	mark(&a, "t.j")
	put(&a, IJMP)
	mark(&a, "in f")
	check_r22(&a, "check f", "end")
	check(&a, 2, "end")
	point(&a, "t")
	go(&a, "jump")
	entries(&a, "t", "end", "a")
	mark(&a, "a")
	put(&a, INC)
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, len(functions.owners(&s.analysis.fns, a.labels["t.j"])), 2)
	note := fmt.tprintf("%s, leaves out the checks at 0x%04x, 0x%04x, 0x%04x", NOTE, a.labels["check g"], a.labels["check of both"], a.labels["check f"])
	expect_table(t, s, &a, "t", 2, note, .Heuristic)
}

// A check is left out only as long as the cases of the jump are not known, or only since they are. In the first program one of them goes back
// behind the check with a new index, which that check says nothing about. In the second one r22 is 2 until a case
// loads another number and goes back. So with heuristics switched off, there is no answer that agrees with the functions: with
// two cases it is the weaker one, which does not count, and without them it is the one that does. The loop gives up on this jump alone.
@(test)
tables_session_check_left_out_for_a_while :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for later in ([]bool{false, true}) {
		a := asm_make()
		if later {
			put(&a, enc_ri(LDI, 22, 2), enc_ri(0x7000, 24, 3)) // andi
			mark(&a, "back")
			check_r22(&a, "check", "end")
		} else {
			check_r22(&a, "check", "end")
			mark(&a, "back")
			check(&a, 4, "end")
		}
		dispatch(&a, "t")
		entries(&a, "t", "end", "a", "next", "end")
		mark(&a, "a")
		if later do put(&a, 0x9160, 0x0100) // lds r22
		else do fetch(&a)
		go(&a, "back")
		mark(&a, "next")
		put(&a, INC)
		mark(&a, "end")
		fetch(&a)
		switch_on(&a, "u", "last", "last", "last")
		mark(&a, "last")
		put(&a, RET)
		binary := hex_of(asm_words(&a))
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		weaker := fmt.tprintf("%s, leaves out the check at 0x%04x", NOTE, a.labels["check"])
		testing.expect(t, s.tables.runs > 2, "the first answer was right, so this tests nothing")
		if later do expect_table(t, s, &a, "t", 4, weaker, .Heuristic)
		else do expect_table(t, s, &a, "t", 4)
		expect_like_fresh(t, s, binary, "for a while")
		known := all_text(t, s)

		for by_key in ([]bool{false, true}) {
			if by_key do session.set_fact_enabled(s, targets_key(a.labels["t.j"]), .Heuristic, false)
			else do session.set_source_enabled(s, .Heuristic, false)
			settle(t, s)
			// In the first program the cases never count, so nothing changes the answer.
			if later do expect_unknown(t, s, &a, "t")
			else {
				expect_table(t, s, &a, "t", 4, weaker, .Heuristic)
				expect_reported(t, s, a.labels["t.j"])
			}
			expect_like_fresh(t, s, binary, "for a while, switched off")
			if by_key do session.set_fact_enabled(s, targets_key(a.labels["t.j"]), .Heuristic, true)
			else do session.set_source_enabled(s, .Heuristic, true)
			settle(t, s)
			expect_same(t, all_text(t, s), known, "switched on again")
		}
	}
}

// `count` functions with a switch of 8 cases each. They go through the `jumps`, one after the other.
@(private = "file")
many_switches :: proc(count: int, jumps: ..string) -> (a: Asm) {
	// Too far for rjmp and rcall.
	Far :: struct {
		at:    int,
		label: string,
	}
	far := make([dynamic]Far, context.temp_allocator)
	put_far :: proc(a: ^Asm, far: ^[dynamic]Far, op: u16, label: string) {
		append(far, Far{len(a.words) + 1, label})
		put(a, op, 0)
	}
	a = asm_make()
	for i in 0 ..< count do put_far(&a, &far, 0x940E, fmt.tprintf("f%d", i))
	put(&a, RET)
	for jump in jumps {
		mark(&a, jump)
		put(&a, IJMP)
	}
	for i in 0 ..< count {
		table, end := fmt.tprintf("t%d", i), fmt.tprintf("e%d", i)
		mark(&a, fmt.tprintf("f%d", i))
		check(&a, 8, end)
		point(&a, table)
		put_far(&a, &far, 0x940C, jumps[i % len(jumps)])
		cases: [8]string
		for &c, k in cases do c = fmt.tprintf("c%d_%d", i, k)
		entries(&a, table, ..cases[:])
		for c in cases {
			mark(&a, c)
			for _ in 0 ..< 6 do put(&a, INC)
			go(&a, end)
		}
		mark(&a, end)
		put(&a, RET)
	}
	asm_words(&a)
	for f in far do a.words[f.at] = u16(a.labels[f.label] / 2)
	return
}

// Every function gets the cases of all. The work is counted, as a clock would say little about another computer.
@(test)
tables_session_too_much_shared :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	instrs_of :: proc(s: ^session.Session) -> (n: int) {
		for f in s.analysis.fns.list do n += len(f.instrs)
		return
	}
	COUNT :: 100
	a := many_switches(COUNT, "jump")
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	testing.expect(t, s.tables.too_much_shared)
	_, ok := found_fact(s, a.labels["jump"])
	testing.expect(t, !ok, "a fact for a jump of 100 functions")
	expect_reported(t, s, a.labels["jump"])
	// Decided before a fact was added: one form for each function, and no second run.
	testing.expect_value(t, s.tables.forms, COUNT)
	testing.expect_value(t, s.tables.runs, 1)
	testing.expect(t, instrs_of(s) < 2 * len(a.words))
	sb := strings.builder_make(context.temp_allocator)
	session.write_listing(&sb, s)
	testing.expect(t, strings.contains(strings.to_string(sb), "\n; computed jumps that several functions share, or would share"))
	expect_warned :: proc(t: ^testing.T, s: ^session.Session, n: int, loc := #caller_location) {
		data, err := export.to_json(s, {}, context.temp_allocator)
		testing.expect(t, err == nil, loc = loc)
		text := string(data)
		testing.expect_value(t, strings.count(text, `{"kind":"Shared_Jumps","addr":null,"text":"` + tables.SHARED_WARNING + `"}`), n, loc = loc)
		testing.expect(t, strings.contains(text, `"converged":true`), loc = loc)
	}
	expect_warned(t, s, 1)

	// Two jumps, and together they are too much. Neither gets a fact, whichever has more functions.
	for &names in ([][3]string{{"x", "x", "y"}, {"y", "x", "x"}, {"x", "y", "y"}}) {
		b := many_switches(12, ..names[:])
		x, y := b.labels["x"], b.labels["y"]
		two := start(t, &b)
		if two == nil do return
		defer session.close(two)
		_, x_ok := found_fact(two, x)
		_, y_ok := found_fact(two, y)
		testing.expect(t, x_ok && y_ok && !two.tables.too_much_shared, "below the limit there is a fact for both")
		// Most of the code came through the jumps. The limit counts a target twice, in the list and as code.
		all := 2 * instrs_of(two)
		again := facts.make_key(.Stack_Delta, facts.function(0))
		for limit in ([]int{all, all / 4, all}) {
			two.tables.max_shared = limit
			session.set_fact(two, again, facts.Stack_Delta_Info{}, fmt.tprintf("%d", limit))
			settle(t, two)
			_, x_ok = found_fact(two, x)
			_, y_ok = found_fact(two, y)
			testing.expect_value(t, x_ok, limit == all)
			testing.expect_value(t, y_ok, limit == all)
			testing.expect_value(t, two.tables.too_much_shared, limit != all)
			expect_warned(t, two, limit == all ? 0 : 1)
		}
	}
}

// The order of a map must not show, as in the number of instructions that were lifted before the limit was reached.
@(test)
tables_session_too_much_shared_is_repeatable :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := many_switches(9, "x", "y", "z", "x") // none of the cases is known before
	first := 0
	for i in 0 ..< 12 {
		s := open_data(t, {binary = hex_of(a.words[:])})
		if s == nil do return
		defer session.close(s)
		s.tables.max_shared = 200 // one jump is enough for that
		settle(t, s)
		testing.expect(t, s.tables.too_much_shared)
		if i == 0 do first = len(s.code.instrs)
		testing.expect_value(t, len(s.code.instrs), first)
	}
}

// What counts for the limit: only jumps of several functions, with all that is behind them, and only lists in use.
@(test)
tables_session_what_is_shared :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	own := one_switch()
	s := open_data(t, {binary = hex_of(asm_words(&own))})
	if s == nil do return
	defer session.close(s)
	s.tables.max_shared = 0
	settle(t, s)
	expect_table(t, s, &own, "t", 3)
	testing.expect(t, !s.tables.too_much_shared, "nothing is shared")

	// f and g share x. A case of f leads into h, behind its entry, and there through the jump of h to long cases.
	a := asm_make()
	call(&a, "f")
	call(&a, "g")
	call(&a, "h")
	put(&a, RET)
	for name in ([]string{"f", "g"}) {
		mark(&a, name)
		table := fmt.tprintf("t%s", name)
		check(&a, 2, "end")
		point(&a, table)
		go(&a, "x")
		entries(&a, table, "end", name == "f" ? "in h" : "end")
	}
	mark(&a, "x")
	put(&a, IJMP)
	mark(&a, "h")
	put(&a, INC)
	mark(&a, "in h")
	fetch(&a)
	switch_on(&a, "u", "end", "long", "end")
	mark(&a, "long")
	for _ in 0 ..< 60 do put(&a, INC)
	mark(&a, "end")
	put(&a, RET)
	b := open_data(t, {binary = hex_of(asm_words(&a))})
	if b == nil do return
	defer session.close(b)
	b.tables.max_shared = 100
	settle(t, b)
	testing.expect(t, b.tables.too_much_shared)
	_, ok := found_fact(b, a.labels["x"])
	testing.expect(t, !ok)
	expect_table(t, b, &a, "u", 2)
	testing.expect_value(t, b.tables.runs, 2) // it was known before x had a fact

	// Two shared jumps, and the limit is enough for one. If the other is switched off, it adds nothing.
	c := many_switches(8, "x", "y")
	two := start(t, &c)
	if two == nil do return
	defer session.close(two)
	x, y := c.labels["x"], c.labels["y"]
	fact, _ := found_fact(two, x)
	two.tables.max_shared = 4 * 32 * 12 // 4 functions, 32 cases of 8 instructions, and the ends
	for off in ([]bool{true, false}) {
		session.set_fact_enabled(two, targets_key(x), fact.source, !off)
		settle(t, two)
		testing.expect_value(t, two.tables.too_much_shared, !off)
		_, ok = found_fact(two, y)
		testing.expect_value(t, ok, off)
		_, ok = found_fact(two, x) // to be seen, and switched on again
		testing.expect_value(t, ok, off)
	}
}

// A function with a switch of two entries, which goes through `jump`.
@(private = "file")
switch_through :: proc(a: ^Asm, name, jump, case_0, case_1: string, checked := true) {
	table := fmt.tprintf("t%s", name)
	mark(a, name)
	if checked do check(a, 2, "end")
	point(a, table)
	go(a, jump)
	entries(a, table, case_0, case_1)
}

@(private = "file")
long_case :: proc(a: ^Asm, name: string, size: int) {
	mark(a, name)
	for _ in 0 ..< size do put(a, INC)
	put(a, RET)
}

// The limit in a later round, with facts from an earlier one.
@(test)
tables_session_what_is_shared_later :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	// x is known from the first round and switched off. y is only found through a case of z, and there is room for it.
	a := asm_make()
	for name in ([]string{"f", "g", "own"}) do call(&a, name)
	put(&a, RET)
	switch_through(&a, "f", "x", "end", "long")
	switch_through(&a, "g", "x", "end", "long")
	long_case(&a, "long", 60)
	mark(&a, "own")
	switch_on(&a, "z", "end", "end", "more")
	mark(&a, "more")
	call(&a, "h")
	call(&a, "i")
	put(&a, RET)
	switch_through(&a, "h", "y", "end", "end")
	switch_through(&a, "i", "y", "end", "end")
	mark(&a, "x")
	put(&a, IJMP)
	mark(&a, "y")
	put(&a, IJMP)
	mark(&a, "end")
	put(&a, RET)
	s := open_data(t, {binary = hex_of(asm_words(&a))})
	if s == nil do return
	defer session.close(s)
	s.tables.max_shared = 100
	x := a.labels["x"]
	session.set_fact_enabled(s, targets_key(x), .Calling_Convention, false)
	settle(t, s)
	testing.expect(t, !s.tables.too_much_shared, "a list that is switched off counts")
	_, ok := found_fact(s, a.labels["y"])
	testing.expect(t, ok, "no fact for y")
	_, ok = found_fact(s, x)
	testing.expect(t, ok, "no fact for x, which is only switched off")
	testing.expect(t, s.tables.runs > 2, "all were found at once")

	// x and y are known from the first round. A case of z calls a function that goes to x without a check, so x loses
	// its answer, and more functions for y. There is room for y without the old list of x.
	b := asm_make()
	for name in ([]string{"f", "g", "h", "i", "own"}) do call(&b, name)
	put(&b, RET)
	switch_through(&b, "f", "x", "end", "long")
	switch_through(&b, "g", "x", "end", "long")
	long_case(&b, "long", 60)
	for name in ([]string{"h", "i", "j", "k", "l"}) do switch_through(&b, name, "y", "end", "end")
	switch_through(&b, "bad", "x", "end", "end", checked = false)
	mark(&b, "own")
	switch_on(&b, "z", "end", "end", "more")
	mark(&b, "more")
	for name in ([]string{"j", "k", "l", "bad"}) do call(&b, name)
	put(&b, RET)
	mark(&b, "x")
	put(&b, IJMP)
	mark(&b, "y")
	put(&b, IJMP)
	mark(&b, "end")
	put(&b, RET)
	two := open_data(t, {binary = hex_of(asm_words(&b))})
	if two == nil do return
	defer session.close(two)
	two.tables.max_shared = 230
	settle(t, two)
	testing.expect(t, !two.tables.too_much_shared, "a list without an answer counts")
	_, ok = found_fact(two, b.labels["x"])
	testing.expect(t, !ok)
	_, ok = found_fact(two, b.labels["y"])
	testing.expect(t, ok, "no fact for y")
}

// There is too much sharing, and then the store refuses the first claim, on a function that only a case has led to.
@(test)
tables_session_too_much_shared_and_an_error :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	for name in ([]string{"f", "g", "own"}) do call(&a, name)
	put(&a, RET)
	switch_through(&a, "f", "x", "end", "end")
	switch_through(&a, "g", "x", "end", "end")
	mark(&a, "x")
	put(&a, IJMP)
	mark(&a, "own")
	switch_on(&a, "z", "end", "end", "more")
	mark(&a, "more")
	call(&a, "endless")
	mark(&a, "end")
	put(&a, RET)
	mark(&a, "endless")
	go(&a, "endless")
	s := open_data(t, {binary = hex_of(asm_words(&a))})
	if s == nil do return
	defer session.close(s)
	s.tables.max_shared = 5
	claims := s.analysis.producer
	s.analysis.producer = 9999
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.Fact)
	testing.expect_value(t, s.tables.runs, 2)
	testing.expect(t, !s.tables.too_much_shared, "there are no results that it could be about")
	s.analysis.producer = claims
	settle(t, s)
	testing.expect(t, s.tables.too_much_shared)
}

// A jump that the search for guesses has come to is decided before one that it has not. Else each case would cost
// a walk of the whole function, and that in each function. Counted, not timed.
@(test)
tables_session_guesses_with_a_shared_jump :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := many_switches(20, "jump")
	before := functions.tail_call_steps
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	_, ok := found_fact(s, a.labels["jump"])
	testing.expect(t, ok)
	size := 0
	for f in s.analysis.fns.list do size += len(f.instrs)
	steps := functions.tail_call_steps - before
	testing.expectf(t, steps > 0 && steps < 3 * size, "%d steps for functions of %d instructions together", steps, size)
}

// The list gets too much only after there was a fact for it: the first functions are few, their cases call more.
@(test)
tables_session_too_much_shared_later :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f0")
	call(&a, "own")
	put(&a, RET)
	for i in 0 ..< 6 {
		mark(&a, fmt.tprintf("f%d", i))
		table, this := fmt.tprintf("t%d", i), fmt.tprintf("c%d", i)
		check(&a, 2, "end")
		point(&a, table)
		go(&a, "jump")
		entries(&a, table, "end", this)
		mark(&a, this)
		if i < 5 do call(&a, fmt.tprintf("f%d", i + 1))
		put(&a, RET)
	}
	mark(&a, "jump")
	put(&a, IJMP)
	mark(&a, "own")
	switch_on(&a, "u", "end", "end", "f5")
	mark(&a, "end")
	put(&a, RET)
	s := open_data(t, {binary = hex_of(asm_words(&a))})
	if s == nil do return
	defer session.close(s)
	s.tables.max_shared = 60
	settle(t, s)
	testing.expect(t, s.tables.too_much_shared)
	testing.expect(t, s.tables.runs > 3, "no round had a fact for the jump")
	_, ok := found_fact(s, a.labels["jump"])
	testing.expect(t, !ok, "too much, but there is a fact")
	expect_reported(t, s, a.labels["jump"])
	_, ok = found_fact(s, a.labels["u.j"]) // only one function has it
	testing.expect(t, ok, "a jump of one function has lost its targets")
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "too much")
}

// Functions that go to one jump, each found through a case of the one before: the list gets longer in every round.
@(test)
tables_session_list_gets_longer :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	COUNT :: tables.MAX_REVISIONS + 4
	a := asm_make()
	call(&a, "f0")
	put(&a, RET)
	want: [COUNT]Entries
	for i in 0 ..< COUNT {
		mark(&a, fmt.tprintf("f%d", i))
		table := fmt.tprintf("t%d", i)
		want[i] = {table, 2}
		check(&a, 2, "end")
		point(&a, table)
		go(&a, "jump")
		entries(&a, table, "end", fmt.tprintf("c%d", i))
		mark(&a, fmt.tprintf("c%d", i))
		if i + 1 < COUNT do call(&a, fmt.tprintf("f%d", i + 1))
		put(&a, RET)
	}
	mark(&a, "jump")
	put(&a, IJMP)
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	f, ok := found_fact(s, a.labels["jump"])
	if testing.expect(t, ok, "no fact") do expect_entries(t, f, &a, want[:])
	testing.expect_value(t, len(functions.owners(&s.analysis.fns, a.labels["jump"])), COUNT)
	testing.expect(t, s.tables.runs > COUNT, "all were found at once, so this tests nothing")
}

// The first list has the entries of functions that are only reached if a call returns, and once the switches in the
// callee are known, it does not. One callee needs a round more than the other.
@(test)
tables_session_list_gets_shorter :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	call(&a, "first")
	call(&a, "second")
	put(&a, RET)
	mark(&a, "first")
	call(&a, "never")
	call(&a, "g")
	put(&a, RET)
	mark(&a, "second")
	call(&a, "later")
	call(&a, "h")
	put(&a, RET)
	for name in ([]string{"f", "g", "h"}) {
		mark(&a, name)
		table := fmt.tprintf("t%s", name)
		check(&a, 2, "end")
		point(&a, table)
		go(&a, "jump")
		entries(&a, table, "end", "end")
	}
	mark(&a, "never")
	fetch(&a)
	switch_on(&a, "v", "never", "never", "never")
	mark(&a, "later")
	fetch(&a)
	switch_on(&a, "w", "later", "later", "inner")
	mark(&a, "inner")
	fetch(&a)
	switch_on(&a, "x", "inner", "inner", "inner")
	mark(&a, "jump")
	put(&a, IJMP)
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	entry := facts.make_key(.Function_Entry, facts.code(a.labels["second"])) // `first` does not return either
	testing.expect_value(t, session.set_fact(s, entry, facts.Entry_Info{is_entry = true}, "test"), facts.Error.None)
	settle(t, s)
	for table in ([]string{"v", "w", "x"}) do expect_table(t, s, &a, table, 2)
	for name in ([]string{"g", "h"}) do testing.expectf(t, a.labels[name] not_in s.analysis.fns.index, "the call before %s returns, so this tests nothing", name)
	f, ok := found_fact(s, a.labels["jump"])
	if testing.expect(t, ok, "no fact") do expect_entries(t, f, &a, {{"tf", 2}})
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "shorter")
}

// Two loops with a switch each that go to one jump. Every function has the cases of both then, and the way from those
// of the other one back to its loop has an index that nothing is known about. A known limit.
@(test)
tables_session_shared_jump_in_loops :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for two in ([]bool{false, true}) {
		a := asm_make()
		call(&a, "f")
		call(&a, two ? "g" : "end")
		put(&a, RET)
		for name in ([]string{"f", "g"}) {
			table, body, head := fmt.tprintf("t%s", name), fmt.tprintf("c%s", name), fmt.tprintf("h%s", name)
			mark(&a, name)
			put(&a, INC) // else the way back would be a tail call for the other function
			mark(&a, head)
			fetch(&a)
			check(&a, 2, "end")
			point(&a, table)
			go(&a, "jump")
			entries(&a, table, "end", body)
			mark(&a, body)
			go(&a, head)
		}
		mark(&a, "jump")
		put(&a, IJMP)
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		f, ok := found_fact(s, a.labels["jump"])
		testing.expect_value(t, ok, !two)
		if ok do expect_entries(t, f, &a, {{"tf", 2}})
		else do expect_reported(t, s, a.labels["jump"])
	}
}

// Facts that contradict each other cost the claims and guesses, but no tables.
@(test)
tables_session_with_a_contradiction :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	switch_on(&a, "t", "next", "a", "next")
	mark(&a, "a")
	put(&a, INC)
	mark(&a, "next") // as in session_long_contradiction_stays_small
	call(&a, "x")
	call(&a, "z")
	put(&a, RET)
	mark(&a, "x")
	go(&a, "y")
	mark(&a, "y")
	go(&a, "z")
	mark(&a, "z")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	z, y := a.labels["z"], a.labels["y"]
	session.set_fact(s, facts.make_key(.No_Return, facts.function(z)), facts.No_Return_Info{no_return = true}, "test")
	session.set_fact(s, facts.make_key(.Function_Entry, facts.code(z)), facts.Entry_Info{is_entry = false}, "test")
	session.set_fact(s, facts.make_key(.Function_Entry, facts.code(y)), facts.Entry_Info{is_entry = true}, "test")
	testing.expect_value(t, session.update(s), functions.Update_Error{kind = .Not_Converged})
	expect_table(t, s, &a, "t", 2)
	expect_facts_agree(t, s)
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "contradiction")
	// The warning about the facts is the one that is kept.
	s.tables.max_rounds = 0
	session.set_fact(s, facts.make_key(.Stack_Delta, facts.function(0)), facts.Stack_Delta_Info{}, "test")
	testing.expect_value(t, session.update(s), functions.Update_Error{kind = .Not_Converged})
	expect_unknown(t, s, &a, "t")
}

@(test)
tables_session_save_and_reopen :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	PATH :: "build/tables_session.holodec"
	os.remove(PATH)
	defer os.remove(PATH)
	a := one_switch()
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	for off in ([]bool{false, true}) {
		if off {
			testing.expect_value(t, session.set_fact_enabled(s, targets_key(a.labels["t.j"]), .Calling_Convention, false), facts.Error.None)
			settle(t, s)
		}
		decisions, json_err := session.decisions_to_json(s, context.temp_allocator)
		testing.expect_value(t, json_err.kind, session.Error_Kind.None)
		testing.expect_value(t, strings.contains(string(decisions), "Jump_Targets"), off) // only the suppression
		testing.expect(t, !strings.contains(string(decisions), "targets\""), "a derived fact is saved")

		os.remove(PATH)
		named := open_data(t, {binary = hex_of(asm_words(&a)), state_path = PATH})
		if named == nil do return
		defer session.close(named)
		if off do session.set_fact_enabled(named, targets_key(a.labels["t.j"]), .Calling_Convention, false)
		settle(t, named)
		save_err := session.save(named)
		defer session.error_destroy(&save_err)
		testing.expectf(t, save_err.kind == .None, "%s", save_err.text)
		again := open_data(t, {state_path = PATH})
		if again == nil do return
		defer session.close(again)
		settle(t, again)
		expect_same(t, all_text(t, again), all_text(t, s), off ? "reopened, switched off" : "reopened")
	}
}

// --- random changes -----------------------------------------------------------------------------

@(private = "file")
Random_Counts :: struct {
	updates, tables, weaker, unknown, switched_off, warnings: int,
}

@(private = "file")
random_change :: proc(s: ^session.Session, jumps, places: []u64) {
	at := rand.choice(places)
	jump := rand.choice(jumps)
	switch rand.int_max(12) {
	case 0: session.set_fact(s, facts.make_key(.Function_Entry, facts.code(at)), facts.Entry_Info{is_entry = rand.int_max(3) > 0}, "test")
	case 1:
		// Both together contradict each other, see functions.update.
		if rand.int_max(3) == 0 do session.set_fact(s, facts.make_key(.Function_Entry, facts.code(at)), facts.Entry_Info{is_entry = false}, "test")
		session.set_fact(s, facts.make_key(.No_Return, facts.function(at)), facts.No_Return_Info{no_return = rand.int_max(2) == 0}, "test")
	case 2:
		addrs := slice.clone([]u64{at, rand.choice(places)}, context.temp_allocator)
		session.set_fact(s, targets_key(jump), facts.Targets{addrs = addrs, complete = rand.int_max(2) == 0}, "test")
	case 3, 4:
		source := rand.int_max(3) == 0 ? facts.Source.Heuristic : .Calling_Convention
		session.set_fact_enabled(s, targets_key(jump), source, facts.is_suppressed(&s.fs, targets_key(jump), source))
	case 5:
		source := rand.choice([]facts.Source{.Proven, .Calling_Convention, .Heuristic})
		session.set_source_enabled(s, source, !facts.source_enabled(&s.fs, source))
	case 6:
		loc := facts.register_loc(rand.choice([]arch.Reg_Id{R1, avr.EIND}))
		subject := rand.int_max(2) == 0 ? facts.global(loc) : facts.function(at, loc)
		session.set_fact(s, facts.make_key(.Location_Value, subject), facts.Const_Value{u64(rand.int_max(2))}, "test")
	case 7: s.analysis.no_guesses = !s.analysis.no_guesses
	case: // take something back
		user := facts.user_facts(&s.fs, context.temp_allocator)
		if len(user) == 0 do return
		f, _ := facts.get(&s.fs, rand.choice(user))
		if rand.int_max(3) > 0 do session.remove_fact(s, f.key)
		else do session.set_fact_enabled(s, f.key, .User, f.state != .Active)
	}
}

@(private = "file")
change_at_random :: proc(t: ^testing.T, binary: []u8, device: string, jumps, places: []u64, edits: int, name: string, counts: ^Random_Counts) -> bool {
	s := open_data(t, {binary = binary, device = device})
	if s == nil do return false
	defer session.close(s)
	s.growth_limit = 16 // the store is replaced now and then
	at_start := ssa.live_functions
	for edit in 0 ..= edits {
		if edit > 0 do for _ in 0 ..= rand.int_max(2) do random_change(s, jumps, places)
		err := session.update(s)
		testing.expect(t, err.kind != .Fact)
		if err.kind != .None do counts.warnings += 1
		// The forms that were kept are still right, and no others are left.
		testing.expect_value(t, ssa.live_functions - at_start, len(s.ssa_forms))
		what := fmt.tprintf("%s, edit %d", name, edit)
		counts.updates += 1
		counts.tables += expect_facts_agree(t, s, what)
		for fn in s.analysis.fns.list do if fn.unknown_exit do counts.unknown += 1
		for jump in jumps do if f, ok := found_fact(s, jump); ok && strings.contains(f.note, "leaves out") do counts.weaker += 1
		for jump in jumps do if f, ok := found_fact(s, jump); ok && facts.winner(&s.fs, f.key) != f.id do counts.switched_off += 1
		if !expect_like_fresh(t, s, binary, what) do return false
		if testing.failed(t) do return false
	}
	return true
}

@(test)
tables_session_random_programs :: proc(t: ^testing.T) {
	state := rand.create(11)
	context.random_generator = rand.default_random_generator(&state)
	at_start := ssa.live_functions
	counts: Random_Counts
	PIECES :: 9
	for program in 0 ..< 120 {
		names := [PIECES]string{"0", "1", "2", "3", "4", "5", "6", "7", "8"}
		some :: proc(names: []string) -> string { return rand.choice(names) }
		a := asm_make()
		for name, i in names {
			mark(&a, name)
			for _ in 0 ..< rand.int_max(3) do switch rand.int_max(4) {
			case 0:    put(&a, INC)
			case 1:    fetch(&a)
			case 2, 3: call(&a, some(names[:]))
			}
			table := fmt.tprintf("t%s", name)
			switch rand.int_max(9) {
			case 0, 1: put(&a, RET)
			case 2:    go(&a, some(names[:]))
			case 3, 4, 5: switch_on(&a, table, some(names[:]), some(names[:]), some(names[:]), some(names[:]))
			case 6: // a mask, and at times r1
				put(&a, enc_ri(0x7000, 24, 1))
				dispatch(&a, table, zero = rand.int_max(2) == 0)
				entries(&a, table, some(names[:]), some(names[:]))
			case 7: // with the jump that others use
				if rand.int_max(3) == 0 do check_r22(&a, "a check", some(names[:]))
				if rand.int_max(4) > 0 do check(&a, 2, some(names[:]))
				point(&a, table)
				go(&a, "jump")
				entries(&a, table, some(names[:]), some(names[:]))
			case 8: // runs into the next one
				if i == PIECES - 1 do put(&a, RET)
			}
		}
		put(&a, RET)
		mark(&a, "jump")
		put(&a, IJMP)
		binary := hex_of(asm_words(&a))
		jumps, places := make([dynamic]u64, context.temp_allocator), make([dynamic]u64, context.temp_allocator)
		for w, i in a.words do if w == IJMP do append(&jumps, u64(2 * i))
		for name in names do append(&places, a.labels[name])
		if !change_at_random(t, slice.clone(binary, context.temp_allocator), "", jumps[:], places[:], 6, fmt.tprintf("program %d", program), &counts) do return
		free_all(context.temp_allocator)
	}
	log.infof("%v", counts)
	testing.expectf(t, counts.tables > 300 && counts.weaker > 30 && counts.unknown > 300 && counts.switched_off > 30, "this tests little: %v", counts)
	testing.expect_value(t, ssa.live_functions, at_start)
}

@(test)
tables_session_random_changes_on_the_corpus :: proc(t: ^testing.T) {
	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	state := rand.create(12)
	context.random_generator = rand.default_random_generator(&state)
	counts: Random_Counts
	for mcu, dev in corpus_device_names do for level in corpus_levels {
		path := corpus_output_path(dev, "switch_dense", level, "elf", context.temp_allocator)
		data, ok := corpus_read(t, path)
		if !ok do return
		defer delete(data)
		s := open_data(t, {binary = transmute([]u8)data, device = mcu})
		if s == nil do return
		jumps, places := make([dynamic]u64, context.temp_allocator), make([dynamic]u64, context.temp_allocator)
		settle(t, s)
		for f in s.fs.facts do if f.producer == s.tables.producer && f.state != .Retracted {
			append(&jumps, f.key.subject.addr)
			append(&places, f.value.(facts.Targets).addrs[3])
		}
		for f in s.analysis.discovery.functions do if len(places) < 8 do append(&places, f.addr)
		session.close(s)
		if len(jumps) == 0 do continue // attiny85 at -O0
		// The jump, and entries that take a part out of the function.
		append(&places, jumps[0], jumps[0] - 4)
		if !change_at_random(t, transmute([]u8)data, mcu, jumps[:], places[:], 8, path, &counts) do return
		free_all(context.temp_allocator)
	}
	log.infof("%v", counts)
	testing.expectf(t, counts.updates == 14 * 9 && counts.tables > 40, "this tests little: %v", counts)
}

// Everything at once: more kinds of code, and between the updates also imports, updates that fail, other bounds, facts
// taken back behind the back of the session, and forms that were asked for.
@(private = "file")
Wild_Counts :: struct {
	updates, tables, weaker, shared, too_much, warnings, failed, failed_later, imports: int,
}

@(private = "file")
wild_program :: proc(pieces: int) -> (a: Asm, names: []string) {
	names = make([]string, pieces, context.temp_allocator)
	for &n, i in names do n = fmt.tprintf("p%d", i)
	some :: proc(names: []string) -> string { return rand.choice(names) }
	a = asm_make()
	for name, i in names {
		mark(&a, name)
		for _ in 0 ..< rand.int_max(3) do switch rand.int_max(9) {
		case 0:    put(&a, INC)
		case 1:    fetch(&a)
		case 2, 3: call(&a, some(names))
		case 4:    put(&a, enc_rr(0x2400, 1, 1)) // clr r1
		case 5:    put(&a, 0x938F)               // push r24
		case 6:    put(&a, 0x918F)               // pop r24
		case 7:    put(&a, 0xF001)               // breq .+0
		case 8: // cpi r24, 0x80; breq .+2; rjmp
			put(&a, 0x3880, 0xF009)
			go(&a, some(names))
		}
		table := fmt.tprintf("t%s", name)
		cases := make([]string, 2 + rand.int_max(5), context.temp_allocator)
		if rand.int_max(4) == 0 do check_r22(&a, "a check", some(names))
		for &c in cases do c = some(names)
		switch rand.int_max(12) {
		case 0, 1: put(&a, RET)
		case 2:    go(&a, some(names))
		case 3, 4: switch_on(&a, table, some(names), ..cases)
		case 5:
			put(&a, enc_ri(0x7000, 24, 1))
			dispatch(&a, table, zero = rand.int_max(2) == 0)
			entries(&a, table, ..cases)
		case 6, 7, 8: // with one of the jumps that others use
			if rand.int_max(5) > 0 do check(&a, u16(len(cases)), some(names))
			point(&a, table, zero = rand.int_max(3) == 0)
			go(&a, rand.int_max(3) == 0 ? "jump2" : "jump")
			entries(&a, table, ..cases)
		case 9: // a change of the facts can enter behind the check
			check(&a, u16(len(cases)), some(names))
			put(&a, 0x0000)
			dispatch(&a, table)
			entries(&a, table, ..cases)
		case 10: go(&a, name)
		case 11: if i == pieces - 1 do put(&a, RET) // else it runs into the next one
		}
	}
	put(&a, RET)
	mark(&a, "jump2")
	if rand.int_max(2) == 0 do put(&a, 0x0000)
	put(&a, IJMP)
	mark(&a, "jump")
	put(&a, IJMP, RET)
	return
}

@(private = "file")
wild_edit :: proc(t: ^testing.T, s: ^session.Session, jumps, places: []u64, saved: [][]u8, counts: ^Wild_Counts) {
	// Changes nothing but the generation, so that the next update has to run.
	touch :: proc(s: ^session.Session) {
		key := facts.make_key(.Stack_Delta, facts.function(0))
		if session.set_fact(s, key, facts.Stack_Delta_Info{}, "test") == .None do session.remove_fact(s, key)
	}
	switch rand.int_max(8) {
	case 0:
		if len(saved) == 0 do return
		err := session.import_decisions(s, rand.choice(saved))
		defer session.error_destroy(&err)
		testing.expect(t, err.kind == .None, err.text)
		counts.imports += 1
	case 1: // the store refuses what the analysis wants to add, in the first run or a later one
		NOBODY :: facts.Producer_Id(9999)
		random_change(s, jumps, places)
		claims, guesses := s.analysis.producer, s.analysis.guesser
		if rand.int_max(2) == 0 do s.analysis.producer = NOBODY
		else do s.analysis.guesser = NOBODY
		runs := s.tables.runs
		if err := session.update(s); err.kind == .Fact {
			counts.failed += 1
			if s.tables.runs - runs > 1 do counts.failed_later += 1
			testing.expect_value(t, len(s.analysis.fns.list), 0)
			testing.expect_value(t, len(s.ssa_forms), 0)
			testing.expect(t, !s.tables.too_much_shared)
			for f in s.fs.facts do testing.expect(t, f.producer != s.tables.producer || f.state == .Retracted, "a jump table without results")
		}
		// The update can have started a new store, with other producers.
		if s.analysis.producer == NOBODY do s.analysis.producer = claims
		if s.analysis.guesser == NOBODY do s.analysis.guesser = guesses
		touch(s)
	case 2:
		s.tables.max_rounds = rand.choice([]int{0, 1, 2, 3, 64, 64, 64})
		s.tables.max_shared = rand.choice([]int{5, 20, 100, tables.MAX_SHARED})
		touch(s)
	case 3:
		for f in s.fs.facts do if f.producer == s.tables.producer && f.state != .Retracted && rand.int_max(2) == 0 do facts.retract(&s.fs, f.id)
	case:
		for _ in 0 ..= rand.int_max(6) do random_change(s, jumps, places)
	}
}

// The forms that the session has kept are those of its functions.
@(private = "file")
expect_forms_current :: proc(t: ^testing.T, s: ^session.Session, what: string) {
	for entry, kept in s.ssa_forms {
		at, ok := s.analysis.fns.index[entry]
		if !testing.expectf(t, ok, "%s: a form of 0x%x, which is no function", what, entry) do continue
		new, err := ssa.build(&s.code, &s.analysis.fns.list[at])
		defer ssa.destroy(new)
		if !testing.expect_value(t, err.kind, ssa.Build_Error_Kind.None) do continue
		x, y := strings.builder_make(context.temp_allocator), strings.builder_make(context.temp_allocator)
		ssa.write_function(&x, kept, .Complete)
		ssa.write_function(&y, new, .Complete)
		expect_same(t, strings.to_string(x), strings.to_string(y), what)
	}
}

// -define:HOLODEC_TABLES_PROGRAMS=N and -define:HOLODEC_TABLES_SEED=N try others.
WILD_PROGRAMS :: #config(HOLODEC_TABLES_PROGRAMS, 12)
WILD_SEED :: #config(HOLODEC_TABLES_SEED, 8) // it has something of everything, and takes about 5 s

@(test)
tables_session_random_everything :: proc(t: ^testing.T) {
	state := rand.create(WILD_SEED)
	context.random_generator = rand.default_random_generator(&state)
	at_start := ssa.live_functions
	counts: Wild_Counts
	for program in 0 ..< WILD_PROGRAMS {
		defer free_all(context.temp_allocator)
		a, names := wild_program(6 + rand.int_max(12))
		binary := hex_of(asm_words(&a))
		jumps, places := make([dynamic]u64, context.temp_allocator), make([dynamic]u64, context.temp_allocator)
		for w, i in a.words do if w == IJMP do append(&jumps, u64(2 * i))
		for name in names do append(&places, a.labels[name])
		append(&places, rand.choice(jumps[:]), rand.choice(places[:]) + 2)
		s := open_data(t, {binary = binary})
		if s == nil do return
		defer session.close(s)
		s.growth_limit = rand.choice([]int{4, 30, 4096})
		saved := make([dynamic][]u8, context.temp_allocator)
		for edit in 0 ..= 8 {
			what := fmt.tprintf("program %d, edit %d", program, edit)
			for entry in places do if rand.int_max(2) == 0 {
				_, err := session.function_ssa(s, entry) // most are no function
				session.error_destroy(&err)
			}
			if edit > 0 do wild_edit(t, s, jumps[:], places[:], saved[:], &counts)
			err := session.update(s)
			testing.expect(t, err.kind != .Fact, what)
			testing.expect_value(t, session.update(s), err)
			counts.updates += 1
			if err.kind != .None do counts.warnings += 1
			if s.tables.too_much_shared do counts.too_much += 1
			counts.tables += expect_facts_agree(t, s, what)
			for jump in jumps do if f, ok := found_fact(s, jump); ok && strings.contains(f.note, "leaves out") do counts.weaker += 1
			for jump in jumps do if _, ok := found_fact(s, jump); ok && len(functions.owners(&s.analysis.fns, jump)) > 1 {
				counts.shared += 1
				testing.expect(t, !s.tables.too_much_shared, what)
			}
			expect_forms_current(t, s, what)
			if !expect_like_fresh(t, s, binary, what) || testing.failed(t) do return
			if rand.int_max(3) == 0 {
				decisions, json_err := session.decisions_to_json(s, context.temp_allocator)
				testing.expect_value(t, json_err.kind, session.Error_Kind.None)
				append(&saved, decisions)
			}
		}
	}
	log.infof("%v", counts)
	if WILD_PROGRAMS == 12 && WILD_SEED == 8 {
		enough := counts.tables > 50 && counts.weaker > 10 && counts.shared > 0 && counts.too_much > 0 && counts.warnings > 0 && counts.failed > 0 && counts.failed_later > 0 && counts.imports > 0
		testing.expectf(t, enough, "this tests little: %v", counts)
	}
	testing.expect_value(t, ssa.live_functions, at_start)
}
