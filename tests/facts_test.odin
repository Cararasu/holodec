package tests

import "core:fmt"
import "core:reflect"
import "core:strings"
import "core:testing"
import "../src/arch"
import "../src/avr"
import "../src/facts"
import "../src/loader"

@(private = "file")
entry_key :: proc(addr: u64) -> facts.Key {
	return facts.make_key(.Function_Entry, facts.code(addr))
}

@(private = "file")
ENTRY :: facts.Entry_Info{is_entry = true}
@(private = "file")
NOT_ENTRY :: facts.Entry_Info{is_entry = false}

@(private = "file")
add_ok :: proc(t: ^testing.T, fs: ^facts.Store, key: facts.Key, v: facts.Value, src: facts.Source, note := "", producer: facts.Producer_Id = 0, loc := #caller_location) -> facts.Fact_Id {
	id, err := facts.add(fs, key, v, src, note, producer)
	testing.expectf(t, err == .None, "add failed: %v", err, loc = loc)
	return id
}

@(private = "file")
state_of :: proc(fs: ^facts.Store, id: facts.Fact_Id) -> facts.Fact_State {
	f, _ := facts.get(fs, id)
	return f.state
}

@(test)
facts_source_priority_order :: proc(t: ^testing.T) {
	// The order is the conflict rule; pin it.
	want := [?]facts.Source{.Heuristic, .Calling_Convention, .Binary_Metadata, .Proven, .User}
	for s, i in want do testing.expect_value(t, int(s), i)
	testing.expect_value(t, len(facts.Source), len(want))

	for lo in facts.Source {
		for hi in facts.Source {
			if lo >= hi do continue
			for hi_first in ([2]bool{false, true}) {
				fs: facts.Store
				facts.store_init(&fs)
				k := entry_key(0x10)
				id_hi, id_lo: facts.Fact_Id
				if hi_first {
					id_hi = add_ok(t, &fs, k, ENTRY, hi)
					id_lo = add_ok(t, &fs, k, NOT_ENTRY, lo)
				} else {
					id_lo = add_ok(t, &fs, k, NOT_ENTRY, lo)
					id_hi = add_ok(t, &fs, k, ENTRY, hi)
				}
				testing.expectf(t, facts.winner(&fs, k) == id_hi, "%v vs %v (hi first: %v): winner %d", hi, lo, hi_first, facts.winner(&fs, k))
				testing.expect_value(t, state_of(&fs, id_lo), facts.Fact_State.Active)
				facts.store_destroy(&fs)
			}
		}
	}
}

@(test)
facts_user_overrides_heuristic_and_loser_stays_visible :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	k := entry_key(4)
	h := add_ok(t, &fs, k, ENTRY, .Heuristic, "vector slot 2")
	u, err := facts.set_user(&fs, k, NOT_ENTRY)
	testing.expect_value(t, err, facts.Error.None)

	testing.expect_value(t, facts.winner(&fs, k), u)
	w, ok := facts.peek(&fs, k)
	testing.expect(t, ok)
	testing.expect_value(t, w.value.(facts.Entry_Info).is_entry, false)
	ids := facts.facts_of(&fs, k)
	testing.expect_value(t, len(ids), 2)
	if len(ids) == 2 {
		testing.expect_value(t, ids[0], h)
		testing.expect_value(t, ids[1], u)
	}
	testing.expect_value(t, state_of(&fs, h), facts.Fact_State.Active)

	sb := strings.builder_make()
	defer strings.builder_destroy(&sb)
	facts.explain(&fs, k, &sb)
	text := strings.to_string(sb)
	testing.expect(t, strings.contains(text, "Heuristic"))
	testing.expect(t, strings.contains(text, "overrides"))
	testing.expect_value(t, text, "Function_Entry 0x0004: User says not an entry; overrides Heuristic entry (vector slot 2)")
}

@(test)
facts_same_source_tie_keeps_first :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	k := entry_key(0x28)
	// The store must copy names: free the caller's strings right after adding.
	name_a := strings.clone("fib")
	name_b := strings.clone("fib_alias")
	first := add_ok(t, &fs, k, facts.Entry_Info{is_entry = true, name = name_a, size = 12}, .Binary_Metadata, "symbol")
	add_ok(t, &fs, k, facts.Entry_Info{is_entry = true, name = name_b}, .Binary_Metadata, "symbol")
	delete(name_a)
	delete(name_b)

	testing.expect_value(t, facts.winner(&fs, k), first)
	w, _ := facts.peek(&fs, k)
	testing.expect_value(t, w.value.(facts.Entry_Info).name, "fib")

	sb := strings.builder_make()
	defer strings.builder_destroy(&sb)
	facts.explain(&fs, k, &sb)
	testing.expect_value(t, strings.to_string(sb), "Function_Entry 0x0028: Binary_Metadata says entry fib (12 bytes) (symbol); overrides Binary_Metadata entry fib_alias (symbol)")
}

@(test)
facts_set_user_replaces_previous :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	k := facts.make_key(.No_Return, facts.function(0x106))
	first, _ := facts.set_user(&fs, k, facts.No_Return_Info{true})
	second, _ := facts.set_user(&fs, k, facts.No_Return_Info{false})

	testing.expect_value(t, state_of(&fs, first), facts.Fact_State.Retracted)
	testing.expect_value(t, state_of(&fs, second), facts.Fact_State.Active)
	testing.expect_value(t, facts.winner(&fs, k), second)
	testing.expect_value(t, len(facts.facts_of(&fs, k)), 2)

	users := facts.user_facts(&fs)
	defer delete(users)
	testing.expect_value(t, len(users), 1)
	if len(users) == 1 do testing.expect_value(t, users[0], second)

	sb := strings.builder_make()
	defer strings.builder_destroy(&sb)
	facts.explain(&fs, k, &sb)
	testing.expect_value(t, strings.to_string(sb), "No_Return function 0x0106: User says returns; retracted User does not return")
}

@(test)
facts_disable_enable :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	k := entry_key(8)
	h := add_ok(t, &fs, k, ENTRY, .Heuristic)
	b := add_ok(t, &fs, k, ENTRY, .Binary_Metadata)
	u := add_ok(t, &fs, k, NOT_ENTRY, .User)

	testing.expect_value(t, facts.winner(&fs, k), u)
	testing.expect_value(t, facts.disable(&fs, u), facts.Error.None)
	testing.expect_value(t, facts.winner(&fs, k), b)
	testing.expect_value(t, facts.disable(&fs, b), facts.Error.None)
	testing.expect_value(t, facts.winner(&fs, k), h)
	testing.expect_value(t, facts.disable(&fs, h), facts.Error.None)
	testing.expect_value(t, facts.winner(&fs, k), 0)
	_, ok := facts.peek(&fs, k)
	testing.expect(t, !ok)

	// Disabling non-user facts suppresses their (key, source); user facts are not suppressed.
	testing.expect(t, facts.is_suppressed(&fs, k, .Heuristic))
	testing.expect(t, facts.is_suppressed(&fs, k, .Binary_Metadata))
	testing.expect(t, !facts.is_suppressed(&fs, k, .User))

	testing.expect_value(t, facts.enable(&fs, b), facts.Error.None)
	testing.expect_value(t, facts.winner(&fs, k), b)
	testing.expect(t, !facts.is_suppressed(&fs, k, .Binary_Metadata))
	testing.expect_value(t, facts.enable(&fs, u), facts.Error.None)
	testing.expect_value(t, facts.winner(&fs, k), u)
	testing.expect_value(t, facts.enable(&fs, h), facts.Error.None)
	testing.expect_value(t, facts.winner(&fs, k), u)
	testing.expect_value(t, len(fs.suppressed), 0)

	// Retracted facts stay retracted; unknown ids are errors.
	testing.expect_value(t, facts.retract(&fs, h), facts.Error.None)
	testing.expect_value(t, facts.enable(&fs, h), facts.Error.Retracted)
	testing.expect_value(t, facts.disable(&fs, h), facts.Error.Retracted)
	testing.expect_value(t, facts.disable(&fs, 0), facts.Error.Unknown_Fact)
	testing.expect_value(t, facts.enable(&fs, 99), facts.Error.Unknown_Fact)
	testing.expect_value(t, facts.retract(&fs, 99), facts.Error.Unknown_Fact)
}

// Adds the non-retracted, non-user facts of `fs` again to a fresh store that got only the
// saved suppressions, as a reload with recomputed facts does, and checks the states match.
@(private = "file")
expect_same_after_reload :: proc(t: ^testing.T, fs: ^facts.Store, loc := #caller_location) {
	fresh: facts.Store
	facts.store_init(&fresh)
	defer facts.store_destroy(&fresh)
	list := facts.suppressions(fs)
	defer delete(list)
	for s in list do facts.suppress(&fresh, s.key, s.source)
	for f in fs.facts {
		if f.source == .User || f.state == .Retracted do continue
		id, err := facts.add(&fresh, f.key, f.value, f.source, f.note)
		testing.expectf(t, err == .None, "re-add of fact %d failed: %v", f.id, err, loc = loc)
		testing.expectf(t, state_of(&fresh, id) == f.state, "fact %d: %v in session, %v after reload", f.id, f.state, state_of(&fresh, id), loc = loc)
	}
}

@(test)
facts_disable_enable_whole_key_source :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	k := entry_key(0x28)
	fib := add_ok(t, &fs, k, facts.Entry_Info{is_entry = true, name = "fib"}, .Binary_Metadata, "symbol")
	alias := add_ok(t, &fs, k, facts.Entry_Info{is_entry = true, name = "fib_alias"}, .Binary_Metadata, "symbol")
	h := add_ok(t, &fs, k, ENTRY, .Heuristic)

	// Disabling one fact disables its whole (key, source), as a reload would.
	testing.expect_value(t, facts.disable(&fs, fib), facts.Error.None)
	testing.expect_value(t, state_of(&fs, fib), facts.Fact_State.Disabled)
	testing.expect_value(t, state_of(&fs, alias), facts.Fact_State.Disabled)
	testing.expect_value(t, state_of(&fs, h), facts.Fact_State.Active)
	testing.expect(t, facts.is_suppressed(&fs, k, .Binary_Metadata))
	testing.expect_value(t, facts.winner(&fs, k), h)
	expect_same_after_reload(t, &fs)

	// Enabling one fact (already disabled by its sibling) enables the whole pair.
	testing.expect_value(t, facts.enable(&fs, alias), facts.Error.None)
	testing.expect_value(t, state_of(&fs, fib), facts.Fact_State.Active)
	testing.expect_value(t, state_of(&fs, alias), facts.Fact_State.Active)
	testing.expect(t, !facts.is_suppressed(&fs, k, .Binary_Metadata))
	testing.expect_value(t, facts.winner(&fs, k), fib)
	expect_same_after_reload(t, &fs)

	// Disable both, enable one: both come back.
	testing.expect_value(t, facts.disable(&fs, fib), facts.Error.None)
	testing.expect_value(t, facts.disable(&fs, alias), facts.Error.None)
	testing.expect_value(t, facts.enable(&fs, fib), facts.Error.None)
	testing.expect_value(t, state_of(&fs, alias), facts.Fact_State.Active)
	testing.expect_value(t, len(fs.suppressed), 0)
	expect_same_after_reload(t, &fs)

	// Two heuristics on one key: disable the second, enable the first.
	k2 := entry_key(0x40)
	h1 := add_ok(t, &fs, k2, ENTRY, .Heuristic, "first guess")
	h2 := add_ok(t, &fs, k2, ENTRY, .Heuristic, "second guess")
	testing.expect_value(t, facts.disable(&fs, h2), facts.Error.None)
	testing.expect_value(t, state_of(&fs, h1), facts.Fact_State.Disabled)
	testing.expect_value(t, facts.winner(&fs, k2), 0)
	expect_same_after_reload(t, &fs)
	testing.expect_value(t, facts.enable(&fs, h1), facts.Error.None)
	testing.expect_value(t, state_of(&fs, h1), facts.Fact_State.Active)
	testing.expect_value(t, state_of(&fs, h2), facts.Fact_State.Active)
	testing.expect(t, !facts.is_suppressed(&fs, k2, .Heuristic))
	expect_same_after_reload(t, &fs)

	// Enabling an already active fact of an unsuppressed pair changes nothing.
	g := fs.generation
	testing.expect_value(t, facts.enable(&fs, h1), facts.Error.None)
	testing.expect_value(t, fs.generation, g)
	testing.expect_value(t, state_of(&fs, h2), facts.Fact_State.Active)

	// Retracted facts of the pair stay retracted through disable and enable of a sibling.
	testing.expect_value(t, facts.retract(&fs, h2), facts.Error.None)
	testing.expect_value(t, facts.disable(&fs, h1), facts.Error.None)
	testing.expect_value(t, facts.enable(&fs, h1), facts.Error.None)
	testing.expect_value(t, state_of(&fs, h2), facts.Fact_State.Retracted)
	testing.expect_value(t, state_of(&fs, h1), facts.Fact_State.Active)
}

@(test)
facts_unsuppress :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	k := entry_key(4)

	// A suppression with no fact behind it (loaded, heuristic no longer produced) can go.
	testing.expect_value(t, facts.suppress(&fs, k, .Heuristic), facts.Error.None)
	g := fs.generation
	testing.expect_value(t, facts.unsuppress(&fs, k, .Heuristic), facts.Error.None)
	testing.expect(t, !facts.is_suppressed(&fs, k, .Heuristic))
	testing.expect_value(t, len(fs.suppressed), 0)
	// The store changed, but no fact did.
	testing.expect(t, fs.generation > g)
	testing.expect_value(t, fs.kind_version[.Function_Entry], 0)
	// Lifting a suppression that is not there is fine and changes nothing.
	g = fs.generation
	testing.expect_value(t, facts.unsuppress(&fs, k, .Heuristic), facts.Error.None)
	testing.expect_value(t, fs.generation, g)

	// Only the given source is lifted, and its disabled facts come back.
	testing.expect_value(t, facts.suppress(&fs, k, .Heuristic), facts.Error.None)
	testing.expect_value(t, facts.suppress(&fs, k, .Binary_Metadata), facts.Error.None)
	h := add_ok(t, &fs, k, ENTRY, .Heuristic)
	b := add_ok(t, &fs, k, ENTRY, .Binary_Metadata)
	u := add_ok(t, &fs, k, NOT_ENTRY, .User)
	testing.expect_value(t, facts.disable(&fs, u), facts.Error.None)
	testing.expect_value(t, facts.winner(&fs, k), 0)
	testing.expect_value(t, facts.unsuppress(&fs, k, .Heuristic), facts.Error.None)
	testing.expect_value(t, state_of(&fs, h), facts.Fact_State.Active)
	testing.expect_value(t, state_of(&fs, b), facts.Fact_State.Disabled)
	testing.expect_value(t, state_of(&fs, u), facts.Fact_State.Disabled)
	testing.expect(t, facts.is_suppressed(&fs, k, .Binary_Metadata))
	testing.expect_value(t, facts.winner(&fs, k), h)

	testing.expect_value(t, facts.unsuppress(&fs, k, .User), facts.Error.User_Suppression)
	testing.expect_value(t, facts.unsuppress(&fs, facts.make_key(.No_Return, facts.code(4)), .Heuristic), facts.Error.Bad_Subject)
}

@(test)
facts_keys_sorted_and_by_kind :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	r1 := facts.register_loc(arch.Reg_Id(1))
	nr := facts.make_key(.No_Return, facts.function(0x10))
	lv := facts.make_key(.Location_Value, facts.code(8, r1))
	add_ok(t, &fs, entry_key(0x30), ENTRY, .Heuristic)
	add_ok(t, &fs, nr, facts.No_Return_Info{true}, .User)
	add_ok(t, &fs, entry_key(0x20), ENTRY, .Heuristic)
	add_ok(t, &fs, lv, facts.Const_Value{0}, .User)
	add_ok(t, &fs, entry_key(8), ENTRY, .Heuristic)
	add_ok(t, &fs, entry_key(0x20), NOT_ENTRY, .User) // a second fact on a key: still one key

	entries := facts.keys_of_kind(&fs, .Function_Entry)
	defer delete(entries)
	want_entries := [?]facts.Key{entry_key(8), entry_key(0x20), entry_key(0x30)}
	testing.expect_value(t, len(entries), len(want_entries))
	if len(entries) == len(want_entries) {
		for k, i in want_entries do testing.expectf(t, entries[i] == k, "entry key %d: %v", i, entries[i])
	}

	none := facts.keys_of_kind(&fs, .Stack_Delta)
	defer delete(none)
	testing.expect_value(t, len(none), 0)

	all := facts.keys(&fs)
	defer delete(all)
	want_all := [?]facts.Key{entry_key(8), lv, entry_key(0x20), entry_key(0x30), nr}
	testing.expect_value(t, len(all), len(want_all))
	if len(all) == len(want_all) {
		for k, i in want_all do testing.expectf(t, all[i] == k, "key %d: %v", i, all[i])
	}
}

@(test)
facts_disabled_source_hides_its_facts :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	kh := entry_key(4)
	kb := entry_key(0)
	h := add_ok(t, &fs, kh, ENTRY, .Heuristic, "vector slot 2")
	b := add_ok(t, &fs, kb, ENTRY, .Binary_Metadata, "reset vector")
	both_h := add_ok(t, &fs, entry_key(8), ENTRY, .Heuristic)
	both_c := add_ok(t, &fs, entry_key(8), NOT_ENTRY, .Calling_Convention)

	facts.set_source_enabled(&fs, .Heuristic, false)
	testing.expect(t, !facts.source_enabled(&fs, .Heuristic))
	testing.expect_value(t, facts.winner(&fs, kh), 0)
	testing.expect_value(t, facts.winner(&fs, kb), b)
	testing.expect_value(t, facts.winner(&fs, entry_key(8)), both_c)
	// The facts themselves are unchanged and still listed.
	testing.expect_value(t, state_of(&fs, h), facts.Fact_State.Active)
	testing.expect_value(t, len(facts.facts_of(&fs, kh)), 1)

	sb := strings.builder_make()
	defer strings.builder_destroy(&sb)
	facts.explain(&fs, kh, &sb)
	testing.expect_value(t, strings.to_string(sb), "Function_Entry 0x0004: no active fact; source disabled Heuristic entry (vector slot 2)")

	facts.set_source_enabled(&fs, .Calling_Convention, false)
	testing.expect_value(t, facts.winner(&fs, entry_key(8)), 0)
	facts.set_source_enabled(&fs, .Heuristic, true)
	testing.expect_value(t, facts.winner(&fs, kh), h)
	testing.expect_value(t, facts.winner(&fs, entry_key(8)), both_h)
	facts.set_source_enabled(&fs, .Calling_Convention, true)
	testing.expect_value(t, facts.winner(&fs, entry_key(8)), both_c)
}

@(test)
facts_suppression_applies_to_later_add :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	k := entry_key(4)
	testing.expect_value(t, facts.suppress(&fs, k, .Heuristic), facts.Error.None)
	h := add_ok(t, &fs, k, ENTRY, .Heuristic, "vector slot 2")
	testing.expect_value(t, state_of(&fs, h), facts.Fact_State.Disabled)
	testing.expect_value(t, facts.winner(&fs, k), 0)
	// Suppression is per source.
	b := add_ok(t, &fs, k, ENTRY, .Binary_Metadata)
	testing.expect_value(t, state_of(&fs, b), facts.Fact_State.Active)

	// Disabling a heuristic remembers it too: the same heuristic recomputed starts disabled.
	k2 := entry_key(6)
	first := add_ok(t, &fs, k2, ENTRY, .Heuristic)
	testing.expect_value(t, facts.disable(&fs, first), facts.Error.None)
	again := add_ok(t, &fs, k2, ENTRY, .Heuristic)
	testing.expect_value(t, state_of(&fs, again), facts.Fact_State.Disabled)

	// Suppressing disables active facts already there.
	k3 := entry_key(2)
	there := add_ok(t, &fs, k3, ENTRY, .Heuristic)
	testing.expect_value(t, facts.suppress(&fs, k3, .Heuristic), facts.Error.None)
	testing.expect_value(t, state_of(&fs, there), facts.Fact_State.Disabled)

	testing.expect_value(t, facts.suppress(&fs, k, .User), facts.Error.User_Suppression)
	testing.expect_value(t, facts.suppress(&fs, facts.make_key(.No_Return, facts.code(4)), .Heuristic), facts.Error.Bad_Subject)

	list := facts.suppressions(&fs)
	defer delete(list)
	testing.expect_value(t, len(list), 3)
	if len(list) == 3 {
		testing.expect_value(t, list[0], facts.Suppression{k3, .Heuristic})
		testing.expect_value(t, list[1], facts.Suppression{k, .Heuristic})
		testing.expect_value(t, list[2], facts.Suppression{k2, .Heuristic})
	}
}

@(test)
facts_retract_by_producer_only_touches_its_own :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	p1 := facts.new_producer(&fs)
	p2 := facts.new_producer(&fs)
	testing.expect(t, p1 != 0 && p2 != 0 && p1 != p2)

	nr :: facts.No_Return_Info{true}
	a := add_ok(t, &fs, facts.make_key(.No_Return, facts.function(0x10)), nr, .Proven, producer = p1)
	b := add_ok(t, &fs, facts.make_key(.No_Return, facts.function(0x20)), nr, .Proven, producer = p1)
	c := add_ok(t, &fs, facts.make_key(.No_Return, facts.function(0x10)), nr, .Proven, producer = p2)
	d := add_ok(t, &fs, facts.make_key(.No_Return, facts.function(0x10)), nr, .User)

	n, err := facts.retract_by_producer(&fs, p1)
	testing.expect_value(t, err, facts.Error.None)
	testing.expect_value(t, n, 2)
	testing.expect_value(t, state_of(&fs, a), facts.Fact_State.Retracted)
	testing.expect_value(t, state_of(&fs, b), facts.Fact_State.Retracted)
	testing.expect_value(t, state_of(&fs, c), facts.Fact_State.Active)
	testing.expect_value(t, state_of(&fs, d), facts.Fact_State.Active)

	n, err = facts.retract_by_producer(&fs, p1)
	testing.expect_value(t, n, 0)
	_, err = facts.retract_by_producer(&fs, 0)
	testing.expect_value(t, err, facts.Error.Bad_Producer)
	testing.expect_value(t, state_of(&fs, d), facts.Fact_State.Active)
}

@(test)
facts_rejects_bad_input :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)

	r1 := facts.register_loc(arch.Reg_Id(1))
	Case :: struct {
		key:  facts.Key,
		v:    facts.Value,
		want: facts.Error,
	}
	cases := [?]Case{
		{entry_key(4), facts.No_Return_Info{true}, .Kind_Value_Mismatch},
		{entry_key(4), nil, .Kind_Value_Mismatch},
		{facts.make_key(.Jump_Targets, facts.code(4)), facts.Const_Value{1}, .Kind_Value_Mismatch},
		{facts.make_key(.No_Return, facts.code(4)), facts.No_Return_Info{true}, .Bad_Subject},
		{facts.make_key(.Function_Entry, facts.function(4)), ENTRY, .Bad_Subject},
		{facts.make_key(.Call_Target, facts.code(4)), facts.Targets{}, .Bad_Subject},
		{facts.make_key(.Stack_Delta, facts.code(4)), facts.Stack_Delta_Info{0}, .Bad_Subject},
		{facts.make_key(.Function_Entry, facts.code(4, r1)), ENTRY, .Bad_Subject},
		{facts.make_key(.Location_Value, facts.code(4)), facts.Const_Value{0}, .Bad_Subject},
		{facts.make_key(.Location_Value, facts.Subject{kind = .Global, addr = 4, loc = r1}), facts.Const_Value{0}, .Bad_Subject},
		{facts.make_key(.Location_Value, facts.global(facts.memory_loc(1, 0x60, 0))), facts.Const_Value{0}, .Bad_Location},
		{facts.make_key(.Location_Value, facts.global(facts.Location{kind = .Register, reg = 1, addr = 4})), facts.Const_Value{0}, .Bad_Location},
		{facts.make_key(.Location_Value, facts.global(facts.register_loc(arch.REG_NONE))), facts.Const_Value{0}, .Bad_Location},
		{facts.make_key(.Location_Value, facts.global(facts.Location{kind = .Memory, reg = 3, size = 1})), facts.Const_Value{0}, .Bad_Location},
		{facts.make_key(.Call_Contract, facts.call_site(4)), facts.Contract_Placeholder{}, .Reserved_Kind},
	}
	for c, i in cases {
		id, err := facts.add(&fs, c.key, c.v, .User)
		testing.expectf(t, err == c.want, "case %d: got %v, want %v", i, err, c.want)
		testing.expectf(t, id == 0, "case %d: got id %d", i, id)
	}
	// A producer id the store never handed out.
	id, err := facts.add(&fs, facts.make_key(.No_Return, facts.function(4)), facts.No_Return_Info{true}, .Proven, producer = 1)
	testing.expect_value(t, err, facts.Error.Bad_Producer)
	testing.expect_value(t, id, 0)
	testing.expect_value(t, len(fs.facts), 0)
	testing.expect_value(t, fs.generation, 0)

	// The valid neighbours are accepted.
	add_ok(t, &fs, facts.make_key(.Location_Value, facts.global(r1)), facts.Const_Value{0}, .Calling_Convention, "avr-gcc zero register")
	add_ok(t, &fs, facts.make_key(.Location_Value, facts.function(0x28, facts.memory_loc(1, 0x60, 2))), facts.Const_Value{7}, .User)
	add_ok(t, &fs, facts.make_key(.Stack_Delta, facts.call_site(0x100)), facts.Stack_Delta_Info{0}, .User)
	add_ok(t, &fs, facts.make_key(.Call_Target, facts.call_site(0x100)), facts.Targets{addrs = {0x106}, complete = true}, .User)
	p := facts.new_producer(&fs)
	add_ok(t, &fs, facts.make_key(.No_Return, facts.function(4)), facts.No_Return_Info{true}, .Proven, producer = p)

	sb := strings.builder_make()
	defer strings.builder_destroy(&sb)
	facts.explain(&fs, facts.make_key(.Location_Value, facts.global(r1)), &sb, avr.architecture())
	strings.write_byte(&sb, '\n')
	facts.explain(&fs, facts.make_key(.Call_Target, facts.call_site(0x100)), &sb)
	testing.expect_value(t, strings.to_string(sb), "Location_Value global r1: Calling_Convention says value 0x0 (avr-gcc zero register)\nCall_Target call 0x0100: User says targets 0x0106 (complete)")
}

@(test)
facts_key_has_no_padding :: proc(t: ^testing.T) {
	no_padding :: proc(t: ^testing.T, T: typeid, loc := #caller_location) {
		sum := 0
		for ti in reflect.struct_field_types(T) do sum += ti.size
		testing.expectf(t, sum == reflect.size_of_typeid(T), "%v: fields %d bytes, struct %d", T, sum, reflect.size_of_typeid(T), loc = loc)
	}
	no_padding(t, facts.Location)
	no_padding(t, facts.Subject)
	no_padding(t, facts.Key)

	m := make(map[facts.Key]int)
	defer delete(m)
	a := facts.make_key(.Location_Value, facts.code(0x28, facts.register_loc(arch.Reg_Id(1))))
	m[a] = 1
	b: facts.Key
	b.kind = .Location_Value
	b.subject.kind = .Code
	b.subject.addr = 0x28
	b.subject.loc.kind = .Register
	b.subject.loc.reg = 1
	v, found := m[b]
	testing.expect(t, found)
	testing.expect_value(t, v, 1)
	testing.expect(t, entry_key(0x28) not_in m)
}

// Supports the read sets of step 2: every change that can move a winner is counted.
@(test)
facts_mutations_bump_generation :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	k := entry_key(4)
	g := fs.generation
	expect_bumped :: proc(t: ^testing.T, fs: ^facts.Store, g: ^u64, what: string, loc := #caller_location) {
		testing.expectf(t, fs.generation > g^, "%s did not bump the generation", what, loc = loc)
		g^ = fs.generation
	}
	id := add_ok(t, &fs, k, ENTRY, .Heuristic)
	expect_bumped(t, &fs, &g, "add")
	testing.expect_value(t, fs.kind_version[.Function_Entry], 1)
	testing.expect_value(t, fs.kind_version[.No_Return], 0)
	facts.disable(&fs, id)
	expect_bumped(t, &fs, &g, "disable")
	facts.enable(&fs, id)
	expect_bumped(t, &fs, &g, "enable")
	facts.set_source_enabled(&fs, .Proven, false)
	expect_bumped(t, &fs, &g, "source toggle")
	testing.expect_value(t, fs.kind_version[.No_Return], 1)
	facts.set_source_enabled(&fs, .Proven, false)
	testing.expect_value(t, fs.generation, g) // no change, no bump
	facts.retract(&fs, id)
	expect_bumped(t, &fs, &g, "retract")
	testing.expect_value(t, fs.kind_version[.Function_Entry], 5)
	facts.suppress(&fs, k, .Proven)
	expect_bumped(t, &fs, &g, "suppression without a fact")
	testing.expect_value(t, fs.kind_version[.Function_Entry], 5)
	facts.suppress(&fs, k, .Proven)
	testing.expect_value(t, fs.generation, g)
}

// The copy has exactly the decisions, which are what the project file holds, and it lives on without
// the store it came from.
@(test)
decisions_copy_is_what_the_file_holds :: proc(t: ^testing.T) {
	a := avr.architecture()
	from: facts.Store
	facts.store_init(&from)
	defer facts.store_destroy(&from)
	user :: proc(t: ^testing.T, fs: ^facts.Store, kind: facts.Kind, subject: facts.Subject, v: facts.Value, note := "") -> facts.Fact_Id {
		return add_ok(t, fs, facts.make_key(kind, subject), v, .User, note)
	}
	// Not in key order, with and without a note, and every kind of value.
	user(t, &from, .Stack_Delta, facts.call_site(0x100), facts.Stack_Delta_Info{-2}, facts.PROJECT_NOTE)
	user(t, &from, .Function_Entry, facts.code(0x28), facts.Entry_Info{is_entry = true, name = "fib", size = 0x20}, "by hand")
	user(t, &from, .Function_Entry, facts.code(0x04), NOT_ENTRY)
	user(t, &from, .Jump_Targets, facts.code(0x200), facts.Targets{addrs = {0x210, 0x2000}}, "table")
	user(t, &from, .Call_Target, facts.call_site(0x300), facts.Targets{complete = true})
	user(t, &from, .Location_Value, facts.code(0x40, facts.memory_loc(avr.DMEM, 0x60, 2)), facts.Const_Value{0x1234})
	off := user(t, &from, .No_Return, facts.function(0x106), facts.No_Return_Info{no_return = true}, "not sure")
	testing.expect_value(t, facts.disable(&from, off), facts.Error.None)
	N_USER :: 7
	// Left behind: replaced and removed user facts, and what other sources say.
	user(t, &from, .Function_Entry, facts.code(0x50), facts.Entry_Info{is_entry = true, name = "old"})
	gone := user(t, &from, .Function_Entry, facts.code(0x50), facts.Entry_Info{is_entry = true, name = "newer"})
	testing.expect_value(t, facts.retract(&from, gone), facts.Error.None)
	add_ok(t, &from, entry_key(0x08), ENTRY, .Heuristic, "vector table")
	add_ok(t, &from, entry_key(0x28), ENTRY, .Binary_Metadata, "symbol")
	add_ok(t, &from, no_return_key(0x28), facts.No_Return_Info{no_return = true}, .Proven, "", facts.new_producer(&from))
	// A suppression with a fact it hides, and one without.
	testing.expect_value(t, facts.suppress(&from, entry_key(0x08), .Heuristic), facts.Error.None)
	testing.expect_value(t, facts.suppress(&from, entry_key(0x0c), .Heuristic), facts.Error.None)
	testing.expect_value(t, facts.suppress(&from, entry_key(0x0c), .Binary_Metadata), facts.Error.None)
	facts.set_source_enabled(&from, .Calling_Convention, false)
	facts.set_source_enabled(&from, .User, false)

	want, want_err := facts.project_to_json(&from, a)
	defer delete(want)
	testing.expect_value(t, want_err.kind, facts.Project_Error_Kind.None)
	n_from := len(from.facts)
	to: facts.Store
	facts.store_init(&to)
	defer facts.store_destroy(&to)
	testing.expect_value(t, facts.copy_decisions(&to, &from), facts.Error.None)
	testing.expect_value(t, len(from.facts), n_from)
	facts.store_destroy(&from)
	facts.store_init(&from) // for the defer

	got, got_err := facts.project_to_json(&to, a)
	defer delete(got)
	testing.expect_value(t, got_err.kind, facts.Project_Error_Kind.None)
	testing.expectf(t, string(got) == string(want), "the copy is saved as\n%s\nwant\n%s", got, want)
	testing.expect_value(t, len(to.facts), N_USER)
	testing.expect_value(t, to.next_producer, facts.Producer_Id(0))

	// The same facts in the same order as after loading the file, but for the default note.
	loaded: facts.Store
	facts.store_init(&loaded)
	defer facts.store_destroy(&loaded)
	testing.expect_value(t, facts.project_from_json(&loaded, want, a).kind, facts.Project_Error_Kind.None)
	if testing.expect_value(t, len(loaded.facts), len(to.facts)) {
		for f, i in to.facts {
			l := loaded.facts[i]
			testing.expectf(t, f.key == l.key && f.source == l.source && f.state == l.state, "fact %d: %v, loaded %v", i, f, l)
			testing.expectf(t, f.note == l.note || (f.note == "" && l.note == facts.PROJECT_NOTE), "fact %d: note %q, loaded %q", i, f.note, l.note)
		}
	}

	// The suppressions apply to facts that come later.
	testing.expect_value(t, state_of(&to, add_ok(t, &to, entry_key(0x08), ENTRY, .Heuristic)), facts.Fact_State.Disabled)

	// A fact that no store accepts is an error, not left out silently.
	append(&from.facts, facts.Fact{id = 1, key = facts.make_key(.Call_Contract, facts.function(0)), source = .User})
	testing.expect_value(t, facts.copy_decisions(&loaded, &from), facts.Error.Reserved_Kind)
}

// --- read sets ------------------------------------------------------------------------------

@(private = "file")
no_return_key :: proc(entry: u64) -> facts.Key {
	return facts.make_key(.No_Return, facts.function(entry))
}

// read_kind for its recording only.
@(private = "file")
enumerate :: proc(fs: ^facts.Store, rs: ^facts.Read_Set, kind: facts.Kind) {
	delete(facts.read_kind(fs, rs, kind))
}

@(test)
reads_absent_fact_then_added_is_stale :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	add_ok(t, &fs, entry_key(0), ENTRY, .Binary_Metadata) // a store that is not empty
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	defer facts.read_set_destroy(&rs)

	_, ok := facts.read(&fs, &rs, no_return_key(0x106))
	testing.expect(t, !ok)
	testing.expect(t, !facts.is_stale(&fs, &rs))
	add_ok(t, &fs, no_return_key(0x106), facts.No_Return_Info{true}, .User)
	testing.expect(t, facts.is_stale(&fs, &rs))
	testing.expect(t, facts.is_stale(&fs, &rs)) // stays stale
}

@(test)
reads_losing_fact_does_not_dirty :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	k := entry_key(4)
	u := add_ok(t, &fs, k, NOT_ENTRY, .User)
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	defer facts.read_set_destroy(&rs)

	f, ok := facts.read(&fs, &rs, k)
	testing.expect(t, ok)
	testing.expect_value(t, f.id, u)
	g := fs.generation
	h := add_ok(t, &fs, k, ENTRY, .Heuristic)
	testing.expect(t, fs.generation > g) // the slow path runs
	testing.expect(t, !facts.is_stale(&fs, &rs))
	testing.expect_value(t, rs.generation, fs.generation)
	// Switching the loser off and on again does not dirty either.
	testing.expect_value(t, facts.disable(&fs, h), facts.Error.None)
	testing.expect(t, !facts.is_stale(&fs, &rs))
	testing.expect_value(t, facts.enable(&fs, h), facts.Error.None)
	testing.expect(t, !facts.is_stale(&fs, &rs))
}

@(test)
reads_disabling_winner_dirties :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	k := entry_key(4)
	add_ok(t, &fs, k, ENTRY, .Heuristic)
	u := add_ok(t, &fs, k, NOT_ENTRY, .User)
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	defer facts.read_set_destroy(&rs)

	facts.read(&fs, &rs, k)
	testing.expect_value(t, facts.disable(&fs, u), facts.Error.None)
	testing.expect(t, facts.is_stale(&fs, &rs))
	// The same winner back means the same answer: clean again.
	testing.expect_value(t, facts.enable(&fs, u), facts.Error.None)
	testing.expect(t, !facts.is_stale(&fs, &rs))
	// Retracting it dirties too.
	testing.expect_value(t, facts.retract(&fs, u), facts.Error.None)
	testing.expect(t, facts.is_stale(&fs, &rs))
}

@(test)
reads_enumeration_sees_new_key :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	b := add_ok(t, &fs, entry_key(0x20), ENTRY, .Binary_Metadata)
	add_ok(t, &fs, entry_key(8), ENTRY, .Heuristic)
	u := add_ok(t, &fs, entry_key(8), NOT_ENTRY, .User)
	h := add_ok(t, &fs, entry_key(0x30), ENTRY, .Heuristic)
	testing.expect_value(t, facts.disable(&fs, h), facts.Error.None) // a key with no winner
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	defer facts.read_set_destroy(&rs)

	got := facts.read_kind(&fs, &rs, .Function_Entry)
	defer delete(got)
	// Winners only, in address order; the disabled key is left out.
	testing.expect_value(t, len(got), 2)
	if len(got) == 2 {
		testing.expect_value(t, got[0].id, u)
		testing.expect_value(t, got[1].id, b)
	}
	peeked := facts.peek_kind(&fs, .Function_Entry)
	defer delete(peeked)
	testing.expect_value(t, len(peeked), len(got))
	testing.expect(t, !facts.is_stale(&fs, &rs))

	// Another kind does not dirty the enumeration.
	add_ok(t, &fs, no_return_key(0x100), facts.No_Return_Info{true}, .User)
	testing.expect(t, !facts.is_stale(&fs, &rs))
	// An entry at an address the reader never looked at does.
	add_ok(t, &fs, entry_key(0x40), ENTRY, .Heuristic)
	testing.expect(t, facts.is_stale(&fs, &rs))
}

@(test)
reads_source_toggle_dirties :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	k := entry_key(4)
	add_ok(t, &fs, k, ENTRY, .Heuristic, "vector slot 2")
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	defer facts.read_set_destroy(&rs)

	facts.read(&fs, &rs, k)
	facts.set_source_enabled(&fs, .Heuristic, false)
	testing.expect(t, facts.is_stale(&fs, &rs))
	facts.set_source_enabled(&fs, .Heuristic, true)
	testing.expect(t, !facts.is_stale(&fs, &rs))

	// Toggling a source the reader's winner does not come from: not stale for a point
	// read, stale for an enumeration (source toggles bump every kind).
	enumerate(&fs, &rs, .No_Return)
	facts.set_source_enabled(&fs, .Calling_Convention, false)
	testing.expect(t, facts.is_stale(&fs, &rs))
	point: facts.Read_Set
	facts.read_set_init(&point)
	defer facts.read_set_destroy(&point)
	facts.read(&fs, &point, k)
	facts.set_source_enabled(&fs, .Calling_Convention, true)
	testing.expect(t, !facts.is_stale(&fs, &point))
}

@(test)
reads_unchanged_store_is_clean :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	add_ok(t, &fs, entry_key(4), ENTRY, .Heuristic)
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	defer facts.read_set_destroy(&rs)

	facts.read(&fs, &rs, entry_key(4))
	facts.read(&fs, &rs, no_return_key(4))
	kinds := facts.read_kind(&fs, &rs, .Function_Entry)
	delete(kinds)
	testing.expect_value(t, rs.generation, fs.generation)
	testing.expect(t, !facts.is_stale(&fs, &rs))
	testing.expect(t, !facts.is_stale(&fs, &rs))

	// The zero value works too, and a destroyed set is empty and clean.
	zero: facts.Read_Set
	facts.read(&fs, &zero, entry_key(4))
	testing.expect(t, !facts.is_stale(&fs, &zero))
	facts.read_set_destroy(&zero)
	testing.expect_value(t, len(zero.points), 0)
	add_ok(t, &fs, entry_key(8), ENTRY, .Heuristic)
	testing.expect(t, !facts.is_stale(&fs, &zero))
}

@(test)
reads_user_enumeration_sees_only_user_facts :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	yes, no :: facts.No_Return_Info{true}, facts.No_Return_Info{false}
	p := facts.new_producer(&fs)
	b := add_ok(t, &fs, no_return_key(0x20), no, .User)
	a := add_ok(t, &fs, no_return_key(8), yes, .User)
	off := add_ok(t, &fs, no_return_key(0x30), yes, .User)
	testing.expect_value(t, facts.disable(&fs, off), facts.Error.None)
	gone := add_ok(t, &fs, no_return_key(0x40), yes, .User)
	testing.expect_value(t, facts.retract(&fs, gone), facts.Error.None)
	add_ok(t, &fs, no_return_key(0x50), yes, .Proven, producer = p)

	expect_ids :: proc(t: ^testing.T, fs: ^facts.Store, rs: ^facts.Read_Set, want: []facts.Fact_Id, loc := #caller_location) {
		got := facts.read_user_kind(fs, rs, .No_Return)
		defer delete(got)
		if !testing.expect_value(t, len(got), len(want), loc = loc) do return
		for id, i in want do testing.expect_value(t, got[i].id, id, loc = loc)
	}
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	defer facts.read_set_destroy(&rs)
	expect_ids(t, &fs, &rs, {a, b}) // by address
	testing.expect(t, !facts.is_stale(&fs, &rs))

	// Other sources come and go without dirtying it, and the reader may derive such facts.
	id, err := facts.add_derived(&fs, &rs, no_return_key(0x60), yes, .Proven, p)
	testing.expect_value(t, err, facts.Error.None)
	testing.expect(t, !facts.is_stale(&fs, &rs))
	testing.expect_value(t, facts.disable(&fs, id), facts.Error.None)
	testing.expect_value(t, facts.enable(&fs, id), facts.Error.None)
	testing.expect_value(t, facts.retract(&fs, id), facts.Error.None)
	facts.retract_by_producer(&fs, p)
	facts.set_source_enabled(&fs, .Proven, false)
	add_ok(t, &fs, entry_key(8), ENTRY, .User) // another kind
	testing.expect(t, !facts.is_stale(&fs, &rs))

	// Every change to the User facts of the kind does.
	expect_dirty :: proc(t: ^testing.T, fs: ^facts.Store, rs: ^facts.Read_Set, want: []facts.Fact_Id, loc := #caller_location) {
		testing.expect(t, facts.is_stale(fs, rs), loc = loc)
		facts.read_set_destroy(rs)
		facts.read_set_init(rs)
		expect_ids(t, fs, rs, want, loc)
		testing.expect(t, !facts.is_stale(fs, rs), loc = loc)
	}
	facts.enable(&fs, off)
	expect_dirty(t, &fs, &rs, {a, b, off})
	facts.disable(&fs, a)
	expect_dirty(t, &fs, &rs, {b, off})
	facts.retract(&fs, off)
	expect_dirty(t, &fs, &rs, {b})
	c := add_ok(t, &fs, no_return_key(0x20), yes, .User) // replaces b
	expect_dirty(t, &fs, &rs, {c})
	facts.set_source_enabled(&fs, .User, false)
	expect_dirty(t, &fs, &rs, {})
	facts.set_source_enabled(&fs, .User, true)
	expect_dirty(t, &fs, &rs, {c})
}

// A read after a change must not hide that an earlier read went stale.
@(test)
reads_later_read_keeps_earlier_staleness :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	defer facts.read_set_destroy(&rs)

	facts.read(&fs, &rs, no_return_key(0x10))
	add_ok(t, &fs, no_return_key(0x10), facts.No_Return_Info{true}, .User)
	facts.read(&fs, &rs, no_return_key(0x20))
	testing.expect(t, facts.is_stale(&fs, &rs))

	// Reading the changed key again keeps the first answer seen, so it stays stale.
	again: facts.Read_Set
	facts.read_set_init(&again)
	defer facts.read_set_destroy(&again)
	k := entry_key(4)
	facts.read(&fs, &again, k)
	add_ok(t, &fs, k, ENTRY, .Heuristic)
	f, ok := facts.read(&fs, &again, k)
	testing.expect(t, ok)
	testing.expect(t, f.id != 0)
	testing.expect(t, facts.is_stale(&fs, &again))

	// Same for an enumeration repeated after a change of its kind.
	kinds: facts.Read_Set
	facts.read_set_init(&kinds)
	defer facts.read_set_destroy(&kinds)
	enumerate(&fs, &kinds, .Function_Entry)
	add_ok(t, &fs, entry_key(8), ENTRY, .Heuristic)
	enumerate(&fs, &kinds, .Function_Entry)
	testing.expect(t, facts.is_stale(&fs, &kinds))

	// And for the User facts of a kind.
	user: facts.Read_Set
	facts.read_set_init(&user)
	defer facts.read_set_destroy(&user)
	delete(facts.read_user_kind(&fs, &user, .Function_Entry))
	add_ok(t, &fs, entry_key(12), ENTRY, .User)
	delete(facts.read_user_kind(&fs, &user, .Function_Entry))
	facts.read(&fs, &user, k)
	testing.expect(t, facts.is_stale(&fs, &user))
}

@(test)
derived_fact_cannot_depend_on_itself :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	p := facts.new_producer(&fs)
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	defer facts.read_set_destroy(&rs)

	k := no_return_key(0x106)
	facts.read(&fs, &rs, k) // read as absent
	id, err := facts.add_derived(&fs, &rs, k, facts.No_Return_Info{true}, .Proven, p)
	testing.expect_value(t, err, facts.Error.Self_Dependency)
	testing.expect_value(t, id, 0)
	testing.expect_value(t, len(fs.facts), 0)

	// Another key is fine and carries the producer.
	other := no_return_key(0x28)
	id, err = facts.add_derived(&fs, &rs, other, facts.No_Return_Info{true}, .Proven, p, "calls only 0x106")
	testing.expect_value(t, err, facts.Error.None)
	f, _ := facts.get(&fs, id)
	testing.expect_value(t, f.producer, p)
	testing.expect_value(t, f.source, facts.Source.Proven)
	testing.expect(t, !facts.is_stale(&fs, &rs)) // it did not touch what was read
	n, _ := facts.retract_by_producer(&fs, p)
	testing.expect_value(t, n, 1)
}

// A fact of a kind the producer enumerated would bump that kind's version and make the
// producer stale by its own output, so it is refused too.
@(test)
derived_fact_cannot_be_of_enumerated_kind :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	add_ok(t, &fs, entry_key(0), ENTRY, .Binary_Metadata)
	p := facts.new_producer(&fs)
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	defer facts.read_set_destroy(&rs)

	enumerate(&fs, &rs, .Function_Entry)
	_, err := facts.add_derived(&fs, &rs, entry_key(0x28), ENTRY, .Proven, p)
	testing.expect_value(t, err, facts.Error.Self_Dependency)
	testing.expect_value(t, len(fs.facts), 1)
	// Other kinds are not covered by the enumeration.
	_, err = facts.add_derived(&fs, &rs, no_return_key(0x28), facts.No_Return_Info{false}, .Proven, p)
	testing.expect_value(t, err, facts.Error.None)
	testing.expect(t, !facts.is_stale(&fs, &rs))
}

@(test)
derived_fact_needs_a_producer :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	rs: facts.Read_Set
	defer facts.read_set_destroy(&rs)
	k := no_return_key(0x28)
	nr :: facts.No_Return_Info{true}

	_, err := facts.add_derived(&fs, &rs, k, nr, .Proven, 0)
	testing.expect_value(t, err, facts.Error.Bad_Producer)
	_, err = facts.add_derived(&fs, &rs, k, nr, .Proven, 1) // never handed out
	testing.expect_value(t, err, facts.Error.Bad_Producer)
	p := facts.new_producer(&fs)
	_, err = facts.add_derived(&fs, &rs, k, nr, .User, p)
	testing.expect_value(t, err, facts.Error.Bad_Producer)
	// add checks the same for any caller.
	_, err = facts.add(&fs, k, nr, .User, producer = p)
	testing.expect_value(t, err, facts.Error.Bad_Producer)
	_, err = facts.add_derived(&fs, &rs, entry_key(4), nr, .Proven, p)
	testing.expect_value(t, err, facts.Error.Kind_Value_Mismatch)
	testing.expect_value(t, len(fs.facts), 0)
	testing.expect_value(t, fs.generation, 0)
}

@(test)
facts_retract_by_unknown_producer_fails :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	_, err := facts.retract_by_producer(&fs, 1)
	testing.expect_value(t, err, facts.Error.Bad_Producer)
	p := facts.new_producer(&fs)
	n: int
	n, err = facts.retract_by_producer(&fs, p)
	testing.expect_value(t, err, facts.Error.None)
	testing.expect_value(t, n, 0)
	_, err = facts.retract_by_producer(&fs, p + 1)
	testing.expect_value(t, err, facts.Error.Bad_Producer)
}

// --- binary metadata and frontend entries -----------------------------------------------

@(private = "file")
expect_entry :: proc(t: ^testing.T, fs: ^facts.Store, addr: u64, source: facts.Source, note: string, name := "", loc := #caller_location) {
	f, ok := facts.peek(fs, entry_key(addr))
	if !testing.expectf(t, ok, "no winner at 0x%x", addr, loc = loc) do return
	testing.expect_value(t, f.source, source, loc = loc)
	testing.expect_value(t, f.note, note, loc = loc)
	info := f.value.(facts.Entry_Info)
	testing.expect_value(t, info.is_entry, true, loc = loc)
	testing.expect_value(t, info.name, name, loc = loc)
}

@(test)
binary_entry_points_become_metadata_facts :: proc(t: ^testing.T) {
	bin: loader.Binary
	defer loader.binary_destroy(&bin)
	append(&bin.entry_points, 0x100, 0x200)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)

	n, err := facts.add_binary(&fs, &bin, avr.PMEM)
	testing.expect_value(t, err, facts.Error.None)
	testing.expect_value(t, n, 2)
	expect_entry(t, &fs, 0x100, .Binary_Metadata, "entry point")
	expect_entry(t, &fs, 0x200, .Binary_Metadata, "entry point")
	ks := facts.keys(&fs)
	defer delete(ks)
	testing.expect_value(t, len(ks), 2)

	// Rule 3: they are binary metadata, so turning that source off removes them.
	facts.set_source_enabled(&fs, .Binary_Metadata, false)
	testing.expect_value(t, facts.winner(&fs, entry_key(0x100)), facts.Fact_Id(0))
	testing.expect_value(t, facts.winner(&fs, entry_key(0x200)), facts.Fact_Id(0))
}

@(test)
code_symbols_become_named_entries :: proc(t: ^testing.T) {
	bin: loader.Binary
	defer loader.binary_destroy(&bin)
	// The store must copy names: overwrite and free them right after converting, so a
	// stored name that still points at them reads "Xib" (or freed memory), not "fib".
	fib := strings.clone("fib")
	buf := strings.clone("buf")
	append(&bin.symbols, loader.Symbol{name = fib, space = avr.PMEM, addr = 0x28, kind = .Function})
	append(&bin.symbols, loader.Symbol{name = buf, space = avr.DMEM, addr = 0x100, kind = .Object})
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)

	n, err := facts.add_binary(&fs, &bin, avr.PMEM)
	(transmute([]u8)fib)[0] = 'X'
	(transmute([]u8)buf)[0] = 'X'
	delete(fib)
	delete(buf)
	testing.expect_value(t, err, facts.Error.None)
	testing.expect_value(t, n, 1)
	expect_entry(t, &fs, 0x28, .Binary_Metadata, "symbol", "fib")
	// The data symbol gives no fact, not even under its address read as code.
	testing.expect_value(t, len(facts.facts_of(&fs, entry_key(0x100))), 0)
	ks := facts.keys(&fs)
	defer delete(ks)
	testing.expect_value(t, len(ks), 1)
}

// The recall eval leaves symbols out by not calling add_symbols and keeps the entry-point and
// reset-vector seeds: then no entry carries a name, and a symbol-only address has no fact at
// all.
@(test)
binary_entry_points_without_symbols_are_unnamed :: proc(t: ^testing.T) {
	bin: loader.Binary
	defer loader.binary_destroy(&bin)
	append(&bin.symbols, loader.Symbol{name = "__vectors", space = avr.PMEM, addr = 0, kind = .Function})
	append(&bin.symbols, loader.Symbol{name = "main", space = avr.PMEM, addr = 0x100, kind = .Function})
	append(&bin.symbols, loader.Symbol{name = "fib", space = avr.PMEM, addr = 0x28, kind = .Function})
	append(&bin.entry_points, 0x100)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)

	n, err := facts.add_entry_points(&fs, &bin)
	testing.expect_value(t, err, facts.Error.None)
	testing.expect_value(t, n, 1)
	_, err = facts.add_reset_vector(&fs)
	testing.expect_value(t, err, facts.Error.None)

	expect_entry(t, &fs, 0, .Binary_Metadata, "reset vector")
	expect_entry(t, &fs, 0x100, .Binary_Metadata, "entry point")
	testing.expect_value(t, len(facts.facts_of(&fs, entry_key(0x28))), 0)
	ks := facts.keys(&fs)
	defer delete(ks)
	testing.expect_value(t, len(ks), 2)
	for f in fs.facts {
		testing.expectf(t, f.value.(facts.Entry_Info).name == "", "fact %v has a name", f.id)
		testing.expectf(t, f.note != "symbol", "fact %v is a symbol", f.id)
	}
}

@(test)
binary_reset_vector_entry :: proc(t: ^testing.T) {
	{
		fs: facts.Store
		facts.store_init(&fs)
		defer facts.store_destroy(&fs)
		id, err := facts.add_reset_vector(&fs)
		testing.expect_value(t, err, facts.Error.None)
		testing.expect_value(t, facts.winner(&fs, entry_key(0)), id)
		expect_entry(t, &fs, 0, .Binary_Metadata, "reset vector")
	}

	// Symbol, entry point and reset vector at one address: three facts, and the documented
	// order (symbols, entry points, then the reset vector) makes the named one win.
	bin: loader.Binary
	defer loader.binary_destroy(&bin)
	append(&bin.symbols, loader.Symbol{name = "__vectors", space = avr.PMEM, addr = 0, kind = .Function})
	append(&bin.entry_points, 0)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	n, err := facts.add_binary(&fs, &bin, avr.PMEM)
	testing.expect_value(t, err, facts.Error.None)
	testing.expect_value(t, n, 2)
	_, err = facts.add_reset_vector(&fs, 0)
	testing.expect_value(t, err, facts.Error.None)

	testing.expect_value(t, len(facts.facts_of(&fs, entry_key(0))), 3)
	expect_entry(t, &fs, 0, .Binary_Metadata, "symbol", "__vectors")
	sb := strings.builder_make()
	defer strings.builder_destroy(&sb)
	facts.explain(&fs, entry_key(0), &sb)
	testing.expect_value(t, strings.to_string(sb), "Function_Entry 0x0000: Binary_Metadata says entry __vectors (symbol); overrides Binary_Metadata entry (entry point); overrides Binary_Metadata entry (reset vector)")
}

@(test)
add_entries_keeps_source_and_order :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)

	// Every source is stored as given. The facts are added in list order, so ids follow it.
	base := u64(0)
	for source in facts.Source {
		addrs := [?]u64{base + 4, base, base + 8}
		before := len(fs.facts)
		n, err := facts.add_entries(&fs, addrs[:], source, "test list")
		testing.expect_value(t, err, facts.Error.None)
		testing.expect_value(t, n, len(addrs))
		if !testing.expect_value(t, len(fs.facts), before + len(addrs)) do return
		for addr, i in addrs {
			testing.expect_value(t, fs.facts[before + i].key, entry_key(addr))
			expect_entry(t, &fs, addr, source, "test list")
		}
		base += 0x100
	}

	// Without a note the facts have none: the source alone says where they come from.
	total := len(fs.facts)
	n, err := facts.add_entries(&fs, {base}, .Heuristic)
	testing.expect_value(t, err, facts.Error.None)
	testing.expect_value(t, n, 1)
	expect_entry(t, &fs, base, .Heuristic, "")

	n, err = facts.add_entries(&fs, nil, .Heuristic, "test list")
	testing.expect_value(t, err, facts.Error.None)
	testing.expect_value(t, n, 0)
	testing.expect_value(t, len(fs.facts), total + 1)
}

@(test)
entries_at_one_address :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)

	// Two User entries at 0x60: the second retracts the first (one user fact per key).
	// Heuristic and User at 0x70 and 0x80, in both orders: User wins either way.
	// Two Heuristic entries at 0x90: both stay active and the first added wins.
	lists := [?]struct{addrs: []u64, source: facts.Source}{
		{{0x60, 0x60}, .User},
		{{0x70}, .Heuristic},
		{{0x70, 0x80}, .User},
		{{0x80}, .Heuristic},
		{{0x90, 0x90}, .Heuristic},
	}
	for l in lists {
		n, err := facts.add_entries(&fs, l.addrs, l.source)
		testing.expect_value(t, err, facts.Error.None)
		testing.expect_value(t, n, len(l.addrs))
	}
	testing.expect_value(t, len(fs.facts), 8)

	ids := facts.facts_of(&fs, entry_key(0x60))
	if testing.expect_value(t, len(ids), 2) {
		first, _ := facts.get(&fs, ids[0])
		testing.expect_value(t, first.state, facts.Fact_State.Retracted)
		testing.expect_value(t, facts.winner(&fs, entry_key(0x60)), ids[1])
	}
	expect_entry(t, &fs, 0x60, .User, "")
	expect_entry(t, &fs, 0x70, .User, "")
	expect_entry(t, &fs, 0x80, .User, "")
	ids = facts.facts_of(&fs, entry_key(0x90))
	if testing.expect_value(t, len(ids), 2) {
		testing.expect_value(t, facts.winner(&fs, entry_key(0x90)), ids[0])
	}
	// The heuristic losers stay visible and active.
	for addr in ([]u64{0x70, 0x80, 0x90}) {
		ids = facts.facts_of(&fs, entry_key(addr))
		testing.expect_value(t, len(ids), 2)
		for id in ids {
			f, _ := facts.get(&fs, id)
			testing.expect_value(t, f.state, facts.Fact_State.Active)
		}
	}
}

@(test)
cli_flags_become_user_facts :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)

	Case :: struct {
		flag:  string,
		key:   facts.Key,
		value: facts.Value,
	}
	cases := [?]Case{
		{"-entry=0x28", entry_key(0x28), ENTRY},
		{"-noentry=4", entry_key(4), NOT_ENTRY},
		{"-noreturn=0x106", facts.make_key(.No_Return, facts.function(0x106)), facts.No_Return_Info{no_return = true}},
		{"-returns=0x10a", facts.make_key(.No_Return, facts.function(0x10a)), facts.No_Return_Info{no_return = false}},
	}
	for c in cases {
		f, err := facts.fact_from_flag(c.flag)
		testing.expectf(t, err == .None, "%s: %v", c.flag, err)
		testing.expect_value(t, f.kind, facts.Cli_Flag_Kind.Fact)
		testing.expect_value(t, f.key, c.key)
		id, ferr := facts.apply_flag(&fs, f)
		testing.expect_value(t, ferr, facts.Error.None)
		w, ok := facts.peek(&fs, c.key)
		if testing.expectf(t, ok, "%s: no winner", c.flag) {
			testing.expect_value(t, w.id, id)
			testing.expect_value(t, w.source, facts.Source.User)
			testing.expect_value(t, w.note, facts.CLI_NOTE)
			// The CLI values have no strings or slices, so their printed form is exact.
			got, want := fmt.tprint(w.value), fmt.tprint(c.value)
			testing.expectf(t, got == want, "%s: value %s, want %s", c.flag, got, want)
		}
	}
	testing.expect_value(t, len(fs.facts), len(cases))

	// A later flag on the same key replaces the earlier one.
	f, _ := facts.fact_from_flag("-entry=4")
	facts.apply_flag(&fs, f)
	w, _ := facts.peek(&fs, entry_key(4))
	testing.expect_value(t, w.value.(facts.Entry_Info).is_entry, true)
	f, _ = facts.fact_from_flag("-returns=0x106") // -noreturn and -returns have the same key
	facts.apply_flag(&fs, f)
	w, _ = facts.peek(&fs, facts.make_key(.No_Return, facts.function(0x106)))
	testing.expect_value(t, w.value.(facts.No_Return_Info).no_return, false)
	ids := facts.user_facts(&fs)
	defer delete(ids)
	testing.expect_value(t, len(ids), len(cases))

	bad := [?]string{"-noreturn=zz", "-returns=", "-returns=zz", "-entry=", "-noentry=0x", "-entry=0x1_0", "-entry=0x10000000000000000"}
	for flag in bad {
		_, err := facts.fact_from_flag(flag)
		testing.expectf(t, err == .Bad_Address, "%s: %v, want Bad_Address", flag, err)
		sb := strings.builder_make(context.temp_allocator)
		facts.write_cli_error(&sb, err, flag)
		testing.expect_value(t, strings.to_string(sb), fmt.tprintf("bad address in %s", flag))
	}
	other := [?]string{"-ir", "-entry", "-returns", "-no-proven=1", "-no-guess", "-project=x.json", "-save", "-facts", "fibrec.hex"}
	for flag in other {
		_, err := facts.fact_from_flag(flag)
		testing.expectf(t, err == .Not_A_Fact_Flag, "%s: %v, want Not_A_Fact_Flag", flag, err)
		sb := strings.builder_make(context.temp_allocator)
		facts.write_cli_error(&sb, err, flag)
		testing.expect_value(t, strings.to_string(sb), fmt.tprintf("unknown option %s", flag))
	}
}

@(test)
cli_no_heuristic_disables_the_source :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	add_ok(t, &fs, entry_key(4), ENTRY, .Heuristic)
	meta := add_ok(t, &fs, entry_key(0), ENTRY, .Binary_Metadata)

	f, err := facts.fact_from_flag("-no-heuristic")
	testing.expect_value(t, err, facts.Cli_Error.None)
	testing.expect_value(t, f.kind, facts.Cli_Flag_Kind.Disable_Source)
	testing.expect_value(t, f.source, facts.Source.Heuristic)
	id, ferr := facts.apply_flag(&fs, f)
	testing.expect_value(t, id, facts.Fact_Id(0))
	testing.expect_value(t, ferr, facts.Error.None)

	testing.expect(t, !facts.source_enabled(&fs, .Heuristic))
	testing.expect_value(t, facts.winner(&fs, entry_key(4)), facts.Fact_Id(0))
	testing.expect_value(t, facts.winner(&fs, entry_key(0)), meta)
	// A source toggle, not a fact: nothing was added.
	testing.expect_value(t, len(fs.facts), 2)

	// -no-proven does the same for the other source, and only for that one.
	no_return := facts.make_key(.No_Return, facts.function(0))
	proven := add_ok(t, &fs, no_return, facts.No_Return_Info{no_return = true}, .Proven)
	testing.expect_value(t, facts.winner(&fs, no_return), proven)
	facts.set_source_enabled(&fs, .Heuristic, true)
	f, err = facts.fact_from_flag("-no-proven")
	testing.expect_value(t, err, facts.Cli_Error.None)
	testing.expect_value(t, f.kind, facts.Cli_Flag_Kind.Disable_Source)
	testing.expect_value(t, f.source, facts.Source.Proven)
	id, ferr = facts.apply_flag(&fs, f)
	testing.expect_value(t, id, facts.Fact_Id(0))
	testing.expect_value(t, ferr, facts.Error.None)
	testing.expect_value(t, facts.winner(&fs, no_return), facts.Fact_Id(0))
	testing.expect(t, facts.source_enabled(&fs, .Heuristic))
	testing.expect_value(t, len(fs.facts), 3)
}

// Only function symbols seed discovery: an Object (PROGMEM table) or an untyped label in code
// space gives no fact, and the function's size is kept.
@(test)
binary_symbols_only_functions_become_entries :: proc(t: ^testing.T) {
	bin: loader.Binary
	defer loader.binary_destroy(&bin)
	append(&bin.symbols, loader.Symbol{name = "fib", space = avr.PMEM, addr = 0x28, size = 64, kind = .Function})
	append(&bin.symbols, loader.Symbol{name = "__c.2224", space = avr.PMEM, addr = 0x68, size = 10, kind = .Object})
	append(&bin.symbols, loader.Symbol{name = ".do_clear_bss_loop", space = avr.PMEM, addr = 0x20, kind = .Other})
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)

	n, err := facts.add_symbols(&fs, &bin, avr.PMEM)
	testing.expect_value(t, err, facts.Error.None)
	testing.expect_value(t, n, 1)
	expect_entry(t, &fs, 0x28, .Binary_Metadata, "symbol", "fib")
	if ids := facts.facts_of(&fs, entry_key(0x28)); len(ids) == 1 {
		f, _ := facts.get(&fs, ids[0])
		testing.expect_value(t, f.value.(facts.Entry_Info).size, u64(64))
	}
	testing.expect_value(t, len(facts.facts_of(&fs, entry_key(0x68))), 0)
	testing.expect_value(t, len(facts.facts_of(&fs, entry_key(0x20))), 0)
}
