package tests

import "core:fmt"
import "core:math/rand"
import "core:mem/virtual"
import "core:slice"
import "core:testing"
import "../src/arch"
import "../src/facts"

// What a result rests on: facts.Basis_Table, and Fact.basis. What SSA does with it is in ssa_build_test.odin.

@(private = "file")
assumption :: proc(addr: u64, source := facts.Source.Heuristic, reg := arch.Reg_Id(1)) -> facts.Basis_Entry {
	return {key = facts.make_key(.Location_Value, facts.function(addr, facts.register_loc(reg))), source = source}
}

@(private = "file")
one :: proc(b: ^facts.Basis_Table, addr: u64, source := facts.Source.Heuristic) -> facts.Basis_Id {
	return facts.basis_of(b, {assumption(addr, source)})
}

@(private = "file")
expect_entries :: proc(t: ^testing.T, b: ^facts.Basis_Table, id: facts.Basis_Id, want: []facts.Basis_Entry, loc := #caller_location) {
	got := facts.basis_entries(b, id)
	testing.expectf(t, slice.equal(got, want), "got %v, want %v", got, want, loc = loc)
}

@(test)
basis_sets_are_sorted_and_shared :: proc(t: ^testing.T) {
	b: facts.Basis_Table
	facts.basis_init(&b)
	defer facts.basis_destroy(&b)

	// Nothing but the code.
	testing.expect_value(t, facts.basis_of(&b, nil), 0)
	testing.expect(t, facts.basis_exists(&b, 0) && !facts.basis_exists(&b, 1))
	expect_entries(t, &b, 0, {})
	testing.expect_value(t, len(b.sets), 0)

	// By key_less, then the source. The subject counts more than the kind and the register.
	sorted := []facts.Basis_Entry{
		{key = facts.make_key(.Location_Value, facts.global(facts.register_loc(9))), source = .User},
		{key = facts.make_key(.Jump_Targets, facts.code(0x90)), source = .Proven},
		{key = facts.make_key(.No_Return, facts.function(0x10)), source = .Heuristic},
		assumption(0x10, .Heuristic, 1),
		assumption(0x10, .User, 1),
		assumption(0x10, .Heuristic, 2),
		assumption(0x20, .Binary_Metadata, 1),
	}
	state := rand.create(1)
	context.random_generator = rand.default_random_generator(&state)
	for _ in 0 ..< 50 {
		mixed := make([dynamic]facts.Basis_Entry, context.temp_allocator)
		append(&mixed, ..sorted)
		for _ in 0 ..< rand.int_max(5) do append(&mixed, rand.choice(sorted))
		rand.shuffle(mixed[:])
		was := slice.clone(mixed[:], context.temp_allocator)
		testing.expect_value(t, facts.basis_of(&b, mixed[:]), 1)
		testing.expect(t, slice.equal(mixed[:], was), "the caller's list has changed")
	}
	expect_entries(t, &b, 1, sorted)

	// Ids in the order of the first time, and one for each source and register.
	testing.expect_value(t, one(&b, 0x10), 2)
	testing.expect_value(t, one(&b, 0x10, .Proven), 3)
	testing.expect_value(t, facts.basis_of(&b, {assumption(0x10, reg = 2)}), 4)
	testing.expect_value(t, one(&b, 0x10), 2)
	testing.expect_value(t, len(b.sets), 4)
	testing.expect(t, facts.basis_exists(&b, 4) && !facts.basis_exists(&b, 5))
}

@(test)
basis_union_of_two :: proc(t: ^testing.T) {
	b: facts.Basis_Table
	facts.basis_init(&b)
	defer facts.basis_destroy(&b)
	x, y, z := one(&b, 1), one(&b, 2), one(&b, 3)

	// Nothing new is made for these.
	for id in ([]facts.Basis_Id{0, x}) {
		testing.expect_value(t, facts.basis_union(&b, id, 0), id)
		testing.expect_value(t, facts.basis_union(&b, 0, id), id)
		testing.expect_value(t, facts.basis_union(&b, id, id), id)
	}
	testing.expect_value(t, len(b.sets), 3)

	xz := facts.basis_union(&b, z, x)
	testing.expect_value(t, xz, 4)
	expect_entries(t, &b, xz, {assumption(1), assumption(3)})
	testing.expect_value(t, facts.basis_union(&b, x, z), xz)
	testing.expect_value(t, facts.basis_union(&b, xz, x), xz) // has it already
	testing.expect_value(t, facts.basis_union(&b, z, xz), xz)
	testing.expect_value(t, len(b.sets), 4)
	all := facts.basis_union(&b, xz, y) // in the middle
	expect_entries(t, &b, all, {assumption(1), assumption(2), assumption(3)})
	testing.expect_value(t, facts.basis_union(&b, facts.basis_union(&b, x, y), facts.basis_union(&b, y, z)), all)

	// The same key by two sources is two assumptions.
	proven := one(&b, 1, .Proven)
	expect_entries(t, &b, facts.basis_union(&b, proven, x), {assumption(1), assumption(1, .Proven)})
}

@(test)
basis_source_is_the_weakest :: proc(t: ^testing.T) {
	b: facts.Basis_Table
	facts.basis_init(&b)
	defer facts.basis_destroy(&b)
	testing.expect_value(t, facts.basis_source(&b, 0), facts.Source.Proven)
	for x in facts.Source do for y in facts.Source {
		id := facts.basis_union(&b, one(&b, 1, x), one(&b, 2, y))
		want := min(x, y)
		if want == .User do want = .Proven // a derived fact cannot be one of the user
		testing.expect_value(t, facts.basis_source(&b, id), want)
	}
}

@(test)
basis_taken_to_another_table :: proc(t: ^testing.T) {
	// One is on the heap, as in a store, and one in an arena, as in an SSA form.
	from, to: facts.Basis_Table
	facts.basis_init(&from)
	arena: virtual.Arena
	defer virtual.arena_destroy(&arena)
	facts.basis_init(&to, virtual.arena_allocator(&arena))
	one(&to, 7)
	one(&from, 2)
	pair := facts.basis_of(&from, {assumption(1, .User), assumption(2)})

	taken := facts.basis_of(&to, facts.basis_entries(&from, pair))
	testing.expect(t, pair == 2 && taken == 2 && facts.basis_of(&to, facts.basis_entries(&from, 1)) == 3)
	testing.expect_value(t, facts.basis_of(&to, facts.basis_entries(&from, 0)), 0)
	testing.expect_value(t, facts.basis_of(&from, facts.basis_entries(&from, pair)), pair)
	facts.basis_destroy(&from) // it is a copy
	expect_entries(t, &to, taken, {assumption(1, .User), assumption(2)})
}

// Against sets of bits: the same set always has the same id, and other sets have others.
@(test)
basis_random_against_a_model :: proc(t: ^testing.T) {
	UNIVERSE :: 40
	universe: [UNIVERSE]facts.Basis_Entry // sorted
	for &e, i in universe do e = assumption(u64(i / 10), facts.Source(i % 5), arch.Reg_Id(i / 5 % 2))

	b: facts.Basis_Table
	facts.basis_init(&b)
	defer facts.basis_destroy(&b)
	ids := make(map[u64]facts.Basis_Id)
	defer delete(ids)
	sets := make([dynamic]u64) // by id
	defer delete(sets)
	ids[0] = 0
	append(&sets, 0)
	state := rand.create(20261228)
	context.random_generator = rand.default_random_generator(&state)
	again := 0
	for step in 0 ..< 40000 {
		set: u64
		id: facts.Basis_Id
		if step % 4 == 0 {
			list: [6]facts.Basis_Entry
			n := rand.int_max(len(list) + 1)
			for &e in list[:n] {
				bit := rand.int_max(UNIVERSE)
				e = universe[bit]
				set |= 1 << uint(bit)
			}
			id = facts.basis_of(&b, list[:n])
		} else {
			x, y := rand.int_max(len(sets)), rand.int_max(len(sets))
			set = sets[x] | sets[y]
			id = facts.basis_union(&b, facts.Basis_Id(x), facts.Basis_Id(y))
		}
		if known, found := ids[set]; found {
			if !testing.expect_value(t, id, known) do return
			again += 1
			continue
		}
		if !testing.expect_value(t, int(id), len(sets)) do return
		ids[set] = id
		append(&sets, set)
	}
	testing.expectf(t, len(sets) > 10000 && again > 1000, "%d sets, %d of them again", len(sets), again)

	// All are still what they were.
	for set, i in sets {
		id := facts.Basis_Id(i)
		got := facts.basis_entries(&b, id)
		n := 0
		weakest := facts.Source.Proven
		for e, bit in universe {
			if set & (1 << uint(bit)) == 0 do continue
			if !testing.expect(t, n < len(got) && got[n] == e, fmt.tprint(i)) do return
			weakest = min(weakest, e.source)
			n += 1
		}
		testing.expect_value(t, len(got), n)
		testing.expect_value(t, facts.basis_source(&b, id), weakest)
	}
}

@(test)
derived_fact_with_a_basis :: proc(t: ^testing.T) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	defer facts.read_set_destroy(&rs)
	p := facts.new_producer(&fs)
	key := facts.make_key(.No_Return, facts.function(0x40))
	yes :: facts.No_Return_Info{true}
	own := facts.Basis_Entry{key = key, source = .Proven}

	code := facts.Basis_Id(0)
	user := one(&fs.bases, 1, .User)
	convention := facts.basis_union(&fs.bases, user, one(&fs.bases, 2, .Calling_Convention))
	circle := facts.basis_of(&fs.bases, {assumption(1, .User), own, assumption(0x50, .User)})
	unknown := facts.Basis_Id(len(fs.bases.sets) + 1)

	Refusal :: struct {
		source: facts.Source,
		basis:  facts.Basis_Id,
		err:    facts.Error,
	}
	for c in ([]Refusal{
		{.Proven, convention, .Stronger_Than_Basis},
		{.Binary_Metadata, convention, .Stronger_Than_Basis},
		{.User, user, .Bad_Producer},
		{.User, code, .Bad_Producer},
		{.Proven, circle, .Self_Dependency},
		{.Heuristic, circle, .Self_Dependency},
		{.Heuristic, unknown, .Unknown_Basis},
		{.Heuristic, max(facts.Basis_Id), .Unknown_Basis},
	}) {
		id, err := facts.add_derived(&fs, &rs, key, yes, c.source, p, basis = c.basis)
		testing.expectf(t, id == 0 && err == c.err, "%v: %v", c, err)
	}
	testing.expect(t, len(fs.facts) == 0 && fs.generation == 0)

	// As strong as the basis or weaker.
	Accepted :: struct {
		source: facts.Source,
		basis:  facts.Basis_Id,
	}
	for c in ([]Accepted{{.Proven, code}, {.Heuristic, code}, {.Proven, user}, {.Calling_Convention, convention}, {.Heuristic, convention}}) {
		id, err := facts.add_derived(&fs, &rs, key, yes, c.source, p, basis = c.basis)
		testing.expectf(t, err == .None, "%v: %v", c, err)
		f, _ := facts.get(&fs, id)
		testing.expect(t, f.basis == c.basis && f.source == c.source, fmt.tprint(f))
	}

	// It stays with a fact that is switched off or taken back. Input facts have none.
	id, _ := facts.add_derived(&fs, &rs, key, yes, .Heuristic, p, basis = convention)
	facts.disable(&fs, id)
	facts.retract_by_producer(&fs, p)
	f, _ := facts.get(&fs, id)
	testing.expect(t, f.state == .Retracted && f.basis == convention)
	id, _ = facts.set_user(&fs, key, yes)
	f, _ = facts.get(&fs, id)
	testing.expect_value(t, f.basis, 0)
}
