package tests

import "core:testing"
import "../src/avr"
import "../src/facts"
import "../src/loader"
import "../src/session"

@(private = "file")
Want_Seed :: struct {
	seed:   session.Seed,
	addr:   u64,
	name:   string,
	source: facts.Source,
	note:   string,
}

// Vector slots at 0x2 and 0x4 between the reset jump and its target 0x6, where the symbol
// "main" lies.
@(private = "file")
seeds_fixture_init :: proc(f: ^Fixture, cfg: avr.Config) {
	fixture_init(f, {0xC002, 0xC002, 0xC001, 0x9508, 0x9518}, cfg, 0) // rjmp 0x6; 2 x rjmp 0x8; ret; reti
	append(&f.bin.symbols, loader.Symbol{name = "main", space = avr.PMEM, addr = 0x6, size = 2, kind = .Function})
}

// The store holds exactly the facts of `want` that come from `seeds`, in that order.
@(private = "file")
expect_seeds :: proc(t: ^testing.T, f: ^Fixture, seeds: bit_set[session.Seed], want: []Want_Seed, loc := #caller_location) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	testing.expect_value(t, session.add_seeds(&fs, &f.bin, &f.cfg, seeds), facts.Error.None, loc = loc)

	n := 0
	for w in want {
		if w.seed not_in seeds do continue
		if !testing.expectf(t, n < len(fs.facts), "%v: no fact for %v", seeds, w, loc = loc) do return
		got := fs.facts[n]
		n += 1
		info, is_entry := got.value.(facts.Entry_Info)
		testing.expectf(
			t,
			got.key == facts.make_key(.Function_Entry, facts.code(w.addr)) && is_entry && info.is_entry &&
			info.name == w.name && got.source == w.source && got.note == w.note,
			"%v: fact %d is %v, want %v", seeds, n, got, w, loc = loc,
		)
	}
	testing.expectf(t, n == len(fs.facts), "%v: %d facts, want %d", seeds, len(fs.facts), n, loc = loc)
}

@(test)
seeds_in_order :: proc(t: ^testing.T) {
	// expect_seeds skips what is not in the set, so it would not notice a missing seed.
	for seed in session.Seed do testing.expectf(t, seed in session.ALL_SEEDS, "%v is not in ALL_SEEDS", seed)

	// Without a device the vector table is a guess.
	f: Fixture
	defer fixture_destroy(&f)
	seeds_fixture_init(&f, avr.DEFAULT_CONFIG)
	expect_seeds(t, &f, session.ALL_SEEDS, {
		{.Symbols, 0x6, "main", .Binary_Metadata, "symbol"},
		{.Default_Entry, 0x0, "", .Binary_Metadata, "reset vector"},
		{.Vector_Table, 0x2, "", .Heuristic, "vector table"},
		{.Vector_Table, 0x4, "", .Heuristic, "vector table"},
	})
	// The file's own entry replaces the reset vector. It is where the symbol is, and the
	// symbol must win the tie.
	append(&f.bin.entry_points, 0x6)
	expect_seeds(t, &f, session.ALL_SEEDS, {
		{.Symbols, 0x6, "main", .Binary_Metadata, "symbol"},
		{.Entry_Points, 0x6, "", .Binary_Metadata, "entry point"},
		{.Vector_Table, 0x2, "", .Heuristic, "vector table"},
		{.Vector_Table, 0x4, "", .Heuristic, "vector table"},
	})

	// With a device its size is known.
	profile, ok := avr.find_profile("attiny85")
	if !testing.expect(t, ok, "no profile for attiny85") do return
	d: Fixture
	defer fixture_destroy(&d)
	seeds_fixture_init(&d, avr.config_for(profile))
	expect_seeds(t, &d, session.ALL_SEEDS, {
		{.Symbols, 0x6, "main", .Binary_Metadata, "symbol"},
		{.Default_Entry, 0x0, "", .Binary_Metadata, "reset vector"},
		{.Vector_Table, 0x2, "", .Binary_Metadata, "vector table"},
		{.Vector_Table, 0x4, "", .Binary_Metadata, "vector table"},
	})
}

// Each source alone, all but each, and none. Without .Entry_Points a file that has an entry
// point still gets no reset vector.
@(test)
seeds_can_be_left_out :: proc(t: ^testing.T) {
	f: Fixture
	defer fixture_destroy(&f)
	seeds_fixture_init(&f, avr.DEFAULT_CONFIG)
	expect_each :: proc(t: ^testing.T, f: ^Fixture, want: []Want_Seed, loc := #caller_location) {
		expect_seeds(t, f, {}, want, loc)
		for seed in session.Seed {
			expect_seeds(t, f, {seed}, want, loc)
			expect_seeds(t, f, session.ALL_SEEDS - {seed}, want, loc)
		}
	}
	expect_each(t, &f, {
		{.Symbols, 0x6, "main", .Binary_Metadata, "symbol"},
		{.Default_Entry, 0x0, "", .Binary_Metadata, "reset vector"},
		{.Vector_Table, 0x2, "", .Heuristic, "vector table"},
		{.Vector_Table, 0x4, "", .Heuristic, "vector table"},
	})
	append(&f.bin.entry_points, 0x6)
	expect_each(t, &f, {
		{.Symbols, 0x6, "main", .Binary_Metadata, "symbol"},
		{.Entry_Points, 0x6, "", .Binary_Metadata, "entry point"},
		{.Vector_Table, 0x2, "", .Heuristic, "vector table"},
		{.Vector_Table, 0x4, "", .Heuristic, "vector table"},
	})
}
