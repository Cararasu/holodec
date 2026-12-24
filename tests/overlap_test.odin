package tests

import "core:slice"
import "core:testing"
import "../src/blocks"
import "../src/facts"

// Checks that a block starts at `start` and holds the instructions at `want`, in order.
@(private = "file")
expect_block :: proc(t: ^testing.T, f: ^Fixture, d: ^blocks.Discovery, start: u64, want: []u64, loc := #caller_location) -> (b: blocks.Block, ok: bool) {
	i, found := d.block_at[start]
	if !testing.expectf(t, found, "no block at 0x%x", start, loc = loc) do return
	b = d.blocks[i]
	if !testing.expectf(t, len(b.instrs) == len(want), "block 0x%x has %d instructions, want %d", start, len(b.instrs), len(want), loc = loc) do return
	for idx, n in b.instrs {
		got := blocks.instr(&f.store, idx).addr
		if !testing.expectf(t, got == want[n], "block 0x%x instruction %d at 0x%x, want 0x%x", start, n, got, want[n], loc = loc) do return
	}
	return b, true
}

@(test)
jump_into_two_word_instruction_keeps_both :: proc(t: ^testing.T) {
	f: Fixture
	// 0x100 brne 0x104; 0x102 lds r24, 0x9508; 0x106 ret. Taken, brne lands on the second
	// word of lds, which decodes as ret.
	fixture_init(&f, {0xF409, 0x9180, 0x9508, 0x9508})
	defer fixture_destroy(&f)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	d := discover_from(t, &f, &fs, {BASE})
	defer blocks.discovery_destroy(&d)

	testing.expect_value(t, len(d.failed), 0)
	lds, lds_ok := blocks.get(&f.store, 0x102)
	testing.expect(t, lds_ok)
	testing.expect_value(t, blocks.instr(&f.store, lds).size, 4)
	_, inner_ok := blocks.get(&f.store, 0x104)
	testing.expect(t, inner_ok)

	testing.expect_value(t, len(d.blocks), 3)
	expect_block(t, &f, &d, 0x100, {0x100})
	if b, ok := expect_block(t, &f, &d, 0x102, {0x102, 0x106}); ok do testing.expect(t, b.is_return)
	if b, ok := expect_block(t, &f, &d, 0x104, {0x104}); ok do testing.expect(t, b.is_return)

	want := [][2]u64{{0x102, 0x104}}
	testing.expectf(t, slice.equal(d.overlaps[:], want), "overlaps %v, want %v", d.overlaps[:], want)

	// A second traversal of the same store finds the same pair once and lifts nothing new.
	n_instrs := len(f.store.instrs)
	again := blocks.discover_facts(&f.store, &fs)
	defer blocks.discovery_destroy(&again)
	testing.expectf(t, slice.equal(again.overlaps[:], want), "second overlaps %v, want %v", again.overlaps[:], want)
	testing.expect_value(t, len(f.store.instrs), n_instrs)
}

@(test)
skip_over_two_word_instruction_is_not_overlap :: proc(t: ^testing.T) {
	f: Fixture
	// 0x100 sbrc r24, 0; 0x102 lds r24, 0x1234; 0x106 ret. The skip jumps over both words.
	fixture_init(&f, {0xFD80, 0x9180, 0x1234, 0x9508})
	defer fixture_destroy(&f)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	d := discover_from(t, &f, &fs, {BASE})
	defer blocks.discovery_destroy(&d)

	testing.expect_value(t, len(d.failed), 0)
	if b, ok := expect_block(t, &f, &d, 0x100, {0x100}); ok {
		skip := false
		for e in b.edges do if e.kind == .Branch && e.target == 0x106 do skip = true
		testing.expectf(t, skip, "no Branch edge to 0x106: %v", b.edges[:])
	}
	testing.expect(t, 0x104 not_in f.store.by_addr)
	testing.expectf(t, len(d.overlaps) == 0, "overlaps %v, want none", d.overlaps[:])
}
