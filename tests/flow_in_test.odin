package tests

import "core:slice"
import "core:testing"
import "../src/blocks"
import "../src/facts"

// Block forming and fact-aware control flow used directly, as layer 2 does, not through
// discovery.

@(private = "file")
expect_same_block :: proc(t: ^testing.T, got, want: ^blocks.Block, loc := #caller_location) {
	testing.expect_value(t, got.start, want.start, loc = loc)
	testing.expectf(t, slice.equal(got.instrs[:], want.instrs[:]), "block 0x%x: instructions %v, want %v", want.start, got.instrs, want.instrs, loc = loc)
	testing.expectf(t, slice.equal(got.edges[:], want.edges[:]), "block 0x%x: edges %v, want %v", want.start, got.edges, want.edges, loc = loc)
	testing.expect_value(t, got.call, want.call, loc = loc)
	testing.expectf(t, slice.equal(got.call_targets[:], want.call_targets[:]), "block 0x%x: call targets %v, want %v", want.start, got.call_targets, want.call_targets, loc = loc)
	testing.expect_value(t, got.indirect, want.indirect, loc = loc)
	testing.expect_value(t, got.unresolved, want.unresolved, loc = loc)
	testing.expect_value(t, got.is_return, want.is_return, loc = loc)
	testing.expect_value(t, got.lift_failed, want.lift_failed, loc = loc)
}

// Forms every block of `d` again and expects the same blocks and the same recorded reads.
@(private = "file")
expect_blocks_form_again :: proc(t: ^testing.T, s: ^blocks.Store, fs: ^facts.Store, d: ^blocks.Discovery, loc := #caller_location) {
	// Discovery's leaders: the functions and every edge target. d.failed would not do: it also
	// holds addresses only reached by running into them, which are no leaders.
	leaders := make(map[u64]bool, context.temp_allocator)
	for f in d.functions do leaders[f.addr] = true
	for b in d.blocks {
		for e in b.edges do leaders[e.target] = true
	}

	// Sorted, so that failures are reported in the same order on every run.
	starts := make([dynamic]u64, context.temp_allocator)
	for start in leaders do append(&starts, start)
	slice.sort(starts[:])

	rs: facts.Read_Set
	defer facts.read_set_destroy(&rs)
	formed := 0
	for start in starts {
		b, ok := blocks.form_block(s, fs, &rs, start, &leaders)
		defer blocks.block_destroy(&b)
		i, found := d.block_at[start]
		testing.expectf(t, ok == found, "form_block(0x%x) gave a block: %v, discovery has one: %v", start, ok, found, loc = loc)
		if !ok || !found do continue
		formed += 1
		expect_same_block(t, &b, &d.blocks[i], loc)
	}
	testing.expect_value(t, formed, len(d.blocks), loc = loc)

	testing.expect_value(t, len(rs.points), len(d.reads.points), loc = loc)
	keys := make([dynamic]facts.Key, context.temp_allocator)
	for key in d.reads.points do append(&keys, key)
	slice.sort_by(keys[:], facts.key_less)
	for key in keys {
		id := d.reads.points[key]
		got, seen := rs.points[key]
		testing.expectf(t, seen && got == id, "read of %v: got %v (recorded: %v), want %v", key, got, seen, id, loc = loc)
	}
}

@(test)
form_block_matches_discovery :: proc(t: ^testing.T) {
	{
		f: Fixture
		defer fixture_destroy(&f)
		if !testing.expect(t, fixture_init_hex(&f, FIBREC_HEX), "fibrec.hex does not load") do return
		fs: facts.Store
		facts.store_init(&fs)
		defer facts.store_destroy(&fs)
		_, err := facts.add(&fs, facts.make_key(.Function_Entry, facts.code(0)), facts.Entry_Info{is_entry = true}, .Binary_Metadata)
		testing.expect_value(t, err, facts.Error.None)
		d := blocks.discover_facts(&f.store, &fs)
		defer blocks.discovery_destroy(&d)
		testing.expect(t, len(d.blocks) > 8)
		expect_blocks_form_again(t, &f.store, &fs, &d)
	}

	// Both ways to run into an address that cannot be lifted (0xFFFF):
	//   0x100  rcall 0x108   0xD003
	//   0x102  brne 0x106    0xF409
	//   0x104  nop           0x0000  (falls through into the leader 0x106)
	//   0x106  -             0xFFFF
	//   0x108  nop           0x0000  (runs into 0x10a, which is no leader)
	//   0x10a  -             0xFFFF
	f: Fixture
	fixture_init(&f, {0xD003, 0xF409, 0x0000, 0xFFFF, 0x0000, 0xFFFF})
	defer fixture_destroy(&f)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	_, err := facts.add(&fs, facts.make_key(.Function_Entry, facts.code(BASE)), facts.Entry_Info{is_entry = true}, .Binary_Metadata)
	testing.expect_value(t, err, facts.Error.None)
	d := blocks.discover_facts(&f.store, &fs)
	defer blocks.discovery_destroy(&d)

	testing.expectf(t, slice.equal(d.failed[:], []u64{0x106, 0x10a}), "failed %v", d.failed)
	testing.expect_value(t, len(d.blocks), 4)
	if i, ok := d.block_at[0x104]; testing.expect(t, ok, "no block at 0x104") {
		testing.expect(t, !d.blocks[i].lift_failed)
		testing.expectf(t, slice.equal(d.blocks[i].edges[:], []blocks.Edge{{.Fallthrough, 0x106}}), "edges %v", d.blocks[i].edges)
	}
	if i, ok := d.block_at[0x108]; testing.expect(t, ok, "no block at 0x108") {
		testing.expect(t, d.blocks[i].lift_failed)
		testing.expect_value(t, len(d.blocks[i].edges), 0)
	}
	expect_blocks_form_again(t, &f.store, &fs, &d)
}

// The fact store keeps a target list as given, so the block must drop repeated targets.
@(test)
block_lists_a_repeated_call_target_once :: proc(t: ^testing.T) {
	// 0x100  icall  0x9509
	// 0x102  ret    0x9508
	f: Fixture
	fixture_init(&f, {0x9509, 0x9508})
	defer fixture_destroy(&f)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	_, err := facts.set_user(&fs, facts.make_key(.Call_Target, facts.call_site(BASE)), facts.Targets{addrs = {0x108, 0x102, 0x108}, complete = true})
	testing.expect_value(t, err, facts.Error.None)

	rs: facts.Read_Set
	defer facts.read_set_destroy(&rs)
	leaders: map[u64]bool
	b, ok := blocks.form_block(&f.store, &fs, &rs, BASE, &leaders)
	defer blocks.block_destroy(&b)
	testing.expect(t, ok, "no block")
	testing.expectf(t, slice.equal(b.call_targets[:], []u64{0x108, 0x102}), "call targets %v", b.call_targets)
	testing.expectf(t, slice.equal(b.edges[:], []blocks.Edge{{.Call_Return, 0x102}}), "edges %v", b.edges)
	testing.expect_value(t, b.unresolved, bit_set[blocks.Computed]{})
}

// An unresolved jump can leave for anywhere, an unresolved call comes back, so `indirect`
// alone is not enough.
@(test)
block_unresolved_tells_jump_from_call :: proc(t: ^testing.T) {
	IJMP :: 0x9409
	ICALL :: 0x9509
	RJMP_SELF :: 0xCFFF
	List :: enum { None, Incomplete, Complete }
	Case :: struct {
		word: u16,
		list: List, // the target list a fact gives
		want: bit_set[blocks.Computed],
	}
	cases := [?]Case{
		{IJMP, .None, {.Jump}},
		{IJMP, .Incomplete, {.Jump}},
		{IJMP, .Complete, {}},
		{ICALL, .None, {.Call}},
		{ICALL, .Incomplete, {.Call}},
		{ICALL, .Complete, {}},
		{RJMP_SELF, .None, {}},
	}
	for c, i in cases {
		f: Fixture
		fixture_init(&f, {c.word, 0x9508})
		defer fixture_destroy(&f)
		fs: facts.Store
		facts.store_init(&fs)
		defer facts.store_destroy(&fs)
		if c.list != .None {
			key := c.word == IJMP ? facts.make_key(.Jump_Targets, facts.code(BASE)) : facts.make_key(.Call_Target, facts.call_site(BASE))
			_, err := facts.set_user(&fs, key, facts.Targets{addrs = {BASE + 2}, complete = c.list == .Complete})
			testing.expect_value(t, err, facts.Error.None)
		}

		rs: facts.Read_Set
		defer facts.read_set_destroy(&rs)
		leaders: map[u64]bool
		b, ok := blocks.form_block(&f.store, &fs, &rs, BASE, &leaders)
		defer blocks.block_destroy(&b)
		testing.expectf(t, ok, "case %d: no block", i)
		testing.expectf(t, b.unresolved == c.want, "case %d: unresolved %v, want %v", i, b.unresolved, c.want)
		testing.expectf(t, b.indirect == (c.want != {}), "case %d: indirect is %v", i, b.indirect)
	}
}
