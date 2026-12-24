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

	entries := make(map[u64]bool, context.temp_allocator)
	for f in d.functions do entries[f.addr] = true
	rs: facts.Read_Set
	defer facts.read_set_destroy(&rs)
	formed := 0
	for start in starts {
		b, ok := blocks.form_block(s, fs, &rs, start, &leaders, entries)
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
	b, ok := blocks.form_block(&f.store, &fs, &rs, BASE, &leaders, nil)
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
		b, ok := blocks.form_block(&f.store, &fs, &rs, BASE, &leaders, nil)
		defer blocks.block_destroy(&b)
		testing.expectf(t, ok, "case %d: no block", i)
		testing.expectf(t, b.unresolved == c.want, "case %d: unresolved %v, want %v", i, b.unresolved, c.want)
		testing.expectf(t, b.indirect == (c.want != {}), "case %d: indirect is %v", i, b.indirect)
	}
}

// `rs` holds exactly the reads of `want`, given in key_less order, and no enumeration.
expect_read_keys :: proc(t: ^testing.T, rs: ^facts.Read_Set, want: []facts.Key, what: string, loc := #caller_location) {
	got := make([dynamic]facts.Key, context.temp_allocator)
	for key in rs.points do append(&got, key)
	slice.sort_by(got[:], facts.key_less)
	testing.expectf(t, slice.equal(got[:], want), "%s: read %v, want %v", what, got, want, loc = loc)
	testing.expectf(t, rs.kinds == {}, "%s: enumerated %v", what, rs.kinds, loc = loc)
}

// An assumed answer replaces the No_Return fact of a callee, and the key is not read. Every
// case is checked through flow_in and through form_block.
@(test)
flow_in_assumed_no_return_wins_without_reading :: proc(t: ^testing.T) {
	B :: u64(0x106)
	C :: u64(0x108)
	Answer :: enum { None, Returns, No_Return }
	List :: enum { None, Incomplete, Complete }
	Case :: struct {
		name:      string,
		list:      List, // None: `rcall B`; else `icall` with the targets B, C
		fact_b:    Answer,
		fact_c:    Answer,
		assumed_b: Answer,
		assumed_c: Answer,
		returns:   bool, // the Call_Return edge is there
		reads_b:   bool,
		reads_c:   bool,
	}
	cases := [?]Case{
		{"assumed no-return, no fact", .None, .None, .None, .No_Return, .None, false, false, false},
		{"assumed no-return, fact says returns", .None, .Returns, .None, .No_Return, .None, false, false, false},
		{"assumed returns, fact says no-return", .None, .No_Return, .None, .Returns, .None, true, false, false},
		{"only another entry assumed", .None, .No_Return, .None, .None, .Returns, false, true, false},
		{"list, first assumed no-return, second by fact", .Complete, .None, .No_Return, .No_Return, .None, false, false, true},
		{"list, first by fact, second assumed no-return", .Complete, .No_Return, .None, .None, .No_Return, false, true, false},
		{"list, second assumed to return against its fact", .Complete, .No_Return, .No_Return, .None, .Returns, true, true, false},
		{"list, first assumed to return ends the reads", .Complete, .No_Return, .No_Return, .Returns, .None, true, false, false},
		{"list, first assumed no-return, second without a fact", .Complete, .None, .None, .No_Return, .None, true, false, true},
		{"list, both assumed no-return", .Complete, .None, .None, .No_Return, .No_Return, false, false, false},
		{"incomplete list, both assumed no-return", .Incomplete, .None, .None, .No_Return, .No_Return, true, false, false},
	}
	for c in cases {
		// 0x100  rcall 0x106 or icall
		// 0x102  nop
		// 0x104  ret
		// 0x106  ret    (B)
		// 0x108  ret    (C)
		f: Fixture
		fixture_init(&f, {c.list == .None ? 0xD002 : 0x9509, 0x0000, 0x9508, 0x9508, 0x9508})
		defer fixture_destroy(&f)
		fs: facts.Store
		facts.store_init(&fs)
		defer facts.store_destroy(&fs)

		key_b := facts.make_key(.No_Return, facts.function(B))
		key_c := facts.make_key(.No_Return, facts.function(C))
		list_key := facts.make_key(.Call_Target, facts.call_site(BASE))
		if c.fact_b != .None {
			_, err := facts.set_user(&fs, key_b, facts.No_Return_Info{no_return = c.fact_b == .No_Return})
			testing.expect_value(t, err, facts.Error.None)
		}
		if c.fact_c != .None {
			_, err := facts.set_user(&fs, key_c, facts.No_Return_Info{no_return = c.fact_c == .No_Return})
			testing.expect_value(t, err, facts.Error.None)
		}
		if c.list != .None {
			_, err := facts.set_user(&fs, list_key, facts.Targets{addrs = {B, C}, complete = c.list == .Complete})
			testing.expect_value(t, err, facts.Error.None)
		}
		assumed := make(map[u64]bool, context.temp_allocator)
		if c.assumed_b != .None do assumed[B] = c.assumed_b == .No_Return
		if c.assumed_c != .None do assumed[C] = c.assumed_c == .No_Return

		want := make([dynamic]facts.Key, context.temp_allocator)
		if c.reads_b do append(&want, key_b)
		if c.reads_c do append(&want, key_c)
		if c.list != .None do append(&want, list_key)

		idx, lifted := blocks.get(&f.store, BASE)
		if !testing.expectf(t, lifted, "%s: could not lift the call", c.name) do continue
		rs: facts.Read_Set
		defer facts.read_set_destroy(&rs)
		flow, _, _ := blocks.flow_in(&f.store, &fs, &rs, idx, nil, assumed)
		edges := []blocks.Edge{{.Call_Return, 0x102}}
		if !c.returns do edges = {}
		testing.expectf(t, slice.equal(flow.edges[:flow.n_edges], edges), "%s: flow_in edges %v, want %v", c.name, flow.edges[:flow.n_edges], edges)
		expect_read_keys(t, &rs, want[:], c.name)

		block_rs: facts.Read_Set
		defer facts.read_set_destroy(&block_rs)
		leaders: map[u64]bool
		b, ok := blocks.form_block(&f.store, &fs, &block_rs, BASE, &leaders, nil, assumed)
		defer blocks.block_destroy(&b)
		testing.expectf(t, ok, "%s: no block", c.name)
		testing.expectf(t, slice.equal(b.edges[:], edges), "%s: form_block edges %v, want %v", c.name, b.edges, edges)
		expect_read_keys(t, &block_rs, want[:], c.name)
	}
}
