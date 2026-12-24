package tests

import "core:testing"
import "../src/avr"
import "../src/blocks"
import "../src/facts"
import "../src/loader"

// Discovery seeded from Function_Entry facts, with No_Return facts cutting Call_Return edges.
// The program, at BASE (0x100):
//   0x100  rcall 0x106   0xD002
//   0x102  nop           0x0000
//   0x104  ret           0x9508
//   0x106  rjmp 0x106    0xCFFF  (an endless loop: the callee never returns)
//   0x108  ret           0x9508  (reached by no path from 0x100)

@(private = "file")
PROGRAM :: [?]u16{0xD002, 0x0000, 0x9508, 0xCFFF, 0x9508}

@(private = "file")
Setup :: struct {
	f:  Fixture,
	fs: facts.Store,
}

// `s` must not move afterwards: the fixture's store points into it.
@(private = "file")
setup :: proc(s: ^Setup) {
	words := PROGRAM
	fixture_init(&s.f, words[:])
	facts.store_init(&s.fs)
}

@(private = "file")
teardown :: proc(s: ^Setup) {
	facts.store_destroy(&s.fs)
	fixture_destroy(&s.f)
}

@(private = "file")
add_entry :: proc(t: ^testing.T, fs: ^facts.Store, addr: u64, source: facts.Source, is_entry := true, loc := #caller_location) -> facts.Fact_Id {
	id, err := facts.add(fs, facts.make_key(.Function_Entry, facts.code(addr)), facts.Entry_Info{is_entry = is_entry}, source)
	testing.expectf(t, err == .None, "add failed: %v", err, loc = loc)
	return id
}

@(private = "file")
add_no_return :: proc(t: ^testing.T, fs: ^facts.Store, entry: u64, loc := #caller_location) -> facts.Fact_Id {
	id, err := facts.set_user(fs, facts.make_key(.No_Return, facts.function(entry)), facts.No_Return_Info{no_return = true})
	testing.expectf(t, err == .None, "add failed: %v", err, loc = loc)
	return id
}

@(private = "file")
has_edge :: proc(b: blocks.Block, kind: blocks.Edge_Kind) -> bool {
	for e in b.edges do if e.kind == kind do return true
	return false
}

@(private = "file")
function_at :: proc(d: ^blocks.Discovery, addr: u64) -> (blocks.Function_Start, bool) {
	for f in d.functions do if f.addr == addr do return f, true
	return {}, false
}

@(private = "file")
expect_blocks :: proc(t: ^testing.T, d: ^blocks.Discovery, present: []u64, absent: []u64, loc := #caller_location) {
	for a in present do testing.expectf(t, a in d.block_at, "no block at 0x%x", a, loc = loc)
	for a in absent do testing.expectf(t, a not_in d.block_at, "unexpected block at 0x%x", a, loc = loc)
}

@(test)
discovery_without_facts_assumes_call_returns :: proc(t: ^testing.T) {
	s: Setup
	setup(&s)
	defer teardown(&s)
	// The encodings above are what the decoder reads.
	want := [?]string{"rcall 0x106", "nop", "ret", "rjmp 0x106", "ret"}
	for text, i in want {
		addr := BASE + 2 * u64(i)
		idx, ok := blocks.get(&s.f.store, addr)
		testing.expectf(t, ok, "could not lift 0x%x", addr)
		testing.expect_value(t, blocks.instr(&s.f.store, idx).text, text)
	}

	add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	d := blocks.discover(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)

	testing.expect_value(t, len(d.failed), 0)
	expect_blocks(t, &d, {0x100, 0x102, 0x106}, {0x104, 0x108})
	call := d.blocks[d.block_at[0x100]]
	testing.expect(t, has_edge(call, .Call_Return))
	testing.expect_value(t, call.call.? or_else 0, 0x106)
	// The return point is one block: nop, ret.
	testing.expect_value(t, len(d.blocks[d.block_at[0x102]].instrs), 2)
}

// d.failed is sorted, so the "could not lift" lines do not depend on seed or visit order.
@(test)
discovery_failed_addresses_are_sorted :: proc(t: ^testing.T) {
	orders := [2][2]u64{{0x200, 0x300}, {0x300, 0x200}}
	for order in orders {
		s: Setup
		setup(&s)
		defer teardown(&s)
		// Both lie outside the program, so neither can be lifted.
		for addr in order do add_entry(t, &s.fs, addr, .User)
		d := blocks.discover(&s.f.store, &s.fs)
		defer blocks.discovery_destroy(&d)
		testing.expect_value(t, len(d.failed), 2)
		if len(d.failed) == 2 {
			testing.expect_value(t, d.failed[0], 0x200)
			testing.expect_value(t, d.failed[1], 0x300)
		}
	}
}

@(test)
discovery_no_return_drops_call_return_edge :: proc(t: ^testing.T) {
	s: Setup
	setup(&s)
	defer teardown(&s)
	add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	add_no_return(t, &s.fs, 0x106)
	d := blocks.discover(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)

	expect_blocks(t, &d, {0x100, 0x106}, {0x102, 0x104, 0x108})
	call := d.blocks[d.block_at[0x100]]
	testing.expect(t, !has_edge(call, .Call_Return))
	testing.expect_value(t, len(call.edges), 0)
	// The call itself is still there, and so is the callee.
	testing.expect_value(t, call.call.? or_else 0, 0x106)
	callee, ok := function_at(&d, 0x106)
	testing.expect(t, ok && callee.call_target)
}

@(test)
discovery_records_absent_no_return_read :: proc(t: ^testing.T) {
	s: Setup
	setup(&s)
	defer teardown(&s)
	add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	d := blocks.discover(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)
	testing.expect(t, !facts.is_stale(&s.fs, &d.reads))

	// 0x108 is never called, so discovery never asked about it.
	add_no_return(t, &s.fs, 0x108)
	testing.expect(t, !facts.is_stale(&s.fs, &d.reads))
	// 0x106 is called; discovery saw "no fact" there, and now there is one.
	add_no_return(t, &s.fs, 0x106)
	testing.expect(t, facts.is_stale(&s.fs, &d.reads))

	blocks.discovery_destroy(&d)
	d = blocks.discover(&s.f.store, &s.fs)
	expect_blocks(t, &d, {0x100, 0x106}, {0x102})
	testing.expect(t, !facts.is_stale(&s.fs, &d.reads))
}

@(test)
discovery_disabling_heuristics_removes_their_blocks :: proc(t: ^testing.T) {
	s: Setup
	setup(&s)
	defer teardown(&s)
	add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	h := add_entry(t, &s.fs, 0x108, .Heuristic)
	d := blocks.discover(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)
	expect_blocks(t, &d, {0x100, 0x102, 0x106, 0x108}, {})
	seed, ok := function_at(&d, 0x108)
	testing.expect(t, ok)
	testing.expect_value(t, seed.fact, h)
	testing.expect(t, !seed.call_target)

	// Rule 3: turning the source off makes what depends on it go away.
	facts.set_source_enabled(&s.fs, .Heuristic, false)
	testing.expect(t, facts.is_stale(&s.fs, &d.reads))
	blocks.discovery_destroy(&d)
	d = blocks.discover(&s.f.store, &s.fs)
	expect_blocks(t, &d, {0x100, 0x102, 0x106}, {0x108})
	_, ok = function_at(&d, 0x108)
	testing.expect(t, !ok)
}

// Settled decision: symbols seed discovery by default, and disabling Binary_Metadata removes
// symbol-only entries (rule 3). The recall eval itself leaves symbols out by not calling
// add_symbols, so it keeps the entry-point and reset-vector seeds (see facts/binary.odin).
@(test)
discovery_disabling_binary_metadata_removes_symbol_entries :: proc(t: ^testing.T) {
	s: Setup
	setup(&s)
	defer teardown(&s)
	add_entry(t, &s.fs, 0x100, .User)
	append(&s.f.bin.symbols, loader.Symbol{name = "spare", space = avr.PMEM, addr = 0x108})
	_, err := facts.add_binary(&s.fs, &s.f.bin, avr.PMEM)
	testing.expect_value(t, err, facts.Error.None)

	d := blocks.discover(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)
	expect_blocks(t, &d, {0x100, 0x108}, {})
	sym, ok := function_at(&d, 0x108)
	testing.expect(t, ok)
	fact, _ := facts.get(&s.fs, sym.fact)
	testing.expect_value(t, fact.source, facts.Source.Binary_Metadata)
	testing.expect_value(t, fact.value.(facts.Entry_Info).name, "spare")

	facts.set_source_enabled(&s.fs, .Binary_Metadata, false)
	testing.expect(t, facts.is_stale(&s.fs, &d.reads))
	blocks.discovery_destroy(&d)
	d = blocks.discover(&s.f.store, &s.fs)
	expect_blocks(t, &d, {0x100, 0x102, 0x106}, {0x108})
	_, ok = function_at(&d, 0x108)
	testing.expect(t, !ok)
}

@(test)
discovery_user_noentry_removes_seed :: proc(t: ^testing.T) {
	s: Setup
	setup(&s)
	defer teardown(&s)
	add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	add_entry(t, &s.fs, 0x108, .Heuristic)
	add_entry(t, &s.fs, 0x108, .User, is_entry = false)
	d := blocks.discover(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)

	expect_blocks(t, &d, {0x100}, {0x108})
	_, ok := function_at(&d, 0x108)
	testing.expect(t, !ok)
}

@(test)
discovery_entry_and_call_target_both_recorded :: proc(t: ^testing.T) {
	s: Setup
	setup(&s)
	defer teardown(&s)
	m := add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	u := add_entry(t, &s.fs, 0x106, .User)
	d := blocks.discover(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)

	testing.expect_value(t, len(d.functions), 2)
	callee, ok := function_at(&d, 0x106)
	testing.expect(t, ok)
	testing.expect_value(t, callee.fact, u)
	testing.expect(t, callee.call_target)
	fact, _ := facts.get(&s.fs, callee.fact)
	testing.expect_value(t, fact.source, facts.Source.User)

	root, root_ok := function_at(&d, 0x100)
	testing.expect(t, root_ok)
	testing.expect_value(t, root.fact, m)
	testing.expect(t, !root.call_target)
}

@(test)
discovery_old_entry_overload_still_works :: proc(t: ^testing.T) {
	s: Setup
	setup(&s)
	defer teardown(&s)
	add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	add_entry(t, &s.fs, 0x108, .Heuristic)
	want := blocks.discover(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&want)

	// A Call_Target entry was a seed before facts existed and still is.
	entries := []blocks.Entry{{0x100, .Binary_Entry}, {0x108, .Call_Target}}
	got := blocks.discover(&s.f.store, entries)
	defer blocks.discovery_destroy(&got)

	testing.expect_value(t, len(got.blocks), len(want.blocks))
	if len(got.blocks) == len(want.blocks) {
		for b, i in got.blocks {
			w := want.blocks[i]
			testing.expect_value(t, b.start, w.start)
			testing.expect_value(t, len(b.instrs), len(w.instrs))
			testing.expect_value(t, len(b.edges), len(w.edges))
			if len(b.edges) == len(w.edges) {
				for e, j in b.edges do testing.expect_value(t, e, w.edges[j])
			}
		}
	}
	testing.expect_value(t, len(got.functions), len(want.functions))
	for f in got.functions {
		w, ok := function_at(&want, f.addr)
		testing.expect(t, ok)
		testing.expect_value(t, f.call_target, w.call_target)
		// The temporary store is gone, so no fact ids and no reads survive.
		testing.expect_value(t, f.fact, 0)
	}
	testing.expect_value(t, len(got.reads.points), 0)
	testing.expect_value(t, got.reads.kinds, bit_set[facts.Kind]{})
}
