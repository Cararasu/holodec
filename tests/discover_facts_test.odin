package tests

import "core:slice"
import "core:strings"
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
	d := blocks.discover_facts(&s.f.store, &s.fs)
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
		d := blocks.discover_facts(&s.f.store, &s.fs)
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
	d := blocks.discover_facts(&s.f.store, &s.fs)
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
	d := blocks.discover_facts(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)
	testing.expect(t, !facts.is_stale(&s.fs, &d.reads))

	// 0x108 is never called, so discovery never asked about it. A fact that an analysis
	// derives there changes nothing, and discovery's own reads do not forbid it.
	proven := facts.No_Return_Info{no_return = true}
	key := facts.make_key(.No_Return, facts.function(0x108))
	id, err := facts.add_derived(&s.fs, &d.reads, key, proven, .Proven, facts.new_producer(&s.fs))
	testing.expect_value(t, err, facts.Error.None)
	testing.expect(t, !facts.is_stale(&s.fs, &d.reads))
	testing.expect_value(t, facts.retract(&s.fs, id), facts.Error.None)
	testing.expect(t, !facts.is_stale(&s.fs, &d.reads))
	// The user's fact on the same address makes it an entry.
	user := add_no_return(t, &s.fs, 0x108)
	testing.expect(t, facts.is_stale(&s.fs, &d.reads))
	testing.expect_value(t, facts.retract(&s.fs, user), facts.Error.None)
	blocks.discovery_destroy(&d)
	d = blocks.discover_facts(&s.f.store, &s.fs)
	// 0x106 is called; discovery saw "no fact" there, and now there is one.
	add_no_return(t, &s.fs, 0x106)
	testing.expect(t, facts.is_stale(&s.fs, &d.reads))

	blocks.discovery_destroy(&d)
	d = blocks.discover_facts(&s.f.store, &s.fs)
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
	d := blocks.discover_facts(&s.f.store, &s.fs)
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
	d = blocks.discover_facts(&s.f.store, &s.fs)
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
	append(&s.f.bin.symbols, loader.Symbol{name = "spare", space = avr.PMEM, addr = 0x108, kind = .Function})
	_, err := facts.add_binary(&s.fs, &s.f.bin, avr.PMEM)
	testing.expect_value(t, err, facts.Error.None)

	d := blocks.discover_facts(&s.f.store, &s.fs)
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
	d = blocks.discover_facts(&s.f.store, &s.fs)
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
	d := blocks.discover_facts(&s.f.store, &s.fs)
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
	d := blocks.discover_facts(&s.f.store, &s.fs)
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

// The "; entry" label of the CLI output: the fact's source and note, and Call_Target.
@(test)
discovery_entry_reasons_name_source_note_and_call :: proc(t: ^testing.T) {
	s: Setup
	setup(&s)
	defer teardown(&s)
	entry := facts.Entry_Info{is_entry = true}
	_, err1 := facts.add(&s.fs, facts.make_key(.Function_Entry, facts.code(0x100)), entry, .Binary_Metadata, "reset vector")
	_, err2 := facts.add(&s.fs, facts.make_key(.Function_Entry, facts.code(0x106)), entry, .User, "command line")
	testing.expect(t, err1 == .None && err2 == .None)
	add_entry(t, &s.fs, 0x108, .Heuristic) // no note

	sb := strings.builder_make()
	defer strings.builder_destroy(&sb)
	reasons :: proc(sb: ^strings.Builder, fs: ^facts.Store, d: ^blocks.Discovery, addr: u64) -> string {
		strings.builder_reset(sb)
		for f in d.functions do if f.addr == addr do blocks.write_entry_reasons(sb, fs, f)
		return strings.to_string(sb^)
	}
	d := blocks.discover_facts(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)
	testing.expect_value(t, reasons(&sb, &s.fs, &d, 0x100), " (Binary_Metadata: reset vector)")
	testing.expect_value(t, reasons(&sb, &s.fs, &d, 0x106), " (User: command line) (Call_Target)")
	testing.expect_value(t, reasons(&sb, &s.fs, &d, 0x108), " (Heuristic)")

	// Without its fact, 0x106 is a function only because it is called.
	facts.set_source_enabled(&s.fs, .User, false)
	only_called := blocks.discover_facts(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&only_called)
	testing.expect_value(t, reasons(&sb, &s.fs, &only_called, 0x106), " (Call_Target)")
	// A winning "not an entry" fact is no reason either: it only removes the seed, and a
	// called address still becomes a function.
	facts.set_source_enabled(&s.fs, .User, true)
	_, err3 := facts.add(&s.fs, facts.make_key(.Function_Entry, facts.code(0x106)), facts.Entry_Info{is_entry = false}, .User, "not a function")
	testing.expect(t, err3 == .None)
	not_entry := blocks.discover_facts(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&not_entry)
	testing.expect_value(t, reasons(&sb, &s.fs, &not_entry, 0x106), " (Call_Target)")
}

// A User No_Return fact, whatever it says, makes its address an entry.
@(test)
discovery_user_no_return_names_an_entry :: proc(t: ^testing.T) {
	expect_named :: proc(t: ^testing.T, s: ^Setup, want: Maybe(blocks.Function_Start), reasons: string, loc := #caller_location) {
		d := blocks.discover_facts(&s.f.store, &s.fs)
		defer blocks.discovery_destroy(&d)
		start, ok := function_at(&d, 0x108)
		w, wanted := want.?
		testing.expect_value(t, ok, wanted, loc = loc)
		testing.expect_value(t, start, w, loc = loc)
		testing.expect_value(t, 0x108 in d.block_at, wanted, loc = loc)
		if !ok do return
		sb := strings.builder_make(context.temp_allocator)
		blocks.write_entry_reasons(&sb, &s.fs, start)
		testing.expect_value(t, strings.to_string(sb), reasons, loc = loc)
	}
	key := facts.make_key(.No_Return, facts.function(0x108))
	for no_return in ([]bool{false, true}) {
		s: Setup
		setup(&s)
		defer teardown(&s)
		add_entry(t, &s.fs, 0x200, .Binary_Metadata) // behind 0x108; the seeds stay sorted
		value := facts.No_Return_Info{no_return = no_return}
		// Other sources only speak about functions that are known.
		facts.add(&s.fs, key, value, .Proven, producer = facts.new_producer(&s.fs))
		expect_named(t, &s, nil, "")

		id, err := facts.set_user(&s.fs, key, value, facts.CLI_NOTE)
		testing.expect_value(t, err, facts.Error.None)
		named := blocks.Function_Start{addr = 0x108, no_return_fact = id}
		expect_named(t, &s, named, " (User: No_Return fact)")
		{
			d := blocks.discover_facts(&s.f.store, &s.fs)
			defer blocks.discovery_destroy(&d)
			testing.expect(t, len(d.functions) == 2 && d.functions[0].addr == 0x108 && d.functions[1].addr == 0x200)
		}

		// Only an active fact counts, and only while the User source is on.
		facts.disable(&s.fs, id)
		expect_named(t, &s, nil, "")
		facts.enable(&s.fs, id)
		facts.set_source_enabled(&s.fs, .User, false)
		expect_named(t, &s, nil, "")
		facts.set_source_enabled(&s.fs, .User, true)

		// Other reasons are kept apart: this fact next to a guess, and next to the user's own.
		guess := add_entry(t, &s.fs, 0x108, .Heuristic)
		both := named
		both.fact = guess
		expect_named(t, &s, both, " (Heuristic) (User: No_Return fact)")
		both.fact = add_entry(t, &s.fs, 0x108, .User)
		expect_named(t, &s, both, " (User) (User: No_Return fact)")

		// "Not an entry" wins if the user says it, and not from another source.
		facts.retract(&s.fs, both.fact)
		facts.retract(&s.fs, guess)
		add_entry(t, &s.fs, 0x108, .Binary_Metadata, is_entry = false)
		expect_named(t, &s, named, " (User: No_Return fact)")
		denied := add_entry(t, &s.fs, 0x108, .User, is_entry = false)
		expect_named(t, &s, nil, "")
		facts.disable(&s.fs, denied)
		expect_named(t, &s, named, " (User: No_Return fact)")
		facts.enable(&s.fs, denied)

		// It can still be called, and then that is the only reason.
		add_entry(t, &s.fs, 0x100, .Binary_Metadata)
		ct := facts.make_key(.No_Return, facts.function(0x106))
		facts.set_user(&s.fs, ct, value)
		add_entry(t, &s.fs, 0x106, .User, is_entry = false)
		d := blocks.discover_facts(&s.f.store, &s.fs)
		defer blocks.discovery_destroy(&d)
		callee, ok := function_at(&d, 0x106)
		testing.expect(t, ok)
		testing.expect_value(t, callee, blocks.Function_Start{addr = 0x106, call_target = true})

		facts.retract(&s.fs, id)
		facts.retract(&s.fs, denied)
		expect_named(t, &s, nil, "")
	}
}

// --- Jump_Targets and Call_Target facts for computed jumps and calls --------------------
// Two more programs at BASE:
//   IJMP_PROGRAM                     ICALL_PROGRAM
//   0x100  ijmp   0x9409             0x100  icall        0x9509
//   0x102  nop    0x0000             0x102  ret          0x9508
//   0x104  ret    0x9508             0x104  rjmp 0x104   0xCFFF  (never returns)
//                                    0x106  ret          0x9508
// Nothing reaches 0x102 of IJMP_PROGRAM, nor 0x104 and 0x106 of ICALL_PROGRAM, without a fact.

@(private = "file")
IJMP_PROGRAM :: [?]u16{0x9409, 0x0000, 0x9508}

@(private = "file")
ICALL_PROGRAM :: [?]u16{0x9509, 0x9508, 0xCFFF, 0x9508}

// `s` must not move afterwards: the fixture's store points into it.
@(private = "file")
setup_words :: proc(s: ^Setup, words: []u16) {
	fixture_init(&s.f, words)
	facts.store_init(&s.fs)
}

@(private = "file")
expect_texts :: proc(t: ^testing.T, s: ^Setup, want: []string, loc := #caller_location) {
	for text, i in want {
		addr := BASE + 2 * u64(i)
		idx, ok := blocks.get(&s.f.store, addr)
		testing.expectf(t, ok, "could not lift 0x%x", addr, loc = loc)
		testing.expect_value(t, blocks.instr(&s.f.store, idx).text, text, loc = loc)
	}
}

// Jump_Targets on Code(addr), Call_Target on Call_Site(addr): the keys discover reads.
@(private = "file")
set_targets :: proc(t: ^testing.T, fs: ^facts.Store, kind: facts.Kind, addr: u64, targets: []u64, complete: bool, loc := #caller_location) {
	subject := kind == .Jump_Targets ? facts.code(addr) : facts.call_site(addr)
	_, err := facts.set_user(fs, facts.make_key(kind, subject), facts.Targets{addrs = targets, complete = complete})
	testing.expectf(t, err == .None, "set_user failed: %v", err, loc = loc)
}

@(test)
discovery_follows_user_jump_targets :: proc(t: ^testing.T) {
	s: Setup
	words := IJMP_PROGRAM
	setup_words(&s, words[:])
	defer teardown(&s)
	expect_texts(t, &s, {"ijmp", "nop", "ret"})

	add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	set_targets(t, &s.fs, .Jump_Targets, 0x100, {0x104}, complete = true)
	d := blocks.discover_facts(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)

	testing.expect_value(t, len(d.failed), 0)
	expect_blocks(t, &d, {0x100, 0x104}, {0x102})
	jump := d.blocks[d.block_at[0x100]]
	testing.expect_value(t, len(jump.edges), 1)
	if len(jump.edges) == 1 do testing.expect_value(t, jump.edges[0], blocks.Edge{.Jump, 0x104})
	// A complete list resolves the jump.
	testing.expect(t, !jump.indirect)
	testing.expect(t, d.blocks[d.block_at[0x104]].is_return)
	// A jump target is not a function.
	testing.expect_value(t, len(d.functions), 1)
}

@(test)
discovery_records_absent_jump_targets_read :: proc(t: ^testing.T) {
	s: Setup
	words := IJMP_PROGRAM
	setup_words(&s, words[:])
	defer teardown(&s)
	add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	d := blocks.discover_facts(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)

	// Without the fact the jump goes nowhere known.
	expect_blocks(t, &d, {0x100}, {0x102, 0x104})
	jump := d.blocks[d.block_at[0x100]]
	testing.expect_value(t, len(jump.edges), 0)
	testing.expect(t, jump.indirect)
	testing.expect(t, !facts.is_stale(&s.fs, &d.reads))

	// 0x102 is no computed jump, so a fact there cannot change anything and was not read.
	set_targets(t, &s.fs, .Jump_Targets, 0x102, {0x104}, complete = true)
	testing.expect(t, !facts.is_stale(&s.fs, &d.reads))
	// Discovery saw "no fact" at 0x100, and now there is one.
	set_targets(t, &s.fs, .Jump_Targets, 0x100, {0x104}, complete = true)
	testing.expect(t, facts.is_stale(&s.fs, &d.reads))

	blocks.discovery_destroy(&d)
	d = blocks.discover_facts(&s.f.store, &s.fs)
	expect_blocks(t, &d, {0x100, 0x104}, {0x102})
	testing.expect(t, !facts.is_stale(&s.fs, &d.reads))
}

// complete == false: the listed targets are followed, and the jump may still go elsewhere.
@(test)
discovery_incomplete_jump_targets_stay_indirect :: proc(t: ^testing.T) {
	s: Setup
	words := IJMP_PROGRAM
	setup_words(&s, words[:])
	defer teardown(&s)
	add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	// 0x104 twice: the block gets one edge for it.
	set_targets(t, &s.fs, .Jump_Targets, 0x100, {0x104, 0x102, 0x104}, complete = false)
	d := blocks.discover_facts(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)

	expect_blocks(t, &d, {0x100, 0x102, 0x104}, {})
	jump := d.blocks[d.block_at[0x100]]
	testing.expect(t, jump.indirect)
	testing.expect_value(t, len(jump.edges), 2)
	if len(jump.edges) == 2 {
		testing.expect_value(t, jump.edges[0], blocks.Edge{.Jump, 0x104})
		testing.expect_value(t, jump.edges[1], blocks.Edge{.Jump, 0x102})
	}
	// 0x104 is a jump target, so the block at 0x102 ends before it.
	nop := d.blocks[d.block_at[0x102]]
	testing.expect_value(t, len(nop.instrs), 1)
	testing.expect(t, has_edge(nop, .Fallthrough))
}

// Fact targets are checked like seeds: one that cannot be lifted goes to d.failed.
@(test)
discovery_bad_fact_targets_fail_like_seeds :: proc(t: ^testing.T) {
	s: Setup
	words := IJMP_PROGRAM
	setup_words(&s, words[:])
	defer teardown(&s)
	add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	// 0x103 is misaligned, 0x200 lies outside the program.
	set_targets(t, &s.fs, .Jump_Targets, 0x100, {0x200, 0x103}, complete = true)
	d := blocks.discover_facts(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)

	expect_blocks(t, &d, {0x100}, {0x103, 0x200})
	testing.expect_value(t, len(d.failed), 2)
	if len(d.failed) == 2 {
		testing.expect_value(t, d.failed[0], 0x103)
		testing.expect_value(t, d.failed[1], 0x200)
	}

	c: Setup
	call_words := ICALL_PROGRAM
	setup_words(&c, call_words[:])
	defer teardown(&c)
	add_entry(t, &c.fs, 0x100, .Binary_Metadata)
	set_targets(t, &c.fs, .Call_Target, 0x100, {0x201}, complete = true)
	dc := blocks.discover_facts(&c.f.store, &c.fs)
	defer blocks.discovery_destroy(&dc)
	testing.expect_value(t, len(dc.failed), 1)
	if len(dc.failed) == 1 do testing.expect_value(t, dc.failed[0], 0x201)
	// Like a constant call to a bad address: still a call target, without blocks.
	callee, ok := function_at(&dc, 0x201)
	testing.expect(t, ok && callee.call_target)
	expect_blocks(t, &dc, {0x100, 0x102}, {0x201})
}

@(test)
discovery_follows_user_call_targets :: proc(t: ^testing.T) {
	s: Setup
	words := ICALL_PROGRAM
	setup_words(&s, words[:])
	defer teardown(&s)
	expect_texts(t, &s, {"icall", "ret", "rjmp 0x104", "ret"})

	add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	set_targets(t, &s.fs, .Call_Target, 0x100, {0x106}, complete = true)
	d := blocks.discover_facts(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)

	testing.expect_value(t, len(d.failed), 0)
	expect_blocks(t, &d, {0x100, 0x102, 0x106}, {0x104})
	callee, ok := function_at(&d, 0x106)
	testing.expect(t, ok)
	testing.expect(t, callee.call_target)
	testing.expect_value(t, callee.fact, 0)

	call := d.blocks[d.block_at[0x100]]
	// The callee has no No_Return fact, so the call is assumed to return.
	testing.expect(t, has_edge(call, .Call_Return))
	testing.expect(t, call.call == nil)
	testing.expect_value(t, len(call.call_targets), 1)
	if len(call.call_targets) == 1 do testing.expect_value(t, call.call_targets[0], 0x106)
	testing.expect(t, !call.indirect)
}

@(test)
discovery_records_absent_call_target_read :: proc(t: ^testing.T) {
	s: Setup
	words := ICALL_PROGRAM
	setup_words(&s, words[:])
	defer teardown(&s)
	add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	d := blocks.discover_facts(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)

	expect_blocks(t, &d, {0x100, 0x102}, {0x104, 0x106})
	testing.expect_value(t, len(d.functions), 1)
	call := d.blocks[d.block_at[0x100]]
	testing.expect(t, call.indirect)
	testing.expect_value(t, len(call.call_targets), 0)
	testing.expect(t, !facts.is_stale(&s.fs, &d.reads))

	set_targets(t, &s.fs, .Call_Target, 0x100, {0x106}, complete = true)
	testing.expect(t, facts.is_stale(&s.fs, &d.reads))

	blocks.discovery_destroy(&d)
	d = blocks.discover_facts(&s.f.store, &s.fs)
	_, ok := function_at(&d, 0x106)
	testing.expect(t, ok)
	testing.expect(t, !facts.is_stale(&s.fs, &d.reads))
}

// A computed call loses its Call_Return edge only if the target list is complete and every
// target has a winning No_Return fact.
@(test)
discovery_indirect_call_no_return_needs_every_target :: proc(t: ^testing.T) {
	Case :: struct {
		targets:   []u64,
		complete:  bool,
		no_return: []u64,
		returns:   bool,
	}
	cases := [?]Case{
		{targets = {0x104}, complete = true, no_return = {0x104}, returns = false},
		{targets = {0x104, 0x106}, complete = true, no_return = {0x104}, returns = true},
		{targets = {0x104, 0x106}, complete = true, no_return = {0x104, 0x106}, returns = false},
		// There may be another target that returns.
		{targets = {0x104}, complete = false, no_return = {0x104}, returns = true},
		// An empty list says nothing about returning.
		{targets = {}, complete = true, no_return = {0x104}, returns = true},
	}
	for c, i in cases {
		s: Setup
		words := ICALL_PROGRAM
		setup_words(&s, words[:])
		defer teardown(&s)
		add_entry(t, &s.fs, 0x100, .Binary_Metadata)
		set_targets(t, &s.fs, .Call_Target, 0x100, c.targets, c.complete)
		for entry in c.no_return do add_no_return(t, &s.fs, entry)
		d := blocks.discover_facts(&s.f.store, &s.fs)
		defer blocks.discovery_destroy(&d)

		call := d.blocks[d.block_at[0x100]]
		testing.expectf(t, has_edge(call, .Call_Return) == c.returns, "case %d: Call_Return edge should be %v", i, c.returns)
		testing.expectf(t, (0x102 in d.block_at) == c.returns, "case %d: block at 0x102 should exist: %v", i, c.returns)
		for target in c.targets {
			callee, ok := function_at(&d, target)
			testing.expectf(t, ok && callee.call_target, "case %d: 0x%x is no call target", i, target)
		}
	}
}

// The No_Return reads of a computed call are recorded: 0x106 has no fact when discovery
// reads it, and adding one there makes the result stale.
@(test)
discovery_records_no_return_reads_of_call_targets :: proc(t: ^testing.T) {
	s: Setup
	words := ICALL_PROGRAM
	setup_words(&s, words[:])
	defer teardown(&s)
	add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	set_targets(t, &s.fs, .Call_Target, 0x100, {0x104, 0x106}, complete = true)
	add_no_return(t, &s.fs, 0x104)
	d := blocks.discover_facts(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)
	testing.expect(t, has_edge(d.blocks[d.block_at[0x100]], .Call_Return))

	add_no_return(t, &s.fs, 0x106)
	testing.expect(t, facts.is_stale(&s.fs, &d.reads))
	blocks.discovery_destroy(&d)
	d = blocks.discover_facts(&s.f.store, &s.fs)
	testing.expect(t, !has_edge(d.blocks[d.block_at[0x100]], .Call_Return))
	expect_blocks(t, &d, {0x100, 0x104, 0x106}, {0x102})
}

// --- a constant call to the next instruction ---------------------------------------------

@(private = "file")
RCALL_NEXT :: 0xD000 // rcall .+0

@(private = "file")
expect_call :: proc(t: ^testing.T, d: ^blocks.Discovery, start: u64, call: Maybe(u64), edges: []blocks.Edge, loc := #caller_location) {
	i, ok := d.block_at[start]
	if !testing.expectf(t, ok, "no block at 0x%x", start, loc = loc) do return
	b := &d.blocks[i]
	testing.expect_value(t, b.call, call, loc = loc)
	testing.expectf(t, slice.equal(b.edges[:], edges), "block 0x%x: edges %v, want %v", start, b.edges, edges, loc = loc)
}

// a16_add_sub of the corpus (arith16-O0, atmega328p) without its body: avr-gcc reserves four
// bytes of stack with two calls to the next instruction.
@(test)
discovery_call_to_next_instruction_is_straight_line_code :: proc(t: ^testing.T) {
	words := [?]u16{
		0x93CF, 0x93DF,                 // 0xa6  push r28; push r29
		RCALL_NEXT, RCALL_NEXT,         // 0xaa
		0xB7CD, 0xB7DE,                 // 0xae  in r28, SPL; in r29, SPH
		0x900F, 0x900F, 0x900F, 0x900F, // 0xb2  pop r0, four times
		0x91DF, 0x91CF, 0x9508,         // 0xba  pop r29; pop r28; ret
	}
	data := make([]u8, len(words) * 2)
	for w, i in words {
		data[2 * i] = u8(w)
		data[2 * i + 1] = u8(w >> 8)
	}
	s: Setup
	fixture_init_bytes(&s.f, data, 0xa6)
	facts.store_init(&s.fs)
	defer teardown(&s)
	add_entry(t, &s.fs, 0xa6, .Binary_Metadata)
	// Nothing asks whether 0xac returns, as it is no function.
	facts.add(&s.fs, facts.make_key(.No_Return, facts.function(0xac)), facts.No_Return_Info{no_return = true}, .Proven, producer = facts.new_producer(&s.fs))
	d := blocks.discover_facts(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)

	testing.expect_value(t, len(d.functions), 1)
	testing.expect_value(t, len(d.reads.points), 0)
	if !testing.expect_value(t, len(d.blocks), 1) do return
	expect_call(t, &d, 0xa6, nil, {})
	testing.expect_value(t, len(d.blocks[0].instrs), len(words))
	testing.expect(t, d.blocks[0].is_return)
}

// The target is also called from elsewhere, so both calls are calls, whichever is seen first.
@(test)
discovery_call_to_next_instruction_that_is_called_elsewhere :: proc(t: ^testing.T) {
	Case :: struct {
		words: []u16,
		seeds: []u64,
		next:  u64, // the call to the next instruction
		other: u64, // the other call to the same target
	}
	for c in ([]Case{
		// Discovery starts at the highest seed: here with the other call ...
		//   0x100  rcall 0x102; 0x102  ret; 0x104  rcall 0x102; 0x106  ret
		{{RCALL_NEXT, 0x9508, 0xDFFE, 0x9508}, {0x100, 0x104}, 0x100, 0x104},
		// ... and here with the call to the next instruction.
		//   0x100  rcall 0x106; 0x102  ret; 0x104  rcall 0x106; 0x106  ret
		{{0xD002, 0x9508, RCALL_NEXT, 0x9508}, {0x100, 0x104}, 0x104, 0x100},
		// The other call is only reached through the target.
		//   0x100  rcall 0x102; 0x102  nop; 0x104  rcall 0x102; 0x106  ret
		{{RCALL_NEXT, 0x0000, 0xDFFE, 0x9508}, {0x100}, 0x100, 0x104},
	}) {
		s: Setup
		setup_words(&s, c.words)
		defer teardown(&s)
		for addr in c.seeds do add_entry(t, &s.fs, addr, .Binary_Metadata)
		target := c.next + 2
		{
			d := blocks.discover_facts(&s.f.store, &s.fs)
			defer blocks.discovery_destroy(&d)
			start, ok := function_at(&d, target)
			testing.expect(t, ok)
			testing.expect_value(t, start, blocks.Function_Start{addr = target, call_target = true})
			testing.expect_value(t, len(d.functions), len(c.seeds) + 1)
			expect_call(t, &d, c.next, target, {{.Call_Return, target}})
		}

		// As for any call: the No_Return fact was looked up, and it cuts the edge.
		before := blocks.discover_facts(&s.f.store, &s.fs)
		defer blocks.discovery_destroy(&before)
		facts.add(&s.fs, facts.make_key(.No_Return, facts.function(target)), facts.No_Return_Info{no_return = true}, .Proven, producer = facts.new_producer(&s.fs))
		testing.expect(t, facts.is_stale(&s.fs, &before.reads))
		d := blocks.discover_facts(&s.f.store, &s.fs)
		defer blocks.discovery_destroy(&d)
		expect_call(t, &d, c.next, target, {})
		testing.expect(t, target in d.block_at)
	}
}

// Which facts make a call to the next instruction a call. The call itself is never listed as a
// reason: if it were, a guessed entry would seem to be known without the guess.
@(test)
discovery_call_to_next_instruction_that_is_a_seed :: proc(t: ^testing.T) {
	// 0x100  rcall 0x102
	// 0x102  ret
	Case :: struct {
		name:      string,
		entry:     Maybe(facts.Source), // says that 0x102 is an entry
		no_return: bool,                // User No_Return fact on 0x102
		denied:    bool,                // User "not an entry" on 0x102
		is_call:   bool,
	}
	for c in ([]Case{
		{"nothing", nil, false, false, false},
		{"symbol", .Binary_Metadata, false, false, true},
		{"guess", .Heuristic, false, false, true},
		{"denied guess", .Heuristic, false, true, false},
		{"No_Return", nil, true, false, true},
		{"denied No_Return", nil, true, true, false},
	}) {
		s: Setup
		setup_words(&s, {RCALL_NEXT, 0x9508})
		defer teardown(&s)
		add_entry(t, &s.fs, 0x100, .Binary_Metadata)
		want := blocks.Function_Start{addr = 0x102}
		if source, ok := c.entry.?; ok do want.fact = add_entry(t, &s.fs, 0x102, source)
		if c.no_return do want.no_return_fact = add_no_return(t, &s.fs, 0x102)
		if c.denied do add_entry(t, &s.fs, 0x102, .User, is_entry = false)
		d := blocks.discover_facts(&s.f.store, &s.fs)
		defer blocks.discovery_destroy(&d)

		start, ok := function_at(&d, 0x102)
		testing.expectf(t, ok == c.is_call, "%s: 0x102 is a function: %v", c.name, ok)
		if !c.is_call {
			testing.expectf(t, len(d.blocks) == 1, "%s: %d blocks", c.name, len(d.blocks))
			expect_call(t, &d, 0x100, nil, {})
			continue
		}
		testing.expectf(t, start == want, "%s: %v, want %v", c.name, start, want)
		edges: []blocks.Edge = {{.Call_Return, 0x102}}
		expect_call(t, &d, 0x100, 0x102, c.no_return ? {} : edges)
	}
}

// Only a constant call can be meant to reserve stack. A listed target of a computed one was
// named as a function by somebody.
@(test)
discovery_computed_call_to_next_instruction_stays_a_call :: proc(t: ^testing.T) {
	s: Setup
	setup_words(&s, {0x9509, 0x9508}) // icall; ret
	defer teardown(&s)
	add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	set_targets(t, &s.fs, .Call_Target, 0x100, {0x102}, complete = true)
	d := blocks.discover_facts(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)
	start, ok := function_at(&d, 0x102)
	testing.expect(t, ok && start.call_target)
	expect_call(t, &d, 0x100, nil, {{.Call_Return, 0x102}})
	testing.expect(t, slice.equal(d.blocks[d.block_at[0x100]].call_targets[:], []u64{0x102}))
}

// The next instruction starts a block of its own because of the branch, but it is no function.
@(test)
discovery_call_to_next_instruction_that_is_a_leader :: proc(t: ^testing.T) {
	// 0x100  brne 0x104
	// 0x102  rcall 0x104
	// 0x104  ret
	s: Setup
	setup_words(&s, {0xF409, RCALL_NEXT, 0x9508})
	defer teardown(&s)
	add_entry(t, &s.fs, 0x100, .Binary_Metadata)
	d := blocks.discover_facts(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)
	testing.expect_value(t, len(d.functions), 1)
	testing.expect_value(t, len(d.blocks), 3)
	expect_call(t, &d, 0x102, nil, {{.Fallthrough, 0x104}})
}

@(test)
discovery_call_to_next_instruction_at_the_end :: proc(t: ^testing.T) {
	{
		// 0x100  nop
		// 0x102  rcall 0x104   (nothing is there)
		s: Setup
		setup_words(&s, {0x0000, RCALL_NEXT})
		defer teardown(&s)
		add_entry(t, &s.fs, 0x100, .Binary_Metadata)
		d := blocks.discover_facts(&s.f.store, &s.fs)
		defer blocks.discovery_destroy(&d)
		testing.expect_value(t, len(d.functions), 1)
		testing.expectf(t, slice.equal(d.failed[:], []u64{0x104}), "failed %x", d.failed)
		if !testing.expect_value(t, len(d.blocks), 1) do return
		expect_call(t, &d, 0x100, nil, {})
		testing.expect(t, d.blocks[0].lift_failed)
	}
	// In the last word of flash the target wraps to 0 and the return address does not (see
	// avr.code_wrap), so this is a call to 0.
	p, ok := avr.find_profile("attiny85")
	if !testing.expect(t, ok, "attiny85 profile missing") do return
	data := make([]u8, 2)
	data[1] = u8(RCALL_NEXT >> 8)
	s: Setup
	fixture_init_bytes(&s.f, data, 0x1FFE, avr.config_for(p))
	facts.store_init(&s.fs)
	defer teardown(&s)
	add_entry(t, &s.fs, 0x1FFE, .Binary_Metadata)
	d := blocks.discover_facts(&s.f.store, &s.fs)
	defer blocks.discovery_destroy(&d)
	expect_call(t, &d, 0x1FFE, 0, {{.Call_Return, 0x2000}})
	start, found := function_at(&d, 0)
	testing.expect(t, found && start.call_target)
}
