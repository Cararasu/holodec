package tests

import "core:fmt"
import "core:slice"
import "core:testing"
import "../src/blocks"
import "../src/facts"
import "../src/functions"

// Functions composed from discovery: hand-assembled programs at BASE (0x100), each with its
// own fact store. 0xFFFF cannot be lifted and fills gaps nothing may run into.

@(private = "file")
Prog :: struct {
	f:  Fixture,
	fs: facts.Store,
	d:  blocks.Discovery,
	p:  functions.Program,
}

// `g` must not move afterwards: the fixture's store points into it.
@(private = "file")
prog_init :: proc(t: ^testing.T, g: ^Prog, words: []u16, seeds: []u64, loc := #caller_location) {
	fixture_init(&g.f, words)
	facts.store_init(&g.fs)
	for addr in seeds do add_entry(t, g, addr, .Binary_Metadata, true, loc)
}

@(private = "file")
prog_destroy :: proc(g: ^Prog) {
	functions.program_destroy(&g.p)
	blocks.discovery_destroy(&g.d)
	facts.store_destroy(&g.fs)
	fixture_destroy(&g.f)
}

// Discovers and composes with the facts as they are now.
@(private = "file")
recompose :: proc(g: ^Prog) {
	functions.program_destroy(&g.p)
	blocks.discovery_destroy(&g.d)
	g.d = blocks.discover_facts(&g.f.store, &g.fs)
	g.p = functions.compose(&g.d, &g.f.store, &g.fs)
}

@(private = "file")
add_entry :: proc(t: ^testing.T, g: ^Prog, addr: u64, source: facts.Source, is_entry: bool, loc := #caller_location) {
	_, err := facts.add(&g.fs, facts.make_key(.Function_Entry, facts.code(addr)), facts.Entry_Info{is_entry = is_entry}, source)
	testing.expect_value(t, err, facts.Error.None, loc = loc)
}

@(private = "file")
add_no_return :: proc(t: ^testing.T, g: ^Prog, entry: u64, loc := #caller_location) {
	_, err := facts.set_user(&g.fs, facts.make_key(.No_Return, facts.function(entry)), facts.No_Return_Info{no_return = true})
	testing.expect_value(t, err, facts.Error.None, loc = loc)
}

@(private = "file")
add_jump_targets :: proc(t: ^testing.T, g: ^Prog, addr: u64, targets: []u64, complete: bool, loc := #caller_location) {
	_, err := facts.set_user(&g.fs, facts.make_key(.Jump_Targets, facts.code(addr)), facts.Targets{addrs = targets, complete = complete})
	testing.expect_value(t, err, facts.Error.None, loc = loc)
}

@(private = "file")
expect_functions :: proc(t: ^testing.T, g: ^Prog, want: []u64, loc := #caller_location) {
	got := make([dynamic]u64, context.temp_allocator)
	for f in g.p.list do append(&got, f.entry)
	testing.expectf(t, slice.equal(got[:], want), "functions %x, want %x", got, want, loc = loc)
	testing.expect_value(t, len(g.p.index), len(want), loc = loc)
	for entry, i in got do testing.expect_value(t, g.p.index[entry], i, loc = loc)
}

// The function at `entry` consists of the instructions at `instrs`, and so do its blocks
// together (overlapping blocks may share some).
@(private = "file")
expect_function :: proc(t: ^testing.T, g: ^Prog, entry: u64, instrs: []u64, loc := #caller_location) -> ^functions.Function {
	@(static) none: functions.Function
	i, ok := g.p.index[entry]
	if !testing.expectf(t, ok, "no function at 0x%x", entry, loc = loc) do return &none
	f := &g.p.list[i]
	got := make([dynamic]u64, context.temp_allocator)
	for idx in f.instrs do append(&got, g.f.store.instrs[idx].addr)
	testing.expectf(t, slice.equal(got[:], instrs), "function 0x%x: instructions at %x, want %x", entry, got, instrs, loc = loc)

	in_blocks := make([dynamic]u64, context.temp_allocator)
	for b in f.blocks {
		for idx in b.instrs do append(&in_blocks, g.f.store.instrs[idx].addr)
	}
	slice.sort(in_blocks[:])
	covered := slice.unique(in_blocks[:])
	testing.expectf(t, slice.equal(covered, got[:]), "function 0x%x: blocks cover %x, but its instructions are %x", entry, covered, got, loc = loc)
	return f
}

@(private = "file")
expect_calls :: proc(t: ^testing.T, f: ^functions.Function, want: []functions.Call, loc := #caller_location) {
	testing.expectf(t, slice.equal(f.calls[:], want), "function 0x%x: calls %v, want %v", f.entry, f.calls, want, loc = loc)
}

@(private = "file")
expect_jumps :: proc(t: ^testing.T, f: ^functions.Function, want: []u64, loc := #caller_location) {
	testing.expectf(t, slice.equal(f.jumps[:], want), "function 0x%x: jumps %x, want %x", f.entry, f.jumps, want, loc = loc)
}

@(private = "file")
expect_starts :: proc(t: ^testing.T, f: ^functions.Function, want: []u64, loc := #caller_location) {
	got := make([dynamic]u64, context.temp_allocator)
	for b in f.blocks do append(&got, b.start)
	testing.expectf(t, slice.equal(got[:], want), "function 0x%x: blocks at %x, want %x", f.entry, got, want, loc = loc)
	testing.expect_value(t, len(f.block_at), len(want), loc = loc)
	for start, i in got do testing.expect_value(t, f.block_at[start], i, loc = loc)
}

@(private = "file")
expect_owners :: proc(t: ^testing.T, g: ^Prog, addr: u64, want: []u64, loc := #caller_location) {
	got := make([dynamic]u64, context.temp_allocator)
	for m in functions.owners(&g.p, addr) {
		testing.expect_value(t, m.addr, addr, loc = loc)
		append(&got, g.p.list[m.fn].entry)
	}
	testing.expectf(t, slice.equal(got[:], want), "owners of 0x%x: %x, want %x", addr, got, want, loc = loc)
}

// 0x100  rcall 0x106
// 0x102  nop
// 0x104  ret
// 0x106  ret
@(private = "file")
CALLER_AND_CALLEE := [?]u16{0xD002, 0x0000, 0x9508, 0x9508}

@(test)
function_excludes_callee_blocks :: proc(t: ^testing.T) {
	g: Prog
	prog_init(t, &g, CALLER_AND_CALLEE[:], {0x100})
	defer prog_destroy(&g)
	recompose(&g)

	expect_functions(t, &g, {0x100, 0x106})
	a := expect_function(t, &g, 0x100, {0x100, 0x102, 0x104})
	expect_calls(t, a, {{0x100, 0x106, false}})
	expect_jumps(t, a, {})
	expect_starts(t, a, {0x100, 0x102})
	testing.expect(t, a.returns)
	testing.expect(t, !a.unknown_exit)
	b := expect_function(t, &g, 0x106, {0x106})
	expect_calls(t, b, {})
	testing.expect(t, b.returns)
}

@(test)
function_no_return_callee_cuts_code :: proc(t: ^testing.T) {
	g: Prog
	prog_init(t, &g, CALLER_AND_CALLEE[:], {0x100})
	defer prog_destroy(&g)
	add_no_return(t, &g, 0x106)
	recompose(&g)

	a := expect_function(t, &g, 0x100, {0x100})
	expect_calls(t, a, {{0x100, 0x106, false}})
	testing.expect(t, !a.returns)
	testing.expect(t, !a.unknown_exit)
}

@(test)
function_tail_call_to_known_entry :: proc(t: ^testing.T) {
	// 0x100  rjmp 0x104
	// 0x104  nop
	// 0x106  ret
	g: Prog
	prog_init(t, &g, {0xC001, 0xFFFF, 0x0000, 0x9508}, {0x100, 0x104})
	defer prog_destroy(&g)
	recompose(&g)

	expect_functions(t, &g, {0x100, 0x104})
	a := expect_function(t, &g, 0x100, {0x100})
	expect_calls(t, a, {{0x100, 0x104, true}})
	expect_jumps(t, a, {0x104})
	expect_starts(t, a, {0x100})
	// Only its own code counts; what the tail call does is for the call graph to say.
	testing.expect(t, !a.returns)
	testing.expect(t, !a.unknown_exit)
	expect_function(t, &g, 0x104, {0x104, 0x106})
	// Whether the target returns matters to the caller, so the build must have read it.
	add_no_return(t, &g, 0x104)
	testing.expect(t, facts.is_stale(&g.fs, &a.reads), "the caller does not depend on the tail-called function")

	// Without the entry the jump stays inside the function.
	add_entry(t, &g, 0x104, .User, false)
	recompose(&g)
	expect_functions(t, &g, {0x100})
	a = expect_function(t, &g, 0x100, {0x100, 0x104, 0x106})
	expect_calls(t, a, {})
	expect_jumps(t, a, {0x104})
	testing.expect(t, a.returns)
}

@(test)
function_jump_to_own_entry_is_a_loop :: proc(t: ^testing.T) {
	// 0x100  nop
	// 0x102  rjmp 0x100
	g: Prog
	prog_init(t, &g, {0x0000, 0xCFFE}, {0x100})
	defer prog_destroy(&g)
	recompose(&g)

	a := expect_function(t, &g, 0x100, {0x100, 0x102})
	expect_calls(t, a, {})
	expect_jumps(t, a, {0x100})
	testing.expect(t, !a.returns)
	testing.expect(t, !a.unknown_exit)
}

// Only a jump is a tail call. Any other way into another entry shares its code.
@(test)
function_follows_branch_and_fall_through_into_entry :: proc(t: ^testing.T) {
	{
		// 0x100  breq 0x106
		// 0x102  nop
		// 0x104  nop    (an entry, reached by falling through)
		// 0x106  ret    (an entry, reached by the branch)
		g: Prog
		prog_init(t, &g, {0xF011, 0x0000, 0x0000, 0x9508}, {0x100, 0x104, 0x106})
		defer prog_destroy(&g)
		recompose(&g)
		a := expect_function(t, &g, 0x100, {0x100, 0x102, 0x104, 0x106})
		expect_calls(t, a, {})
		expect_starts(t, a, {0x100, 0x102, 0x106})
		expect_owners(t, &g, 0x104, {0x100, 0x104})
		expect_owners(t, &g, 0x106, {0x100, 0x104, 0x106})
	}
	// Reached both ways: the jump is still a tail call, the branch still shares the code.
	// 0x100  breq 0x104
	// 0x102  rjmp 0x104
	// 0x104  ret    (an entry)
	g: Prog
	prog_init(t, &g, {0xF009, 0xC000, 0x9508}, {0x100, 0x104})
	defer prog_destroy(&g)
	recompose(&g)
	a := expect_function(t, &g, 0x100, {0x100, 0x102, 0x104})
	expect_calls(t, a, {{0x102, 0x104, true}})
	testing.expect(t, a.returns)
}

@(test)
function_shared_block_has_two_owners :: proc(t: ^testing.T) {
	// 0x100  rjmp 0x104
	// 0x102  rjmp 0x104
	// 0x104  nop
	// 0x106  ret
	g: Prog
	prog_init(t, &g, {0xC001, 0xC000, 0x0000, 0x9508}, {0x100, 0x102})
	defer prog_destroy(&g)
	recompose(&g)

	expect_functions(t, &g, {0x100, 0x102})
	expect_function(t, &g, 0x100, {0x100, 0x104, 0x106})
	expect_function(t, &g, 0x102, {0x102, 0x104, 0x106})
	expect_owners(t, &g, 0x100, {0x100})
	expect_owners(t, &g, 0x102, {0x102})
	expect_owners(t, &g, 0x104, {0x100, 0x102})
	expect_owners(t, &g, 0x106, {0x100, 0x102})
	// Before, between and after the members.
	expect_owners(t, &g, 0x0fe, {})
	expect_owners(t, &g, 0x105, {})
	expect_owners(t, &g, 0x108, {})
}

@(test)
function_uses_own_leaders :: proc(t: ^testing.T) {
	// 0x100  nop
	// 0x102  nop
	// 0x104  ret
	// 0x106  rjmp 0x102
	g: Prog
	prog_init(t, &g, {0x0000, 0x0000, 0x9508, 0xCFFD}, {0x100, 0x106})
	defer prog_destroy(&g)
	recompose(&g)

	testing.expect(t, 0x100 in g.d.block_at && 0x102 in g.d.block_at, "discovery does not split at 0x102")
	a := expect_function(t, &g, 0x100, {0x100, 0x102, 0x104})
	expect_starts(t, a, {0x100})
	testing.expect_value(t, len(a.blocks[0].instrs), 3)
	c := expect_function(t, &g, 0x106, {0x102, 0x104, 0x106})
	expect_starts(t, c, {0x102, 0x106})
}

@(test)
function_reads_only_what_it_depends_on :: proc(t: ^testing.T) {
	g: Prog
	prog_init(t, &g, CALLER_AND_CALLEE[:], {0x100})
	defer prog_destroy(&g)
	recompose(&g)
	a := expect_function(t, &g, 0x100, {0x100, 0x102, 0x104})
	b := expect_function(t, &g, 0x106, {0x106})

	add_no_return(t, &g, 0x102)
	testing.expect(t, !facts.is_stale(&g.fs, &a.reads))
	// The entry set is a parameter, not something the build looks up.
	add_entry(t, &g, 0x102, .User, true)
	add_entry(t, &g, 0x100, .User, false)
	testing.expect(t, !facts.is_stale(&g.fs, &a.reads))
	testing.expect_value(t, a.reads.kinds, bit_set[facts.Kind]{})

	add_no_return(t, &g, 0x106)
	testing.expect(t, facts.is_stale(&g.fs, &a.reads))
	testing.expect(t, !facts.is_stale(&g.fs, &b.reads))
}

@(test)
function_unknown_exits :: proc(t: ^testing.T) {
	IJMP :: 0x9409
	ICALL :: 0x9509
	{
		g: Prog
		prog_init(t, &g, {IJMP}, {0x100})
		defer prog_destroy(&g)
		recompose(&g)
		a := expect_function(t, &g, 0x100, {0x100})
		testing.expect(t, a.unknown_exit)
		testing.expect(t, !a.returns)
		expect_jumps(t, a, {})
	}
	for complete in ([]bool{true, false}) {
		// 0x100  ijmp   -> 0x104, 0x106
		// 0x104  ret
		// 0x106  ret    (an entry)
		g: Prog
		prog_init(t, &g, {IJMP, 0xFFFF, 0x9508, 0x9508}, {0x100, 0x106})
		defer prog_destroy(&g)
		add_jump_targets(t, &g, 0x100, {0x106, 0x104, 0x106}, complete)
		recompose(&g)
		a := expect_function(t, &g, 0x100, {0x100, 0x104})
		expect_calls(t, a, {{0x100, 0x106, true}})
		expect_jumps(t, a, {0x104, 0x106})
		expect_starts(t, a, {0x100, 0x104})
		testing.expect(t, a.returns)
		testing.expect_value(t, a.unknown_exit, !complete)
		add_no_return(t, &g, 0x106)
		testing.expect(t, facts.is_stale(&g.fs, &a.reads))
	}
	// A list without targets does not say where the jump goes, complete or not.
	for complete in ([]bool{true, false}) {
		g: Prog
		prog_init(t, &g, {IJMP}, {0x100})
		defer prog_destroy(&g)
		add_jump_targets(t, &g, 0x100, {}, complete)
		recompose(&g)
		a := expect_function(t, &g, 0x100, {0x100})
		expect_jumps(t, a, {})
		testing.expect(t, a.unknown_exit)
		testing.expect(t, !a.returns)
	}
	{
		// A seed that cannot be lifted.
		g: Prog
		prog_init(t, &g, {0xFFFF}, {0x100})
		defer prog_destroy(&g)
		recompose(&g)
		a := expect_function(t, &g, 0x100, {})
		expect_starts(t, a, {})
		testing.expect(t, a.unknown_exit)
		testing.expect(t, !a.returns)
	}
	{
		// 0x100  nop
		// 0x102  -      (0x100 runs into it)
		g: Prog
		prog_init(t, &g, {0x0000, 0xFFFF}, {0x100})
		defer prog_destroy(&g)
		recompose(&g)
		a := expect_function(t, &g, 0x100, {0x100})
		testing.expect(t, a.unknown_exit)
	}
	{
		// 0x100  breq 0x104
		// 0x102  ret
		// 0x104  -      (a leader, so no block has lift_failed)
		g: Prog
		prog_init(t, &g, {0xF009, 0x9508, 0xFFFF}, {0x100})
		defer prog_destroy(&g)
		recompose(&g)
		a := expect_function(t, &g, 0x100, {0x100, 0x102})
		for b in a.blocks do testing.expect(t, !b.lift_failed)
		testing.expect(t, a.unknown_exit)
		testing.expect(t, a.returns)
	}
	// An unresolved call is assumed to come back.
	g: Prog
	prog_init(t, &g, {ICALL, 0x9508}, {0x100})
	defer prog_destroy(&g)
	recompose(&g)
	a := expect_function(t, &g, 0x100, {0x100, 0x102})
	expect_calls(t, a, {})
	testing.expect(t, !a.unknown_exit)
	testing.expect(t, a.returns)
}

@(test)
function_lists_indirect_call_targets :: proc(t: ^testing.T) {
	// 0x100  icall  -> 0x106, 0x104, 0x106
	// 0x102  ret
	// 0x104  ret
	// 0x106  ret
	g: Prog
	prog_init(t, &g, {0x9509, 0x9508, 0x9508, 0x9508}, {0x100})
	defer prog_destroy(&g)
	_, err := facts.set_user(&g.fs, facts.make_key(.Call_Target, facts.call_site(0x100)), facts.Targets{addrs = {0x106, 0x104, 0x106}, complete = true})
	testing.expect_value(t, err, facts.Error.None)
	recompose(&g)

	expect_functions(t, &g, {0x100, 0x104, 0x106})
	a := expect_function(t, &g, 0x100, {0x100, 0x102})
	expect_calls(t, a, {{0x100, 0x104, false}, {0x100, 0x106, false}})
}

@(test)
function_ranges_are_merged :: proc(t: ^testing.T) {
	expect_ranges :: proc(t: ^testing.T, g: ^Prog, f: ^functions.Function, want: [][2]u64, loc := #caller_location) {
		got := functions.ranges(f, &g.f.store)
		defer delete(got)
		testing.expectf(t, slice.equal(got, want), "ranges %x, want %x", got, want, loc = loc)
	}
	{
		// 0x100  nop; nop; rjmp 0x110
		// 0x110  nop; ret
		g: Prog
		prog_init(t, &g, {0x0000, 0x0000, 0xC005, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x0000, 0x9508}, {0x100})
		defer prog_destroy(&g)
		recompose(&g)
		a := expect_function(t, &g, 0x100, {0x100, 0x102, 0x104, 0x110, 0x112})
		expect_ranges(t, &g, a, {{0x100, 0x106}, {0x110, 0x114}})
	}
	// 0x100  breq 0x104
	// 0x102  lds r24, 0x0000
	// 0x104  nop              (its second word)
	// 0x106  ret              (in two blocks, but one member)
	g: Prog
	prog_init(t, &g, {0xF009, 0x9180, 0x0000, 0x9508}, {0x100})
	defer prog_destroy(&g)
	recompose(&g)
	testing.expect_value(t, len(g.d.overlaps), 1)
	a := expect_function(t, &g, 0x100, {0x100, 0x102, 0x104, 0x106})
	expect_ranges(t, &g, a, {{0x100, 0x108}})
	expect_owners(t, &g, 0x106, {0x100})
}

// The same keys with the same winner ids, so both must come from one fact store.
@(private = "file")
expect_same_reads :: proc(t: ^testing.T, entry: u64, got, want: ^facts.Read_Set, loc := #caller_location) {
	Point :: struct {
		key: facts.Key,
		id:  facts.Fact_Id,
	}
	sorted_points :: proc(rs: ^facts.Read_Set) -> []Point {
		out := make([dynamic]Point, context.temp_allocator)
		for key, id in rs.points do append(&out, Point{key, id})
		slice.sort_by(out[:], proc(a, b: Point) -> bool { return facts.key_less(a.key, b.key) })
		return out[:]
	}
	g, w := sorted_points(got), sorted_points(want)
	testing.expectf(t, slice.equal(g, w), "function 0x%x: reads %v, want %v", entry, g, w, loc = loc)
	testing.expect_value(t, got.kinds, want.kinds, loc = loc)
}

// Both programs must come from one block store and one fact store: indices and fact ids are
// compared.
@(private = "file")
expect_same_functions :: proc(t: ^testing.T, got, want: ^functions.Program) {
	testing.expect(t, slice.equal(got.members[:], want.members[:]), "members differ")
	if !testing.expect_value(t, len(got.list), len(want.list)) do return
	for &w, i in want.list {
		g := &got.list[i]
		testing.expect_value(t, g.entry, w.entry)
		testing.expectf(t, slice.equal(g.instrs[:], w.instrs[:]), "function 0x%x: instructions differ", w.entry)
		expect_calls(t, g, w.calls[:])
		expect_jumps(t, g, w.jumps[:])
		testing.expect_value(t, g.returns, w.returns)
		testing.expect_value(t, g.unknown_exit, w.unknown_exit)
		expect_same_reads(t, w.entry, &g.reads, &w.reads)
		if !testing.expect_value(t, len(g.blocks), len(w.blocks)) do continue
		for b, j in w.blocks {
			testing.expect_value(t, g.blocks[j].start, b.start)
			testing.expectf(t, slice.equal(g.blocks[j].instrs[:], b.instrs[:]), "block 0x%x: instructions differ", b.start)
			testing.expectf(t, slice.equal(g.blocks[j].edges[:], b.edges[:]), "block 0x%x: edges differ", b.start)
			testing.expectf(t, slice.equal(g.blocks[j].call_targets[:], b.call_targets[:]), "block 0x%x: call targets differ", b.start)
			testing.expect_value(t, g.blocks[j].call, b.call)
			testing.expect_value(t, g.blocks[j].unresolved, b.unresolved)
			testing.expect_value(t, g.blocks[j].is_return, b.is_return)
			testing.expect_value(t, g.blocks[j].lift_failed, b.lift_failed)
		}
	}
}

@(test)
compose_fibrec :: proc(t: ^testing.T) {
	g: Prog
	defer prog_destroy(&g)
	facts.store_init(&g.fs)
	if !testing.expect(t, fixture_init_hex(&g.f, FIBREC_HEX), "fibrec.hex does not load") do return
	add_entry(t, &g, 0, .Binary_Metadata, true)
	g.d = blocks.discover_facts(&g.f.store, &g.fs)
	lifted := len(g.f.store.instrs)
	g.p = functions.compose(&g.d, &g.f.store, &g.fs)
	testing.expect_value(t, len(g.f.store.instrs), lifted)
	testing.expect_value(t, len(g.p.list), len(g.d.functions))

	if i, ok := g.p.index[FIB_ENTRY]; testing.expect(t, ok, "no function at FIB_ENTRY") {
		calls_itself := false
		for c in g.p.list[i].calls do if c.target == FIB_ENTRY && !c.tail do calls_itself = true
		testing.expect(t, calls_itself)
		testing.expect(t, g.p.list[i].returns)
	}
	for b in g.d.blocks {
		testing.expectf(t, len(functions.owners(&g.p, b.start)) > 0, "block 0x%x has no owner", b.start)
	}

	again := functions.compose(&g.d, &g.f.store, &g.fs)
	defer functions.program_destroy(&again)
	expect_same_functions(t, &again, &g.p)
}

// A solver assumes answers for M and then adds facts on M's No_Return key, which is refused if
// a build read it. So no way to reach M may read it: a call, a list of call targets, a tail call.
@(test)
function_assumed_no_return_is_never_read :: proc(t: ^testing.T) {
	// 0x100  rcall 0x10a
	// 0x102  icall          (X or M)
	// 0x104  rjmp 0x10a
	// 0x106  ijmp           (M)
	// 0x108  ret            (X)
	// 0x10a  ret            (M)
	X :: u64(0x108)
	M :: u64(0x10a)
	g: Prog
	prog_init(t, &g, {0xD004, 0x9509, 0xC002, 0x9409, 0x9508, 0x9508}, {})
	defer prog_destroy(&g)
	add_no_return(t, &g, X)
	add_no_return(t, &g, M)
	add_jump_targets(t, &g, 0x106, {M}, true)
	list := facts.make_key(.Call_Target, facts.call_site(0x102))
	_, err := facts.set_user(&g.fs, list, facts.Targets{addrs = {X, M}, complete = true})
	testing.expect_value(t, err, facts.Error.None)

	x := facts.make_key(.No_Return, facts.function(X))
	m := facts.make_key(.No_Return, facts.function(M))
	jt := facts.make_key(.Jump_Targets, facts.code(0x106))
	call := functions.Call{0x100, M, false}
	icall_x := functions.Call{0x102, X, false}
	icall_m := functions.Call{0x102, M, false}
	jump := functions.Call{0x104, M, true}
	ijmp := functions.Call{0x106, M, true}

	Case :: struct {
		entry:   u64,
		assumed: Maybe(bool), // the answer for M; nil: none, so its fact counts
		instrs:  []u64,
		calls:   []functions.Call,
		reads:   []facts.Key, // in key_less order
	}
	cases := [?]Case{
		// M returns against its fact, so the code after each call is there.
		{0x100, false, {0x100, 0x102, 0x104}, {call, icall_x, icall_m, jump}, {x, list}},
		{0x100, true, {0x100}, {call}, {}},
		{0x102, true, {0x102}, {icall_x, icall_m}, {x, list}},
		{0x104, false, {0x104}, {jump}, {}},
		{0x104, true, {0x104}, {jump}, {}},
		{0x106, false, {0x106}, {ijmp}, {jt}},
		{0x106, true, {0x106}, {ijmp}, {jt}},
		// Without an assumed answer each of them reads the fact.
		{0x100, nil, {0x100}, {call}, {m}},
		{0x102, nil, {0x102}, {icall_x, icall_m}, {x, m, list}},
		{0x104, nil, {0x104}, {jump}, {m}},
		{0x106, nil, {0x106}, {ijmp}, {jt, m}},
	}
	entries := make(map[u64]bool, context.temp_allocator)
	entries[X] = true
	entries[M] = true
	for c in cases {
		assumed := make(map[u64]bool, context.temp_allocator)
		if answer, has := c.assumed.?; has do assumed[M] = answer
		what := fmt.tprintf("entry 0x%x, assumed %v", c.entry, c.assumed)

		rs: facts.Read_Set
		defer facts.read_set_destroy(&rs)
		f := functions.build(&g.f.store, &g.fs, c.entry, entries, &rs, assumed)
		defer functions.function_destroy(&f)

		got := make([dynamic]u64, context.temp_allocator)
		for idx in f.instrs do append(&got, g.f.store.instrs[idx].addr)
		testing.expectf(t, slice.equal(got[:], c.instrs), "%s: instructions at %x, want %x", what, got, c.instrs)
		testing.expectf(t, slice.equal(f.calls[:], c.calls), "%s: calls %v, want %v", what, f.calls, c.calls)
		expect_read_keys(t, &rs, c.reads, what)

		// What the solver does next.
		if c.assumed != nil {
			_, err = facts.add_derived(&g.fs, &rs, m, facts.No_Return_Info{no_return = true}, .Heuristic, facts.new_producer(&g.fs))
			testing.expectf(t, err == .None, "%s: adding the derived fact: %v", what, err)
		}
	}
}

// `rcall .+0` is a call only while the next address is an entry for another reason. The entry
// set is no fact read, so the address has to be in `jumps` in both cases.
@(test)
function_call_to_next_instruction :: proc(t: ^testing.T) {
	expect_n_edges :: proc(t: ^testing.T, g: ^Prog, want: int, loc := #caller_location) {
		graph := functions.graph_build(&g.p)
		defer functions.graph_destroy(&graph)
		testing.expect_value(t, len(graph.edges), want, loc = loc)
	}
	{
		// 0x100  rcall 0x102
		// 0x102  nop
		// 0x104  ret
		g: Prog
		prog_init(t, &g, {0xD000, 0x0000, 0x9508}, {0x100})
		defer prog_destroy(&g)
		recompose(&g)
		expect_functions(t, &g, {0x100})
		a := expect_function(t, &g, 0x100, {0x100, 0x102, 0x104})
		expect_calls(t, a, {})
		expect_jumps(t, a, {0x102})
		expect_starts(t, a, {0x100})
		testing.expect_value(t, len(a.reads.points), 0)
		expect_n_edges(t, &g, 0)

		add_entry(t, &g, 0x102, .Heuristic, true)
		recompose(&g)
		expect_functions(t, &g, {0x100, 0x102})
		a = expect_function(t, &g, 0x100, {0x100, 0x102, 0x104})
		expect_calls(t, a, {{0x100, 0x102, false}})
		expect_jumps(t, a, {0x102})
		expect_starts(t, a, {0x100, 0x102})
		expect_n_edges(t, &g, 1)

		add_no_return(t, &g, 0x102)
		testing.expect(t, facts.is_stale(&g.fs, &a.reads))
		recompose(&g)
		a = expect_function(t, &g, 0x100, {0x100})
		expect_calls(t, a, {{0x100, 0x102, false}})
		expect_jumps(t, a, {0x102})
		testing.expect(t, !a.returns)
	}
	{
		// The next instruction is a branch target, so a block starts there, but no function.
		// 0x100  brne 0x104
		// 0x102  rcall 0x104
		// 0x104  ret
		g: Prog
		prog_init(t, &g, {0xF409, 0xD000, 0x9508}, {0x100})
		defer prog_destroy(&g)
		recompose(&g)
		a := expect_function(t, &g, 0x100, {0x100, 0x102, 0x104})
		expect_calls(t, a, {})
		expect_starts(t, a, {0x100, 0x102, 0x104})
		b := a.blocks[a.block_at[0x102]]
		testing.expect_value(t, b.call, nil)
		testing.expectf(t, slice.equal(b.edges[:], []blocks.Edge{{.Fallthrough, 0x104}}), "edges %v", b.edges)
	}
	{
		// The next instruction is the function's own entry: that is recursion.
		// 0x100  rcall 0x102
		// 0x102  rjmp 0x100   (the entry)
		g: Prog
		prog_init(t, &g, {0xD000, 0xCFFE}, {0x102})
		defer prog_destroy(&g)
		recompose(&g)
		a := expect_function(t, &g, 0x102, {0x100, 0x102})
		expect_calls(t, a, {{0x100, 0x102, false}})
		expect_jumps(t, a, {0x100, 0x102})
	}
	{
		// Nothing is behind it.
		g: Prog
		prog_init(t, &g, {0xD000}, {0x100})
		defer prog_destroy(&g)
		recompose(&g)
		expect_functions(t, &g, {0x100})
		a := expect_function(t, &g, 0x100, {0x100})
		expect_calls(t, a, {})
		testing.expect(t, a.unknown_exit)
		testing.expect(t, a.blocks[0].lift_failed)
	}
}

// A jump into shared code with its own targets is a switch of the function. The shared code belongs
// only to who has it for another reason, also if it is a known function.
@(test)
function_jumps_through_shared_code :: proc(t: ^testing.T) {
	// 0x100  rjmp 0x106
	// 0x102  nop
	// 0x104  ret
	// 0x106  nop
	// 0x108  ijmp
	for helper_is_known in ([?]bool{false, true}) {
		g: Prog
		prog_init(t, &g, {0xC002, 0x0000, 0x9508, 0x0000, 0x9409}, helper_is_known ? {0x100, 0x106} : {0x100})
		defer prog_destroy(&g)
		recompose(&g)
		f := expect_function(t, &g, 0x100, helper_is_known ? {0x100} : {0x100, 0x106, 0x108})
		expect_calls(t, f, helper_is_known ? {{site = 0x100, target = 0x106, tail = true}} : {})
		testing.expect_value(t, f.unknown_exit, !helper_is_known)

		for complete in ([?]bool{true, false}) {
			add_jump_targets(t, &g, 0x100, {0x104, 0x102}, complete)
			recompose(&g)
			f = expect_function(t, &g, 0x100, {0x100, 0x102, 0x104})
			expect_calls(t, f, {})
			expect_jumps(t, f, {0x102, 0x104})
			expect_starts(t, f, {0x100, 0x102, 0x104})
			testing.expect_value(t, f.unknown_exit, !complete)
			testing.expect(t, f.returns)
			testing.expect_value(t, len(f.blocks[0].through), 2)
			expect_owners(t, &g, 0x106, helper_is_known ? {0x106} : {})
			testing.expect(t, 0x106 in g.d.block_at, "the shared code is not in the listing")
		}
	}
}

// What `copied` gives is what a fact with unknown targets would give, without a read of a fact.
@(test)
build_with_copied_jumps :: proc(t: ^testing.T) {
	g: Prog
	prog_init(t, &g, {0xC002, 0x0000, 0x9508, 0x0000, 0x9409}, {0x100})
	defer prog_destroy(&g)
	add_jump_targets(t, &g, 0x100, {0x102}, true)
	copied := make(map[u64]bool, context.temp_allocator)
	copied[0x100] = true
	rs: facts.Read_Set
	defer facts.read_set_destroy(&rs)
	f := functions.build(&g.f.store, &g.fs, 0x100, nil, &rs, copied = copied)
	defer functions.function_destroy(&f)
	testing.expect_value(t, len(f.instrs), 1)
	testing.expect(t, f.unknown_exit)
	testing.expect_value(t, len(rs.points), 0)
	if testing.expect_value(t, len(f.blocks), 1) {
		testing.expect_value(t, len(f.blocks[0].through), 2)
		testing.expect_value(t, len(f.blocks[0].edges), 0)
		testing.expect(t, .Jump in f.blocks[0].unresolved)
	}
}
