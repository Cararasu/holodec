package tests

import "core:log"
import "core:slice"
import "core:testing"
import "core:time"
import "../src/blocks"
import "../src/facts"
import "../src/functions"

// The call graph and its SCCs: hand-assembled programs at BASE (0x100) with exact expected
// results, then synthetic Programs that only have entries and calls.

@(private = "file")
Graph_Prog :: struct {
	f:  Fixture,
	fs: facts.Store,
	d:  blocks.Discovery,
	p:  functions.Program,
	g:  functions.Graph,
}

// `x` must not move afterwards: the fixture's store points into it.
@(private = "file")
graph_prog_init :: proc(t: ^testing.T, x: ^Graph_Prog, words: []u16, seeds: []u64, loc := #caller_location) {
	fixture_init(&x.f, words)
	facts.store_init(&x.fs)
	x.d = discover_from(t, &x.f, &x.fs, seeds, loc)
	x.p = functions.compose(&x.d, &x.f.store, &x.fs)
	x.g = functions.graph_build(&x.p)
}

@(private = "file")
graph_prog_destroy :: proc(x: ^Graph_Prog) {
	functions.graph_destroy(&x.g)
	functions.program_destroy(&x.p)
	blocks.discovery_destroy(&x.d)
	facts.store_destroy(&x.fs)
	fixture_destroy(&x.f)
}

@(private = "file")
set_call_targets :: proc(t: ^testing.T, fs: ^facts.Store, site: u64, targets: []u64, loc := #caller_location) {
	_, err := facts.set_user(fs, facts.make_key(.Call_Target, facts.call_site(site)), facts.Targets{addrs = targets, complete = true})
	testing.expect_value(t, err, facts.Error.None, loc = loc)
}

// By entry address, so the tests don't depend on how functions are numbered.
@(private = "file")
Want_Edge :: struct {
	from, to, site: u64,
	tail:           bool,
}

@(private = "file")
Want_Scc :: struct {
	members:   []u64,
	recursive: bool,
}

@(private = "file")
expect_edges :: proc(t: ^testing.T, p: ^functions.Program, g: ^functions.Graph, want: []Want_Edge, loc := #caller_location) {
	got := make([dynamic]Want_Edge, context.temp_allocator)
	for e in g.edges do append(&got, Want_Edge{p.list[e.from].entry, p.list[e.to].entry, e.site, e.tail})
	testing.expectf(t, slice.equal(got[:], want), "edges %v, want %v", got, want, loc = loc)
}

@(private = "file")
expect_sccs :: proc(t: ^testing.T, p: ^functions.Program, g: ^functions.Graph, want: []Want_Scc, loc := #caller_location) {
	expect_consistent(t, p, g, loc)
	if !testing.expect_value(t, len(g.sccs), len(want), loc = loc) do return
	for w, i in want {
		got := make([dynamic]u64, context.temp_allocator)
		for fn in functions.scc_members(g, g.sccs[i]) do append(&got, p.list[fn].entry)
		testing.expectf(t, slice.equal(got[:], w.members), "SCC %d is %x, want %x", i, got, w.members, loc = loc)
		testing.expectf(t, g.sccs[i].recursive == w.recursive, "SCC %d: recursive is %v", i, g.sccs[i].recursive, loc = loc)
	}
}

// What holds for every graph: the arrays fit together and the SCCs are bottom-up.
@(private = "file")
expect_consistent :: proc(t: ^testing.T, p: ^functions.Program, g: ^functions.Graph, loc := #caller_location) {
	n := len(p.list)
	if !testing.expect_value(t, len(g.first), n + 1, loc = loc) do return
	if !testing.expect_value(t, len(g.scc_of), n, loc = loc) do return
	if !testing.expect_value(t, len(g.members), n, loc = loc) do return
	testing.expect_value(t, int(g.first[n]), len(g.edges), loc = loc)
	for fn in 0 ..< u32(n) {
		for e in functions.callees(g, fn) {
			testing.expect_value(t, e.from, fn, loc = loc)
			testing.expectf(t, g.scc_of[e.to] <= g.scc_of[fn], "SCC of %d comes before its callee %d", fn, e.to, loc = loc)
		}
	}
	next: u32
	for scc, i in g.sccs {
		testing.expect_value(t, scc.first, next, loc = loc)
		testing.expect(t, scc.count > 0, loc = loc)
		next += scc.count
		members := functions.scc_members(g, scc)
		for fn, j in members {
			testing.expect_value(t, int(g.scc_of[fn]), i, loc = loc)
			if j > 0 do testing.expect(t, members[j - 1] < fn, "members are not sorted", loc = loc)
		}
	}
	testing.expect_value(t, int(next), n, loc = loc)
}

@(test)
graph_dag_is_bottom_up :: proc(t: ^testing.T) {
	// 0x100  A: rcall B
	// 0x102     rcall C
	// 0x104     rcall C
	// 0x106     ret
	// 0x108  C: ret
	// 0x10a  B: rcall C
	// 0x10c     ret
	x: Graph_Prog
	graph_prog_init(t, &x, {0xD004, 0xD002, 0xD001, 0x9508, 0x9508, 0xDFFE, 0x9508}, {0x100})
	defer graph_prog_destroy(&x)

	// By target, not by call site; each call site has its own edge.
	expect_edges(t, &x.p, &x.g, {
		{0x100, 0x108, 0x102, false},
		{0x100, 0x108, 0x104, false},
		{0x100, 0x10a, 0x100, false},
		{0x10a, 0x108, 0x10a, false},
	})
	expect_sccs(t, &x.p, &x.g, {{{0x108}, false}, {{0x10a}, false}, {{0x100}, false}})
}

@(test)
graph_self_recursion :: proc(t: ^testing.T) {
	x: Graph_Prog
	defer graph_prog_destroy(&x)
	facts.store_init(&x.fs)
	if !testing.expect(t, fixture_init_hex(&x.f, FIBREC_HEX), "fibrec.hex does not load") do return
	x.d = discover_from(t, &x.f, &x.fs, {0})
	x.p = functions.compose(&x.d, &x.f.store, &x.fs)
	x.g = functions.graph_build(&x.p)

	expect_consistent(t, &x.p, &x.g)
	fib, ok := x.p.index[FIB_ENTRY]
	if !testing.expect(t, ok, "no function at FIB_ENTRY") do return
	scc := x.g.sccs[x.g.scc_of[fib]]
	testing.expect_value(t, scc.count, 1)
	testing.expect(t, scc.recursive)
	for other, i in x.g.sccs {
		testing.expect(t, i == int(x.g.scc_of[fib]) || !other.recursive, "another SCC is recursive")
	}
}

@(test)
graph_loop_is_not_recursion :: proc(t: ^testing.T) {
	// 0x100  nop
	// 0x102  rjmp 0x100
	x: Graph_Prog
	graph_prog_init(t, &x, {0x0000, 0xCFFE}, {0x100})
	defer graph_prog_destroy(&x)
	expect_edges(t, &x.p, &x.g, {})
	expect_sccs(t, &x.p, &x.g, {{{0x100}, false}})
}

@(test)
graph_mutual_recursion :: proc(t: ^testing.T) {
	// 0x100  H: rcall F
	// 0x102     ret
	// 0x104  F: rcall G
	// 0x106     ret
	// 0x108  G: rcall F
	// 0x10a     ret
	x: Graph_Prog
	graph_prog_init(t, &x, {0xD001, 0x9508, 0xD001, 0x9508, 0xDFFD, 0x9508}, {0x100})
	defer graph_prog_destroy(&x)
	expect_edges(t, &x.p, &x.g, {
		{0x100, 0x104, 0x100, false},
		{0x104, 0x108, 0x104, false},
		{0x108, 0x104, 0x108, false},
	})
	expect_sccs(t, &x.p, &x.g, {{{0x104, 0x108}, true}, {{0x100}, false}})
}

@(test)
graph_tail_calls_are_edges :: proc(t: ^testing.T) {
	{
		// 0x100  A: rjmp B
		// 0x104  B: ret
		x: Graph_Prog
		graph_prog_init(t, &x, {0xC001, 0xFFFF, 0x9508}, {0x100, 0x104})
		defer graph_prog_destroy(&x)
		expect_edges(t, &x.p, &x.g, {{0x100, 0x104, 0x100, true}})
		expect_sccs(t, &x.p, &x.g, {{{0x104}, false}, {{0x100}, false}})
	}
	// Recursion through a tail call, the shape of is_even and is_odd.
	// 0x100  A: rcall B
	// 0x102     rjmp B
	// 0x104  B: breq 0x108
	// 0x106     rjmp A
	// 0x108     ret
	x: Graph_Prog
	graph_prog_init(t, &x, {0xD001, 0xC000, 0xF009, 0xCFFC, 0x9508}, {0x100, 0x104})
	defer graph_prog_destroy(&x)
	expect_edges(t, &x.p, &x.g, {
		{0x100, 0x104, 0x100, false},
		{0x100, 0x104, 0x102, true},
		{0x104, 0x100, 0x106, true},
	})
	expect_sccs(t, &x.p, &x.g, {{{0x100, 0x104}, true}})
}

@(test)
graph_indirect_call_targets :: proc(t: ^testing.T) {
	// 0x100  A: icall  -> B, C
	// 0x102     ret
	// 0x104  B: ret
	// 0x106  C: ret
	x: Graph_Prog
	fixture_init(&x.f, {0x9509, 0x9508, 0x9508, 0x9508})
	facts.store_init(&x.fs)
	defer graph_prog_destroy(&x)
	set_call_targets(t, &x.fs, 0x100, {0x106, 0x104})
	x.d = discover_from(t, &x.f, &x.fs, {0x100})
	x.p = functions.compose(&x.d, &x.f.store, &x.fs)
	x.g = functions.graph_build(&x.p)

	expect_edges(t, &x.p, &x.g, {{0x100, 0x104, 0x100, false}, {0x100, 0x106, 0x100, false}})
	expect_sccs(t, &x.p, &x.g, {{{0x104}, false}, {{0x106}, false}, {{0x100}, false}})
}

// Functions built with newer facts than the discovery can call something it has not found.
@(test)
graph_skips_calls_to_unknown_functions :: proc(t: ^testing.T) {
	// 0x100  A: icall  -> A, 0x104
	// 0x102     ret
	// 0x104     ret
	x: Graph_Prog
	fixture_init(&x.f, {0x9509, 0x9508, 0x9508})
	facts.store_init(&x.fs)
	defer graph_prog_destroy(&x)
	x.d = discover_from(t, &x.f, &x.fs, {0x100})
	set_call_targets(t, &x.fs, 0x100, {0x100, 0x104})
	x.p = functions.compose(&x.d, &x.f.store, &x.fs)
	x.g = functions.graph_build(&x.p)

	if !testing.expect_value(t, len(x.p.list), 1) do return
	testing.expect_value(t, len(x.p.list[0].calls), 2)
	expect_edges(t, &x.p, &x.g, {{0x100, 0x100, 0x100, false}})
	expect_sccs(t, &x.p, &x.g, {{{0x100}, true}})
}

@(test)
graph_of_nothing_is_empty :: proc(t: ^testing.T) {
	p: functions.Program
	g := functions.graph_build(&p)
	defer functions.graph_destroy(&g)
	expect_edges(t, &p, &g, {})
	expect_sccs(t, &p, &g, {})
}

// `n` functions without code, two bytes apart from address 0.
@(private = "file")
synthetic_program :: proc(n: int) -> (p: functions.Program) {
	reserve(&p.list, n)
	reserve(&p.index, n)
	for i in 0 ..< n {
		p.index[u64(2 * i)] = i
		append(&p.list, functions.Function{entry = u64(2 * i)})
	}
	return
}

@(private = "file")
synthetic_call :: proc(p: ^functions.Program, from, to: int) {
	append(&p.list[from].calls, functions.Call{site = p.list[from].entry, target = p.list[to].entry})
}

// Random small graphs against the definition: two functions are in one SCC when each reaches
// the other.
@(test)
graph_sccs_match_reachability :: proc(t: ^testing.T) {
	N :: 9
	seed := u32(1)
	next_random :: proc(seed: ^u32, limit: int) -> int {
		seed^ = seed^ * 1664525 + 1013904223
		return int(seed^ >> 16) % limit
	}
	for round in 0 ..< 300 {
		p := synthetic_program(N)
		defer functions.program_destroy(&p)
		reaches: [N][N]bool // through at least one call
		// From almost no edges to almost surely one big SCC.
		for _ in 0 ..< round % 25 {
			from, to := next_random(&seed, N), next_random(&seed, N)
			if reaches[from][to] do continue // Function.calls has no duplicates
			reaches[from][to] = true
			synthetic_call(&p, from, to)
		}
		for via in 0 ..< N {
			for from in 0 ..< N {
				for to in 0 ..< N do if reaches[from][via] && reaches[via][to] do reaches[from][to] = true
			}
		}

		g := functions.graph_build(&p)
		defer functions.graph_destroy(&g)
		expect_consistent(t, &p, &g)
		for a in 0 ..< N {
			testing.expectf(t, g.sccs[g.scc_of[a]].recursive == reaches[a][a], "round %d: function %d: recursive is wrong", round, a)
			for b in 0 ..< N {
				same := a == b || (reaches[a][b] && reaches[b][a])
				testing.expectf(t, (g.scc_of[a] == g.scc_of[b]) == same, "round %d: functions %d and %d: same SCC should be %v", round, a, b, same)
			}
		}
	}
}

// Every function calls the next one: a recursive walk would overflow the stack, a quadratic
// one would exceed the limit. Open, the chain has one SCC per function; closed, one in all.
@(test)
graph_long_call_chain :: proc(t: ^testing.T) {
	N :: 100_000
	testing.set_fail_timeout(t, 60 * time.Second)
	for closed in ([]bool{false, true}) {
		p := synthetic_program(N)
		defer functions.program_destroy(&p)
		for i in 0 ..< N - 1 do synthetic_call(&p, i, i + 1)
		if closed do synthetic_call(&p, N - 1, 0)

		start := time.tick_now()
		g := functions.graph_build(&p)
		took := time.tick_since(start)
		defer functions.graph_destroy(&g)
		log.infof("call chain of %d functions, closed %v: %.1f ms", N, closed, time.duration_milliseconds(took))
		testing.expectf(t, took < 2 * time.Second, "the call graph took %.1f ms", time.duration_milliseconds(took))

		if closed {
			if !testing.expect_value(t, len(g.sccs), 1) do continue
			testing.expect_value(t, g.sccs[0], functions.Scc{first = 0, count = N, recursive = true})
			for fn, i in g.members do if int(fn) != i {
				testing.expectf(t, false, "member %d is function %d", i, fn)
				break
			}
		} else {
			if !testing.expect_value(t, len(g.sccs), N) do continue
			// Bottom-up: the end of the chain comes first.
			for scc, i in g.scc_of do if int(scc) != N - 1 - i {
				testing.expectf(t, false, "function %d is in SCC %d", i, scc)
				break
			}
		}
	}
}
