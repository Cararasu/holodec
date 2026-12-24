package tests

import "core:fmt"
import "core:math/rand"
import "core:slice"
import "core:strings"
import "core:testing"
import "../src/avr"
import "../src/blocks"
import "../src/facts"
import "../src/functions"

// Proven No_Return facts derived by functions.update: hand-assembled programs at BASE (0x100),
// the compiled fibonacci programs, and random programs against a brute-force solution.

@(private = "file")
Claim_Prog :: struct {
	f:  Fixture,
	fs: facts.Store,
	a:  functions.Analysis,
}

// `x` must not move afterwards: the fixture's store points into it.
@(private = "file")
claim_prog_init :: proc(t: ^testing.T, x: ^Claim_Prog, words: []u16, seeds: []u64, loc := #caller_location) {
	fixture_init(&x.f, words)
	facts.store_init(&x.fs)
	functions.analysis_init(&x.a, &x.fs)
	for addr in seeds {
		_, err := facts.add(&x.fs, facts.make_key(.Function_Entry, facts.code(addr)), facts.Entry_Info{is_entry = true}, .Binary_Metadata)
		testing.expect_value(t, err, facts.Error.None, loc = loc)
	}
}

@(private = "file")
claim_prog_destroy :: proc(x: ^Claim_Prog) {
	functions.analysis_destroy(&x.a)
	facts.store_destroy(&x.fs)
	fixture_destroy(&x.f)
}

@(private = "file")
RET :: u16(0x9508)
@(private = "file")
NOP :: u16(0x0000)
@(private = "file")
IJMP :: u16(0x9409)
@(private = "file")
ICALL :: u16(0x9509)
@(private = "file")
UNLIFTABLE :: u16(0xFFFF)

@(private = "file")
rcall :: proc(at, to: u64) -> u16 { return 0xD000 | u16((i64(to) - i64(at) - 2) / 2) & 0xFFF }
@(private = "file")
rjmp :: proc(at, to: u64) -> u16 { return 0xC000 | u16((i64(to) - i64(at) - 2) / 2) & 0xFFF }
@(private = "file")
brne :: proc(at, to: u64) -> u16 { return 0xF401 | (u16((i64(to) - i64(at) - 2) / 2) & 0x7F) << 3 }

@(private = "file")
no_return_key :: proc(entry: u64) -> facts.Key {
	return facts.make_key(.No_Return, facts.function(entry))
}

@(private = "file")
user_says :: proc(t: ^testing.T, x: ^Claim_Prog, entry: u64, no_return: bool, loc := #caller_location) -> facts.Fact_Id {
	id, err := facts.set_user(&x.fs, no_return_key(entry), facts.No_Return_Info{no_return = no_return})
	testing.expect_value(t, err, facts.Error.None, loc = loc)
	return id
}

@(private = "file")
wins_no_return :: proc(fs: ^facts.Store, entry: u64) -> bool {
	f, ok := facts.peek(fs, no_return_key(entry))
	return ok && f.value.(facts.No_Return_Info).no_return
}

// The id of the analysis's claim on `entry`, disabled ones included; 0 if there is none.
@(private = "file")
claim_id :: proc(x: ^Claim_Prog, entry: u64) -> facts.Fact_Id {
	for id in facts.facts_of(&x.fs, no_return_key(entry)) {
		f, _ := facts.get(&x.fs, id)
		if f.producer == x.a.producer && f.state != .Retracted do return id
	}
	return 0
}

// update succeeds, and everything it leaves behind agrees with the facts (update_checked).
@(private = "file")
settle :: proc(t: ^testing.T, x: ^Claim_Prog, loc := #caller_location) {
	testing.expect_value(t, update_checked(t, x, loc), functions.Update_Error{}, loc = loc)
}

// An update that may fail to converge. Its results must be sound either way.
@(private = "file")
update_checked :: proc(t: ^testing.T, x: ^Claim_Prog, loc := #caller_location) -> functions.Update_Error {
	err := functions.update(&x.a, &x.f.store, &x.fs)
	if err.kind == .Fact do return err
	testing.expect(t, !facts.is_stale(&x.fs, &x.a.discovery.reads), "discovery is stale", loc = loc)
	testing.expect_value(t, len(x.a.fns.list), len(x.a.discovery.functions), loc = loc)
	testing.expect_value(t, len(x.a.graph.scc_of), len(x.a.fns.list), loc = loc)
	for &f in x.a.fns.list {
		testing.expectf(t, !facts.is_stale(&x.fs, &f.reads), "function 0x%x is stale", f.entry, loc = loc)
		can_return := f.returns || f.unknown_exit
		for c in f.calls do if c.tail && !wins_no_return(&x.fs, c.target) do can_return = true
		claimed := claim_id(x, f.entry) != 0
		if err.kind == .Not_Converged do testing.expectf(t, !claimed, "function 0x%x has a claim", f.entry, loc = loc)
		else do testing.expectf(t, claimed == !can_return, "function 0x%x: claimed is %v, but can return is %v", f.entry, claimed, can_return, loc = loc)
	}
	return err
}

// update does not converge: the results are valid and without claims, and the next update
// returns them again without a new search.
@(private = "file")
expect_fallback :: proc(t: ^testing.T, x: ^Claim_Prog, loc := #caller_location) {
	testing.expect_value(t, update_checked(t, x, loc), functions.Update_Error{kind = .Not_Converged}, loc = loc)
	expect_claims(t, x, {}, loc)
	discoveries, generation, functions_at := x.a.discoveries, x.fs.generation, raw_data(x.a.fns.list)
	testing.expect_value(t, update_checked(t, x, loc), functions.Update_Error{kind = .Not_Converged}, loc = loc)
	testing.expect_value(t, x.a.discoveries, discoveries, loc = loc)
	testing.expect_value(t, x.fs.generation, generation, loc = loc)
	testing.expect(t, raw_data(x.a.fns.list) == functions_at, "the functions were built again", loc = loc)
}

// Two programs with the same instructions have the same results. Instructions are compared by
// address: the stores may have lifted them in a different order.
@(private = "file")
expect_same_results :: proc(t: ^testing.T, x, y: ^Claim_Prog, loc := #caller_location) {
	describe :: proc(x: ^Claim_Prog) -> string {
		sb := strings.builder_make(context.temp_allocator)
		write_blocks :: proc(sb: ^strings.Builder, x: ^Claim_Prog, list: []blocks.Block) {
			for b in list {
				fmt.sbprintf(sb, "  block 0x%x:", b.start)
				for idx in b.instrs do fmt.sbprintf(sb, " 0x%x", x.f.store.instrs[idx].addr)
				fmt.sbprintfln(sb, " %v call %v %x", b.edges[:], b.call, b.call_targets[:])
			}
		}
		write_blocks(&sb, x, x.a.discovery.blocks[:])
		fmt.sbprintfln(&sb, "failed %x, overlaps %x", x.a.discovery.failed[:], x.a.discovery.overlaps[:])
		for f in x.a.fns.list {
			fmt.sbprintfln(&sb, "function 0x%x: calls %v, returns %v, unknown exit %v, claimed %v", f.entry, f.calls[:], f.returns, f.unknown_exit, claim_id(x, f.entry) != 0)
			write_blocks(&sb, x, f.blocks[:])
		}
		fmt.sbprintfln(&sb, "graph %v %v %v", x.a.graph.edges[:], x.a.graph.sccs[:], x.a.graph.members[:])
		return strings.to_string(sb)
	}
	a, b := describe(x), describe(y)
	testing.expectf(t, a == b, "the results differ:\n%s\n%s", a, b, loc = loc)
}

// The analysis claims exactly the functions in `want` (sorted), whether or not the claims win.
@(private = "file")
expect_claims :: proc(t: ^testing.T, x: ^Claim_Prog, want: []u64, loc := #caller_location) {
	got := make([dynamic]u64, context.temp_allocator)
	for f in x.fs.facts {
		if f.producer != x.a.producer || f.state == .Retracted do continue
		testing.expect_value(t, f.source, facts.Source.Proven, loc = loc)
		testing.expect_value(t, f.note, "no reachable return", loc = loc)
		testing.expect_value(t, f.value.(facts.No_Return_Info).no_return, true, loc = loc)
		append(&got, f.key.subject.addr)
	}
	slice.sort(got[:])
	testing.expectf(t, slice.equal(got[:], want), "claims on %x, want %x", got, want, loc = loc)
}

@(private = "file")
expect_entries :: proc(t: ^testing.T, x: ^Claim_Prog, want: []u64, loc := #caller_location) {
	got := make([dynamic]u64, context.temp_allocator)
	for f in x.a.fns.list do append(&got, f.entry)
	testing.expectf(t, slice.equal(got[:], want), "functions %x, want %x", got, want, loc = loc)
}

@(private = "file")
has_block :: proc(x: ^Claim_Prog, start: u64) -> bool {
	return start in x.a.discovery.block_at
}

// 0x100  A: rcall E
// 0x102     nop
// 0x104     ret
// 0x106  E: rjmp E
@(private = "file")
CALLS_ENDLESS_LOOP := [?]u16{0xD002, NOP, RET, 0xCFFF}

@(test)
no_return_endless_loop_is_proven :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, CALLS_ENDLESS_LOOP[:], {0x100})
	defer claim_prog_destroy(&x)

	// What a plain discovery lifts; the analysis must not lift more.
	first := blocks.discover_facts(&x.f.store, &x.fs)
	testing.expect(t, 0x102 in first.block_at)
	blocks.discovery_destroy(&first)
	lifted := len(x.f.store.instrs)

	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x106})
	for entry in ([]u64{0x100, 0x106}) {
		f, ok := facts.peek(&x.fs, no_return_key(entry))
		testing.expect(t, ok && f.producer == x.a.producer, "the claim does not win")
	}
	testing.expect_value(t, len(x.f.store.instrs), lifted)
	testing.expect(t, x.a.discoveries >= 2)

	call := x.a.discovery.blocks[x.a.discovery.block_at[0x100]]
	testing.expect_value(t, len(call.edges), 0) // no Call_Return
	testing.expect_value(t, call.call.? or_else 0, 0x106)
	testing.expect(t, !has_block(&x, 0x102))
	testing.expect_value(t, len(x.a.fns.list[0].instrs), 1)
}

@(test)
no_return_second_update_changes_nothing :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, CALLS_ENDLESS_LOOP[:], {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	discoveries, generation, count := x.a.discoveries, x.fs.generation, len(x.fs.facts)
	settle(t, &x)
	testing.expect_value(t, x.a.discoveries, discoveries)
	testing.expect_value(t, x.fs.generation, generation)
	testing.expect_value(t, len(x.fs.facts), count)
}

@(test)
no_return_through_tail_call :: proc(t: ^testing.T) {
	// 0x100  A: rjmp T
	// 0x102  T: rjmp T, or ret
	for returns in ([]bool{false, true}) {
		x: Claim_Prog
		claim_prog_init(t, &x, {rjmp(0x100, 0x102), returns ? RET : rjmp(0x102, 0x102)}, {0x100, 0x102})
		defer claim_prog_destroy(&x)
		settle(t, &x)
		testing.expect_value(t, len(x.a.fns.list[0].calls), 1) // it is a tail call
		if returns do expect_claims(t, &x, {})
		else do expect_claims(t, &x, {0x100, 0x102})
	}
}

// 0x100  F: rcall G
// 0x102     ret
// 0x104  G: rcall F
// 0x106     ret
@(private = "file")
NO_EXIT_PAIR := [?]u16{0xD001, RET, 0xDFFD, RET}

@(test)
no_return_mutual_recursion_without_exit :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, NO_EXIT_PAIR[:], {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x104})
	testing.expect(t, !has_block(&x, 0x102) && !has_block(&x, 0x106))
}

@(test)
no_return_mutual_recursion_with_exit :: proc(t: ^testing.T) {
	// 0x100  F: rcall G
	// 0x102     ret
	// 0x104  G: brne L
	// 0x106     rcall F
	// 0x108  L: ret
	x: Claim_Prog
	claim_prog_init(t, &x, {rcall(0x100, 0x104), RET, brne(0x104, 0x108), rcall(0x106, 0x100), RET}, {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_claims(t, &x, {})
}

@(test)
no_return_recursion_without_exit_calls_itself :: proc(t: ^testing.T) {
	// 0x100  rcall 0x100
	// 0x102  ret
	x: Claim_Prog
	claim_prog_init(t, &x, {rcall(0x100, 0x100), RET}, {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_claims(t, &x, {0x100})
}

@(test)
no_return_unknown_exits_block_claims :: proc(t: ^testing.T) {
	// 0x100  A: ijmp, or an instruction that cannot be lifted, or a call that runs into one,
	//           or an icall (assumed to return) before an endless loop
	Case :: struct {
		words:  [3]u16,
		claims: []u64,
	}
	cases := [?]Case{
		{{IJMP, RET, RET}, {}},
		{{UNLIFTABLE, RET, RET}, {}},
		{{NOP, UNLIFTABLE, RET}, {}},
		{{ICALL, UNLIFTABLE, RET}, {}},
		{{ICALL, rjmp(0x102, 0x102), RET}, {0x100}},
	}
	for &c in cases {
		x: Claim_Prog
		claim_prog_init(t, &x, c.words[:], {0x100})
		defer claim_prog_destroy(&x)
		settle(t, &x)
		expect_claims(t, &x, c.claims)
	}
}

// An empty complete target list says nothing about where the jump goes, although the block is
// not `indirect` then.
@(test)
no_return_empty_jump_targets_block_claims :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, {IJMP}, {0x100})
	defer claim_prog_destroy(&x)
	key := facts.make_key(.Jump_Targets, facts.code(0x100))
	_, err := facts.set_user(&x.fs, key, facts.Targets{complete = true})
	testing.expect_value(t, err, facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {})
	_, err = facts.set_user(&x.fs, key, facts.Targets{addrs = {0x100}, complete = true})
	testing.expect_value(t, err, facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {0x100})
}

@(test)
no_return_user_fact_fixes_scc_member :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, NO_EXIT_PAIR[:], {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	user := user_says(t, &x, 0x100, false)
	settle(t, &x)
	expect_claims(t, &x, {})
	g := x.a.discovery.blocks[x.a.discovery.block_at[0x104]]
	testing.expect(t, slice.contains(g.edges[:], blocks.Edge{.Call_Return, 0x106}), "G's call to F lost its Call_Return")

	testing.expect_value(t, facts.disable(&x.fs, user), facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x104})
}

@(test)
no_return_user_fact_overrules_own_code :: proc(t: ^testing.T) {
	// 0x100  A: rcall B
	// 0x102     ret
	// 0x104  B: ret
	{
		x: Claim_Prog
		claim_prog_init(t, &x, {rcall(0x100, 0x104), RET, RET}, {0x100})
		defer claim_prog_destroy(&x)
		user_says(t, &x, 0x104, true)
		settle(t, &x)
		expect_claims(t, &x, {0x100}) // not B, its code returns
	}
	// The other way round the claim stays as the overruled fact, with its id.
	x: Claim_Prog
	claim_prog_init(t, &x, CALLS_ENDLESS_LOOP[:], {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	id := claim_id(&x, 0x106)
	user_says(t, &x, 0x106, false)
	settle(t, &x)
	expect_claims(t, &x, {0x106})
	testing.expect_value(t, claim_id(&x, 0x106), id)
	testing.expect(t, has_block(&x, 0x102))
}

@(test)
no_return_claims_go_with_the_producer :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, CALLS_ENDLESS_LOOP[:], {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)

	n, err := facts.retract_by_producer(&x.fs, x.a.producer)
	testing.expect_value(t, n, 2)
	testing.expect_value(t, err, facts.Error.None)
	expect_claims(t, &x, {})
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x106})

	// Nobody calls A, so nobody reads its claim and nothing is stale without it.
	testing.expect_value(t, facts.retract(&x.fs, claim_id(&x, 0x100)), facts.Error.None)
	testing.expect(t, !facts.is_stale(&x.fs, &x.a.discovery.reads))
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x106})

	facts.set_source_enabled(&x.fs, .Proven, false)
	settle(t, &x)
	plain: facts.Store
	facts.store_init(&plain)
	defer facts.store_destroy(&plain)
	d := discover_from(t, &x.f, &plain, {0x100})
	defer blocks.discovery_destroy(&d)
	expect_same_blocks(t, &x.a.discovery, &d)
	count := len(x.fs.facts)
	settle(t, &x)
	testing.expect_value(t, len(x.fs.facts), count)

	facts.set_source_enabled(&x.fs, .Proven, true)
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x106})
	testing.expect(t, !has_block(&x, 0x102))
}

@(private = "file")
expect_same_blocks :: proc(t: ^testing.T, got, want: ^blocks.Discovery, loc := #caller_location) {
	if !testing.expect_value(t, len(got.blocks), len(want.blocks), loc = loc) do return
	for w, i in want.blocks {
		g := got.blocks[i]
		testing.expect_value(t, g.start, w.start, loc = loc)
		testing.expectf(t, slice.equal(g.instrs[:], w.instrs[:]), "block 0x%x: instructions differ", w.start, loc = loc)
		testing.expectf(t, slice.equal(g.edges[:], w.edges[:]), "block 0x%x: edges differ", w.start, loc = loc)
	}
}

@(test)
no_return_suppressed_claim_is_kept :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, CALLS_ENDLESS_LOOP[:], {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	id := claim_id(&x, 0x106)
	testing.expect_value(t, facts.disable(&x.fs, id), facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {0x106}) // E's own; without it A returns
	testing.expect_value(t, claim_id(&x, 0x106), id)
	testing.expect(t, has_block(&x, 0x102))
	count := len(x.fs.facts)
	settle(t, &x)
	testing.expect_value(t, len(x.fs.facts), count)

	testing.expect_value(t, facts.enable(&x.fs, id), facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x106})
	testing.expect_value(t, claim_id(&x, 0x106), id)
}

// F and G only do not return because of each other. Switching off the claim on G must not
// leave a claim on F that rests on it.
@(test)
no_return_suppression_inside_scc :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, NO_EXIT_PAIR[:], {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	testing.expect_value(t, facts.suppress(&x.fs, no_return_key(0x104), .Proven), facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {})
	testing.expect_value(t, facts.unsuppress(&x.fs, no_return_key(0x104), .Proven), facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x104})
}

@(test)
no_return_claim_of_dropped_function_is_retracted :: proc(t: ^testing.T) {
	// 0x100  A: rcall X
	// 0x102     rcall E
	// 0x104     ret
	// 0x106  X: ret
	// 0x108  E: rjmp E
	x: Claim_Prog
	claim_prog_init(t, &x, {rcall(0x100, 0x106), rcall(0x102, 0x108), RET, RET, rjmp(0x108, 0x108)}, {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_entries(t, &x, {0x100, 0x106, 0x108})
	expect_claims(t, &x, {0x100, 0x108})
	user := user_says(t, &x, 0x106, true)
	settle(t, &x)
	expect_entries(t, &x, {0x100, 0x106})
	expect_claims(t, &x, {0x100})
	testing.expect_value(t, facts.retract(&x.fs, user), facts.Error.None)
	settle(t, &x)
	expect_entries(t, &x, {0x100, 0x106, 0x108})
	expect_claims(t, &x, {0x100, 0x108})
}

// Once Y returns, so does X, and only then does A reach its tail call to T. In that pass the
// graph has no edge from A to T yet.
@(test)
no_return_claim_goes_when_tail_call_appears :: proc(t: ^testing.T) {
	// 0x100  A: rcall X
	// 0x102     rjmp T
	// 0x104  X: rcall Y
	// 0x106     ret
	// 0x108  Y: rjmp Y
	// 0x10a  T: one of the variants
	A :: u64(0x100)
	X :: u64(0x104)
	Y :: u64(0x108)
	T :: u64(0x10a)
	Case :: struct {
		what:   string,
		tail:   [3]u16,
		before: []u64, // claims while Y does not return
		after:  []u64, // claims once the user says it does
	}
	cases := [?]Case{
		{"T returns", {RET, NOP, NOP}, {A, X, Y}, {Y}},
		{"T calls A and returns either way", {brne(T, T + 4), rcall(T + 2, A), RET}, {A, X, Y}, {Y}},
		// A and T support each other's claims, before and after for a reason of their own.
		{"T calls A, then returns", {rcall(T, A), RET, NOP}, {A, X, Y, T}, {A, Y, T}},
		{"T jumps to A", {rjmp(T, A), NOP, NOP}, {A, X, Y, T}, {A, Y, T}},
	}
	for c in cases {
		x: Claim_Prog
		words := [?]u16{rcall(A, X), rjmp(0x102, T), rcall(X, Y), RET, rjmp(Y, Y), c.tail[0], c.tail[1], c.tail[2]}
		claim_prog_init(t, &x, words[:], {A, T})
		defer claim_prog_destroy(&x)
		settle(t, &x)
		expect_claims(t, &x, c.before)
		user := user_says(t, &x, Y, false)
		settle(t, &x)
		expect_claims(t, &x, c.after)
		testing.expect(t, wins_no_return(&x.fs, A) == slice.contains(c.after, A), c.what)
		testing.expect_value(t, facts.disable(&x.fs, user), facts.Error.None)
		settle(t, &x)
		expect_claims(t, &x, c.before)
	}
}

// T is called only after X, and X does not return if A does not. The user's fact on T always
// contradicts its code, so what A does depends on whether its jump to T is a tail call, that
// is, on whether T is an entry.
//   0x100  G: rcall X
//   0x102     rcall T
//   0x104     ret
//   0x106  X: rjmp A
//   0x108  A: rjmp T
//   0x10a  T: ret, or rjmp T
//   0x10c  E: rjmp E      only there to have a claim
@(private = "file")
contradiction :: proc(t_returns: bool) -> [7]u16 {
	return {rcall(0x100, 0x106), rcall(0x102, 0x10a), RET, rjmp(0x106, 0x108), rjmp(0x108, 0x10a), t_returns ? RET : rjmp(0x10a, 0x10a), rjmp(0x10c, 0x10c)}
}

@(private = "file")
user_denies_entry :: proc(t: ^testing.T, x: ^Claim_Prog, addr: u64, loc := #caller_location) -> facts.Fact_Id {
	id, err := facts.set_user(&x.fs, facts.make_key(.Function_Entry, facts.code(addr)), facts.Entry_Info{is_entry = false})
	testing.expect_value(t, err, facts.Error.None, loc = loc)
	return id
}

// The user's fact names T an entry, so there is one answer, whenever the fact came.
@(test)
no_return_contradicting_user_fact_has_one_answer :: proc(t: ^testing.T) {
	Case :: struct {
		no_return: bool,  // what the user says; T's code does the opposite
		before:    []u64, // claims without the user's fact
		after:     []u64,
	}
	cases := [?]Case{
		{true, {0x10c}, {0x100, 0x106, 0x108, 0x10c}}, // not T, its code returns
		{false, {0x100, 0x106, 0x108, 0x10c}, {0x10a, 0x10c}},
	}
	for c in cases {
		words := contradiction(t_returns = c.no_return)
		x, y: Claim_Prog
		claim_prog_init(t, &x, words[:], {0x100, 0x108, 0x10c})
		defer claim_prog_destroy(&x)
		settle(t, &x)
		expect_claims(t, &x, c.before)
		user := user_says(t, &x, 0x10a, c.no_return)
		settle(t, &x)
		expect_claims(t, &x, c.after)
		expect_entries(t, &x, {0x100, 0x106, 0x108, 0x10a, 0x10c})

		claim_prog_init(t, &y, words[:], {0x100, 0x108, 0x10c})
		defer claim_prog_destroy(&y)
		user_says(t, &y, 0x10a, c.no_return)
		settle(t, &y)
		expect_same_results(t, &x, &y)

		facts.retract(&x.fs, user)
		settle(t, &x)
		expect_claims(t, &x, c.before)
	}
}

// With a User "not an entry" on T, the user's "does not return" on it leaves no consistent
// answer: A returns if T is no entry, but then X does, and G calls T.
@(test)
no_return_contradiction_falls_back_to_no_claims :: proc(t: ^testing.T) {
	words := contradiction(t_returns = true)
	Order :: enum { Facts_First, Update_First, No_Return_First, Not_Entry_First }
	first: Claim_Prog
	for order in Order {
		x: Claim_Prog
		p := order == min(Order) ? &first : &x
		claim_prog_init(t, p, words[:], {0x100, 0x108, 0x10c})
		defer if order != min(Order) do claim_prog_destroy(p)
		if order == .Update_First {
			settle(t, p)
			expect_claims(t, p, {0x10c})
		}
		user, denied: facts.Fact_Id
		if order == .Not_Entry_First {
			denied = user_denies_entry(t, p, 0x10a)
			settle(t, p)
			user = user_says(t, p, 0x10a, true)
		} else {
			user = user_says(t, p, 0x10a, true)
			if order == .No_Return_First do settle(t, p)
			denied = user_denies_entry(t, p, 0x10a)
		}
		expect_fallback(t, p)
		expect_entries(t, p, {0x100, 0x106, 0x108, 0x10a, 0x10c})
		testing.expect(t, has_block(p, 0x102))
		if order == min(Order) do continue
		expect_same_results(t, p, &first)

		// Without one of the two facts it converges again.
		facts.retract(&p.fs, order == .Update_First ? user : denied)
		settle(t, p)
		if order == .Update_First do expect_claims(t, p, {0x10c})
		else do expect_claims(t, p, {0x100, 0x106, 0x108, 0x10c})
	}
	claim_prog_destroy(&first)
}

// A suppression is a change too, although no fact changes: the fallback has no claim on A.
@(test)
no_return_fallback_ends_with_a_suppression :: proc(t: ^testing.T) {
	x: Claim_Prog
	words := contradiction(t_returns = true)
	claim_prog_init(t, &x, words[:], {0x100, 0x108, 0x10c})
	defer claim_prog_destroy(&x)
	user_says(t, &x, 0x10a, true)
	user_denies_entry(t, &x, 0x10a)
	expect_fallback(t, &x)
	testing.expect_value(t, facts.suppress(&x.fs, no_return_key(0x108), .Proven), facts.Error.None)
	settle(t, &x)
	// A's claim is switched off, so A and X return, and G gets to T.
	expect_claims(t, &x, {0x100, 0x108, 0x10c})
	testing.expect_value(t, facts.unsuppress(&x.fs, no_return_key(0x108), .Proven), facts.Error.None)
	expect_fallback(t, &x)
}

// Documented behaviour, not a goal. T counts as returning, against its code, but only while it
// is an entry, and it is one only while G gets past the call of A. Both answers agree with
// themselves (settle checks that); the claims from before decide.
@(test)
no_return_two_answers_if_entry_depends_on_claims :: proc(t: ^testing.T) {
	// 0x100  G: rcall A
	// 0x102     rcall T
	// 0x104     ret
	// 0x106  A: rjmp T
	// 0x108  T: rjmp T
	G :: u64(0x100)
	A :: u64(0x106)
	T :: u64(0x108)
	words := [?]u16{rcall(G, A), rcall(0x102, T), RET, rjmp(A, T), rjmp(T, T)}
	Why :: enum { Claim_Suppressed, User_Says_Returns_But_No_Entry }
	for why in Why do for settle_first in ([]bool{false, true}) {
		x: Claim_Prog
		claim_prog_init(t, &x, words[:], {G})
		defer claim_prog_destroy(&x)
		if settle_first do settle(t, &x)
		switch why {
		case .Claim_Suppressed:
			testing.expect_value(t, facts.suppress(&x.fs, no_return_key(T), .Proven), facts.Error.None)
		case .User_Says_Returns_But_No_Entry:
			user_says(t, &x, T, false)
			user_denies_entry(t, &x, T)
		}
		settle(t, &x)
		if settle_first {
			// The claim on A was there: G stops at the call, and T's loop is part of A.
			expect_entries(t, &x, {G, A})
			expect_claims(t, &x, {G, A})
		} else {
			// A tail-calls T and so returns. T's own claim is there, but it does not count.
			expect_entries(t, &x, {G, A, T})
			expect_claims(t, &x, {T})
		}
	}
}

// The old claims keep T's contradiction alive: G stops at the call of A, and only H calls T.
// Without them A returns, G calls T whatever X does, and there is an answer. update must find
// it, as a new analysis would.
@(test)
no_return_old_claims_do_not_cause_a_fallback :: proc(t: ^testing.T) {
	// 0x100  G: rcall A
	// 0x102     rcall P
	// 0x104     rcall T
	// 0x106     ret
	// 0x108  A: rjmp P
	// 0x10a  P: rjmp P      the user: returns, no entry
	// 0x10c  H: rcall X
	// 0x10e     rcall T
	// 0x110     ret
	// 0x112  X: rjmp B
	// 0x114  B: rjmp T
	// 0x116  T: ret         the user: does not return, no entry
	A, P, X, B, T :: u64(0x108), u64(0x10a), u64(0x112), u64(0x114), u64(0x116)
	words := [?]u16{
		rcall(0x100, A), rcall(0x102, P), rcall(0x104, T), RET, rjmp(A, P), rjmp(P, P),
		rcall(0x10c, X), rcall(0x10e, T), RET, rjmp(X, B), rjmp(B, T), RET,
	}
	progs: [2]Claim_Prog
	for &x, i in progs {
		claim_prog_init(t, &x, words[:], {0x100, 0x10c, B})
		if i == 0 {
			settle(t, &x)
			expect_claims(t, &x, {0x100, A})
		}
		for addr in ([]u64{P, T}) {
			user_says(t, &x, addr, addr == T)
			user_denies_entry(t, &x, addr)
		}
		settle(t, &x)
		expect_claims(t, &x, {0x100, P, 0x10c, X, B})
	}
	expect_same_results(t, &progs[0], &progs[1])
	for &x in progs do claim_prog_destroy(&x)
}

// Documented behaviour, not a goal. Each of T and U is called only while the other is no entry,
// so one of them is. From nothing update does not find that; it does if the facts on T were
// there first.
@(test)
no_return_two_contradictions_depend_on_order :: proc(t: ^testing.T) {
	// 0x100  G: rcall A     0x10a  H: rcall B
	// 0x102     rcall U     0x10c     rcall T
	// 0x104     ret         0x10e     ret
	// 0x106  A: rjmp T      0x110  B: rjmp U
	// 0x108  T: ret         0x112  U: ret
	G, A, T, H, B, U :: u64(0x100), u64(0x106), u64(0x108), u64(0x10a), u64(0x110), u64(0x112)
	words := [?]u16{
		rcall(G, A), rcall(0x102, U), RET, rjmp(A, T), RET,
		rcall(H, B), rcall(0x10c, T), RET, rjmp(B, U), RET,
	}
	for update_between in ([]bool{false, true}) {
		x: Claim_Prog
		claim_prog_init(t, &x, words[:], {G, H})
		defer claim_prog_destroy(&x)
		for addr in ([]u64{T, U}) {
			user_says(t, &x, addr, true)
			user_denies_entry(t, &x, addr)
			if addr == T && update_between do settle(t, &x)
		}
		if update_between {
			settle(t, &x)
			expect_entries(t, &x, {G, A, T, H, B})
			expect_claims(t, &x, {G, A, H}) // H calls T
		} else {
			expect_fallback(t, &x)
			expect_entries(t, &x, {G, A, T, H, B, U})
		}
	}
}

@(test)
no_return_refused_fact_is_an_error :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, CALLS_ENDLESS_LOOP[:], {0x100})
	defer claim_prog_destroy(&x)
	producer := x.a.producer
	x.a.producer = 99 // the store never gave this out
	err := functions.update(&x.a, &x.f.store, &x.fs)
	testing.expect_value(t, err, functions.Update_Error{kind = .Fact, fact = .Bad_Producer, entry = 0x106})
	testing.expect_value(t, len(x.a.fns.list), 0)
	x.a.producer = producer
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x106})
}

// update has scratch memory of its own, so the caller's temporary memory stays valid.
@(test)
no_return_update_keeps_callers_temp_memory :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, CALLS_ENDLESS_LOOP[:], {0x100})
	defer claim_prog_destroy(&x)
	mine := fmt.tprintf("written before %s", "update")
	settle(t, &x)
	after := fmt.tprintf("written after %s", "update")
	testing.expect_value(t, mine, "written before update")
	testing.expect_value(t, after, "written after update")
}

@(test)
no_return_fibrec_hex :: proc(t: ^testing.T) {
	x: Claim_Prog
	defer claim_prog_destroy(&x)
	facts.store_init(&x.fs)
	functions.analysis_init(&x.a, &x.fs)
	if !testing.expect(t, fixture_init_hex(&x.f, FIBREC_HEX), "fibrec.hex does not load") do return
	facts.add_reset_vector(&x.fs, 0)
	settle(t, &x)
	testing.expect(t, FIB_ENTRY in x.a.fns.index)
	expect_claims(t, &x, {})
}

// Seeded like the CLI does, from the entry point and the symbols. No function is claimed; the
// reason for each is in `why`, from the disassembly.
@(test)
no_return_fibrec_elf :: proc(t: ^testing.T) {
	x: Claim_Prog
	defer claim_prog_destroy(&x)
	facts.store_init(&x.fs)
	functions.analysis_init(&x.a, &x.fs)
	if !testing.expect(t, fixture_init_elf(&x.f, #load("../workingdir/fibrec.elf")), "fibrec.elf does not load") do return
	_, err := facts.add_binary(&x.fs, &x.f.bin, avr.PMEM)
	testing.expect_value(t, err, facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {})

	Why :: enum {
		Returns,      // reaches a ret
		Unknown_Exit, // reaches an ijmp without known targets
	}
	Row :: struct {
		entry: u64,
		why:   Why,
	}
	why := [?]Row{
		{0x000, .Returns},      // startup code; falls through into fibonacci (0x28), ret at 0x66
		{0x028, .Returns},      // fibonacci: calls itself, but the n < 2 paths reach the ret at 0x66
		{0x068, .Returns},      // main: ret at 0x88; it calls fibonacci and printf, which return
		{0x08a, .Unknown_Exit}, // printf: rjmp into __prologue_saves__, which ends in ijmp (0x646)
		{0x0b0, .Unknown_Exit}, // vfprintf: the same
		{0x49c, .Returns},      // strnlen_P: ret at 0x4b4
		{0x4b6, .Returns},      // strnlen: ret at 0x4cc
		{0x4ce, .Returns},      // fputc: ret at 0x534
		{0x536, .Returns},      // __ultoa_invert: ret at 0x598
		{0x5c2, .Returns},      // its helpers: ret at 0x5d8
		{0x5c4, .Returns},      // the same ret
		{0x5da, .Returns},      // ret at 0x5fc
	}
	if !testing.expect_value(t, len(x.a.fns.list), len(why)) do return
	for w, i in why {
		f := &x.a.fns.list[i]
		testing.expect_value(t, f.entry, w.entry)
		testing.expectf(t, f.returns == (w.why == .Returns), "function 0x%x: returns is %v", w.entry, f.returns)
		testing.expectf(t, f.unknown_exit == (w.why == .Unknown_Exit), "function 0x%x: unknown_exit is %v", w.entry, f.unknown_exit)
	}
}

// --- random programs --------------------------------------------------------------------
//
// A program is an array of instructions, FN_SIZE per function, with calls, jumps and branches
// anywhere, also into the middle of functions, and fall-through from one into the next. The
// expected answer comes from this description, not from lifted code: of all 2^n assignments of
// "returns" to the functions, the ones that agree with themselves are kept, and the smallest is
// the solution.

@(private = "file")
FN_COUNT :: 5
@(private = "file")
FN_SIZE :: 4
@(private = "file")
Fn_Set :: bit_set[0 ..< FN_COUNT]
@(private = "file")
ALL_FNS :: Fn_Set{0, 1, 2, 3, 4}

@(private = "file")
Op_Kind :: enum {
	Nop,
	Ret,
	Call,     // function a
	Call_Any, // icall of function a or b, both known
	Jump,     // instruction a
	Branch,   // instruction a or the next
	Unknown,  // ijmp
}

@(private = "file")
Op :: struct {
	kind: Op_Kind,
	a, b: int,
}

@(private = "file")
Random_Prog :: [FN_COUNT * FN_SIZE]Op

@(private = "file")
addr_of :: proc(i: int) -> u64 { return BASE + 2 * u64(i) }
@(private = "file")
entry_of :: proc(fn: int) -> u64 { return addr_of(fn * FN_SIZE) }

@(private = "file")
random_prog :: proc() -> (p: Random_Prog) {
	n := len(p)
	for &op, i in p {
		switch rand.int_max(16) {
		case 0 ..< 3:
			op.kind = .Nop
		case 3 ..< 5:
			op.kind = .Ret
		case 5 ..< 10:
			op = Op{kind = .Call, a = rand.int_max(FN_COUNT)}
		case 10:
			op = Op{kind = .Call_Any, a = rand.int_max(FN_COUNT), b = rand.int_max(FN_COUNT)}
		case 11 ..< 13:
			op = Op{kind = .Jump, a = rand.int_max(FN_COUNT) * FN_SIZE}
		case 13:
			op = Op{kind = .Jump, a = rand.int_max(n)}
		case 14:
			op = Op{kind = .Branch, a = rand.int_max(n)}
		case 15:
			op.kind = rand.int_max(4) == 0 ? .Unknown : .Nop
		}
		// Nothing may run off the end.
		if i == n - 1 && op.kind != .Ret && op.kind != .Unknown do op = Op{kind = .Jump, a = rand.int_max(n)}
	}
	return
}

@(private = "file")
assemble :: proc(p: ^Random_Prog) -> (words: [FN_COUNT * FN_SIZE]u16) {
	for op, i in p {
		at := addr_of(i)
		switch op.kind {
		case .Nop:      words[i] = NOP
		case .Ret:      words[i] = RET
		case .Call:     words[i] = rcall(at, entry_of(op.a))
		case .Call_Any: words[i] = ICALL
		case .Jump:     words[i] = rjmp(at, addr_of(op.a))
		case .Branch:   words[i] = brne(at, addr_of(op.a))
		case .Unknown:  words[i] = IJMP
		}
	}
	return
}

// Whether `fn` returns if the functions in `returning` do, and the functions its code calls.
@(private = "file")
walk :: proc(p: ^Random_Prog, fn: int, entries, returning: Fn_Set) -> (returns: bool, called: Fn_Set) {
	seen: [FN_COUNT * FN_SIZE]bool
	work := make([dynamic]int, context.temp_allocator)
	append(&work, fn * FN_SIZE)
	for len(work) > 0 {
		i := pop(&work)
		if seen[i] do continue
		seen[i] = true
		op := p[i]
		switch op.kind {
		case .Nop:
			append(&work, i + 1)
		case .Ret, .Unknown:
			returns = true
		case .Call:
			called += {op.a}
			if op.a in returning do append(&work, i + 1)
		case .Call_Any:
			called += {op.a, op.b}
			if op.a in returning || op.b in returning do append(&work, i + 1)
		case .Jump:
			target := op.a / FN_SIZE
			if op.a % FN_SIZE == 0 && target != fn && target in entries {
				if target in returning do returns = true
			} else {
				append(&work, op.a)
			}
		case .Branch:
			append(&work, op.a, i + 1)
		}
	}
	return
}

// The smallest set of returning functions that agrees with itself. The answers of the
// functions in `fixed` are given: they return exactly if they are in `fixed_returning`.
@(private = "file")
least_solution :: proc(t: ^testing.T, p: ^Random_Prog, entries, fixed, fixed_returning: Fn_Set) -> Fn_Set {
	solutions := make([dynamic]Fn_Set, context.temp_allocator)
	best := ALL_FNS
	for bits in 0 ..< 1 << FN_COUNT {
		set: Fn_Set
		for fn in 0 ..< FN_COUNT do if bits & (1 << uint(fn)) != 0 do set += {fn}
		if set & fixed != fixed_returning & fixed do continue
		ok := true
		for fn in 0 ..< FN_COUNT {
			if fn in fixed do continue
			returns, _ := walk(p, fn, entries, set)
			if returns != (fn in set) do ok = false
		}
		if !ok do continue
		append(&solutions, set)
		if card(set) < card(best) do best = set
	}
	testing.expect(t, len(solutions) > 0, "no solution")
	for s in solutions do testing.expect(t, best <= s, "no least solution")
	return best
}

// What the facts in the store say, kept apart from the store.
@(private = "file")
Expected_Facts :: struct {
	seeds:      Fn_Set,
	user:       Fn_Set, // has a User No_Return fact
	user_no:    Fn_Set, // ... that says "does not return"
	suppressed: Fn_Set,
	proven_off: bool,
}

@(private = "file")
expect_least_solution :: proc(t: ^testing.T, x: ^Claim_Prog, p: ^Random_Prog, e: Expected_Facts) {
	fixed := e.user | e.suppressed
	if e.proven_off do fixed = ALL_FNS
	fixed_returning := fixed - (e.user & e.user_no)
	returning := least_solution(t, p, ALL_FNS, fixed, fixed_returning)

	// The entries: the seeds and what reachable code calls.
	entries := e.seeds
	for {
		grown := entries
		for fn in entries {
			_, called := walk(p, fn, entries, returning)
			grown += called
		}
		if grown == entries do break
		entries = grown
	}

	got_entries: Fn_Set
	for f in x.a.discovery.functions do got_entries += {int(f.addr - BASE) / 2 / FN_SIZE}
	testing.expectf(t, got_entries == entries, "entries %v, want %v", got_entries, entries)
	for fn in 0 ..< FN_COUNT {
		returns, _ := walk(p, fn, entries, returning)
		claimed := claim_id(x, entry_of(fn)) != 0
		testing.expectf(t, claimed == (fn in entries && !returns), "function %d: claimed is %v, returns is %v", fn, claimed, returns)
		if fn not_in entries do continue
		testing.expectf(t, wins_no_return(&x.fs, entry_of(fn)) == (fn not_in returning), "function %d: the winning answer is wrong", fn)
	}
}

@(private = "file")
random_prog_init :: proc(t: ^testing.T, x: ^Claim_Prog, p: ^Random_Prog, seeds: Fn_Set) {
	words := assemble(p)
	claim_prog_init(t, x, words[:], {})
	for fn in seeds do seed(t, x, fn, true)
	for op, i in p {
		if op.kind != .Call_Any do continue
		targets := facts.Targets{addrs = {entry_of(op.a), entry_of(op.b)}, complete = true}
		_, err := facts.set_user(&x.fs, facts.make_key(.Call_Target, facts.call_site(addr_of(i))), targets)
		testing.expect_value(t, err, facts.Error.None)
	}
}

@(private = "file")
seed :: proc(t: ^testing.T, x: ^Claim_Prog, fn: int, is_entry: bool) {
	_, err := facts.set_user(&x.fs, facts.make_key(.Function_Entry, facts.code(entry_of(fn))), facts.Entry_Info{is_entry = is_entry})
	testing.expect_value(t, err, facts.Error.None)
}

@(private = "file")
RANDOM_PROGRAMS :: 200
@(private = "file")
RANDOM_CHANGES :: 8

// Every function is a seed, so the entries never change; the No_Return facts do.
@(test)
no_return_random_programs_with_changing_facts :: proc(t: ^testing.T) {
	state := rand.create(1)
	context.random_generator = rand.default_random_generator(&state)
	for n in 0 ..< RANDOM_PROGRAMS {
		p := random_prog()
		x: Claim_Prog
		random_prog_init(t, &x, &p, ALL_FNS)
		defer claim_prog_destroy(&x)
		e := Expected_Facts{seeds = ALL_FNS}
		for step in 0 ..= RANDOM_CHANGES {
			settle(t, &x)
			expect_least_solution(t, &x, &p, e)
			if testing.failed(t) {
				fmt.eprintfln("program %d, step %d: %v, facts %v", n, step, p, e)
				return
			}
			fn := rand.int_max(FN_COUNT)
			key := no_return_key(entry_of(fn))
			switch rand.int_max(8) {
			case 0 ..< 3:
				no_return := rand.int_max(2) == 0
				user_says(t, &x, entry_of(fn), no_return)
				e.user += {fn}
				if no_return do e.user_no += {fn}
				else do e.user_no -= {fn}
			case 3 ..< 5:
				if f, ok := facts.peek(&x.fs, key); ok && f.source == .User do facts.retract(&x.fs, f.id)
				e.user -= {fn}
			case 5:
				facts.suppress(&x.fs, key, .Proven)
				e.suppressed += {fn}
			case 6:
				facts.unsuppress(&x.fs, key, .Proven)
				e.suppressed -= {fn}
			case 7:
				if rand.int_max(2) == 0 {
					facts.retract_by_producer(&x.fs, x.a.producer)
				} else {
					e.proven_off = !e.proven_off
					facts.set_source_enabled(&x.fs, .Proven, !e.proven_off)
				}
			}
		}
	}
}

// Only some functions are seeds, so claims decide which others are found. The seeds change.
@(test)
no_return_random_programs_with_changing_entries :: proc(t: ^testing.T) {
	state := rand.create(2)
	context.random_generator = rand.default_random_generator(&state)
	for n in 0 ..< RANDOM_PROGRAMS {
		p := random_prog()
		x: Claim_Prog
		e := Expected_Facts{seeds = {0}}
		random_prog_init(t, &x, &p, e.seeds)
		defer claim_prog_destroy(&x)
		for step in 0 ..= RANDOM_CHANGES {
			settle(t, &x)
			expect_least_solution(t, &x, &p, e)
			if testing.failed(t) {
				fmt.eprintfln("program %d, step %d: %v, facts %v", n, step, p, e)
				return
			}
			fn := rand.int_max(FN_COUNT)
			switch rand.int_max(6) {
			case 0 ..< 4:
				is_entry := fn not_in e.seeds
				seed(t, &x, fn, is_entry)
				e.seeds ~= {fn}
			case 4:
				facts.retract_by_producer(&x.fs, x.a.producer)
			case 5:
				e.proven_off = !e.proven_off
				facts.set_source_enabled(&x.fs, .Proven, !e.proven_off)
			}
		}
	}
}

// What the user says about each instruction of a program, kept apart from the store.
@(private = "file")
User_Says :: struct {
	no_return: [FN_COUNT * FN_SIZE]enum { Nothing, Returns, No_Return },
	entry:     [FN_COUNT * FN_SIZE]enum { Nothing, Entry, Not_Entry },
}

@(private = "file")
tell :: proc(t: ^testing.T, x: ^Claim_Prog, u: ^User_Says, i: int) {
	keys := [2]facts.Key{no_return_key(addr_of(i)), facts.make_key(.Function_Entry, facts.code(addr_of(i)))}
	values: [2]facts.Value
	if u.no_return[i] != .Nothing do values[0] = facts.No_Return_Info{no_return = u.no_return[i] == .No_Return}
	if u.entry[i] != .Nothing do values[1] = facts.Entry_Info{is_entry = u.entry[i] == .Entry}
	for key, k in keys {
		old, found := facts.peek(&x.fs, key)
		if values[k] != nil {
			_, err := facts.set_user(&x.fs, key, values[k])
			testing.expect_value(t, err, facts.Error.None)
		} else if found && old.source == .User {
			testing.expect_value(t, facts.retract(&x.fs, old.id), facts.Error.None)
		}
	}
}

// User facts anywhere, also in the middle of functions. An analysis that has seen every change
// gives the same as a new one that sees only the final facts. The exception is an address with
// both a No_Return fact and "not an entry" (see no_return_two_answers_if_entry_depends_on_claims):
// then the results only have to agree with themselves, and where the first one falls back, the
// new one must do so too.
@(test)
no_return_random_user_facts_anywhere :: proc(t: ^testing.T) {
	state := rand.create(3)
	context.random_generator = rand.default_random_generator(&state)
	for n in 0 ..< RANDOM_PROGRAMS {
		p := random_prog()
		x: Claim_Prog
		random_prog_init(t, &x, &p, {0, 1})
		defer claim_prog_destroy(&x)
		u: User_Says
		u.entry[0], u.entry[FN_SIZE] = .Entry, .Entry
		for step in 0 ..= 2 * RANDOM_CHANGES {
			err := update_checked(t, &x)

			y: Claim_Prog
			random_prog_init(t, &y, &p, {})
			defer claim_prog_destroy(&y)
			for i in 0 ..< len(p) do tell(t, &y, &u, i)
			fresh_err := update_checked(t, &y)

			mixed := false
			for i in 0 ..< len(p) do if u.no_return[i] != .Nothing && u.entry[i] == .Not_Entry do mixed = true
			if !mixed {
				testing.expect_value(t, err, functions.Update_Error{})
				testing.expect_value(t, fresh_err, functions.Update_Error{})
				expect_same_results(t, &x, &y)
			} else if err.kind != .None {
				testing.expect_value(t, fresh_err, err)
				expect_same_results(t, &x, &y)
			}
			if testing.failed(t) {
				fmt.eprintfln("program %d, step %d: %v, the user says %v", n, step, p, u)
				return
			}

			i := rand.int_max(len(p))
			if rand.int_max(2) == 0 do i -= i % FN_SIZE
			switch rand.int_max(8) {
			case 0: u.no_return[i] = .Returns
			case 1: u.no_return[i] = .No_Return
			case 2: u.no_return[i] = .Nothing
			case 3: u.entry[i] = .Entry
			case 4: u.entry[i] = .Not_Entry
			case 5: u.entry[i] = .Nothing
			case 6 ..< 8: u.no_return[i], u.entry[i] = .No_Return, .Not_Entry
			}
			tell(t, &x, &u, i)
		}
	}
}
