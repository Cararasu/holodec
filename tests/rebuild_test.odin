package tests

import "core:slice"
import "core:testing"
import "../src/avr"
import "../src/facts"
import "../src/functions"

// Which functions functions.update builds again after a fact has changed. `settle` (in
// no_return_test.odin) also compares every result with that of a new analysis.

@(private = "file")
RET :: u16(0x9508)
@(private = "file")
NOP :: u16(0x0000)
@(private = "file")
ICALL :: u16(0x9509)
@(private = "file")
rcall :: proc(at, to: u64) -> u16 { return 0xD000 | u16((i64(to) - i64(at) - 2) / 2) & 0xFFF }
@(private = "file")
rjmp :: proc(at, to: u64) -> u16 { return 0xC000 | u16((i64(to) - i64(at) - 2) / 2) & 0xFFF }

// Updates, and expects exactly the functions in `built` (sorted) to be built. The others must
// be the ones from before: same build count, same memory.
@(private = "file")
expect_built :: proc(t: ^testing.T, x: ^Claim_Prog, built: []u64, loc := #caller_location) {
	Before :: struct {
		builds: int,
		blocks: rawptr,
	}
	before := make(map[u64]Before, context.temp_allocator)
	for f in x.a.fns.list do before[f.entry] = {f.builds, raw_data(f.blocks)}
	settle(t, x, loc)
	testing.expectf(t, slice.equal(x.a.built[:], built), "built %x, want %x", x.a.built[:], built, loc = loc)
	for f in x.a.fns.list {
		if slice.contains(built, f.entry) do continue
		testing.expectf(t, before[f.entry] == {f.builds, raw_data(f.blocks)}, "function 0x%x was not kept", f.entry, loc = loc)
	}
}

@(private = "file")
set_entry :: proc(t: ^testing.T, x: ^Claim_Prog, addr: u64, is_entry: bool, loc := #caller_location) {
	_, err := facts.set_user(&x.fs, facts.make_key(.Function_Entry, facts.code(addr)), facts.Entry_Info{is_entry = is_entry})
	testing.expect_value(t, err, facts.Error.None, loc = loc)
}

// 0x100  R:  rcall A
// 0x102      ret
// 0x104  A:  rcall C
// 0x106      ret
// 0x108  B:  rcall D
// 0x10a      ret
// 0x10c  C:  nop
// 0x10e      ret
// 0x110  D:  ret
// 0x112  R2: rcall A2
// 0x114      ret
// 0x116  A2: rcall C
// 0x118  L:  rjmp L
@(private = "file")
R, A, B, C, D, R2, A2 :: u64(0x100), u64(0x104), u64(0x108), u64(0x10c), u64(0x110), u64(0x112), u64(0x116)

@(private = "file")
two_trees_init :: proc(t: ^testing.T, x: ^Claim_Prog, loc := #caller_location) {
	claim_prog_init(t, x, {
		rcall(R, A), RET,
		rcall(A, C), RET,
		rcall(B, D), RET,
		NOP, RET,
		RET,
		rcall(R2, A2), RET,
		rcall(A2, C), rjmp(0x118, 0x118),
	}, {R, B, R2}, loc = loc)
	expect_built(t, x, {R, A, B, C, D, R2, A2}, loc)
	expect_claims(t, x, {R2, A2}, loc)
}

// The exit criterion of roadmap 2.2.
@(test)
no_return_change_rebuilds_only_affected_functions :: proc(t: ^testing.T) {
	x: Claim_Prog
	two_trees_init(t, &x)
	defer claim_prog_destroy(&x)
	lifted := len(x.f.store.instrs)
	// R2 was built twice, the second time with the claim on A2.
	for f in x.a.fns.list do testing.expect_value(t, f.builds, f.entry == R2 ? 2 : 1)

	// A and A2 call C. R calls A, which now does not return. A2 did not return before, so its
	// claim stays the same and R2 is not touched.
	user := user_says(t, &x, C, true)
	expect_built(t, &x, {R, A, A2})
	expect_claims(t, &x, {R, A, R2, A2})
	testing.expect(t, 0x102 not_in x.a.discovery.block_at && 0x106 not_in x.a.discovery.block_at)

	testing.expect_value(t, facts.disable(&x.fs, user), facts.Error.None)
	expect_built(t, &x, {R, A, A2})
	expect_claims(t, &x, {R2, A2})
	testing.expect(t, 0x102 in x.a.discovery.block_at && 0x106 in x.a.discovery.block_at)
	testing.expect_value(t, len(x.f.store.instrs), lifted)
	for f in x.a.fns.list {
		affected := f.entry == R || f.entry == A || f.entry == A2
		testing.expect_value(t, f.builds, affected ? 3 : f.entry == R2 ? 2 : 1)
	}
}

@(test)
rebuild_nothing_when_nothing_changed :: proc(t: ^testing.T) {
	x: Claim_Prog
	two_trees_init(t, &x)
	defer claim_prog_destroy(&x)
	discoveries, generation := x.a.discoveries, x.fs.generation
	expect_built(t, &x, {})
	testing.expect_value(t, x.a.discoveries, discoveries)
	testing.expect_value(t, x.fs.generation, generation)
}

// A changed fact that nobody has read, and one that changes no winner.
@(test)
rebuild_nothing_for_unrelated_facts :: proc(t: ^testing.T) {
	x: Claim_Prog
	two_trees_init(t, &x)
	defer claim_prog_destroy(&x)
	_, err := facts.set_user(&x.fs, facts.make_key(.Stack_Delta, facts.function(C)), facts.Stack_Delta_Info{delta = 0})
	testing.expect_value(t, err, facts.Error.None)
	discoveries := x.a.discoveries
	expect_built(t, &x, {})
	testing.expect_value(t, x.a.discoveries, discoveries)
	_, err = facts.add(&x.fs, no_return_key(A2), facts.No_Return_Info{no_return = false}, .Heuristic)
	testing.expect_value(t, err, facts.Error.None)
	facts.retract_by_producer(&x.fs, x.a.producer) // R2 reads the claim on A2, which gets a new id
	expect_built(t, &x, {R2})
}

// Nobody calls R2, so nobody reads its claim and no read set is stale without it.
@(test)
rebuild_nothing_for_a_lost_claim :: proc(t: ^testing.T) {
	x: Claim_Prog
	two_trees_init(t, &x)
	defer claim_prog_destroy(&x)
	testing.expect_value(t, facts.retract(&x.fs, claim_id(&x, R2)), facts.Error.None)
	expect_built(t, &x, {})
	expect_claims(t, &x, {R2, A2})
}

@(test)
rebuild_new_entry_inside_function :: proc(t: ^testing.T) {
	// 0x100  A: rjmp X
	// 0x102  U: ret
	// 0x104  X: ret
	X :: u64(0x104)
	x: Claim_Prog
	claim_prog_init(t, &x, {rjmp(0x100, X), RET, RET}, {0x100, 0x102})
	defer claim_prog_destroy(&x)
	expect_built(t, &x, {0x100, 0x102})
	testing.expect_value(t, len(x.a.fns.list[0].calls), 0)

	set_entry(t, &x, X, true)
	expect_built(t, &x, {0x100, X})
	testing.expect(t, slice.equal(x.a.fns.list[0].calls[:], []functions.Call{{0x100, X, true}}))

	set_entry(t, &x, X, false)
	expect_built(t, &x, {0x100})
	expect_entries(t, &x, {0x100, 0x102})
	testing.expect_value(t, len(x.a.fns.list[0].calls), 0)
	testing.expect_value(t, x.a.fns.list[0].builds, 3)
	testing.expect_value(t, x.a.fns.list[1].builds, 1)
}

// Dropping a function that nobody reaches builds nothing, but the indices behind it move.
@(test)
rebuild_nothing_for_a_dropped_function :: proc(t: ^testing.T) {
	x: Claim_Prog
	two_trees_init(t, &x)
	defer claim_prog_destroy(&x)
	set_entry(t, &x, B, false)
	expect_built(t, &x, {})
	expect_entries(t, &x, {R, A, C, R2, A2})
	expect_claims(t, &x, {R2, A2})
	set_entry(t, &x, B, true)
	expect_built(t, &x, {B, D})
}

// M calls itself or X, whichever the pointer says. As long as M seems not to return, the solver
// has to ask whether X does. In the end M returns, and M's own artifact does not read the
// answer for X: the first target that returns decides. So nothing is stale when the user
// denies that X returns, but M must be solved again.
@(test)
rebuild_solves_again_what_only_the_solver_read :: proc(t: ^testing.T) {
	// 0x100  M: icall {M, X}
	// 0x102     ret
	// 0x104  X: ret
	M, X :: u64(0x100), u64(0x104)
	x: Claim_Prog
	claim_prog_init(t, &x, {ICALL, RET, RET}, {M, X})
	defer claim_prog_destroy(&x)
	_, err := facts.set_user(&x.fs, facts.make_key(.Call_Target, facts.call_site(M)), facts.Targets{addrs = {M, X}, complete = true})
	testing.expect_value(t, err, facts.Error.None)
	expect_built(t, &x, {M, X})
	expect_claims(t, &x, {})
	testing.expect(t, no_return_key(X) not_in x.a.fns.list[0].reads.points)

	user_says(t, &x, X, true)
	expect_built(t, &x, {M}) // it reads its own claim
	expect_claims(t, &x, {M})
}

// F and G call each other only once E returns, and then each does not return because of the
// other. Neither is claimed if they are solved one by one.
@(test)
rebuild_solves_a_new_cycle_as_a_whole :: proc(t: ^testing.T) {
	// 0x100  F: rcall G
	// 0x102     ret
	// 0x104  G: icall, targets given by the user: {E}, then {F}
	// 0x106     ret
	// 0x108  E: ret
	F, G, E :: u64(0x100), u64(0x104), u64(0x108)
	x: Claim_Prog
	claim_prog_init(t, &x, {rcall(F, G), RET, ICALL, RET, RET}, {F, G, E})
	defer claim_prog_destroy(&x)
	key := facts.make_key(.Call_Target, facts.call_site(G))
	for target in ([]u64{E, F, E}) {
		_, err := facts.set_user(&x.fs, key, facts.Targets{addrs = {target}, complete = true})
		testing.expect_value(t, err, facts.Error.None)
		settle(t, &x)
		if target == F do expect_claims(t, &x, {F, G})
		else do expect_claims(t, &x, {})
	}
}

// Contradictions make update start without the old claims, but only after a change, and it
// notices repeating claims at once instead of trying as many passes as there are functions.
@(test)
rebuild_contradiction_costs_few_passes :: proc(t: ^testing.T) {
	// 0x100  G: rcall X        the user: T does not return, and it is no entry
	// 0x102     rcall T
	// 0x104     ret
	// 0x106  X: rjmp A
	// 0x108  A: rjmp T
	// 0x10a  T: ret
	// 0x10c  20 functions that return
	T :: u64(0x10a)
	words := make([dynamic]u16, context.temp_allocator)
	append(&words, rcall(0x100, 0x106), rcall(0x102, T), RET, rjmp(0x106, 0x108), rjmp(0x108, T))
	seeds := make([dynamic]u64, context.temp_allocator)
	append(&seeds, 0x100, 0x108)
	for i in u64(0) ..= 20 {
		append(&words, RET)
		if i > 0 do append(&seeds, T + 2 * i)
	}
	x: Claim_Prog
	claim_prog_init(t, &x, words[:], seeds[:])
	defer claim_prog_destroy(&x)
	user_says(t, &x, T, true)
	user_denies_entry(t, &x, T)
	expect_fallback(t, &x)
	testing.expect_value(t, x.a.discoveries, 3) // two passes until the claims repeat, one without claims
	for f in x.a.fns.list do testing.expect(t, f.entry <= T || f.builds == 1)

	// Another change, and only the functions that have to do with the contradiction are built.
	user_says(t, &x, T + 2, false)
	settled := x.a.discoveries
	testing.expect_value(t, update_checked(t, &x).kind, functions.Update_Error_Kind.Not_Converged)
	testing.expect(t, x.a.discoveries <= settled + 3)
	testing.expectf(t, len(x.a.built) > 0 && slice.last(x.a.built[:]) <= T, "built %x", x.a.built[:])
}

// Every update is compared with a new analysis by `settle`; here on a real program, with
// changes that reach far.
@(test)
rebuild_matches_fresh_analysis :: proc(t: ^testing.T) {
	x: Claim_Prog
	defer claim_prog_destroy(&x)
	facts.store_init(&x.fs)
	functions.analysis_init(&x.a, &x.fs)
	if !testing.expect(t, fixture_init_hex(&x.f, MEDIA_UNIT_FW), "media_unit_fw.hex does not load") do return
	media_unit_fw_facts(t, &x.f, &x.fs)
	settle(t, &x)
	testing.expect_value(t, len(x.a.built), len(x.a.fns.list))
	all := len(x.a.fns.list)

	callees := make([dynamic]u64, context.temp_allocator)
	for start in x.a.discovery.functions do if start.call_target do append(&callees, start.addr)
	slice.sort(callees[:])
	if !testing.expect(t, len(callees) >= 5) do return

	users: [5]facts.Fact_Id
	for &user, i in users {
		user = user_says(t, &x, callees[i], true)
		settle(t, &x)
		testing.expectf(t, len(x.a.built) < all / 2, "%d of %d functions built", len(x.a.built), all)
	}
	for user in users {
		testing.expect_value(t, facts.disable(&x.fs, user), facts.Error.None)
		settle(t, &x)
		testing.expectf(t, len(x.a.built) < all / 2, "%d of %d functions built", len(x.a.built), all)
	}
	testing.expect_value(t, len(x.a.fns.list), all)

	vectors, _ := avr.vector_table_entries(&x.f.bin.memory, &x.f.cfg)
	defer delete(vectors)
	if !testing.expect(t, len(vectors) > 0) do return
	user_denies_entry(t, &x, vectors[0])
	settle(t, &x)
	testing.expect(t, vectors[0] not_in x.a.fns.index)
}
