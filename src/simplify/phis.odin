package simplify

import "core:mem"
import "../ssa"

// `Join_Phis`: concat(p, q) of two phis of one block, which are p1, p2, .. and q1, q2, .. by the way that leads there, is one phi of concat(p1, q1),
// concat(p2, q2), .. These are made at the end of the blocks that the edges come from, where p1 and q1 are computed already. p and q are
// pieces of it. All of this is right for any two phis: in a loop, where p1 can be p itself or q or made from them, it is what p and q
// were the last time, as those arguments are computed before the new phi changes.
//
// It is done only if the two seem to be parts of one number, since else it only makes code longer that has two in it. That is so if on one of
// the edges the concat of the arguments is no operation of its own:
// - they are neighbouring pieces of one value, or
// - they are two other phis of one block, and there is a concat of these in the function, too. In loops inside of each other each phi is an
//   argument of the other one, and what the loops compute need not be put together anywhere.
//
// Two constants say nothing: two numbers that are 0 at first are not one. Nor do two phis of which one is p or q: this is how
// numbers change places.
//
// Three and more parts are concat(concat(p, q), r). Once there is a phi for the first two, that and r are the next pair.
// If p is in two pairs, concat(p, q) and concat(p, r), only one of them becomes a phi. The other one stays a concat of a piece of it and r.

@(private)
join_phis :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	if op_of(f, id) != .Concat do return
	p, q := arg(e, id, 0), arg(e, id, 1)
	if !are_phis_of_one_block(f, p, q) do return
	first, wake := note_pair(e, id, p, q)
	for at := wake; at != 0; at = e.pairs.waiting[at - 1].next do look_again(e, e.pairs.waiting[at - 1].id)
	if !first do return

	edges := len(ssa.args(f, p))
	found := false
	for nth := 0; nth < edges && !found; nth += 1 {
		low, high := arg(e, p, nth), arg(e, q, nth)
		if v, _, _ := neighbours(e, low, high); v != ssa.NO_VALUE {
			found = true
		} else if are_phis_of_one_block(f, low, high) && low != p && low != q && high != p && high != q {
			found = is_pair(e, {low, high}, id)
		}
	}
	// For each edge a concat and a new constant for its high end; then the phi. There is no such constant for the edge that says it.
	if !found || !make_room(e, 2 * edges) do return

	block := f.values[p].block
	arguments := &e.pairs.arguments
	clear(arguments)
	// The new phi is p and q only because of all arguments, so what they rest on is in its basis.
	for nth in 0 ..< edges {
		both := put_together(e, End_Of(f.blocks[block].preds[nth].block), arg(e, p, nth), arg(e, q, nth))
		if _, no_memory := append(arguments, both); no_memory != nil {
			e.no_memory = true
			return
		}
	}
	phi, err := ssa.insert_phi(f, block, f.values[id].bits, arguments[:])
	assert(err == .None)
	instead(e, id, phi)
	instead(e, p, phi, {0, f.values[p].bits})
	instead(e, q, phi, {f.values[p].bits, f.values[q].bits})
}

@(private = "file")
are_phis_of_one_block :: proc(f: ^ssa.Function, p, q: ssa.Value_Id) -> bool {
	return p != q && f.values[p].kind == .Phi && f.values[q].kind == .Phi && f.values[p].block == f.values[q].block
}

// --- which phis are put together ----------------------------------------------------------------
// Whether there is a concat of two phis could be seen from their users, but there can be many, of phis that are arguments of many others. So
// all pairs of this pass are in a table. If a pair is asked for that is not in it yet, who has asked is looked at again once it is. So also in a long
// row of phis, where each needs that the next one is joined, all are done in one pass.
//
// A concat can be gone since it was noted. Then something was changed, and there is another pass with an empty table.

@(private)
Pair_Table :: struct {
	of:        map[[2]ssa.Value_Id]Pair,
	waiting:   [dynamic]Waiting,
	arguments: [dynamic]ssa.Value_Id, // of the new phi, only while it is made
}

@(private)
Pair :: struct {
	id:      ssa.Value_Id, // the first concat, NO_VALUE as long as there is none
	waiting: u32, // the last one in Pair_Table.waiting, counted from 1. 0 if there is none
}

@(private)
Waiting :: struct {
	id:   ssa.Value_Id,
	next: u32, // as in Pair.waiting
}

@(private)
pairs_init :: proc(e: ^Engine) {
	e.pairs.of = make(map[[2]ssa.Value_Id]Pair, mem.Allocator(e.allocator))
	e.pairs.waiting.allocator = e.allocator
	e.pairs.arguments.allocator = e.allocator
}

@(private)
pairs_destroy :: proc(e: ^Engine) {
	delete(e.pairs.of)
	delete(e.pairs.waiting)
	delete(e.pairs.arguments)
}

@(private)
pairs_clear :: proc(e: ^Engine) {
	clear(&e.pairs.of)
	clear(&e.pairs.waiting)
}

// Notes that `id` is concat(p, q). `first` if there was no other one in this pass: only that needs to look for an answer, which is one for all of them.
// `wake` is the list of those that wait for it.
@(private = "file")
note_pair :: proc(e: ^Engine, id, p, q: ssa.Value_Id) -> (first: bool, wake: u32) {
	pair := pair_of(e, {p, q})
	if pair == nil do return
	if pair.id != ssa.NO_VALUE && pair.id != id do return
	pair.id = id
	wake, pair.waiting = pair.waiting, 0
	return true, wake
}

// Whether there is a concat of the two. If not, `asks` is looked at again when there is one.
@(private = "file")
is_pair :: proc(e: ^Engine, phis: [2]ssa.Value_Id, asks: ssa.Value_Id) -> bool {
	pair := pair_of(e, phis)
	if pair == nil do return false
	if pair.id != ssa.NO_VALUE do return true
	if _, no_memory := append(&e.pairs.waiting, Waiting{asks, pair.waiting}); no_memory != nil {
		e.no_memory = true
		return false
	}
	pair.waiting = u32(len(e.pairs.waiting))
	return false
}

// nil if there is no memory.
@(private = "file")
pair_of :: proc(e: ^Engine, phis: [2]ssa.Value_Id) -> ^Pair {
	e.work += 1
	_, pair, _, no_memory := map_entry(&e.pairs.of, phis)
	if no_memory != nil {
		e.no_memory = true
		return nil
	}
	return pair
}
