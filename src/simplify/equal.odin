package simplify

import "core:container/avl"
import "../ir"
import "../ssa"

// `Equal`: of two values that are the same operation on the same operands, the one that is always computed first can stand
// for both, as an operation gives nothing but its result. Not a load, as something can have been written or
// have changed in between, and not an Undefined, which can be anything each time. A division by 0 has ended the run at
// the first one already, so the second one can go.
//
// All operations looked at so far are in a tree, sorted by what they do and then by their block. The blocks have the numbers
// of ssa.Dominators, where those that one dominates are the ones right behind it. For each operation there is at most one value
// per block in the tree, and none in a block that is dominated by that of another: that would have been replaced.
// So of all equal values before a new one only the last can dominate it, and those that it dominates are the next ones.
// It takes a few steps in a tree to find them, however many equal values there are on ways beside each other.

@(private)
Equal_Table :: struct {
	seen: avl.Tree(Seen),
}

@(private = "file")
Operation :: struct {
	args: [3]ssa.Value_Id, // the first two in the order of their ids if they can be swapped
	imm:  u64,
	code: ir.Op_Code,
	bits: u8,
}

@(private)
Seen :: struct {
	using what: Operation, // what `id` was when it was put in
	block:      u32,       // the number of its block in `doms.first`
	id:         ssa.Value_Id,
}

@(private)
equal_init :: proc(e: ^Engine) { avl.init_cmp(&e.equal.seen, compare_seen, e.allocator) }

@(private)
equal_destroy :: proc(e: ^Engine) { avl.destroy(&e.equal.seen) }

// It finds a pair from both sides, as only the one that has changed is looked at again.
//
// The arguments of the other value are read without `arg` as long as it is not clear that it is an equal one. If they
// change later, that value is looked at again itself.
@(private)
equal :: proc(e: ^Engine, id: ssa.Value_Id) {
	f, t := e.f, &e.equal
	what, ok := operation_of(f, id)
	if !ok do return
	block := f.values[id].block
	rank := e.doms.rank[block]
	at := e.doms.first[rank]
	end := at + e.doms.size[rank] // of the blocks that this one dominates

	node, inserted, no_memory := avl.find_or_insert(&t.seen, Seen{what, at, id})
	if no_memory != nil {
		e.no_memory = true
		return
	}
	if !inserted && node.value.id != id {
		// There is one in this block. If it is still one, no other before or behind it has to do with this block.
		other, still := node.value.id, is_still(f, node.value)
		if still && ssa.is_computed_before(f, &e.doms, other, id) {
			answer_equal(e, id, other)
			return
		}
		node.value.id = id
		if still {
			answer_equal(e, other, id)
			return
		}
	}

	before := avl.iterator_from_pos(&t.seen, node, .Backward)
	avl.iterator_next(&before) // the node itself
	// Only the last one: if it is no equal value any more, none before it dominates this block, as that would dominate the last
	// one as well and have taken its place. One that is about to be looked at again finds this one itself.
	if other, any := avl.iterator_next(&before); any && other.value.what == what && is_still(f, other.value) {
		if ssa.dominates(&e.doms, f.values[other.value.id].block, block) {
			answer_equal(e, id, other.value.id)
			avl.remove(&t.seen, node)
			return
		}
	}
	behind := avl.iterator_from_pos(&t.seen, node, .Forward)
	avl.iterator_next(&behind)
	for other in avl.iterator_next(&behind) {
		e.work += 1
		if other.value.what != what || other.value.block >= end do break
		if is_still(f, other.value) do answer_equal(e, other.value.id, id)
		avl.iterator_remove(&behind)
	}
}

// All arguments of both are what makes them equal.
@(private = "file")
answer_equal :: proc(e: ^Engine, old, new: ssa.Value_Id) {
	for id in ([2]ssa.Value_Id{old, new}) do for nth in 0 ..< int(e.f.values[id].n_args) do arg(e, id, nth)
	instead(e, old, new)
}

// Not ok for what can give something else the next time.
@(private = "file")
operation_of :: proc(f: ^ssa.Function, id: ssa.Value_Id) -> (what: Operation, ok: bool) {
	v := &f.values[id]
	if v.kind != .Op || v.code == .Load || v.code == .Store || v.code == .Undefined do return
	what = {imm = v.imm, code = v.code, bits = v.bits}
	copy(what.args[:], ssa.args(f, id))
	if is_commutative(v.code) && what.args[0] > what.args[1] do what.args.xy = what.args.yx
	return what, true
}

// Whether the value is there and does what it did when it was put into the tree. Its arguments can have been replaced; then
// it is in the tree again, or will be.
@(private = "file")
is_still :: proc(f: ^ssa.Function, seen: Seen) -> bool {
	what, ok := operation_of(f, seen.id)
	return ok && what == seen.what
}

@(private = "file")
compare_seen :: proc(a, b: Seen) -> avl.Ordering {
	order :: proc(a, b: u64) -> avl.Ordering { return a < b ? .Less : a > b ? .Greater : .Equal }
	for arg, i in a.args do if arg != b.args[i] do return order(u64(arg), u64(b.args[i]))
	if a.imm != b.imm do return order(a.imm, b.imm)
	if a.code != b.code do return order(u64(a.code), u64(b.code))
	if a.bits != b.bits do return order(u64(a.bits), u64(b.bits))
	return order(u64(a.block), u64(b.block))
}
