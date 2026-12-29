// Package simplify makes a function in SSA form shorter without changing what it does. It assumes nothing, so
// this is true in every run of the function.
//
// No effect and no edge is touched: loads, also unused ones, stores, calls, intrinsics, ordered writes, their
// order, the memory they take, and all blocks stay. Every other value may go.
//
// It works on a form that ssa.build has just made. As that always gives the same one, a value that is left has the
// same id as in a second form of the function that stays as it is.
package simplify

import "../ssa"

Stats :: struct {
	unused: int, // values removed as nothing needed them
}

// `f` must have no open edit. After an error, which can only be that there was no memory, it is still a form
// that does the same, but for `validate` a phi can be left that chooses between a value and itself.
// Working memory comes from `allocator`, and is freed.
simplify :: proc(f: ^ssa.Function, allocator := context.allocator) -> (stats: Stats, err: ssa.Edit_Error) {
	ssa.edit_begin(f, allocator) or_return
	defer ssa.edit_end(f)
	stats.unused = ssa.remove_unused(f) or_return
	return
}
