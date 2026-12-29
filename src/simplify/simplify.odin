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
	applied:    [Rule]int, // how often
	not_joined: [Not_Joined]int, // how many parts of sums are apart once all are joined that can be, and why
	unused:     int, // values removed as nothing needed them, also those that were made on the way
	// The rules had not come to an end after ANSWERS_PER_VALUE for each value, which must not happen. The form is a right one.
	stopped:    bool,
	work:       int, // how much was gone over; it says how the time grows with the size of a function without a clock
}

// `f` must have no open edit. After an error, which can only be that there was no memory, it is still a form
// that does the same, but for `validate` a phi can be left that chooses between a value and itself.
// Working memory comes from `allocator`, and is freed.
//
// Tests can leave out rules, and look at the form after each application of one, see `After_Rule`.
simplify :: proc(f: ^ssa.Function, allocator := context.allocator, rules := ~bit_set[Rule]{}, after := After_Rule{}) -> (stats: Stats, err: ssa.Edit_Error) {
	ssa.edit_begin(f, allocator) or_return
	defer ssa.edit_end(f)
	e: Engine
	defer engine_destroy(&e)
	engine_init(&e, f, after, allocator) or_return
	last: bit_set[Rule]
	for stage, i in STAGES {
		group := stage & rules
		// Before the borrow between two parts becomes a comparison.
		if i == len(STAGES) - 1 {
			stats.not_joined = count_not_joined(&e)
			if e.no_memory do err = .Out_Of_Memory
			if err != .None do break
		}
		if i > 0 && group == last do continue // all is done already
		err = run_group(&e, &rule_procs, group, &stats.applied)
		if err != .None do break
		last = group
	}
	stats.unused, stats.stopped, stats.work = e.removed, e.stopped, e.work + f.edit.work
	return
}
