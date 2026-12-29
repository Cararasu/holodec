package simplify

import "../facts"
import "../ssa"

// How rules are applied. A rule looks at one value and says what can take its place; all the rest is done
// here, so that no rule can leave out users, places, origins or what a result rests on.

// Looks at `id`, a value of a block that something uses, and calls `instead` if it applies. Nothing else may change
// the function, but for `ssa.insert`, `ssa.insert_at_end` and `ssa.constant`: it can make values for its answers.
// What it makes and nothing uses then is removed again.
//
// It must read arguments with `arg`, also those of other values, and come to all it looks at that way, from `id` on.
// Then the engine knows what the answer rests on, and when to ask again: once one of the values whose arguments it has
// read gets a new one. What else there is to know of a value, its operation, width, `imm` and place in the order, stays
// the same as long as it is there, and only its users come and go:
// - `id` is looked at again when it has lost a user, unless that was a phi that was trivial. If the answer depends on the users of another value, or if `ssa.replace`
//   refuses it because of a carry that asks about another one, only the next pass over all values asks again. So
//   such an answer is better given when that other value is looked at.
// - A rule about two values that do not use each other must find it from each of the two, as only the one that
//   has changed is looked at again.
// All this is only about time, as the last pass finds nothing any more.
//
// `id` can be a phi, and a rule can look at phis and through them. But for now it cannot answer for one: the
// place of a phi that is replaced must say why it is gone, and there is no reason for that yet but `Trivial_Phis`.
//
// A rule must make something smaller in an order that no other rule of its group makes larger, or the two would
// undo each other for ever.
Rule_Proc :: #type proc(e: ^Engine, id: ssa.Value_Id)

// What a rule says: everything that uses `old` can use `new`, or that piece of it. See `ssa.replace` for what must
// hold.
@(private = "file")
Answer :: struct {
	old, new: ssa.Value_Id,
	piece:    ssa.Piece,
}

// For tests: called after each application of a rule. The edit is open, see `ssa.edit_sync`; when that is done,
// the function is a right form.
After_Rule :: struct {
	call: proc(user: rawptr, f: ^ssa.Function, rule: int), // the rule as a number of its enum
	user: rawptr,
}

// Used up without coming to an end if rules undo each other. Every state in between is a right form, so to stop
// there only leaves the form longer.
ANSWERS_PER_VALUE :: 64

Engine :: struct {
	f:       ^ssa.Function,
	after:   After_Rule,
	left:    int,  // how many more answers may be taken
	stopped: bool, // because of that
	work:    int,  // how many rules were called, arguments read and users looked up; with Edit.work it says how the time grows

	// Of the rule that is running:
	at:        ssa.Value_Id, // what it looks at
	answers:   [dynamic]Answer,
	basis:     facts.Basis_Id, // what the arguments it has looked at rest on, all together
	no_memory: bool,           // for an answer

	// The values to look at, from queue[next] on, in the order they came. Each is there only once.
	queue:   [dynamic]ssa.Value_Id,
	next:    int,
	marks:   [dynamic]Mark, // per value
	lookers: [dynamic]Looker, // of this pass, see `Mark.lookers`
	// For `apply`.
	users:   [dynamic]ssa.Value_Id,
	phis:    [dynamic]ssa.Value_Id,
	unused:  [dynamic]ssa.Value_Id, // what can be so
	lost:    [dynamic]ssa.Value_Id, // what has lost a user
}

@(private)
Mark :: struct {
	queued:  bool,
	// In this pass over the function:
	looks:   u8,  // how often it was put into the queue
	lookers: u32, // the last one in Engine.lookers, counted from 1. 0 if there is none
}

// While a rule looked at the value `by`, it has read an argument of the value whose list this is in.
@(private)
Looker :: struct {
	by:   ssa.Value_Id,
	next: u32, // as in Mark.lookers
}

// So often in one pass. A rule and `ssa.replace` can go over all users or arguments of a value to look at it. With
// thousands of them, which change one after the other, that would be quadratic, and so would be thousands of values that
// all look at one that changes as often. So a pass takes as long as the function is large, and what is left out is for the
// next one. How many passes there are has no such limit: code that wakes a value more often for nothing, again and
// again, takes one for every few of these places.
@(private = "file")
MOST_IN_A_PASS :: 16

// An edit of `f` must be open as long as the engine is used. Needs engine_destroy, also after an error.
engine_init :: proc(e: ^Engine, f: ^ssa.Function, after := After_Rule{}, allocator := context.allocator) -> ssa.Edit_Error {
	e^ = {f = f, after = after, left = ANSWERS_PER_VALUE * len(f.values)}
	e.answers.allocator = allocator
	e.users.allocator = allocator
	e.phis.allocator = allocator
	e.unused.allocator = allocator
	e.lost.allocator = allocator
	e.queue.allocator = allocator
	e.marks.allocator = allocator
	e.lookers.allocator = allocator
	if reserve(&e.queue, len(f.values)) != nil do return .Out_Of_Memory
	return .None
}

engine_destroy :: proc(e: ^Engine) {
	delete(e.answers)
	delete(e.queue)
	delete(e.marks)
	delete(e.lookers)
	delete(e.users)
	delete(e.phis)
	delete(e.unused)
	delete(e.lost)
}

// For a rule: the argument number `nth` of a value. Its answers rest on that of all arguments it has asked for, also
// if they turned out not to matter, and it is asked again when `id` has a new one.
arg :: proc(e: ^Engine, id: ssa.Value_Id, nth: int) -> ssa.Value_Id {
	e.work += 1
	if id != e.at && add_looker(e, id) != .None do e.no_memory = true
	e.basis = facts.basis_union(&e.f.bases, e.basis, ssa.arg_basis(e.f, id, nth))
	return ssa.args(e.f, id)[nth]
}

// For a rule: an answer. It can give several, which are applied in this order. Each must be right by itself, as
// `ssa.replace` can refuse one: if a carry asks about `old`, or if `new` is made from it. Then `old` stays, and the
// others are taken all the same. So the answers for the carries must come before that for what they ask about.
//
// `old` must not be a phi, see `Rule_Proc`. Each `old` can be there only once, and `new` must not be the `old` of
// an answer before it: both would be gone.
instead :: proc(e: ^Engine, old, new: ssa.Value_Id, piece := ssa.Piece{}) {
	assert(e.f.values[old].kind != .Phi, "a rule cannot replace a phi yet")
	if _, err := append(&e.answers, Answer{old, new, piece}); err != nil do e.no_memory = true
}

// Removes what nothing uses and applies the rules of `group`, until none of them finds anything and all is used.
// `applied` counts for each how often it did.
//
// It goes over all values in their order, so that mostly the arguments of a value are done before it is
// looked at, and then over those for which a change can matter, see `apply`. Some can be left out there, see
// `Rule_Proc` and MOST_IN_A_PASS. So all is done again until nothing changes any more; that also finds the phis that only
// use each other by then.
//
// It ends: only an answer that is taken puts something into the queue or leads to another pass, and there are
// at most e.left of those. A refused one changes nothing, as what the rule has made for it is removed again.
run_group :: proc(e: ^Engine, rules: ^[$Rule]Rule_Proc, group: bit_set[Rule], applied: ^[Rule]int) -> ssa.Edit_Error {
	f := e.f
	for changed := !e.stopped; changed; {
		changed = false
		ssa.remove_unused(f) or_return
		for &mark in e.marks do mark = {}
		clear(&e.lookers)
		e.work += len(f.values)
		// All before the first change: a value that is replaced has no next one.
		for block in 0 ..< len(f.blocks) do for list in ssa.Block_List {
			for id := ssa.first_value(f, ssa.Block_Id(block), list); id != ssa.NO_VALUE; id = ssa.next_value(f, id) do enqueue(e, id) or_return
		}
		for e.next < len(e.queue) {
			id := e.queue[e.next]
			e.next += 1
			e.marks[id].queued = false
			for rule in group {
				// It was removed meanwhile, or is an effect whose value nothing uses.
				if f.values[id].users == 0 do break
				clear(&e.answers)
				e.basis = 0
				e.at = id
				e.work += 1
				made := len(f.values)
				rules[rule](e, id)
				if e.no_memory do return .Out_Of_Memory
				if !(apply(e, made) or_return) do continue
				applied[rule] += 1
				changed = true
				if e.after.call != nil do e.after.call(e.after.user, f, int(rule))
				e.left -= 1
				if e.left == 0 {
					e.stopped = true
					return .None
				}
			}
		}
		clear(&e.queue)
		e.next = 0
	}
	return .None
}

// Does what the rule has answered. Then it removes the phis that are trivial, and what nothing uses: of the values from
// `made` on, which the rule and `replace` have made, and of what the replaced ones were computed from. An unused
// carry would be in the way of other answers.
//
// To be looked at again are the values that have a new argument, those from which a rule has read their arguments, and
// what has lost a user, as `replace` can refuse something because of one.
@(private = "file")
apply :: proc(e: ^Engine, made: int) -> (done: bool, err: ssa.Edit_Error) {
	f := e.f
	if len(e.answers) == 0 && made == len(f.values) do return
	clear(&e.users)
	clear(&e.phis)
	clear(&e.unused)
	clear(&e.lost)
	for a in e.answers {
		users, lost := len(e.users), len(e.lost)
		for use := f.values[a.old].users; use != 0; use = f.uses[use].next {
			e.work += 1
			user, _ := ssa.user_value(f.uses[use].user) or_continue
			add(&e.users, user) or_return
		}
		for arg in ssa.args(f, a.old) do add(&e.lost, arg) or_return
		why := ssa.replace(f, a.old, a.new, a.piece, basis = e.basis)
		if why == .None {
			done = true
			continue
		}
		// Not wrong, but not possible. It is not tried again before something else has changed.
		assert(why == .Carry_Asked_For || why == .Cyclic)
		resize(&e.users, users)
		resize(&e.lost, lost)
	}
	for id in e.users do if f.values[id].kind == .Phi do add(&e.phis, id) or_return
	ssa.remove_trivial_phis(f, &e.phis, &e.users) or_return

	// A changed user is no longer needed if it is a division that can be one by 0 no more.
	for id in e.users do add(&e.unused, id) or_return
	for id in e.lost do add(&e.unused, id) or_return
	for i in made ..< len(f.values) do add(&e.unused, ssa.Value_Id(i)) or_return
	ssa.remove_if_unused(f, &e.unused, &e.lost) or_return
	if !done do return // all is as it was

	for i in made ..< len(f.values) do enqueue(e, ssa.Value_Id(i)) or_return
	for id in e.users do enqueue(e, id) or_return
	for id in e.users {
		// Each is used up, as it comes back when it is looked at again. So this takes no longer than the looking did.
		at := e.marks[id].lookers
		e.marks[id].lookers = 0
		for at != 0 {
			e.work += 1
			looker := e.lookers[at - 1]
			enqueue(e, looker.by) or_return
			at = looker.next
		}
	}
	for id in e.lost do enqueue(e, id) or_return
	return
}

@(private = "file")
add :: proc(list: ^[dynamic]ssa.Value_Id, id: ssa.Value_Id) -> ssa.Edit_Error {
	_, no_memory := append(list, id)
	return no_memory == nil ? .None : .Out_Of_Memory
}

// Notes that the rule that is running looks at the arguments of `id`.
@(private = "file")
add_looker :: proc(e: ^Engine, id: ssa.Value_Id) -> ssa.Edit_Error {
	grow_marks(e) or_return
	last := &e.marks[id].lookers
	if last^ != 0 && e.lookers[last^ - 1].by == e.at do return .None // from another argument or rule
	if _, no_memory := append(&e.lookers, Looker{e.at, last^}); no_memory != nil do return .Out_Of_Memory
	last^ = u32(len(e.lookers))
	return .None
}

@(private = "file")
grow_marks :: proc(e: ^Engine) -> ssa.Edit_Error {
	if n := len(e.f.values); len(e.marks) < n {
		// `resize` alone takes exactly what is needed, which copies everything for every new value.
		if n > cap(e.marks) && reserve(&e.marks, max(n, 2 * cap(e.marks))) != nil do return .Out_Of_Memory
		if resize(&e.marks, n) != nil do return .Out_Of_Memory
	}
	return .None
}

@(private = "file")
enqueue :: proc(e: ^Engine, id: ssa.Value_Id) -> ssa.Edit_Error {
	grow_marks(e) or_return
	if e.f.values[id].block == ssa.NO_BLOCK do return .None // a constant, or removed meanwhile
	mark := &e.marks[id]
	if mark.queued || mark.looks == MOST_IN_A_PASS do return .None
	add(&e.queue, id) or_return
	mark.queued = true
	mark.looks += 1
	return .None
}
