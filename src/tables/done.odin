// Remembers calculations. Functions can share the code before a jump, and one is asked again when other code of it has changed. To try all
// values of an index then takes much more time than everything else, and mostly it is the same calculation as before: that was so for 10678 of
// 13699 in 304 test programs.
package tables

import "base:runtime"
import "core:slice"
import "../ssa"

// What came out of the calculations of all searches with it. They must be in the same block store, and the file must not change.
Done :: struct {
	results:   map[string]Calculated, // by what `write_calculation` gives
	allocator: runtime.Allocator,
}

// Nothing is freed one by one, so it should be the allocator of an arena.
done_init :: proc(d: ^Done, allocator: runtime.Allocator) {
	d^ = {results = make(map[string]Calculated, allocator), allocator = allocator}
}

@(private = "file")
Calculated :: struct {
	refusal:      Refusal,
	targets:      []u64,
	only_type:    bool,
	walked, work: int, // what it took of the budgets of the whole search
}

// `calculate`, or what it gave the last time for the same calculation. The budgets are no part of that: how much is left depends on what
// the search has done before. So what has failed for that reason is not remembered, and nothing is taken from here if there is not enough left
// to do it again. With enough, all goes the same way, as each budget is only ever compared with its limit.
@(private)
calculate_once :: proc(x: ^Search, conditions: []Condition, cone: []ssa.Value_Id) -> (targets: []u64, refusal: Refusal) {
	if x.done == nil do return calculate(x, conditions, cone)
	text := write_calculation(x, conditions)
	if r, known := x.done.results[text]; known && x.walked + r.walked <= MAX_WALK && x.work + r.work <= MAX_WORK {
		x.walked += r.walked
		x.work += r.work
		x.only_type = r.only_type
		return r.targets, r.refusal
	}
	walked, work := x.walked, x.work
	targets, refusal = calculate(x, conditions, cone)
	if refusal == .Too_Long do return
	context.allocator = x.done.allocator
	x.done.results[string(slice.clone(transmute([]u8)text))] = {refusal, slice.clone(targets), x.only_type, x.walked - walked, x.work - work}
	return
}

// The whole calculation as bytes, the same for two that are the same. Two different ones must never give the same, or a jump would get the list of
// another one. `calculate` starts from
// - the target and the conditions, in their order, each with the edge that leads to the jump;
// - what these values are computed from, up to what is unknown, as also what is loaded from data memory. A value is named by its place in the text, as its id is
//   another one in each form. Two unknowns with the same number of bits differ in nothing but that;
// - which of them `settle` has found to be a number, and which one. That is all that is left of the assumptions and the facts about registers;
// - whether a condition was left out, and Search.any_size.
// All else that it reads in Search and Condition was computed from these: the bits that matter, what varies, the cones, the parts, the unknowns and
// their order, Condition.loads and Condition.vague. The list of what was left out, the assumptions that are needed and the unknown ways only
// go into the Result, which `attempt` makes each time. What is read from the file is the same for all.
@(private = "file")
write_calculation :: proc(x: ^Search, conditions: []Condition) -> string {
	Text :: struct {
		bytes:  [dynamic]u8,
		places: map[ssa.Value_Id]u64,
	}
	number :: proc(t: ^Text, v: u64) {
		v := v
		append(&t.bytes, ..(^[8]u8)(&v)[:])
	}
	// The arguments come first, also those that `inputs` leaves out: x - x is computed from them.
	write :: proc(x: ^Search, t: ^Text, root: ssa.Value_Id) {
		stack := make([dynamic]Frame)
		append(&stack, Frame{id = root})
		for len(stack) > 0 {
			top := &stack[len(stack) - 1]
			id := top.id
			v := &x.f.values[id]
			from: []ssa.Value_Id
			if v.kind == .Op && kind_of(x, id) == .Computed do from = ssa.args(x.f, id)[v.code == .Load ? 1 : 0:] // without the memory
			if id not_in t.places && top.next < len(from) {
				top.next += 1
				append(&stack, Frame{id = from[top.next - 1]})
				continue
			}
			pop(&stack)
			if id in t.places do continue
			t.places[id] = u64(len(t.places))
			is_known := x.state[id] == .Known
			append(&t.bytes, u8(v.kind), u8(v.code), v.bits, u8(is_known), u8(len(from)))
			number(t, v.kind == .Const || len(from) > 0 ? v.imm : 0)
			number(t, is_known ? x.env[id] : 0)
			for arg in from do number(t, t.places[arg])
		}
	}

	t := Text{bytes = make([dynamic]u8), places = make(map[ssa.Value_Id]u64)}
	write(x, &t, x.target)
	for &c in conditions do write(x, &t, c.value)
	// From here on, the end says where everything is.
	number(&t, t.places[x.target])
	for &c in conditions {
		is_switch := c.term.kind == .Switch
		number(&t, t.places[c.value])
		number(&t, u64(is_switch))
		number(&t, is_switch ? c.term.cases[c.slot] : u64(c.slot))
	}
	number(&t, u64(len(conditions)))
	number(&t, u64(x.any_size) | u64(len(x.left_out) > 0) << 1)
	return string(t.bytes[:])
}
