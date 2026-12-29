package tests

import "core:fmt"
import "core:log"
import "core:math/rand"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"
import "../src/arch"
import "../src/facts"
import "../src/ir"
import "../src/simplify"
import "../src/ssa"

// How package simplify applies rules, whatever they are: with made-up rules, some of them bad, on small functions of
// a made-up architecture.

@(private = "file")
Toy :: enum {
	Neutral,    // x + 0 -> x
	Double,     // x + x -> x << 1, a value that it inserts
	Low,        // extract of the low part of a concat -> that part, or a piece of it
	To_Sub,     // x + k -> x - -k
	To_Add,     // and back, so these two never end
	No_Carry,   // a carry -> 0
	Any_To_C,   // any sum -> c at the entry, which is wrong, and refused if a carry asks about it
	In_Circles, // x + y -> not (x + y), which is always refused
	Watch,      // counts how often a negation is looked at
	Look,       // counts how often each value is looked at
	Same_Xor,   // x ^ x -> 0
	And_Zero,   // x & 0 -> 0
	Carry_Of_0, // the carry of x + 0 -> 0, so it looks at the argument of an argument
	Litter,     // makes not x for x & y, but no answer
	Deep,       // x & y -> 0 if x is not (- b at the entry), so it looks three deep. That is wrong
	Far,        // reads the first argument of the first argument, and has no answer
	Not_Of_0,   // not of a phi whose arguments are all 0 or x & 0 -> ~0, so it looks at arguments from other blocks
	Trail,      // notes each negation it looks at, and reads the first argument of its argument
	Several,    // for x ^ 5 -> x, any sum -> c at the entry, and x -> its argument, in this order
}

@(private = "file", thread_local)
watched: int
@(private = "file", thread_local)
looks: []int // per value
@(private = "file", thread_local)
trail: [dynamic]ssa.Value_Id

@(private = "file")
toys := [Toy]simplify.Rule_Proc{
	.Neutral = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		if !is_op(e.f, id, .Add) do return
		x, y := simplify.arg(e, id, 0), simplify.arg(e, id, 1)
		if v := e.f.values[y]; v.kind == .Const && v.imm == 0 do simplify.instead(e, id, x)
	},
	.Double = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		if !is_op(e.f, id, .Add) do return
		x, y := simplify.arg(e, id, 0), simplify.arg(e, id, 1)
		if x != y do return
		bits := e.f.values[id].bits
		simplify.instead(e, id, simplify.insert(e, .Shl, bits, {x, ssa.constant(e.f, 1, bits)}))
	},
	.Low = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		if !is_op(e.f, id, .Extract) do return
		pair := simplify.arg(e, id, 0)
		if !is_op(e.f, pair, .Concat) do return
		low := simplify.arg(e, pair, 0)
		v := e.f.values[id]
		if v.imm + u64(v.bits) <= u64(e.f.values[low].bits) do simplify.instead(e, id, low, {u8(v.imm), v.bits})
	},
	.To_Sub = proc(e: ^simplify.Engine, id: ssa.Value_Id) { negate(e, id, .Add, .Sub) },
	.To_Add = proc(e: ^simplify.Engine, id: ssa.Value_Id) { negate(e, id, .Sub, .Add) },
	.No_Carry = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		if is_op(e.f, id, .Carry) do simplify.instead(e, id, ssa.constant(e.f, 0, 1))
	},
	.Any_To_C = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		if is_op(e.f, id, .Add) do simplify.instead(e, id, place(e.f, .Entry, START, C))
	},
	.In_Circles = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		if !is_op(e.f, id, .Add) do return
		new, _ := ssa.insert_at_end(e.f, e.f.values[id].block, .Not, e.f.values[id].bits, {id})
		simplify.instead(e, id, new)
	},
	.Watch = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		if is_op(e.f, id, .Neg) do watched += 1
	},
	.Look = proc(e: ^simplify.Engine, id: ssa.Value_Id) { if int(id) < len(looks) do looks[id] += 1 },
	.Same_Xor = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		if is_op(e.f, id, .Xor) && simplify.arg(e, id, 0) == simplify.arg(e, id, 1) do simplify.instead(e, id, ssa.constant(e.f, 0, e.f.values[id].bits))
	},
	.And_Zero = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		if is_op(e.f, id, .And) && is_zero(e.f, simplify.arg(e, id, 1)) do simplify.instead(e, id, ssa.constant(e.f, 0, e.f.values[id].bits))
	},
	.Carry_Of_0 = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		if !is_op(e.f, id, .Carry) do return
		sum := simplify.arg(e, id, 0)
		if is_op(e.f, sum, .Add) && is_zero(e.f, simplify.arg(e, sum, 1)) do simplify.instead(e, id, ssa.constant(e.f, 0, 1))
	},
	.Litter = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		if is_op(e.f, id, .And) do simplify.insert(e, .Not, e.f.values[id].bits, {simplify.arg(e, id, 0)})
	},
	.Deep = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		if !is_op(e.f, id, .And) do return
		not := simplify.arg(e, id, 0)
		if !is_op(e.f, not, .Not) do return
		neg := simplify.arg(e, not, 0)
		if !is_op(e.f, neg, .Neg) do return
		if simplify.arg(e, neg, 0) == place(e.f, .Entry, START, B) do simplify.instead(e, id, ssa.constant(e.f, 0, e.f.values[id].bits))
	},
	.Far = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		if len(ssa.args(e.f, id)) == 0 do return
		x := simplify.arg(e, id, 0)
		if len(ssa.args(e.f, x)) > 0 do simplify.arg(e, x, 0)
	},
	.Not_Of_0 = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		if !is_op(e.f, id, .Not) do return
		phi := simplify.arg(e, id, 0)
		if e.f.values[phi].kind != .Phi do return
		for nth in 0 ..< len(ssa.args(e.f, phi)) {
			x := simplify.arg(e, phi, nth)
			if !is_zero(e.f, x) && !(is_op(e.f, x, .And) && is_zero(e.f, simplify.arg(e, x, 1))) do return
		}
		simplify.instead(e, id, ssa.constant(e.f, ~u64(0), e.f.values[id].bits))
	},
	.Trail = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		if !is_op(e.f, id, .Neg) do return
		append(&trail, id)
		x := simplify.arg(e, id, 0)
		if len(ssa.args(e.f, x)) > 0 do simplify.arg(e, x, 0)
	},
	.Several = proc(e: ^simplify.Engine, id: ssa.Value_Id) {
		f := e.f
		if !is_op(f, id, .Xor) || f.values[simplify.arg(e, id, 1)].imm != 5 do return
		x := simplify.arg(e, id, 0)
		simplify.instead(e, id, x)
		for v, i in f.values do if v.kind == .Op && v.code == .Add do simplify.instead(e, ssa.Value_Id(i), place(f, .Entry, START, C))
		simplify.instead(e, x, simplify.arg(e, x, 0))
	},
}

@(private = "file")
is_op :: proc(f: ^ssa.Function, id: ssa.Value_Id, code: ir.Op_Code) -> bool {
	return f.values[id].kind == .Op && f.values[id].code == code
}

@(private = "file")
is_zero :: proc(f: ^ssa.Function, id: ssa.Value_Id) -> bool { return f.values[id].kind == .Const && f.values[id].imm == 0 }

@(private = "file")
negate :: proc(e: ^simplify.Engine, id: ssa.Value_Id, from, to: ir.Op_Code) {
	if !is_op(e.f, id, from) do return
	x, y := simplify.arg(e, id, 0), simplify.arg(e, id, 1)
	v := e.f.values[y]
	if v.kind != .Const do return
	simplify.instead(e, id, simplify.insert(e, to, v.bits, {x, ssa.constant(e.f, -v.imm, v.bits)}))
}

// --- the made-up architecture ------------------------------------------------------------------

@(private = "file")
B :: arch.Reg_Id(0)
@(private = "file")
C :: arch.Reg_Id(1)
@(private = "file")
W :: arch.Reg_Id(2) // 16 bits
@(private = "file")
Z :: arch.Reg_Id(3) // a flag
@(private = "file")
SP :: arch.Reg_Id(4) // 16 bits
@(private = "file")
I :: arch.Reg_Id(5) // a flag, and memory accesses stay before or after a write of it

@(private = "file")
fake_registers := [6]arch.Register{
	{"b", 8, arch.REG_NONE, 0, false, false},
	{"c", 8, arch.REG_NONE, 0, false, false},
	{"w", 16, arch.REG_NONE, 0, false, false},
	{"z", 1, arch.REG_NONE, 0, false, false},
	{"sp", 16, arch.REG_NONE, 0, false, false},
	{"i", 1, arch.REG_NONE, 0, false, true},
}

@(private = "file")
START :: MADE_UP_START

@(private = "file")
Case :: Made_Up
@(private = "file")
case_destroy :: proc(c: ^Case) { made_up_destroy(c) }
@(private = "file")
expect_valid :: proc(t: ^testing.T, c: ^Case, loc := #caller_location) -> bool { return made_up_valid(t, c, loc) }
@(private = "file")
case_init :: proc(t: ^testing.T, c: ^Case, code: [][]ir.Op, loc := #caller_location) -> bool { return made_up_init(t, c, fake_registers[:], SP, code, loc) }

@(private = "file")
r :: proc(id: arch.Reg_Id) -> ir.Operand { return ir.reg(id, fake_registers[id].bits) }
@(private = "file")
k :: proc(v: u64, bits: u8 = 8) -> ir.Operand { return ir.imm(v, bits) }
@(private = "file")
op :: proc(code: ir.Op_Code, dst, a: ir.Operand, b := ir.Operand{}) -> ir.Op { return {code = code, dst = dst, a = a, b = b} }
@(private = "file")
ret :: proc() -> ir.Op { return {code = .Jump, a = r(SP), hint = .Return} }

@(private = "file")
place :: proc(f: ^ssa.Function, kind: ssa.Place_Kind, addr: u64, reg: arch.Reg_Id) -> ssa.Value_Id {
	p, ok := ssa.find_place(f, kind, addr, reg)
	return ok ? p.value : ssa.NO_VALUE
}

@(private = "file")
Outcome :: struct {
	applied: [Toy]int,
	stopped: bool,
	seen:    [Toy]int, // by the hook, which must see each application
	err:     ssa.Edit_Error,
	work:    int,
}

// Runs a group of rules and validates the form after every application. Then nothing is unused, and no rule finds anything
// any more. With `left`, only so many answers may be taken.
@(private = "file")
apply_toys :: proc(t: ^testing.T, c: ^Case, group: bit_set[Toy], check := true, left := 0, allocator := context.allocator, loc := #caller_location) -> (x: Outcome) {
	Seen :: struct {
		t: ^testing.T,
		c: ^Case,
		x: ^Outcome,
	}
	seen := Seen{t, c, &x}
	after := simplify.After_Rule{user = &seen, call = proc(user: rawptr, f: ^ssa.Function, rule: int) {
		s := (^Seen)(user)
		s.x.seen[Toy(rule)] += 1
		ssa.edit_sync(f)
		expect_valid(s.t, s.c)
	}}
	testing.expect_value(t, ssa.edit_begin(c.f), ssa.Edit_Error.None, loc = loc)
	defer ssa.edit_end(c.f)
	e: simplify.Engine
	defer simplify.engine_destroy(&e)
	x.err = simplify.engine_init(&e, c.f, check ? after : {}, allocator)
	if x.err != .None do return
	if left > 0 do e.left = left
	x.err = simplify.run_group(&e, &toys, group, &x.applied)
	x.stopped = e.stopped
	x.work = e.work + c.f.edit.work
	if check do testing.expectf(t, x.seen == x.applied, "%v, the hook has seen %v", x.applied, x.seen, loc = loc)
	if x.err != .None do return
	again: [Toy]int
	testing.expect_value(t, simplify.run_group(&e, &toys, group, &again), ssa.Edit_Error.None, loc = loc)
	testing.expectf(t, again == {}, "there was more to do: %v", again, loc = loc)
	unused, _ := ssa.remove_unused(c.f)
	testing.expectf(t, unused == 0, "%d values are not used", unused, loc = loc)
	return
}

// --- the tests ----------------------------------------------------------------------------------

// In the loop b stays what it was once `+ 0` is gone, so its phi is trivial, and only then both arguments of the last
// sum are the same value.
@(private = "file")
init_loop :: proc(t: ^testing.T, c: ^Case) -> bool {
	i :: proc(ops: ..ir.Op) -> []ir.Op { return slice.clone(ops, context.temp_allocator) }
	return case_init(t, c, slice.clone([][]ir.Op{
		i(op(.Not, r(B), r(B)), op(.Copy, r(C), r(B))),
		i(op(.Add, r(B), r(B), k(0)), {code = .Branch, a = r(Z), b = k(0x11, 16)}),
		i(op(.Add, r(C), r(C), r(B))),
		i(ret()),
	}, context.temp_allocator))
}

@(test)
simplify_engine_applies_rules :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	if !init_loop(t, &c) do return
	// Only the rules that are asked for.
	x := apply_toys(t, &c, {.Double, .Low})
	testing.expect(t, x.applied == {} && x.err == .None && !x.stopped)
	testing.expect(t, place(c.f, .Phi, 0x11, B) != ssa.NO_VALUE)

	x = apply_toys(t, &c, {.Neutral, .Double})
	testing.expect_value(t, x.applied, #partial [Toy]int{.Neutral = 1, .Double = 1})
	testing.expect(t, x.err == .None && !x.stopped)
	expect_valid(t, &c)
	p, _ := ssa.find_place(c.f, .Phi, 0x11, B)
	testing.expect_value(t, p.gone, ssa.Pass.Trivial_Phis)
	not, shl := place(c.f, .Write, 0x10, B), place(c.f, .Write, 0x12, C)
	testing.expect(t, is_op(c.f, not, .Not) && place(c.f, .Write, 0x11, B) == not)
	testing.expect(t, is_op(c.f, shl, .Shl) && ssa.args(c.f, shl)[0] == not)
	// There is nothing left to do.
	x = apply_toys(t, &c, {.Neutral, .Double})
	testing.expect(t, x.applied == {} && x.err == .None && !x.stopped)
}

// What has a new argument is looked at again at once, also if it was before the change, and not only when all values
// are. So a value that nothing changes is looked at twice: before the change, and to see that there is no other.
@(test)
simplify_engine_looks_at_users_again :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	sum := ir.Operand{kind = .Temp, bits = 8}
	code := [][]ir.Op{
		{op(.Not, r(B), r(B)), op(.Copy, r(C), r(B))},
		{op(.Add, sum, r(B), r(C)), op(.ZExt, r(W), sum), op(.Add, r(B), r(B), k(0)), {code = .Branch, a = r(Z), b = k(0x11, 16)}},
		{op(.Neg, r(C), r(C))},
		{ret()},
	}
	if !case_init(t, &c, code) do return
	watched = 0
	x := apply_toys(t, &c, {.Neutral, .Double, .Watch})
	testing.expect(t, x.err == .None && x.applied[.Neutral] == 1 && x.applied[.Double] == 1, fmt.tprint(x))
	testing.expect_value(t, watched, 2 + 1) // `apply_toys` asks once more
	expect_valid(t, &c)
}

// When a value gets a new argument, those are looked at again whose rule has read its arguments, however far away they are, and
// not those that only use it.
@(test)
simplify_engine_looks_again_from_far :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	sum, carry := ir.Operand{kind = .Temp, bits = 8}, ir.Operand{kind = .Temp, bits = 1, index = 1}
	neg, not := ir.Operand{kind = .Temp, bits = 8, index = 2}, ir.Operand{kind = .Temp, bits = 8, index = 3}
	code := [][]ir.Op{
		{
			op(.Add, sum, r(B), k(0)), op(.Carry, carry, sum, k(8)), op(.Neg, neg, sum), op(.Not, not, neg), op(.ZExt, r(W), neg),
			op(.And, r(B), not, r(C)), op(.And, r(C), not, k(7)), // two that look at the same values
			op(.And, r(Z), carry, k(0, 1)), // only then the sum can become b
		},
		{ret()},
	}
	if !case_init(t, &c, code) do return
	looks = make([]int, len(c.f.values), context.temp_allocator)
	user := place(c.f, .Write, 0x10, W)
	x := apply_toys(t, &c, {.Neutral, .And_Zero, .Deep, .Look})
	testing.expect_value(t, x.applied, #partial [Toy]int{.Neutral = 1, .And_Zero = 1, .Deep = 2})
	// Once in each pass: there is one with all changes, one that finds nothing, and one for `apply_toys`.
	testing.expect_value(t, looks[user], 3)
	expect_valid(t, &c)
	free_all(context.temp_allocator)
}

// What one answer wakes is looked at in the order in which it is computed: those that use what was replaced, and those that have read
// the arguments of these. That is neither the order of the code here nor that of their numbers or of the lists of users.
@(test)
simplify_engine_wakes_in_order :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	T :: proc(i: u16, bits: u8 = 8) -> ir.Operand { return {kind = .Temp, bits = bits, index = i} }
	store :: proc(v: ir.Operand) -> ir.Op { return {code = .Store, space = 1, a = r(SP), b = v} }
	part := []ir.Op{
		op(.Neg, T(0), r(B)), op(.Neg, T(1, 16), r(W)), op(.Neg, T(2), r(B)), op(.Neg, T(3, 16), r(W)),
		store(T(0)), store(T(1, 16)), store(T(2)), store(T(3, 16)),
	}
	jump :: proc(to: u64) -> []ir.Op { return slice.clone([]ir.Op{{code = .Jump, a = k(to, 16)}}, context.temp_allocator) }
	code := [][]ir.Op{
		jump(0x15),
		part, // the end of the loop
		{op(.Add, r(B), r(B), k(0)), {code = .Branch, a = r(Z), b = k(0x15, 16)}},
		{ret()},
		{ret()},
		{op(.Concat, r(W), r(B), r(C))}, // its head, where b is a phi until b + 0 is b
		part,
		jump(0x11),
	}
	if !case_init(t, &c, code) do return
	// The first one of each part is made anew, so it has the highest number.
	ssa.edit_begin(c.f)
	for b in c.f.blocks do for id in b.values do if is_op(c.f, id, .Neg) {
		new, _ := ssa.insert(c.f, id, .Neg, 8, {ssa.args(c.f, id)[0]})
		testing.expect_value(t, ssa.replace(c.f, id, new), ssa.Replace_Error.None)
		break
	}
	ssa.edit_end(c.f)
	expect_valid(t, &c)
	trail = make([dynamic]ssa.Value_Id, context.temp_allocator)
	x := apply_toys(t, &c, {.Neutral, .Trail})
	testing.expect_value(t, x.applied, #partial [Toy]int{.Neutral = 1})
	expect_valid(t, &c)

	expect_trail_in_order(t, c.f, 8)
	free_all(context.temp_allocator)
}

// Whether `trail` has the `n` negations of a function in their order each time: before the only change, after it, in the pass that
// finds nothing, and once more by `apply_toys`.
@(private = "file")
expect_trail_in_order :: proc(t: ^testing.T, f: ^ssa.Function, n: int, loc := #caller_location) {
	doms := ssa.find_dominators(f)
	defer ssa.dominators_destroy(&doms)
	place_of :: proc(f: ^ssa.Function, doms: ^ssa.Dominators, id: ssa.Value_Id) -> int {
		block := f.values[id].block
		at, _ := slice.linear_search(f.blocks[block].values[:], id)
		return int(doms.rank[block]) * 1000 + at
	}
	testing.expect_value(t, len(trail), 4 * n, loc = loc)
	for id, i in trail do if i % n > 0 {
		testing.expectf(t, place_of(f, &doms, trail[i - 1]) < place_of(f, &doms, id), "number %d of %v", i, trail, loc = loc)
	}
}

// Also if there are only two, and in two branches and behind them, where none of the blocks dominates another one.
@(test)
simplify_engine_wakes_few_in_order :: proc(t: ^testing.T) {
	T :: proc(i: u16) -> ir.Operand { return {kind = .Temp, bits = 8, index = i} }
	store :: proc(v: ir.Operand) -> ir.Op { return {code = .Store, space = 1, a = r(SP), b = v} }
	// b is a phi in the head of the loop until b + 0 is b.
	last := []ir.Op{op(.Add, r(B), r(B), k(0)), {code = .Branch, a = r(Z), b = k(0x11, 16)}}
	two := [][]ir.Op{
		{op(.Not, r(B), r(B))},
		{op(.Neg, T(0), r(B)), op(.Neg, T(1), r(B)), store(T(0)), store(T(1))},
		last,
		{ret()},
	}
	branches := [][]ir.Op{
		{op(.Not, r(B), r(B))},
		{op(.Extract, r(I), r(C), k(0)), {code = .Branch, a = r(I), b = k(0x13, 16)}},
		{op(.Neg, T(0), r(B)), store(T(0)), {code = .Jump, a = k(0x14, 16)}},
		{op(.Neg, T(0), r(B)), store(T(0))},
		{op(.Neg, T(0), r(B)), store(T(0))},
		last,
		{ret()},
	}
	for code, i in ([][][]ir.Op{two, branches}) {
		c: Case
		defer case_destroy(&c)
		if !case_init(t, &c, code) do return
		trail = make([dynamic]ssa.Value_Id, context.temp_allocator)
		x := apply_toys(t, &c, {.Neutral, .Trail})
		testing.expect_value(t, x.applied, #partial [Toy]int{.Neutral = 1})
		expect_valid(t, &c)
		expect_trail_in_order(t, c.f, 2 + i)
	}
	free_all(context.temp_allocator)
}

// A row of negations where each has read the argument of the one before. Only the first one gets a new argument, so that and the
// second are looked at again, and not those that have read the argument of the second, as that is still the first.
@(test)
simplify_engine_does_not_wake_a_whole_row :: proc(t: ^testing.T) {
	for n in ([]int{2, 3, 100}) {
		row := make([dynamic]ir.Op, context.temp_allocator)
		for i in 0 ..< n do append(&row, op(.Neg, r(C), i == 0 ? r(B) : r(C)))
		append(&row, ir.Op{code = .Store, space = 1, a = r(SP), b = r(C)})
		c: Case
		defer case_destroy(&c)
		code := [][]ir.Op{
			{op(.Not, r(B), r(B))},
			row[:],
			{op(.Add, r(B), r(B), k(0)), {code = .Branch, a = r(Z), b = k(0x11, 16)}},
			{ret()},
		}
		if !case_init(t, &c, code) do return
		trail = make([dynamic]ssa.Value_Id, context.temp_allocator)
		x := apply_toys(t, &c, {.Neutral, .Trail}, false)
		testing.expect_value(t, x.applied, #partial [Toy]int{.Neutral = 1})
		// All in the pass with the change and in the one that finds nothing. `apply_toys` looks at all once more.
		testing.expect_value(t, len(trail) - n, 2 * n + 2)
	}
	free_all(context.temp_allocator)
}

// A piece of a value, and what an answer rests on, which is nothing if only the rule before it has looked at something.
@(test)
simplify_engine_pieces_and_basis :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	code := [][]ir.Op{
		{op(.Not, r(B), r(C))},
		{op(.Concat, r(W), r(B), r(C))},
		{op(.Extract, r(Z), r(W), k(3))},
		{op(.Add, r(C), r(C), k(0))},
		{ret()},
	}
	if !case_init(t, &c, code) do return
	f := c.f
	assume :: proc(f: ^ssa.Function, n: u64) -> facts.Basis_Id {
		return facts.basis_of(&f.bases, {{key = facts.make_key(.Stack_Delta, facts.function(n)), source = .Heuristic}})
	}
	// That the low part is b at the entry rests on one thing, and that what is taken apart is the concat on another.
	testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
	pair := place(f, .Write, 0x11, W)
	other, _ := ssa.insert(f, place(f, .Write, 0x12, Z), .Concat, 16, ssa.args(f, pair))
	entry := place(f, .Entry, START, B)
	testing.expect_value(t, ssa.replace(f, place(f, .Write, 0x10, B), entry, basis = assume(f, 1)), ssa.Replace_Error.None)
	testing.expect_value(t, ssa.replace(f, pair, other, basis = assume(f, 2)), ssa.Replace_Error.None)
	ssa.edit_end(f)
	x := apply_toys(t, &c, {.Low, .Neutral})
	testing.expect(t, x.applied[.Low] == 1 && x.applied[.Neutral] == 1 && x.err == .None && !x.stopped, fmt.tprint(x))
	p, _ := ssa.find_place(f, .Write, 0x12, Z)
	testing.expectf(t, p.value == entry && p.offset == 3 && p.bits == 1, "%v", p^)
	testing.expect_value(t, p.basis, facts.basis_union(&f.bases, assume(f, 1), assume(f, 2)))
	p, _ = ssa.find_place(f, .Write, 0x13, C)
	testing.expectf(t, p.value == place(f, .Entry, START, C) && p.basis == 0, "%v", p^)
	expect_valid(t, &c)
}

// `ssa.replace` refuses some answers. That is no error, they are not tried for ever, and are taken once they can be.
@(test)
simplify_engine_refused_answers :: proc(t: ^testing.T) {
	code := [][]ir.Op{
		{op(.Add, {kind = .Temp, bits = 8}, r(B), k(1)), op(.Copy, r(B), {kind = .Temp, bits = 8}), op(.Carry, r(Z), {kind = .Temp, bits = 8}, k(8))},
		{ret()},
	}
	for group in ([]bit_set[Toy]{{.Any_To_C}, {.In_Circles}, {.Any_To_C, .No_Carry}}) {
		c: Case
		defer case_destroy(&c)
		if !case_init(t, &c, code) do return
		x := apply_toys(t, &c, group)
		testing.expect(t, x.err == .None && !x.stopped)
		taken := .No_Carry in group ? 1 : 0
		testing.expect(t, x.applied[.Any_To_C] == taken && x.applied[.No_Carry] == taken && x.applied[.In_Circles] == 0, fmt.tprint(group, x))
		testing.expect(t, is_op(c.f, place(c.f, .Write, 0x10, B), .Add) == (taken == 0))
		expect_valid(t, &c)
	}
}

// Rules that undo each other are stopped, and the form is still right.
@(test)
simplify_engine_stops :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	if !case_init(t, &c, {{op(.Add, r(B), r(B), k(1))}, {ret()}}) do return
	values := len(c.f.values)
	x := apply_toys(t, &c, {.To_Sub, .To_Add})
	testing.expect(t, x.stopped && x.err == .None)
	testing.expect_value(t, x.applied[.To_Sub] + x.applied[.To_Add], simplify.ANSWERS_PER_VALUE * values)
	expect_valid(t, &c)
	// What a rule has made is looked at at once, and not in another pass over all that was ever made.
	testing.expectf(t, x.work < 40 * simplify.ANSWERS_PER_VALUE * values, "%d", x.work)
	// What is left is one of the two, b + 1.
	v := place(c.f, .Write, START, B)
	add := is_op(c.f, v, .Add)
	testing.expect(t, (add || is_op(c.f, v, .Sub)) && ssa.args(c.f, v)[0] == place(c.f, .Entry, START, B))
	testing.expect_value(t, c.f.values[ssa.args(c.f, v)[1]].imm, add ? 1 : 0xFF)
}

// Only what was taken counts for the limit, and a rule that makes something and is refused, or does not answer, leaves
// nothing behind.
@(test)
simplify_engine_leaves_no_litter :: proc(t: ^testing.T) {
	code := [][]ir.Op{
		{op(.Add, r(B), r(B), k(1))},
		{op(.And, r(C), r(C), r(B))},
		{op(.Add, r(C), r(C), k(2))},
		{op(.And, r(B), r(C), r(B))},
		{ret()},
	}
	for group, i in ([]bit_set[Toy]{{.In_Circles}, {.Litter}, {.In_Circles, .Litter, .Neutral}}) {
		c: Case
		defer case_destroy(&c)
		if !case_init(t, &c, code) do return
		ssa.remove_unused(c.f)
		live :: proc(f: ^ssa.Function) -> (n: int) {
			for v in f.values do if v.kind != .Removed && v.kind != .Const do n += 1
			return
		}
		before, made := live(c.f), len(c.f.values)
		looks = make([]int, made, context.temp_allocator)
		// One is enough, as nothing is taken.
		x := apply_toys(t, &c, group + {.Look}, left = 1)
		// And nothing is looked at again because of it, but `apply_toys` asks twice.
		for n, id in looks do testing.expect_value(t, n, c.f.values[id].kind != .Const && c.f.values[id].users != 0 ? 2 : 0)
		testing.expect(t, x.applied == {} && x.err == .None && !x.stopped, fmt.tprint(group, x))
		testing.expect(t, live(c.f) == before && len(c.f.values) > made, fmt.tprint(i, before, live(c.f)))
		expect_valid(t, &c)
	}
}

// A carry whose user goes is in the way of nothing any more.
@(test)
simplify_engine_dead_carry :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	sum, carry := ir.Operand{kind = .Temp, bits = 8}, ir.Operand{kind = .Temp, bits = 1, index = 1}
	code := [][]ir.Op{{op(.Add, sum, r(B), k(0)), op(.Carry, carry, sum, k(8)), op(.And, r(Z), carry, k(0, 1)), op(.Copy, r(B), sum)}, {ret()}}
	if !case_init(t, &c, code) do return
	x := apply_toys(t, &c, {.Neutral, .And_Zero})
	testing.expect_value(t, x.applied, #partial [Toy]int{.Neutral = 1, .And_Zero = 1})
	testing.expect_value(t, place(c.f, .Write, START, B), place(c.f, .Entry, START, B))
	expect_valid(t, &c)
}

// Several answers of one rule are taken in their order, and one that is refused does not stop the others.
@(test)
simplify_engine_several_answers :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	sum := ir.Operand{kind = .Temp, bits = 8}
	code := [][]ir.Op{
		{op(.Add, sum, r(B), k(1)), op(.Copy, r(B), sum), op(.Carry, r(Z), sum, k(8))},
		{op(.Not, r(C), r(C))},
		{op(.Neg, r(C), r(C))},
		{op(.Xor, r(C), r(C), k(5))},
		{ret()},
	}
	if !case_init(t, &c, code) do return
	x := apply_toys(t, &c, {.Several})
	testing.expect_value(t, x.applied, #partial [Toy]int{.Several = 1})
	testing.expect(t, is_op(c.f, place(c.f, .Write, 0x10, B), .Add))
	not := place(c.f, .Write, 0x11, C)
	testing.expect(t, is_op(c.f, not, .Not) && place(c.f, .Write, 0x12, C) == not && place(c.f, .Write, 0x13, C) == not)
	expect_valid(t, &c)
}

// Rules see every value of every block that something uses, phis and those of effects, too, and no other.
@(test)
simplify_engine_looks_at_all_used_values :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	i :: proc(ops: ..ir.Op) -> []ir.Op { return slice.clone(ops, context.temp_allocator) }
	unused := ir.Operand{kind = .Temp, bits = 8}
	code := [][]ir.Op{
		i(op(.Not, r(B), r(B)), {code = .Load, space = 1, dst = unused, a = r(SP)}, {code = .Load, space = 1, dst = r(C), a = r(W)}),
		i(op(.Xor, r(B), r(B), r(C)), {code = .Branch, a = r(Z), b = k(0x11, 16)}),
		i(ret()),
	}
	if !case_init(t, &c, code) do return
	looks = make([]int, len(c.f.values) + 10, context.temp_allocator)
	testing.expect_value(t, ssa.edit_begin(c.f), ssa.Edit_Error.None)
	e: simplify.Engine
	defer simplify.engine_destroy(&e)
	testing.expect_value(t, simplify.engine_init(&e, c.f), ssa.Edit_Error.None)
	applied: [Toy]int
	testing.expect_value(t, simplify.run_group(&e, &toys, {.Look}, &applied), ssa.Edit_Error.None)
	ssa.edit_end(c.f)
	phis, loads, idle := 0, 0, 0
	for v, id in c.f.values {
		in_block := v.kind != .Const && v.kind != .Removed && v.kind != .None
		testing.expectf(t, looks[id] == (in_block && v.users != 0 ? 1 : 0), "%d looks at %v", looks[id], v)
		if v.kind == .Phi do phis += 1
		if v.kind == .Op && v.code == .Load do loads += 1
		if in_block && v.users == 0 do idle += 1
	}
	testing.expect(t, phis > 0 && loads == 2 && idle > 0, fmt.tprint(phis, loads, idle))
	free_all(context.temp_allocator)
}

// No rule is called for a value of a loop that is cut off, where b is made from itself. But one can look at it through the phi
// behind the loop, and what it finds there is right.
@(test)
simplify_engine_out_of_reach :: proc(t: ^testing.T) {
	code := [][]ir.Op{
		{{code = .Branch, a = r(Z), b = k(0x12, 16)}},
		{op(.And, r(B), r(B), k(0)), {code = .Jump, a = k(0x14, 16)}},
		{op(.And, r(B), r(B), k(0))},
		{op(.Add, r(C), r(C), k(0)), {code = .Store, space = 1, a = r(SP), b = r(C)}, {code = .Branch, a = r(Z), b = k(0x12, 16)}},
		{op(.Not, r(C), r(B))},
		{ret()},
	}
	for group in ([]bit_set[Toy]{{.Not_Of_0, .Look}, {.Not_Of_0, .And_Zero, .Neutral, .Look}}) {
		c: Case
		defer case_destroy(&c)
		if !case_init(t, &c, code) do return
		f := c.f
		loop := f.values[place(f, .Write, 0x12, B)].block
		slot, _ := slice.linear_search(f.blocks[0].term.succs[:], loop)
		made_up_cut(f, 0, slot)
		expect_valid(t, &c)
		doms := ssa.find_dominators(f)
		defer ssa.dominators_destroy(&doms)
		testing.expect(t, !ssa.is_reachable(&doms, loop))
		looks = make([]int, len(f.values), context.temp_allocator)
		x := apply_toys(t, &c, group)
		want := #partial [Toy]int{.Not_Of_0 = 1, .And_Zero = .And_Zero in group ? 1 : 0}
		testing.expect(t, x.err == .None && !x.stopped && x.applied == want, fmt.tprint(x))
		same := place(f, .Write, 0x12, B)
		testing.expect(t, is_op(f, same, .And) && looks[same] == 0 && is_op(f, place(f, .Write, 0x13, C), .Add))
		testing.expect_value(t, f.values[place(f, .Write, 0x14, C)].imm, 0xFF)
	}
	free_all(context.temp_allocator)
}

// After the limit nothing is done any more.
@(test)
simplify_engine_stays_stopped :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	if !case_init(t, &c, {{op(.Add, r(B), r(B), k(0))}, {op(.Add, r(C), r(C), k(0))}, {ret()}}) do return
	x := apply_toys(t, &c, {.Neutral}, left = 1)
	testing.expect(t, x.stopped && x.applied[.Neutral] == 1, fmt.tprint(x))
	expect_valid(t, &c)
	// Another engine goes on.
	x = apply_toys(t, &c, {.Neutral})
	testing.expect(t, !x.stopped && x.applied[.Neutral] == 1, fmt.tprint(x))
}

// Random code for rules that are right, refused answers and litter: both forms do the same on random paths, there is nothing left to
// do or to remove, and the same code gives the same form again.
@(test)
simplify_engine_random_code :: proc(t: ^testing.T) {
	random := rand.create(20261231)
	context.random_generator = rand.default_random_generator(&random)
	total: [Toy]int
	walk: Two_Forms_Walk
	for n in 0 ..< 400 {
		free_all(context.temp_allocator)
		code := make([][]ir.Op, 3 + rand.int_max(10), context.temp_allocator)
		for &ops in code[:len(code) - 1] {
			list := make([dynamic]ir.Op, context.temp_allocator)
			sum := ir.Operand{kind = .Temp, bits = 8}
			any :: proc() -> ir.Operand { return rand.int_max(3) == 0 ? k(rand.int_max(4) == 0 ? 5 : 0) : r(rand.int_max(2) == 0 ? B : C) }
			to := r(rand.int_max(2) == 0 ? B : C)
			switch rand.int_max(8) {
			case 0, 1: append(&list, op(.Add, sum, r(B), any()), op(.Carry, r(Z), sum, k(8)), op(.Copy, to, sum))
			case 2:    append(&list, op(.Add, to, r(C), any()))
			case 3, 4: append(&list, op(.Xor, to, to, any()))
			case 5:    append(&list, op(.And, to, r(B), any()))
			case 6:    append(&list, op(.Concat, r(W), r(B), r(C)), op(.Extract, to, r(W), k(u64(rand.int_max(9)))))
			case 7:    append(&list, op(.Undefined, to, {}))
			}
			if rand.int_max(4) == 0 do append(&list, ir.Op{code = .Branch, a = r(Z), b = k(START + u64(rand.int_max(len(code))), 16)})
			ops = list[:]
		}
		code[len(code) - 1] = slice.clone([]ir.Op{ret()}, context.temp_allocator)

		cases: [3]Case
		defer for &c in cases do case_destroy(&c)
		for &c in cases do if !case_init(t, &c, code) do return
		first: Outcome
		for &c, i in cases[1:] {
			x := apply_toys(t, &c, {.Neutral, .Double, .Low, .In_Circles, .Same_Xor, .And_Zero, .Carry_Of_0, .Litter})
			testing.expect(t, x.err == .None && !x.stopped, fmt.tprint(n, x))
			if i == 0 do first = x
			else do testing.expectf(t, x == first, "%d: %v, the first time %v", n, x, first)
		}
		for a, i in first.applied do total[i] += a
		one, two := cases[1].f, cases[2].f
		same := len(one.values) == len(two.values) && slice.equal(one.uses[:], two.uses[:]) && slice.equal(one.places[:], two.places[:])
		if same do for v, i in one.values do same &&= v.kind == two.values[i].kind && slice.equal(ssa.args(one, ssa.Value_Id(i)), ssa.args(two, ssa.Value_Id(i)))
		testing.expectf(t, same, "%d: another form the second time", n)

		forms: [Ssa_Version]Ssa_Functions
		defer for form in forms do delete(form.built)
		for &form, version in forms do form.built[START] = cases[version == .Plain ? 0 : 1].f
		pair := Two_Forms{forms = &forms}
		defer two_forms_destroy(&pair)
		difference := compare_origins(cases[0].f, cases[1].f)
		if difference == "" do difference = walk_two_forms(&pair, &walk, START, 20, 30)
		if !testing.expectf(t, difference == "", "%d: %s", n, difference) do return
	}
	for rule in ([]Toy{.Neutral, .Double, .Low, .Same_Xor, .And_Zero, .Carry_Of_0}) do testing.expectf(t, total[rule] > 20, "%v", total)
	testing.expect(t, walk.reached == walk.reachable, fmt.tprint(walk))
	free_all(context.temp_allocator)
}

// What `Undefined` is nobody knows: not 0, and not the same as another one. And a division by 0 ends both forms at the same
// place.
@(test)
two_forms_walk_finds_undefined_and_divisions :: proc(t: ^testing.T) {
	Mistake :: enum { None, Zero, Same, Division_Gone, Division_Later, Never_By_0 }
	want := [Mistake]string{.None = "", .Zero = "is 0x", .Same = "is 0x", .Division_Gone = "ends with", .Division_Later = "the accesses", .Never_By_0 = "ends with"}
	code := [][]ir.Op{
		{op(.UDiv, r(W), k(0, 16), r(W)), {code = .Store, space = 1, a = r(SP), b = r(B)}},
		{op(.Undefined, r(B), {}), op(.Undefined, r(C), {})},
		{ret()},
	}
	for mistake in Mistake {
		cases: [Ssa_Version]Case
		defer for &c in cases do case_destroy(&c)
		forms: [Ssa_Version]Ssa_Functions
		defer for form in forms do delete(form.built)
		for &c, version in cases {
			if !case_init(t, &c, code) do return
			if version == .Simplified do simplify_form(t, c.f)
			forms[version].built[START] = c.f
		}
		f := cases[.Simplified].f
		b, c, division := place(f, .Write, 0x11, B), place(f, .Write, 0x11, C), place(f, .Write, 0x10, W)
		done := ssa.Replace_Error.None
		switch mistake {
		case .None:
		case .Zero:          done = ssa.replace(f, b, ssa.constant(f, 0, 8))
		case .Same:          done = ssa.replace(f, c, b)
		case .Division_Gone: done = ssa.replace(f, division, ssa.constant(f, 0, 16))
		case .Never_By_0:    ssa.args(f, division)[1] = ssa.constant(f, 1, 16)
		case .Division_Later:
			list := f.blocks[0].values[:]
			at, _ := slice.linear_search(list, division)
			for v in at + 1 ..< len(list) do slice.swap(list, v - 1, v)
		}
		testing.expect_value(t, done, ssa.Replace_Error.None)
		pair := Two_Forms{forms = &forms}
		defer two_forms_destroy(&pair)
		_, difference := two_forms_checks(&pair, START)
		testing.expectf(t, difference == "", "%v: found without a walk: %q", mistake, difference)
		walk: Two_Forms_Walk
		random := rand.create(1)
		context.random_generator = rand.default_random_generator(&random)
		difference = walk_two_forms(&pair, &walk, START, 40, 10)
		testing.expectf(t, (difference == "") == (mistake == .None) && strings.contains(difference, want[mistake]), "%v: found %q", mistake, difference)
		if mistake == .None do testing.expect(t, walk.divisions > 0 && walk.divisions < 40, fmt.tprint(walk))
	}
	free_all(context.temp_allocator)
}

// One case for each thing that a path must do right: a wrong form that is found only then, or a right one that must agree. Each
// with several seeds.
@(test)
two_forms_walk_finds_wrong_forms :: proc(t: ^testing.T) {
	Way :: enum {
		Phis_In_Order,   // of two phis that change places, the second one takes the new value of the first
		Edge_Slot,       // both edges of a branch lead to one block, and a phi has something else for the second
		Memory_Of_Call,  // a load behind a call gives what was there before
		Result_0,        // what a call leaves is 0
		Load_0,          // what is in memory is 0
		Ordered_Write,   // right: what it leaves is what was written
		Each_Visit,      // an `Undefined` in a loop is the same each time
		Equal_Bytes,     // four bytes of one value are never all those of another. Needs a path where all are the same
	}
	T :: proc(i: u16, bits: u8 = 8) -> ir.Operand { return {kind = .Temp, bits = bits, index = i} }
	load :: proc(to: ir.Operand, at: u64) -> ir.Op { return {code = .Load, space = 1, dst = to, a = k(at, 16)} }
	store :: proc(v: ir.Operand) -> ir.Op { return {code = .Store, space = 1, a = r(SP), b = v} }
	nth :: proc(f: ^ssa.Function, code: ir.Op_Code, n: int) -> ssa.Value_Id {
		n := n
		for b in f.blocks do for id in b.values do if is_op(f, id, code) {
			if n == 0 do return id
			n -= 1
		}
		return ssa.NO_VALUE
	}
	over_call := [][]ir.Op{{load(r(B), 0x50)}, {{code = .Jump, a = k(START, 16), hint = .Call}}, {load(r(C), 0x50)}, {ret()}}
	codes := [Way][][]ir.Op{
		.Phis_In_Order  = {{op(.Not, r(B), r(B))}, {op(.Copy, T(0), r(B)), op(.Copy, r(B), r(C)), op(.Copy, r(C), T(0)), {code = .Branch, a = r(Z), b = k(0x11, 16)}}, {ret()}},
		.Edge_Slot      = {{op(.Not, r(B), r(B)), {code = .Branch, a = r(Z), b = k(0x11, 16)}}, {op(.Not, r(B), r(B)), {code = .Branch, a = r(Z), b = k(0x11, 16)}}, {ret()}},
		.Memory_Of_Call = over_call,
		.Result_0       = over_call,
		.Load_0         = {{load(r(B), 0x50)}, {ret()}},
		.Ordered_Write  = {{op(.Not, r(Z), r(Z)), op(.Copy, r(I), r(Z))}, {ret()}},
		// c is 0 the first time and then all ones, so the last value of b counts from the second time on.
		.Each_Visit     = {{op(.Copy, r(C), k(0))}, {op(.Undefined, T(0), {}), op(.And, T(1), r(C), r(B)), store(T(1)), op(.Copy, r(B), T(0)), op(.Copy, r(C), k(0xFF)), {code = .Branch, a = r(Z), b = k(0x11, 16)}}, {ret()}},
		.Equal_Bytes    = {{
			load(T(0), 0x50), load(T(1), 0x60), op(.Eq, T(2, 1), T(0), T(1)),
			load(T(3), 0x51), load(T(4), 0x61), op(.Eq, T(5, 1), T(3), T(4)), op(.And, T(6, 1), T(2, 1), T(5, 1)),
			load(T(7), 0x52), load(T(8), 0x62), op(.Eq, T(9, 1), T(7), T(8)), op(.And, T(10, 1), T(6, 1), T(9, 1)),
			load(T(11), 0x53), load(T(12), 0x63), op(.Eq, T(13, 1), T(11), T(12)), op(.And, r(Z), T(10, 1), T(13, 1)),
		}, {ret()}},
	}
	for code, way in codes {
		cases: [Ssa_Version]Case
		defer for &c in cases do case_destroy(&c)
		forms: [Ssa_Version]Ssa_Functions
		defer for form in forms do delete(form.built)
		for &c, version in cases {
			if !case_init(t, &c, code) do return
			forms[version].built[START] = c.f
		}
		f := cases[.Simplified].f
		done := false
		switch way {
		case .Phis_In_Order:
			b, c := place(f, .Phi, 0x11, B), place(f, .Phi, 0x11, C)
			phis := f.blocks[f.values[b].block].phis[:]
			first, _ := slice.linear_search(phis, b)
			second, _ := slice.linear_search(phis, c)
			if first > second do b, c = c, b
			for &arg in ssa.args(f, c) do if arg == b do arg, done = c, true
		case .Edge_Slot:
			for b in f.blocks do for i in 1 ..< len(b.preds) do if b.preds[i].block == b.preds[i - 1].block {
				phi := place(f, .Phi, b.addr, B)
				if phi == ssa.NO_VALUE do continue
				ssa.args(f, phi)[i] = ssa.constant(f, 77, 8)
				done = true
			}
		case .Memory_Of_Call: done = ssa.replace(f, nth(f, .Load, 1), nth(f, .Load, 0)) == .None
		case .Result_0:       done = ssa.replace(f, place(f, .Call_Result, 0x11, C), ssa.constant(f, 0, 8)) == .None
		case .Load_0:         done = ssa.replace(f, nth(f, .Load, 0), ssa.constant(f, 0, 8)) == .None
		case .Ordered_Write:
			result := place(f, .Write, START, I)
			done = f.values[result].kind == .Result && ssa.replace(f, result, place(f, .Write, START, Z)) == .None
		case .Each_Visit:
			ssa.args(f, nth(f, .And, 0))[1] = nth(f, .Undefined, 0)
			done = true
		case .Equal_Bytes:    done = ssa.replace(f, place(f, .Write, START, Z), ssa.constant(f, 0, 1)) == .None
		}
		if !testing.expectf(t, done, "%v: nothing to damage", way) do continue

		pair := Two_Forms{forms = &forms}
		defer two_forms_destroy(&pair)
		_, difference := two_forms_checks(&pair, START)
		testing.expectf(t, difference == "", "%v: found without a walk: %q", way, difference)
		found, seeds := 0, 100
		for seed in 0 ..< seeds {
			random := rand.create(u64(seed))
			context.random_generator = rand.default_random_generator(&random)
			walk: Two_Forms_Walk
			difference = walk_two_forms(&pair, &walk, START, 30, 10)
			if difference == "" do continue
			found += 1
		}
		if way == .Ordered_Write do testing.expectf(t, found == 0, "found with %d seeds", found)
		else do testing.expectf(t, found >= 90, "%v: found with only %d of %d seeds", way, found, seeds)
	}
	free_all(context.temp_allocator)
}

// Without memory for its lists it says so and leaves nothing behind. The second group needs more and more of it.
@(test)
simplify_engine_out_of_memory :: proc(t: ^testing.T) {
	for group in ([]bit_set[Toy]{{.Neutral, .Double, .Far}, {.To_Sub, .To_Add}}) do for fail_at := 1; ; fail_at += 1 {
		c: Case
		defer case_destroy(&c)
		if .Neutral in group {
			if !init_loop(t, &c) do return
		} else if !case_init(t, &c, {{op(.Add, r(B), r(B), k(1))}, {ret()}}) do return
		failing := Failing_Allocator{backing = context.allocator, fail_at = fail_at}
		x := apply_toys(t, &c, group, false, 100, {failing_allocator_proc, &failing})
		testing.expect_value(t, failing.alive, 0)
		if failing.calls < fail_at {
			testing.expect(t, x.err == .None && fail_at > 7, fmt.tprint(fail_at, x))
			expect_valid(t, &c)
			break
		}
		testing.expect_value(t, x.err, ssa.Edit_Error.Out_Of_Memory)
	}
}

// The time is that for what changes, whatever the size of the block.
@(test)
simplify_engine_is_linear :: proc(t: ^testing.T) {
	work_for :: proc(t: ^testing.T, n: int) -> (work: int) {
		code := make([][]ir.Op, n + 1, context.temp_allocator)
		for &ops, i in code[:n] {
			// b = c + 0, then c = b + 0, so each is used by the next one.
			ops = slice.clone([]ir.Op{op(.Add, r(i % 2 == 0 ? B : C), r(i % 2 == 0 ? C : B), k(0))}, context.temp_allocator)
		}
		code[n] = slice.clone([]ir.Op{ret()}, context.temp_allocator)
		c: Case
		defer case_destroy(&c)
		if !case_init(t, &c, code) do return
		testing.expect_value(t, ssa.edit_begin(c.f), ssa.Edit_Error.None)
		e: simplify.Engine
		defer simplify.engine_destroy(&e)
		testing.expect_value(t, simplify.engine_init(&e, c.f), ssa.Edit_Error.None)
		applied: [Toy]int
		testing.expect_value(t, simplify.run_group(&e, &toys, {.Neutral, .Double, .Low}, &applied), ssa.Edit_Error.None)
		testing.expect_value(t, applied[.Neutral], n)
		work = c.f.edit.work
		ssa.edit_end(c.f)
		for i in 0 ..< n do testing.expect_value(t, place(c.f, .Write, START + u64(i), i % 2 == 0 ? B : C), place(c.f, .Entry, START, C))
		expect_valid(t, &c)
		return
	}
	small, large := work_for(t, 1000), work_for(t, 4000)
	testing.expectf(t, small > 1000 && large < 5 * small, "%d for 1000 instructions, %d for 4000", small, large)
	free_all(context.temp_allocator)
}

// A value with many users is replaced once for each of the loops it is in. The users move each time, but once they were looked at as
// often as they can be in one pass, the engine has nothing to do for them, and does not put them in order either.
@(test)
simplify_engine_sorts_only_what_it_looks_at :: proc(t: ^testing.T) {
	USERS :: 200
	work_for :: proc(t: ^testing.T, loops: int) -> (work: int) {
		code := make([dynamic][]ir.Op, context.temp_allocator)
		one :: proc(ops: ..ir.Op) -> []ir.Op { return slice.clone(ops, context.temp_allocator) }
		append(&code, one(op(.Not, r(B), r(B))))
		for _ in 0 ..< loops do append(&code, one(op(.Not, r(C), r(C)))) // the heads
		row := make([dynamic]ir.Op, context.temp_allocator)
		for i in 0 ..< USERS {
			v := ir.Operand{kind = .Temp, bits = 8, index = u16(i)}
			append(&row, op(.Xor, v, r(B), k(u64(i) + 1)), ir.Op{code = .Store, space = 1, a = r(SP), b = v})
		}
		append(&code, row[:])
		// The ends, from the inside out. So a phi of b goes with each of them, and then the next one has all users.
		for i in 0 ..< loops do append(&code, one(op(.Add, r(B), r(B), k(0)), {code = .Branch, a = r(Z), b = k(START + u64(loops - i), 16)}))
		append(&code, one(ret()))
		c: Case
		defer case_destroy(&c)
		if !case_init(t, &c, code[:]) do return
		testing.expect_value(t, ssa.edit_begin(c.f), ssa.Edit_Error.None)
		defer ssa.edit_end(c.f)
		e: simplify.Engine
		defer simplify.engine_destroy(&e)
		testing.expect_value(t, simplify.engine_init(&e, c.f), ssa.Edit_Error.None)
		applied: [Toy]int
		testing.expect_value(t, simplify.run_group(&e, &toys, {.Neutral}, &applied), ssa.Edit_Error.None)
		testing.expect_value(t, applied[.Neutral], loops)
		return e.work
	}
	few, many := work_for(t, 50), work_for(t, 200)
	log.infof("%d users in 50 loops: work %d, in 200: %d", USERS, few, many)
	// So another loop costs less than one step for each user.
	testing.expectf(t, few > USERS && many - few < (200 - 50) * USERS / 2, "%d for 50 loops, %d for 200", few, many)
	free_all(context.temp_allocator)
}

// Also if each change makes the next one possible only by the argument of an argument, or by a carry that is gone.
@(test)
simplify_engine_is_linear_for_rules_that_look_far :: proc(t: ^testing.T) {
	Way :: enum {
		Carry_Is_0,   // the carry that is in the way becomes 0
		Carry_Unused, // what uses it becomes 0
		Shared_Value, // as the first, and all steps use a value that is looked at again whenever one of them is done
	}
	work_for :: proc(t: ^testing.T, n: int, way: Way) -> (work: int) {
		code := make([][]ir.Op, n + 3, context.temp_allocator)
		sum, carry := ir.Operand{kind = .Temp, bits = 8}, ir.Operand{kind = .Temp, bits = 1, index = 1}
		low, product := ir.Operand{kind = .Temp, bits = 8, index = 2}, ir.Operand{kind = .Temp, bits = 8, index = 3}
		wide := ir.Operand{kind = .Temp, bits = 16}
		// The overflow asks about w, so that stays what it is as long as z is needed, and `replace` finds this only behind all
		// other users of w.
		code[0] = slice.clone([]ir.Op{op(.Add, wide, r(W), k(0, 16)), op(.Copy, r(W), wide), op(.Overflow, r(Z), wide), op(.Copy, r(C), k(0))}, context.temp_allocator)
		for &ops in code[1:n + 1] {
			// c is 0 once it is known that b + c is b, so then the next sum is b, too.
			list := make([dynamic]ir.Op, context.temp_allocator)
			append(&list, op(.Add, sum, r(B), r(C)), op(.Carry, carry, sum, k(8)))
			if way == .Carry_Unused do append(&list, op(.ZExt, low, carry), op(.And, product, low, r(C)), ir.Op{code = .Store, space = 1, a = r(SP), b = product})
			else do append(&list, op(.Or, r(Z), r(Z), carry))
			append(&list, op(.Xor, r(C), sum, r(B)))
			if way == .Shared_Value do append(&list, op(.Extract, low, r(W), k(0)), op(.And, r(C), low, r(C)))
			append(&list, op(.Copy, r(B), sum))
			ops = list[:]
		}
		// This carry is known to be 0 at the very end, and then z is not needed. In between w was looked at so often that it is left
		// for the next pass.
		code[n + 1] = slice.clone([]ir.Op{op(.Add, sum, r(B), r(C)), op(.Carry, carry, sum, k(8)), op(.And, r(Z), r(Z), carry)}, context.temp_allocator)
		code[n + 2] = slice.clone([]ir.Op{ret()}, context.temp_allocator)
		c: Case
		defer case_destroy(&c)
		if !case_init(t, &c, code) do return
		group := bit_set[Toy]{.Neutral, .Same_Xor, .And_Zero}
		if way != .Carry_Unused do group += {.Carry_Of_0}
		x := apply_toys(t, &c, group, false)
		testing.expect(t, x.err == .None && !x.stopped)
		want: [Toy]int
		switch way {
		case .Carry_Is_0:   want = #partial {.Neutral = n + 1, .Same_Xor = n, .Carry_Of_0 = n + 1, .And_Zero = 1}
		case .Carry_Unused: want = #partial {.Neutral = n, .Same_Xor = n, .And_Zero = n}
		case .Shared_Value: want = #partial {.Neutral = n + 1, .Same_Xor = n, .Carry_Of_0 = n + 1, .And_Zero = n + 1}
		}
		testing.expect_value(t, x.applied, want)
		return x.work
	}
	for way in Way {
		since := time.tick_now()
		small := work_for(t, 1000, way)
		between := time.tick_now()
		large := work_for(t, 4000, way)
		log.infof("rules that look far, %v: work %d and %d, with the building %v and %v", way, small, large, time.tick_diff(since, between), time.tick_since(between))
		testing.expectf(t, small > 1000 && large < 5 * small, "%v: %d for 1000 steps, %d for 4000", way, small, large)
		free_all(context.temp_allocator)
	}
}

// Each step can be done only once a rule that looks three deep has done the next one, so they go backwards.
@(test)
simplify_engine_is_linear_for_rules_that_look_three_deep :: proc(t: ^testing.T) {
	work_for :: proc(t: ^testing.T, n: int) -> (work: int) {
		T :: proc(i: u16, bits: u8 = 8) -> ir.Operand { return {kind = .Temp, bits = bits, index = i} }
		code := make([][]ir.Op, n + 1, context.temp_allocator)
		// The carry of b + 0 is in z, and is needed only for the product of the next step.
		for &ops in code[:n] do ops = slice.clone([]ir.Op{
			op(.Add, T(0), r(B), k(0)), op(.Carry, T(1, 1), T(0), k(8)), op(.Neg, T(2), T(0)), op(.Not, T(3), T(2)),
			op(.ZExt, T(4), r(Z)), op(.And, T(5), T(3), T(4)), {code = .Store, space = 1, a = r(SP), b = T(5)}, op(.Copy, r(Z), T(1, 1)),
		}, context.temp_allocator)
		code[n] = slice.clone([]ir.Op{op(.Copy, r(Z), k(0, 1)), ret()}, context.temp_allocator)
		c: Case
		defer case_destroy(&c)
		if !case_init(t, &c, code) do return
		x := apply_toys(t, &c, {.Neutral, .Deep}, false)
		testing.expect(t, x.err == .None && !x.stopped)
		testing.expect_value(t, x.applied, #partial [Toy]int{.Neutral = n, .Deep = n})
		return x.work
	}
	small, large := work_for(t, 1000), work_for(t, 4000)
	log.infof("rules that look three deep: work %d for 1000 steps, %d for 4000", small, large)
	testing.expectf(t, small > 1000 && large < 5 * small, "%d for 1000 steps, %d for 4000", small, large)
	free_all(context.temp_allocator)
}

// A phi whose arguments become the same value, one after the other. It is trivial only at the end.
@(test)
simplify_engine_is_linear_for_equal_arguments :: proc(t: ^testing.T) {
	work_for :: proc(t: ^testing.T, n: int, check: bool) -> (work: int) {
		code := make([][]ir.Op, n + 1, context.temp_allocator)
		end := START + u64(n)
		for &ops in code[:n] do ops = slice.clone([]ir.Op{op(.Add, r(B), r(C), k(0)), {code = .Branch, a = r(Z), b = k(end, 16)}}, context.temp_allocator)
		code[n] = slice.clone([]ir.Op{ret()}, context.temp_allocator)
		c: Case
		defer case_destroy(&c)
		if !case_init(t, &c, code) do return
		phi := place(c.f, .Phi, end, B)
		testing.expect(t, len(ssa.args(c.f, phi)) == n + 1 && c.f.values[phi].kind == .Phi)
		x := apply_toys(t, &c, {.Neutral}, check)
		testing.expect(t, x.err == .None && !x.stopped && x.applied[.Neutral] == n, fmt.tprint(x))
		testing.expect_value(t, ssa.resolve(c.f, phi), place(c.f, .Entry, START, C))
		return x.work
	}
	work_for(t, 50, true) // the form is right after each step
	small, large := work_for(t, 1000, false), work_for(t, 4000, false)
	log.infof("a phi with 1000 arguments that become the same: work %d, with 4000: %d", small, large)
	testing.expectf(t, small > 1000 && large < 5 * small, "%d for 1000, %d for 4000", small, large)
	free_all(context.temp_allocator)
}

// Within an edit `remove_trivial_phis` does not look at an argument again. So the arguments of a phi become each other or the
// phi itself in any order, and whenever it is asked it must be gone if and only if one value is left.
@(test)
simplify_trivial_phis_step_by_step :: proc(t: ^testing.T) {
	random := rand.create(20261229)
	context.random_generator = rand.default_random_generator(&random)
	Outcome :: enum { Stays, Gone, Only_Itself }
	ends: [Outcome]int
	for n in 0 ..< 300 {
		free_all(context.temp_allocator)
		size := 2 + rand.int_max(7)
		code := make([][]ir.Op, size + 1, context.temp_allocator)
		for &ops, i in code[:size] do ops = slice.clone([]ir.Op{
			{code = .Load, space = 1, dst = r(B), a = k(u64(i), 16)}, {code = .Branch, a = r(Z), b = k(START + u64(size), 16)},
		}, context.temp_allocator)
		code[size] = slice.clone([]ir.Op{ret()}, context.temp_allocator)
		c: Case
		defer case_destroy(&c)
		if !case_init(t, &c, code) do return
		f := c.f
		phi := place(f, .Phi, START + u64(size), B)
		testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
		for {
			// How many values there are apart from the phi.
			others := make([dynamic]ssa.Value_Id, context.temp_allocator)
			for arg in ssa.args(f, phi) do if arg != phi && !slice.contains(others[:], arg) do append(&others, arg)
			// Not after each step, so that several can come together.
			if len(others) == 0 || rand.int_max(3) > 0 {
				work := make([dynamic]ssa.Value_Id, context.temp_allocator)
				append(&work, phi)
				testing.expect_value(t, ssa.remove_trivial_phis(f, &work), ssa.Edit_Error.None)
				gone := f.values[phi].kind == .Removed
				testing.expectf(t, gone == (len(others) == 1), "%d: %v are left, the phi is %v", n, others, f.values[phi])
				if gone do testing.expect_value(t, ssa.resolve(f, phi), others[0])
				ends[gone ? .Gone : len(others) == 0 ? .Only_Itself : .Stays] += 1
				if gone || len(others) == 0 do break
			}
			old := rand.choice(others[:])
			new := rand.int_max(3) == 0 ? phi : rand.choice(others[:])
			if old != new do testing.expect_value(t, ssa.replace(f, old, new), ssa.Replace_Error.None)
		}
		ssa.edit_end(f)
	}
	testing.expect(t, ends[.Stays] > 300 && ends[.Gone] > 200 && ends[.Only_Itself] > 10 && ends[.Gone] + ends[.Only_Itself] == 300, fmt.tprint(ends))
	free_all(context.temp_allocator)
}

// A phi with many arguments that change one after the other, and as many users, whose rule reads its arguments: before they
// change if the phi is that of a loop, else after it.
@(test)
simplify_engine_is_linear_for_a_large_phi :: proc(t: ^testing.T) {
	work_for :: proc(t: ^testing.T, n: int, loop: bool) -> (work: int) {
		code := make([][]ir.Op, 2 * n + 1, context.temp_allocator)
		end := loop ? START : START + u64(n)
		change, use := loop ? code[n:2 * n] : code[:n], loop ? code[:n] : code[n:2 * n]
		for &ops in change do ops = slice.clone([]ir.Op{op(.Not, r(B), r(B)), op(.Add, r(B), r(B), k(0)), {code = .Branch, a = r(Z), b = k(end, 16)}}, context.temp_allocator)
		for &ops in use do ops = slice.clone([]ir.Op{op(.Xor, r(C), r(B), r(C))}, context.temp_allocator)
		code[2 * n] = slice.clone([]ir.Op{ret()}, context.temp_allocator)
		c: Case
		defer case_destroy(&c)
		if !case_init(t, &c, code) do return
		x := apply_toys(t, &c, {.Neutral, .Far}, false)
		testing.expect(t, x.err == .None && !x.stopped && x.applied[.Neutral] == n, fmt.tprint(x))
		return x.work
	}
	for loop in ([]bool{false, true}) {
		small, large := work_for(t, 250, loop), work_for(t, 1000, loop)
		log.infof("a phi with 250 arguments and users, of a loop %v: work %d, with 1000: %d", loop, small, large)
		testing.expectf(t, small > 1000 && large < 5 * small, "%v: %d for 250, %d for 1000", loop, small, large)
	}
	free_all(context.temp_allocator)
}
