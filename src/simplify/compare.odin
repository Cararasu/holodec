package simplify

import "../ir"
import "../ssa"

// Flags become comparisons. A machine compares two numbers by subtracting them, and its flags say something about the
// difference. Of x - y with n bits, without a borrow in:
//
//	x == y           the difference is 0
//	x < y, unsigned  a borrow comes out of all n bits
//	x < y, signed    the last bit of the difference is its sign. If it overflows, that is the wrong one, so it is
//	                 the last bit ^ overflow
//
// All else that asks about the same difference stays as it is, so this is right for each flag by itself, and also if the
// difference itself is needed.
//
// These rules come after all others (see STAGES): `Chain` finds the parts of a number by the borrow of one that goes into the next one,
// which would be a comparison of two bytes then. The borrow of a part that has stayed alone does become one. So whoever puts
// assumptions into a form (phase 5.2) must do that before `simplify`, on a form that is built again: in one that is simplified
// already, a borrow that has become an `ult` hides from `Chain` what could be joined with the assumption.
//
// A borrow out of the low k bits is a comparison of these bits, but stays: nobody has written that, it is a flag like the half carry.
// With a borrow in, x - y - 1 borrows if x <= y, and with any borrow c it is no comparison. All of these stay, too. A single
// bit has no overflow, so there is no signed comparison of it.

// eq(x - y, 0) -> eq(x, y), same for ne. `Order` has put the 0 behind the difference. x - K can also be there as x + -K, see
// `Small_Addend`. x + y == 0 stays, as x == -y would have a new operation.
@(private)
equal_difference :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	code := op_of(f, id)
	if code != .Eq && code != .Ne do return
	difference := arg(e, id, 0)
	if k, known := constant_of(f, arg(e, id, 1)); !known || k != 0 do return
	x, y, ok := difference_of(e, difference)
	if !ok {
		k: u64
		x, k, ok = constant_addend(e, difference)
		if !ok do return
		y = ssa.constant(f, -k, f.values[difference].bits)
	}
	new := insert(e, code, 1, {x, y})
	instead(e, id, new)
}

// carry(x - y, all bits) -> ult(x, y).
@(private)
unsigned_less :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	if op_of(f, id) != .Carry do return
	difference := arg(e, id, 0)
	if f.values[id].imm != u64(f.values[difference].bits) do return
	x, y, ok := difference_of(e, difference)
	if !ok do return
	new := insert(e, .ULt, 1, {x, y})
	instead(e, id, new)
}

// (x - y)[n-1:1] ^ overflow(x - y) -> slt(x, y). If the difference is a part of a longer one, `Chain` has made of both what asks about
// the long one, and `Piece` has taken the bit from there. If y is the constant 0, `Carry_Of_Zeros` has left only the last bit of x.
@(private)
signed_less :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	if op_of(f, id) != .Xor do return
	a, b := arg(e, id, 0), arg(e, id, 1)
	for pair in ([2][2]ssa.Value_Id{{a, b}, {b, a}}) {
		sign, overflow := pair[0], pair[1]
		if op_of(f, sign) != .Extract || op_of(f, overflow) != .Overflow do continue
		difference := arg(e, overflow, 0)
		if arg(e, sign, 0) != difference || f.values[sign].imm != u64(f.values[difference].bits) - 1 do return
		x, y, ok := difference_of(e, difference)
		if !ok do return
		new := insert(e, .SLt, 1, {x, y})
		instead(e, id, new)
		return
	}
}

// not(x < y) -> y <= x, and so on. Also if something else uses the comparison itself: then there are two of them, but no longer a `not`.
@(private)
not_compare :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	if op_of(f, id) != .Not do return
	compare := arg(e, id, 0)
	code: ir.Op_Code
	swap: bool
	#partial switch op_of(f, compare) {
	case .Eq:  code = .Ne
	case .Ne:  code = .Eq
	case .ULt: code, swap = .ULe, true
	case .ULe: code, swap = .ULt, true
	case .SLt: code, swap = .SLe, true
	case .SLe: code, swap = .SLt, true
	case:      return
	}
	x, y := arg(e, compare, 0), arg(e, compare, 1)
	if swap do x, y = y, x
	new := insert(e, code, 1, {x, y})
	instead(e, id, new)
}

// x < y | x == y -> x <= y. Machines with such a condition have two flags for it.
@(private)
less_or_equal :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	if op_of(f, id) != .Or do return
	a, b := arg(e, id, 0), arg(e, id, 1)
	for pair in ([2][2]ssa.Value_Id{{a, b}, {b, a}}) {
		less, equal := pair[0], pair[1]
		code := op_of(f, less)
		if (code != .ULt && code != .SLt) || op_of(f, equal) != .Eq do continue
		x, y := arg(e, less, 0), arg(e, less, 1)
		v, w := arg(e, equal, 0), arg(e, equal, 1)
		if (x != v || y != w) && (x != w || y != v) do return
		new := insert(e, code == .ULt ? .ULe : .SLe, 1, {x, y})
		instead(e, id, new)
		return
	}
}

// Whether `id` is x - y without a borrow in.
@(private = "file")
difference_of :: proc(e: ^Engine, id: ssa.Value_Id) -> (x, y: ssa.Value_Id, ok: bool) {
	if op_of(e.f, id) != .Sub || e.f.values[id].n_args != 2 do return
	return arg(e, id, 0), arg(e, id, 1), true
}
