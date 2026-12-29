package simplify

import "../ir"
import "../ssa"

// The rules, one proc each. x and y are any values, K constants, n is the width of the result, and v[o:b] are b bits of v
// from bit o on. What a rule needs is in its line; if something else is there, it does not apply.
Rule :: enum {
	Fold,               // an operation on constants -> its result
	Neutral,            // an operand that changes nothing, or that alone gives the result: x + 0 -> x, x & 0 -> 0, x - x -> 0, x < x -> 0
	Order,              // the constant of a commutative operation is the second operand
	Sums,               // (x + K1) - K2 -> x + K
	Small_Addend,       // x + K -> x - -K if that is the smaller number, and the other way round
	Piece,              // a piece of a piece, of a concat, a zext or a constant -> a piece of what that is made from
	Join_Pieces,        // concat(v[o:a], v[o+a:b]) -> v[o:a+b], concat(x, 0) -> zext x
	Equal,              // an operation that was done before -> the value it has given then
	Zero_Chain,         // v[o:a] == 0 & v[o+a:b] == 0 -> v[o:a+b] == 0
	Carry_Of_Constants, // a carry or overflow of an operation on constants -> 0 or 1
	Chain,              // x0 + y0 and x1 + y1 + its carry -> pieces of concat(x0, x1) + concat(y0, y1), same for -
	Join_Phis,          // concat of two phis of a block, if they are parts of one number -> the phi of the concats of their arguments
	Carry_Of_Zeros,     // a carry or overflow of x + K or x - K, out of bits that are all 0 in K -> 0
	Equal_Difference,   // x - y == 0 -> x == y, x + K == 0 -> x == -K, same for !=
	Unsigned_Less,      // the borrow out of all bits of x - y -> x < y
	Signed_Less,        // the last bit of x - y ^ its overflow -> x < y, signed
	Not_Compare,        // not(x < y) -> y <= x, not(x == y) -> x != y, and so on
	Less_Or_Equal,      // x < y | x == y -> x <= y, unsigned or signed
}

@(private, rodata)
rule_procs := [Rule]Rule_Proc {
	.Fold               = fold,
	.Neutral            = neutral,
	.Order              = order,
	.Sums               = sums,
	.Small_Addend       = small_addend,
	.Piece              = piece,
	.Join_Pieces        = join_pieces,
	.Equal              = equal,
	.Zero_Chain         = zero_chain,
	.Carry_Of_Constants = carry_of_constants,
	.Chain              = chain,
	.Join_Phis          = join_phis,
	.Carry_Of_Zeros     = carry_of_zeros,
	.Equal_Difference   = equal_difference,
	.Unsigned_Less      = unsigned_less,
	.Signed_Less        = signed_less,
	.Not_Compare        = not_compare,
	.Less_Or_Equal      = less_or_equal,
}

// The rules are applied in these stages, each until none of its rules finds anything. A stage has all rules of the one before it, so at the end
// of the last one nothing is left for any rule.
//
// - First constants, neutral operands, pieces, sums and equal operations.
// - Then chains, too, once their parts are as simple as they get. The other rules go on beside them and are not a stage of their own that takes
//   turns with this one: if each chain can be joined only once the one before it is and is simplified, every turn would be another look at the whole
//   function for one step.
// - Then phis. Only what is a sum of whole numbers by then says that the phis of its bytes belong together. And of two phis that are one, a part
//   that turns out to be the same on all ways is not found any more.
// - Then Carry_Of_Zeros. In x + 0x100, byte by byte, the lowest part is x0 + 0, and its carry is 0. If it was replaced before
//   the parts are joined, what is left would be x0 and a sum of the other bytes. A part of constants alone, as Carry_Of_Constants has it, is
//   better left out of the sum: then its result is known.
// - The rules that make comparisons are last. That of two low parts would hide the borrow that the high parts need to be joined with them. And
//   of x - 0 it is known by then that nothing is borrowed.
//
// They come to an end, as each application makes one of these smaller, and none before it larger:
// 1. the number of phis, and of additions and subtractions with a carry in, in all blocks,
// 2. what is written if every value is written out in full wherever a phi, an effect, a result, a terminator or anything in a
//    block that cannot be reached uses it, or a division that can be one by 0, which stays without users, too. It is written
//    down to phis, effects, results, entry values and constants, so a value counts once for each way to it,
// 3. the number of operations,
// 4. the number of operations with a constant at the wrong place (Order), plus that of additions of a constant that is too large
//    (Small_Addend), whichever operand that is. An operation can count for both, so each of the two rules makes the sum smaller.
//
// Only values of the blocks that can be reached are written out in 2 and counted in 3 and 4. Elsewhere a value can be made from
// itself, and there would be no end to writing it, but no rule is applied there (see `Rule_Proc`). Where a phi takes a value from
// there, that is written as only one thing.
//
// Phis go by being trivial, or two of them become one, and an addition with a carry in only becomes one without or goes. What takes their
// place can be long to write, so they come first. Two rules need this: with Chain a high part and its carry in are gone, and with Join_Phis there is
// one phi less, however many operations it takes to put the arguments together. No other rule makes a phi. Order and
// Small_Addend are the only rules that leave 2 and 3 as they are, and both put one operation into the place of another. Equal
// leaves 2 as it is, and with swapped operands can make 4 larger, but 3 gets smaller. All others write less, also those that make
// comparisons: each puts one operation on x and y into the place of two or more. A new rule must do so, too. That is why some things
// are not done here that would do no harm by themselves, see `piece`.
@(private, rodata)
STAGES := [5]bit_set[Rule]{
	~({.Chain, .Join_Phis, .Carry_Of_Zeros} + COMPARISONS),
	~({.Join_Phis, .Carry_Of_Zeros} + COMPARISONS),
	~({.Carry_Of_Zeros} + COMPARISONS),
	~COMPARISONS,
	~{},
}

@(private)
COMPARISONS :: bit_set[Rule]{.Equal_Difference, .Unsigned_Less, .Signed_Less, .Not_Compare, .Less_Or_Equal}

// What a Carry or Overflow asks about can only be replaced by the same operation, which `ssa.replace` makes sure of. So a rule
// need not think of that to be right. Those that make a value for their answer ask first (`asked_for`), as it
// would be made for nothing.

@(private = "file")
fold :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	v := f.values[id]
	if v.kind != .Op do return
	k: [3]u64
	bits: u8 // of the first operand
	for nth in 0 ..< int(v.n_args) {
		by := arg(e, id, nth)
		known: bool
		k[nth], known = constant_of(f, by)
		if !known do return
		if nth == 0 do bits = f.values[by].bits
	}
	if v.code == .Extract do k[1] = v.imm
	// Not for a division by 0: the run ends there. Nor for an Undefined, which has no operands but is no constant.
	result, err := ir.eval(v.code, k[0], k[1], k[2], bits)
	if err == .None do instead(e, id, ssa.constant(f, result, v.bits))
}

@(private = "file")
neutral :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	code, bits := op_of(f, id), f.values[id].bits
	#partial switch code {
	case .Add, .Sub, .And, .Or, .Xor, .Shl:
	case .Eq, .Ne, .ULt, .ULe, .SLt, .SLe:
		// To clear a register and the carry, some code subtracts a value from itself: x < x is that carry.
		if arg(e, id, 0) == arg(e, id, 1) do instead(e, id, ssa.constant(f, code == .Eq || code == .ULe || code == .SLe ? 1 : 0, 1))
		return
	case .Not:
		if x := arg(e, id, 0); op_of(f, x) == .Not do instead(e, id, arg(e, x, 0))
		return
	case:
		return
	}
	x, y := arg(e, id, 0), arg(e, id, 1)
	k, known := constant_of(f, y)

	if f.values[id].n_args == 3 {
		carry_in, carry_known := constant_of(f, arg(e, id, 2))
		switch {
		case !carry_known:
			// x + 0 + c is not x.
		case carry_in == 0:
			// It is the same operation for who asks about it.
			new := insert(e, code, bits, {x, y})
			instead(e, id, new)
		case known && !asked_for(e, id):
			// Both x + K + 1 and x - K - 1, and K + 1 can be 0.
			new := insert(e, code, bits, {x, ssa.constant(f, k + 1, bits)})
			instead(e, id, new)
		}
		return
	}

	#partial switch code {
	case .Add, .Shl:
		if known && k == 0 do instead(e, id, x)
	case .Sub, .Xor:
		if known && k == 0 do instead(e, id, x)
		else if x == y do instead(e, id, ssa.constant(f, 0, bits))
	case .Or:
		if (known && k == 0) || x == y do instead(e, id, x)
		else if known && k == ir.mask(bits) do instead(e, id, y)
	case .And:
		if known && k == 0 do instead(e, id, y)
		else if (known && k == ir.mask(bits)) || x == y do instead(e, id, x)
	}
}

// For a Carry or Overflow x + K and K + x are the same, so this can also be done if one asks.
@(private = "file")
order :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	v := f.values[id]
	if v.kind != .Op || !is_commutative(v.code) do return
	x, y := arg(e, id, 0), arg(e, id, 1)
	// Two constants with a carry in stay as they are.
	if !is_constant(f, x) || is_constant(f, y) do return
	operands := [3]ssa.Value_Id{y, x, ssa.NO_VALUE}
	if v.n_args == 3 do operands[2] = arg(e, id, 2)
	new := insert(e, v.code, v.bits, operands[:v.n_args])
	instead(e, id, new)
}

// Also if something else uses the first sum: then there are two sums of x instead of one of the other, which are no
// longer to compute, and one can see how far both are from x.
@(private = "file")
sums :: proc(e: ^Engine, id: ssa.Value_Id) {
	inner, k2, is_sum := constant_addend(e, id)
	if !is_sum do return
	x, k1, are_two := constant_addend(e, inner)
	if !are_two || asked_for(e, id) do return
	code, bits := e.f.values[id].code, e.f.values[id].bits
	k := (k1 + k2) & ir.mask(bits)
	// Already as Small_Addend wants it. With the half, both are right for that.
	half := u64(1) << (bits - 1)
	if k != half do code = k < half ? .Add : .Sub
	new := insert(e, code, bits, {x, ssa.constant(e.f, code == .Sub ? -k : k, bits)})
	instead(e, id, new)
}

// Of the two numbers K and -K one is at most half of the range. If both are the half, the operation stays what it is.
@(private = "file")
small_addend :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	x, addend, ok := constant_addend(e, id)
	if !ok do return
	code, bits := f.values[id].code, f.values[id].bits
	k := (code == .Sub ? -addend : addend) & ir.mask(bits) // as it is written
	if k <= u64(1) << (bits - 1) || asked_for(e, id) do return
	new := insert(e, code == .Add ? .Sub : .Add, bits, {x, ssa.constant(f, -k, bits)})
	instead(e, id, new)
}

// One step down at a time. What is found there is mostly done already.
//
// Stays: a piece over the border of a concat, and one of a sext. Also one with bits of x and some of the zeros of zext x: that
// would be zext x[o:b], which is not less, and if something else uses the first zext, it is one operation more than before.
@(private = "file")
piece :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	if op_of(f, id) != .Extract do return
	offset, bits := f.values[id].imm, f.values[id].bits
	v := arg(e, id, 0)
	if bits == f.values[v].bits {
		instead(e, id, v)
		return
	}
	if k, known := constant_of(f, v); known {
		instead(e, id, ssa.constant(f, k >> offset, bits))
		return
	}
	end := offset + u64(bits)
	#partial switch op_of(f, v) {
	case .Extract:
		instead(e, id, arg(e, v, 0), {u8(f.values[v].imm + offset), bits})
	case .Concat:
		low, high := arg(e, v, 0), arg(e, v, 1)
		border := u64(f.values[low].bits)
		if end <= border do instead(e, id, low, {u8(offset), bits})
		else if offset >= border do instead(e, id, high, {u8(offset - border), bits})
	case .ZExt:
		x := arg(e, v, 0)
		border := u64(f.values[x].bits)
		if end <= border do instead(e, id, x, {u8(offset), bits})
		else if offset >= border do instead(e, id, ssa.constant(f, 0, bits))
	}
}

// The first operand of a Concat is the low part. So a longer one is mostly made from the low end on, as
// concat(concat(a, b), c), and b and c can be neighbours, too.
@(private = "file")
join_pieces :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	if op_of(f, id) != .Concat do return
	bits := f.values[id].bits
	low, high := arg(e, id, 0), arg(e, id, 1)
	if k, known := constant_of(f, high); known && k == 0 {
		new := insert(e, .ZExt, bits, {low})
		instead(e, id, new)
		return
	}
	v, joined, rest := neighbours(e, low, high)
	if v == ssa.NO_VALUE do return
	if rest == ssa.NO_VALUE {
		instead(e, id, v, joined)
		return
	}
	if joined.bits != f.values[v].bits do v = insert(e, .Extract, joined.bits, {v}, u64(joined.offset))
	new := insert(e, .Concat, bits, {rest, v})
	instead(e, id, new)
}

// If `high` is a piece of a value v and `low` the one below it: v, and both together. `low` can also be a concat whose last part is that
// piece, then `rest` is what is below it. If they are not, v is NO_VALUE.
@(private)
neighbours :: proc(e: ^Engine, low, high: ssa.Value_Id) -> (v: ssa.Value_Id, joined: ssa.Piece, rest: ssa.Value_Id) {
	f := e.f
	if op_of(f, high) != .Extract do return
	of := arg(e, high, 0)
	below := low
	if op_of(f, low) == .Concat do rest, below = arg(e, low, 0), arg(e, low, 1)
	if op_of(f, below) != .Extract || arg(e, below, 0) != of do return
	from, to := f.values[below], f.values[high]
	if from.imm + u64(from.bits) != to.imm do return
	return of, {u8(from.imm), from.bits + to.bits}, rest
}

// --- what rules ask -----------------------------------------------------------------------------

// .Invalid for what is no operation.
@(private)
op_of :: proc(f: ^ssa.Function, id: ssa.Value_Id) -> ir.Op_Code {
	return f.values[id].kind == .Op ? f.values[id].code : .Invalid
}

@(private)
constant_of :: proc(f: ^ssa.Function, id: ssa.Value_Id) -> (k: u64, ok: bool) {
	return f.values[id].imm, is_constant(f, id)
}

@(private)
is_constant :: proc(f: ^ssa.Function, id: ssa.Value_Id) -> bool { return f.values[id].kind == .Const }

// For these x op y is y op x. With a carry in, that stays the third operand.
@(private)
is_commutative :: proc(code: ir.Op_Code) -> bool {
	#partial switch code {
	case .Add, .Mul, .And, .Or, .Xor, .Eq, .Ne: return true
	}
	return false
}

// Whether `id` is x + k, where k is -K for x - K, with any bits above the width. Not with a carry in.
@(private)
constant_addend :: proc(e: ^Engine, id: ssa.Value_Id) -> (x: ssa.Value_Id, k: u64, ok: bool) {
	code := op_of(e.f, id)
	if (code != .Add && code != .Sub) || e.f.values[id].n_args != 2 do return
	k, ok = constant_of(e.f, arg(e, id, 1))
	return arg(e, id, 0), code == .Sub ? -k : k, ok
}

// Whether a Carry or Overflow asks about `id`, the value that the rule looks at. For others the answer can get old, see
// `Rule_Proc`.
@(private = "file")
asked_for :: proc(e: ^Engine, id: ssa.Value_Id) -> bool {
	for use := e.f.values[id].users; use != 0; use = e.f.uses[use].next {
		e.work += 1
		user, _ := ssa.user_value(e.f.uses[use].user) or_continue
		if code := op_of(e.f, user); code == .Carry || code == .Overflow do return true
	}
	return false
}
