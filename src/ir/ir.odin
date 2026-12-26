// Package ir is the flat, register-explicit IR produced by lifting single instructions (layer 1).
//
// It is NOT in SSA form: operands name architecture registers directly, and temporaries are
// local to one instruction. Each instruction lifts to a short list of Ops executed in order.
// This IR is the semantic ground truth that every later layer is built from, so it is kept
// literal: no simplification happens here beyond folding constant-only operations.
package ir

import "../arch"

Operand_Kind :: enum u8 {
	None,
	Const,
	Reg,
	Temp,
}

Operand :: struct {
	kind:  Operand_Kind,
	bits:  u8,
	reg:   arch.Reg_Id, // kind == .Reg
	index: u16,         // kind == .Temp, local to one instruction
	value: u64,         // kind == .Const, always masked to `bits`
}

Op_Code :: enum u8 {
	Invalid,

	Copy, // dst = a

	// dst = a <op> b, all three of equal width. Add and Sub take an optional third operand c of
	// 1 bit, the carry or borrow into them: a + b + c, a - b - c.
	Add, Sub, Mul,
	UDiv, URem, SDiv, SRem,
	And, Or, Xor,
	// dst = a <shift> b, dst and a of equal width, b any width. Shifting by >= width gives 0
	// (or the sign for AShr).
	Shl, LShr, AShr,

	// dst = <op> a
	Not, Neg,

	// dst (1 bit) = a <cmp> b
	Eq, Ne, ULt, ULe, SLt, SLe,

	// About the operation that made a, not only about its value: a must be a temporary made by an
	// Add or Sub of the same instruction. That the inputs may be overwritten since does not matter.
	Carry,    // dst (1 bit) = the carry (Add) or borrow (Sub) out of its low b bits; b is a constant
	Overflow, // dst (1 bit) = whether it overflowed as a signed operation

	ZExt,    // dst = a zero-extended to dst.bits
	SExt,    // dst = a sign-extended to dst.bits
	Extract, // dst = bits [b, b + dst.bits) of a; b is a constant
	Concat,  // dst = a | (b << a.bits): a is the low part

	Load,  // dst = space[a], dst.bits / 8 bytes in the space's byte order
	Store, // space[a] = b

	Branch, // if a != 0: continue at code address b, skipping the rest of the instruction
	Jump,   // continue at code address a, skipping the rest of the instruction

	Intrinsic, // opaque side effect with no modelled data flow; a = intrinsic id
	Undefined, // dst = an unspecified value (e.g. flags the manual leaves undefined)
}

// What an instruction claims a jump to be. It is a hint from the decoder: layer 2 decides what
// calls and returns really are, and "a call returns to the next instruction" is an assumption.
Flow_Hint :: enum u8 {
	None,
	Call,
	Return,
}

Op :: struct {
	code:  Op_Code,
	hint:  Flow_Hint,
	space: arch.Space_Id,
	dst:   Operand,
	a:     Operand,
	b:     Operand,
	c:     Operand, // only Add and Sub, may be None
}

mask :: #force_inline proc "contextless" (bits: u8) -> u64 {
	return bits >= 64 ? ~u64(0) : (u64(1) << uint(bits)) - 1
}

sign_extend :: #force_inline proc "contextless" (v: u64, bits: u8) -> i64 {
	if bits == 0 || bits >= 64 do return i64(v)
	shift := uint(64 - bits)
	return i64(v << shift) >> shift
}

imm :: proc(value: u64, bits: u8) -> Operand {
	return Operand{kind = .Const, bits = bits, value = value & mask(bits)}
}

reg :: proc(id: arch.Reg_Id, bits: u8) -> Operand {
	return Operand{kind = .Reg, bits = bits, reg = id}
}

is_const :: proc(o: Operand) -> bool {
	return o.kind == .Const
}
