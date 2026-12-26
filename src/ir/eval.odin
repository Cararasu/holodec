package ir

// Pure evaluation of value operations. Shared by the interpreter and by the builder's constant
// folding, so folded and executed semantics can never disagree.

Eval_Error :: enum u8 {
	None,
	Division_By_Zero,
	Not_A_Value_Op,
}

// Any operation whose result depends only on the values of its operands, with the carry into an Add or
// Sub. For Extract, y is the offset. The interpreters of the flat IR and of SSA form both use this.
eval :: proc(code: Op_Code, x, y, carry_in: u64, bits: u8) -> (u64, Eval_Error) {
	#partial switch code {
	case .Add: return x + y + carry_in, .None
	case .Sub: return x - y - carry_in, .None
	case .Copy, .ZExt, .SExt, .Not, .Neg, .Extract: return eval_unary(code, x, bits, y)
	}
	return eval_binary(code, x, y, bits)
}

// x and y are already masked to their widths. `bits` is the width of x (and of y for
// arithmetic); the result is masked to the destination width by the caller.
eval_binary :: proc(code: Op_Code, x, y: u64, bits: u8) -> (u64, Eval_Error) {
	sx := sign_extend(x, bits)
	sy := sign_extend(y, bits)
	#partial switch code {
	case .Add:  return x + y, .None
	case .Sub:  return x - y, .None
	case .Mul:  return x * y, .None
	case .And:  return x & y, .None
	case .Or:   return x | y, .None
	case .Xor:  return x ~ y, .None
	case .UDiv:
		if y == 0 do return 0, .Division_By_Zero
		return x / y, .None
	case .URem:
		if y == 0 do return 0, .Division_By_Zero
		return x % y, .None
	case .SDiv:
		if y == 0 do return 0, .Division_By_Zero
		return u64(sx / sy), .None
	case .SRem:
		if y == 0 do return 0, .Division_By_Zero
		return u64(sx % sy), .None
	case .Shl:
		if y >= u64(bits) do return 0, .None
		return x << uint(y), .None
	case .LShr:
		if y >= u64(bits) do return 0, .None
		return x >> uint(y), .None
	case .AShr:
		if y >= u64(bits) do return sx < 0 ? ~u64(0) : 0, .None
		return u64(sx >> uint(y)), .None
	case .Eq:  return x == y ? 1 : 0, .None
	case .Ne:  return x != y ? 1 : 0, .None
	case .ULt: return x < y ? 1 : 0, .None
	case .ULe: return x <= y ? 1 : 0, .None
	case .SLt: return sx < sy ? 1 : 0, .None
	case .SLe: return sx <= sy ? 1 : 0, .None
	case .Concat:
		return x | (y << uint(bits)), .None
	}
	return 0, .Not_A_Value_Op
}

// x is masked to `bits`. For Extract, `offset` is the bit position.
eval_unary :: proc(code: Op_Code, x: u64, bits: u8, offset: u64 = 0) -> (u64, Eval_Error) {
	#partial switch code {
	case .Copy, .ZExt: return x, .None
	case .Not:         return ~x, .None
	case .Neg:         return -x, .None
	case .SExt:        return u64(sign_extend(x, bits)), .None
	case .Extract:
		if offset >= 64 do return 0, .None
		return x >> uint(offset), .None
	}
	return 0, .Not_A_Value_Op
}

// The carries out of every bit of the Add or Sub that made r from x and y (borrows for Sub): bit i
// is the carry out of bit i. A carry into the operation shows in r, so it is not needed here.
carries :: proc(code: Op_Code, x, y, r: u64) -> u64 {
	if code == .Sub do return (~x & y) | ((~x | y) & r)
	return (x & y) | ((x | y) & ~r)
}

// The value of Carry (out of the low n bits) and Overflow, from `carries` of a `bits` wide operation.
eval_carry :: proc(c: u64, n: u64) -> u64 { return (c >> uint(n - 1)) & 1 }
eval_overflow :: proc(c: u64, bits: u8) -> u64 { return ((c >> uint(bits - 1)) ~ (c >> uint(bits - 2))) & 1 }

is_compare :: proc(code: Op_Code) -> bool {
	#partial switch code {
	case .Eq, .Ne, .ULt, .ULe, .SLt, .SLe: return true
	}
	return false
}

is_binary :: proc(code: Op_Code) -> bool {
	#partial switch code {
	case .Add, .Sub, .Mul, .UDiv, .URem, .SDiv, .SRem, .And, .Or, .Xor, .Shl, .LShr, .AShr:
		return true
	}
	return is_compare(code)
}

is_shift :: proc(code: Op_Code) -> bool {
	return code == .Shl || code == .LShr || code == .AShr
}
