package ir

import "../arch"

// Builder appends the ops of one instruction. Every value-producing helper returns the operand
// holding its result: a new temporary, or a constant when all inputs were constant.
Builder :: struct {
	ops:       ^[dynamic]Op,
	next_temp: u16,
}

temp :: proc(b: ^Builder, bits: u8) -> Operand {
	t := Operand{kind = .Temp, bits = bits, index = b.next_temp}
	b.next_temp += 1
	return t
}

emit :: proc(b: ^Builder, op: Op) {
	append(b.ops, op)
}

binary :: proc(b: ^Builder, code: Op_Code, x, y: Operand) -> Operand {
	assert(is_binary(code))
	assert(is_shift(code) || x.bits == y.bits, "operand widths differ")
	out_bits := is_compare(code) ? 1 : x.bits
	if is_const(x) && is_const(y) {
		if v, err := eval_binary(code, x.value, y.value, x.bits); err == .None {
			return imm(v, out_bits)
		}
	}
	dst := temp(b, out_bits)
	emit(b, Op{code = code, dst = dst, a = x, b = y})
	return dst
}

// x + y + cin and x - y - cin; without `cin` there is no carry in. Never folded to a constant, so
// that `carry` and `overflow` can ask about the result.
add_carry :: proc(b: ^Builder, x, y: Operand, cin := Operand{}) -> Operand { return with_carry(b, .Add, x, y, cin) }
sub_borrow :: proc(b: ^Builder, x, y: Operand, cin := Operand{}) -> Operand { return with_carry(b, .Sub, x, y, cin) }

@(private = "file")
with_carry :: proc(b: ^Builder, code: Op_Code, x, y, cin: Operand) -> Operand {
	assert(x.bits == y.bits, "operand widths differ")
	assert(cin.kind == .None || cin.bits == 1, "carry in must be 1 bit")
	dst := temp(b, x.bits)
	emit(b, Op{code = code, dst = dst, a = x, b = y, c = cin})
	return dst
}

// The carry (borrow) out of the low n bits of the add_carry (sub_borrow) that returned r.
carry :: proc(b: ^Builder, r: Operand, n: u8) -> Operand {
	assert(r.kind == .Temp && n >= 1 && n <= r.bits)
	dst := temp(b, 1)
	emit(b, Op{code = .Carry, dst = dst, a = r, b = imm(u64(n), 8)})
	return dst
}

overflow :: proc(b: ^Builder, r: Operand) -> Operand {
	assert(r.kind == .Temp && r.bits >= 2)
	dst := temp(b, 1)
	emit(b, Op{code = .Overflow, dst = dst, a = r})
	return dst
}

unary :: proc(b: ^Builder, code: Op_Code, x: Operand, out_bits: u8, offset: u64 = 0) -> Operand {
	if is_const(x) {
		if v, err := eval_unary(code, x.value, x.bits, offset); err == .None {
			return imm(v, out_bits)
		}
	}
	dst := temp(b, out_bits)
	op := Op{code = code, dst = dst, a = x}
	if code == .Extract do op.b = imm(offset, 8)
	emit(b, op)
	return dst
}

add  :: proc(b: ^Builder, x, y: Operand) -> Operand { return binary(b, .Add, x, y) }
sub  :: proc(b: ^Builder, x, y: Operand) -> Operand { return binary(b, .Sub, x, y) }
mul  :: proc(b: ^Builder, x, y: Operand) -> Operand { return binary(b, .Mul, x, y) }
band :: proc(b: ^Builder, x, y: Operand) -> Operand { return binary(b, .And, x, y) }
bor  :: proc(b: ^Builder, x, y: Operand) -> Operand { return binary(b, .Or, x, y) }
bxor :: proc(b: ^Builder, x, y: Operand) -> Operand { return binary(b, .Xor, x, y) }
shl  :: proc(b: ^Builder, x, y: Operand) -> Operand { return binary(b, .Shl, x, y) }
lshr :: proc(b: ^Builder, x, y: Operand) -> Operand { return binary(b, .LShr, x, y) }
ashr :: proc(b: ^Builder, x, y: Operand) -> Operand { return binary(b, .AShr, x, y) }
eq   :: proc(b: ^Builder, x, y: Operand) -> Operand { return binary(b, .Eq, x, y) }
ne   :: proc(b: ^Builder, x, y: Operand) -> Operand { return binary(b, .Ne, x, y) }
ult  :: proc(b: ^Builder, x, y: Operand) -> Operand { return binary(b, .ULt, x, y) }

bnot :: proc(b: ^Builder, x: Operand) -> Operand { return unary(b, .Not, x, x.bits) }
neg  :: proc(b: ^Builder, x: Operand) -> Operand { return unary(b, .Neg, x, x.bits) }

zext :: proc(b: ^Builder, x: Operand, bits: u8) -> Operand {
	assert(bits > x.bits)
	return unary(b, .ZExt, x, bits)
}

sext :: proc(b: ^Builder, x: Operand, bits: u8) -> Operand {
	assert(bits > x.bits)
	return unary(b, .SExt, x, bits)
}

extract :: proc(b: ^Builder, x: Operand, offset: u8, bits: u8) -> Operand {
	assert(int(offset) + int(bits) <= int(x.bits))
	if offset == 0 && bits == x.bits do return x
	return unary(b, .Extract, x, bits, u64(offset))
}

bit :: proc(b: ^Builder, x: Operand, n: u8) -> Operand {
	return extract(b, x, n, 1)
}

// Zero-extends or truncates x to `bits`.
fit :: proc(b: ^Builder, x: Operand, bits: u8) -> Operand {
	if x.bits == bits do return x
	if x.bits < bits do return zext(b, x, bits)
	return extract(b, x, 0, bits)
}

// lo occupies the low bits of the result.
concat :: proc(b: ^Builder, lo, hi: Operand) -> Operand {
	out_bits := lo.bits + hi.bits
	assert(int(lo.bits) + int(hi.bits) <= 64)
	if is_const(lo) && is_const(hi) {
		v, _ := eval_binary(.Concat, lo.value, hi.value, lo.bits)
		return imm(v, out_bits)
	}
	dst := temp(b, out_bits)
	emit(b, Op{code = .Concat, dst = dst, a = lo, b = hi})
	return dst
}

// Writes a register. If the last op made `value`, it writes the register itself, without a copy, and
// the temporary is gone: read the register after that. `validate` finds a use of the temporary,
// because its number is not given out again; `renumber` closes the gap afterwards.
write :: proc(b: ^Builder, dst: Operand, value: Operand) {
	assert(dst.kind == .Reg)
	assert(dst.bits == value.bits, "write width mismatch")
	if value.kind == .Temp && len(b.ops) > 0 {
		last := &b.ops[len(b.ops) - 1]
		if last.dst.kind == .Temp && last.dst.index == value.index {
			last.dst = dst
			return
		}
	}
	emit(b, Op{code = .Copy, dst = dst, a = value})
}

load :: proc(b: ^Builder, space: arch.Space_Id, addr: Operand, bits: u8) -> Operand {
	dst := temp(b, bits)
	emit(b, Op{code = .Load, space = space, dst = dst, a = addr})
	return dst
}

store :: proc(b: ^Builder, space: arch.Space_Id, addr: Operand, value: Operand) {
	emit(b, Op{code = .Store, space = space, a = addr, b = value})
}

branch :: proc(b: ^Builder, cond: Operand, target: Operand) {
	assert(cond.bits == 1)
	emit(b, Op{code = .Branch, a = cond, b = target})
}

jump :: proc(b: ^Builder, target: Operand, hint := Flow_Hint.None) {
	emit(b, Op{code = .Jump, hint = hint, a = target})
}

intrinsic :: proc(b: ^Builder, id: int) {
	emit(b, Op{code = .Intrinsic, a = imm(u64(id), 16)})
}

// Numbers the temporaries of one valid instruction from 0 in the order they are made.
renumber :: proc(ops: []Op) {
	index: [MAX_TEMPS]u16 = ---
	next: u16
	for &op in ops {
		for o in ([]^Operand{&op.a, &op.b, &op.c}) {
			if o.kind == .Temp do o.index = index[o.index]
		}
		if op.dst.kind != .Temp do continue
		index[op.dst.index] = next
		op.dst.index = next
		next += 1
	}
}
