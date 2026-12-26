package tests

import "core:math/rand"
import "core:testing"
import "../src/arch"
import "../src/avr"
import "../src/ir"

// Runs `t0 = code x, y, cin` with its flags, on the interpreter.
@(private = "file")
flags_of :: proc(t: ^testing.T, m: ^ir.Machine, ops: ^[dynamic]ir.Op, code: ir.Op_Code, x, y, cin: ir.Operand, n: u8) -> (r: u64, carry, overflow: bool) {
	clear(ops)
	b := ir.Builder{ops = ops}
	res := code == .Add ? ir.add_carry(&b, x, y, cin) : ir.sub_borrow(&b, x, y, cin)
	ir.write(&b, ir.reg(0, 1), ir.carry(&b, res, n))
	ir.write(&b, ir.reg(1, 1), ir.overflow(&b, res))
	ir.write(&b, ir.reg(2, 64), res.bits == 64 ? res : ir.zext(&b, res, 64))
	valid, msg := ir.validate(m.arch, ops[:])
	testing.expect(t, valid, msg)
	_, err := ir.execute(m, ops[:], 0)
	testing.expect_value(t, err, ir.Exec_Error.None)
	return m.regs[2], m.regs[0] == 1, m.regs[1] == 1
}

@(private = "file")
expect_flags_of :: proc(t: ^testing.T, m: ^ir.Machine, ops: ^[dynamic]ir.Op, bits: u8, x, y, c: u64, with_c: bool, n: u8) {
	cin := with_c ? ir.imm(c, 1) : ir.Operand{}
	// 128 bits are exact for every width up to 64
	low := i128(ir.mask(n))
	sx, sy := i128(ir.sign_extend(x, bits)), i128(ir.sign_extend(y, bits))
	lim := i128(1) << uint(bits - 1)
	{
		r, carry, overflow := flags_of(t, m, ops, .Add, ir.imm(x, bits), ir.imm(y, bits), cin, n)
		s := sx + sy + i128(c)
		testing.expectf(t, r == u64((i128(x) + i128(y) + i128(c)) & i128(ir.mask(bits))), "add%d %x %x %d: %x", bits, x, y, c, r)
		testing.expectf(t, carry == ((i128(x) & low) + (i128(y) & low) + i128(c) > low), "add%d %x %x %d: carry %d", bits, x, y, c, n)
		testing.expectf(t, overflow == (s < -lim || s >= lim), "add%d %x %x %d: overflow", bits, x, y, c)
	}
	{
		r, carry, overflow := flags_of(t, m, ops, .Sub, ir.imm(x, bits), ir.imm(y, bits), cin, n)
		s := sx - sy - i128(c)
		testing.expectf(t, r == u64((i128(x) - i128(y) - i128(c)) & i128(ir.mask(bits))), "sub%d %x %x %d: %x", bits, x, y, c, r)
		testing.expectf(t, carry == ((i128(x) & low) < (i128(y) & low) + i128(c)), "sub%d %x %x %d: borrow %d", bits, x, y, c, n)
		testing.expectf(t, overflow == (s < -lim || s >= lim), "sub%d %x %x %d: overflow", bits, x, y, c)
	}
}

@(private = "file")
FLAG_REGISTERS := [?]arch.Register{
	{name = "c", bits = 1, parent = arch.REG_NONE},
	{name = "v", bits = 1, parent = arch.REG_NONE},
	{name = "r", bits = 64, parent = arch.REG_NONE},
}

// Against exact arithmetic: every 4 bit input at every position, samples of the wider ones.
@(test)
carry_and_overflow :: proc(t: ^testing.T) {
	a := arch.Architecture{registers = FLAG_REGISTERS[:]}
	m: ir.Machine
	ir.machine_init(&m, &a)
	defer ir.machine_destroy(&m)
	ops := make([dynamic]ir.Op)
	defer delete(ops)
	for x in u64(0) ..< 16 do for y in u64(0) ..< 16 do for c in u64(0) ..< 2 do for n in u8(1) ..= 4 {
		expect_flags_of(t, &m, &ops, 4, x, y, c, true, n)
		if c == 0 do expect_flags_of(t, &m, &ops, 4, x, y, 0, false, n)
	}
	edges := [?]u64{0, 1, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, max(u64) >> 1, 1 << 63, max(u64) - 1, max(u64)}
	for bits in ([]u8{2, 8, 16, 63, 64}) {
		for x in edges do for y in edges do for c in u64(0) ..< 2 do for n in ([]u8{1, bits / 2, bits - 1, bits}) {
			expect_flags_of(t, &m, &ops, bits, x & ir.mask(bits), y & ir.mask(bits), c, true, n)
		}
		for _ in 0 ..< 2000 {
			x, y := rand.uint64() & ir.mask(bits), rand.uint64() & ir.mask(bits)
			expect_flags_of(t, &m, &ops, bits, x, y, rand.uint64() & 1, true, u8(1 + rand.uint64() % u64(bits)))
		}
	}
}

@(test)
validate_carry_and_temporaries :: proc(t: ^testing.T) {
	a := avr.architecture()
	T :: proc(i: u16, bits: u8) -> ir.Operand { return ir.Operand{kind = .Temp, bits = bits, index = i} }
	R0, R1, CF := ir.reg(0, 8), ir.reg(1, 8), ir.imm(1, 1)
	pos :: proc(n: u64) -> ir.Operand { return ir.imm(n, 8) }
	sum := ir.Op{code = .Add, dst = T(0, 8), a = R0, b = R1}
	Row :: struct {
		name: string,
		ops:  []ir.Op,
		ok:   bool,
	}
	for row in ([]Row{
		{"carry of an add", {sum, {code = .Carry, dst = T(1, 1), a = T(0, 8), b = pos(8)}}, true},
		{"overflow of a sub with carry", {{code = .Sub, dst = T(0, 8), a = R0, b = R1, c = CF}, {code = .Overflow, dst = T(1, 1), a = T(0, 8)}}, true},
		{"after the input changed", {sum, {code = .Copy, dst = R0, a = T(0, 8)}, {code = .Carry, dst = T(1, 1), a = T(0, 8), b = pos(4)}}, true},
		{"result into a register", {{code = .Add, dst = R0, a = R0, b = R1}}, true},
		{"carry of a register", {{code = .Add, dst = R0, a = R0, b = R1}, {code = .Carry, dst = T(1, 1), a = R0, b = pos(8)}}, false},
		{"carry of a constant", {{code = .Carry, dst = T(1, 1), a = ir.imm(1, 8), b = pos(8)}}, false},
		{"carry of a copy", {sum, {code = .Copy, dst = T(1, 8), a = T(0, 8)}, {code = .Carry, dst = T(2, 1), a = T(1, 8), b = pos(8)}}, false},
		{"overflow of an xor", {{code = .Xor, dst = T(0, 8), a = R0, b = R1}, {code = .Overflow, dst = T(1, 1), a = T(0, 8)}}, false},
		{"carry before the add", {{code = .Carry, dst = T(1, 1), a = T(0, 8), b = pos(8)}, sum}, false},
		{"carry out of no bits", {sum, {code = .Carry, dst = T(1, 1), a = T(0, 8), b = pos(0)}}, false},
		{"carry out of too many bits", {sum, {code = .Carry, dst = T(1, 1), a = T(0, 8), b = pos(9)}}, false},
		{"carry at no constant", {sum, {code = .Carry, dst = T(1, 1), a = T(0, 8), b = R0}}, false},
		{"wide carry", {sum, {code = .Carry, dst = T(1, 8), a = T(0, 8), b = pos(8)}}, false},
		{"wide carry in", {{code = .Add, dst = T(0, 8), a = R0, b = R1, c = R0}}, false},
		{"carry in for an and", {{code = .And, dst = T(0, 8), a = R0, b = R1, c = CF}}, false},
		{"another width than defined", {sum, {code = .Eq, dst = T(1, 1), a = T(0, 4), b = ir.imm(0, 4)}}, false},
	}) {
		ok, msg := ir.validate(a, row.ops)
		testing.expectf(t, ok == row.ok, "%s: %v %s", row.name, ok, msg)
	}
}

// `write` takes the place of the last temporary. A later use of it must not go unnoticed.
@(test)
write_replaces_the_last_temporary :: proc(t: ^testing.T) {
	a := avr.architecture()
	ops := make([dynamic]ir.Op)
	defer delete(ops)
	b := ir.Builder{ops = &ops}
	R0, R1 := ir.reg(0, 8), ir.reg(1, 8)
	x := ir.band(&b, R0, R1)
	y := ir.bor(&b, R0, R1)
	z := ir.bxor(&b, x, y)
	ir.write(&b, R0, z)
	ir.write(&b, R1, x) // not the last op: a copy
	w := ir.bnot(&b, R0)
	ir.store(&b, avr.DMEM, ir.imm(0x100, 16), w)
	valid, msg := ir.validate(a, ops[:])
	testing.expect(t, valid, msg)
	testing.expect_value(t, len(ops), 6)
	ir.renumber(ops[:])
	testing.expect_value(t, ir.op_to_string(a, ops[2]), "r0 = xor t0, t1")
	testing.expect_value(t, ir.op_to_string(a, ops[3]), "r1 = t0")
	testing.expect_value(t, ir.op_to_string(a, ops[4]), "t2:8 = not r0")
	valid, msg = ir.validate(a, ops[:])
	testing.expect(t, valid, msg)

	clear(&ops)
	b = ir.Builder{ops = &ops}
	gone := ir.bnot(&b, R0)
	ir.write(&b, R0, gone)
	ir.write(&b, R1, ir.bnot(&b, R1))
	ir.write(&b, R1, gone)
	valid, _ = ir.validate(a, ops[:])
	testing.expect(t, !valid)
}
