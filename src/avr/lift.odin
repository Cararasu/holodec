package avr

import "../arch"
import "../ir"

// Rule for every helper here: compute everything from the *old* register values first, then
// write registers. The IR reads registers when each op executes, so writing Rd or a flag too
// early would change the inputs of later ops.

@(private) R :: proc(n: u8) -> ir.Operand { return ir.reg(arch.Reg_Id(n), 8) }
@(private) F :: proc(f: Flag) -> ir.Operand { return ir.reg(flag_reg(f), 1) }
@(private) SP_OP :: proc() -> ir.Operand { return ir.reg(SP, 16) }
@(private) k8 :: proc(v: i32) -> ir.Operand { return ir.imm(u64(v), 8) }
@(private) code_addr :: proc(v: u64) -> ir.Operand { return ir.imm(v, CODE_BITS) }
@(private) ZERO1 :: proc() -> ir.Operand { return ir.imm(0, 1) }

@(private)
pair :: proc(b: ^ir.Builder, lo: u8) -> ir.Operand {
	return ir.concat(b, R(lo), R(lo + 1))
}

@(private)
write_pair :: proc(b: ^ir.Builder, lo: u8, v: ir.Operand) {
	l := ir.extract(b, v, 0, 8)
	h := ir.extract(b, v, 8, 8)
	ir.write(b, R(lo), l)
	ir.write(b, R(lo + 1), h)
}

@(private)
ptr_base :: proc(p: Ptr) -> u8 {
	#partial switch p {
	case .X: return 26
	case .Y: return 28
	}
	return 30
}

Flag_Values :: struct {
	c, z, n, v, s, h: ir.Operand,
}

// N, Z, S from result r and overflow v.
@(private)
nzs :: proc(b: ^ir.Builder, r: ir.Operand, v: ir.Operand) -> (n, z, s: ir.Operand) {
	n = ir.bit(b, r, r.bits - 1)
	z = ir.eq(b, r, ir.imm(0, r.bits))
	s = ir.bxor(b, n, v)
	return
}

@(private)
write_flags :: proc(b: ^ir.Builder, f: Flag_Values) {
	if f.c.kind != .None do ir.write(b, F(.C), f.c)
	if f.z.kind != .None do ir.write(b, F(.Z), f.z)
	if f.n.kind != .None do ir.write(b, F(.N), f.n)
	if f.v.kind != .None do ir.write(b, F(.V), f.v)
	if f.s.kind != .None do ir.write(b, F(.S), f.s)
	if f.h.kind != .None do ir.write(b, F(.H), f.h)
}

// x + y + cin. Carries are computed by widening, so they read exactly like the manual's text:
// "C: set if there was a carry from the MSB", "H: set if there was a carry from bit 3".
@(private)
add_flags :: proc(b: ^ir.Builder, x, y, cin: ir.Operand, with_h: bool) -> ir.Operand {
	n := x.bits
	wide := ir.add(b, ir.add(b, ir.zext(b, x, n + 1), ir.zext(b, y, n + 1)), ir.zext(b, cin, n + 1))
	r := ir.extract(b, wide, 0, n)
	f: Flag_Values
	f.c = ir.bit(b, wide, n)
	if with_h {
		lo := ir.add(b, ir.add(b, ir.zext(b, ir.extract(b, x, 0, 4), 5), ir.zext(b, ir.extract(b, y, 0, 4), 5)), ir.zext(b, cin, 5))
		f.h = ir.bit(b, lo, 4)
	}
	// overflow: both inputs have the same sign and the result's sign differs
	f.v = ir.bit(b, ir.band(b, ir.bxor(b, x, r), ir.bxor(b, y, r)), n - 1)
	f.n, f.z, f.s = nzs(b, r, f.v)
	write_flags(b, f)
	return r
}

// x - y - cin. With keep_z (sbc, sbci, cpc) Z is only kept set, never newly set, so a chain
// of cp/cpc compares a multi-byte value.
@(private)
sub_flags :: proc(b: ^ir.Builder, x, y, cin: ir.Operand, keep_z: bool, with_h := true) -> ir.Operand {
	n := x.bits
	wide := ir.sub(b, ir.sub(b, ir.zext(b, x, n + 1), ir.zext(b, y, n + 1)), ir.zext(b, cin, n + 1))
	r := ir.extract(b, wide, 0, n)
	f: Flag_Values
	f.c = ir.bit(b, wide, n) // borrow
	if with_h {
		lo := ir.sub(b, ir.sub(b, ir.zext(b, ir.extract(b, x, 0, 4), 5), ir.zext(b, ir.extract(b, y, 0, 4), 5)), ir.zext(b, cin, 5))
		f.h = ir.bit(b, lo, 4)
	}
	// overflow: the inputs have different signs and the result's sign differs from x
	f.v = ir.bit(b, ir.band(b, ir.bxor(b, x, y), ir.bxor(b, x, r)), n - 1)
	f.n, f.z, f.s = nzs(b, r, f.v)
	if keep_z do f.z = ir.band(b, f.z, F(.Z))
	write_flags(b, f)
	return r
}

// and, or, eor, com: V cleared, S = N
@(private)
logic_flags :: proc(b: ^ir.Builder, r: ir.Operand) {
	f: Flag_Values
	f.v = ZERO1()
	f.n, f.z, f.s = nzs(b, r, f.v)
	write_flags(b, f)
}

// Shifts and rotates right: C = bit 0 of the input, V = N ^ C.
@(private)
shift_right_flags :: proc(b: ^ir.Builder, x, r: ir.Operand) {
	f: Flag_Values
	f.c = ir.bit(b, x, 0)
	f.n = ir.bit(b, r, 7)
	f.v = ir.bxor(b, f.n, f.c)
	f.s = ir.bxor(b, f.n, f.v)
	f.z = ir.eq(b, r, ir.imm(0, 8))
	write_flags(b, f)
}

// True if `addr` is the data address of I/O register `io` and the profile has that register.
@(private)
is_io :: proc(cfg: ^Config, addr: u16, io: u8) -> bool {
	return io != IO_NONE && addr == cfg.profile.io_base + u16(io)
}

// Reads the data-space byte at a constant address, mapping memory-mapped registers.
@(private)
data_read :: proc(b: ^ir.Builder, cfg: ^Config, addr: u16) -> ir.Operand {
	switch {
	case cfg.profile.regs_mapped && addr < 0x20: return R(u8(addr))
	case is_io(cfg, addr, cfg.profile.io.spl):   return ir.extract(b, SP_OP(), 0, 8)
	case is_io(cfg, addr, cfg.profile.io.sph):   return ir.extract(b, SP_OP(), 8, 8)
	case is_io(cfg, addr, cfg.profile.io.sreg):  return sreg_read(b)
	case is_io(cfg, addr, cfg.profile.io.rampz): return ir.reg(RAMPZ, 8)
	case is_io(cfg, addr, cfg.profile.io.eind):  return ir.reg(EIND, 8)
	}
	return ir.load(b, DMEM, ir.imm(u64(addr), 16), 8)
}

@(private)
data_write :: proc(b: ^ir.Builder, cfg: ^Config, addr: u16, v: ir.Operand) {
	switch {
	case cfg.profile.regs_mapped && addr < 0x20:
		ir.write(b, R(u8(addr)), v)
	case is_io(cfg, addr, cfg.profile.io.spl):
		ir.write(b, SP_OP(), ir.concat(b, v, ir.extract(b, SP_OP(), 8, 8)))
	case is_io(cfg, addr, cfg.profile.io.sph):
		ir.write(b, SP_OP(), ir.concat(b, ir.extract(b, SP_OP(), 0, 8), v))
	case is_io(cfg, addr, cfg.profile.io.sreg):
		for f in Flag do ir.write(b, F(f), ir.bit(b, v, u8(f)))
	case is_io(cfg, addr, cfg.profile.io.rampz):
		ir.write(b, ir.reg(RAMPZ, 8), v)
	case is_io(cfg, addr, cfg.profile.io.eind):
		ir.write(b, ir.reg(EIND, 8), v)
	case:
		ir.store(b, DMEM, ir.imm(u64(addr), 16), v)
	}
}

@(private)
sreg_read :: proc(b: ^ir.Builder) -> ir.Operand {
	v := F(.C)
	for f in Flag.Z ..= Flag.I do v = ir.concat(b, v, F(f))
	return v
}

// Pushes the return address (in words) low byte first; the stack is post-decrement, so the
// address ends up big-endian in memory.
@(private)
push_return :: proc(b: ^ir.Builder, cfg: ^Config, ret_bytes: u64) {
	ret_words := ret_bytes / 2
	n := u64(cfg.profile.pc_bytes)
	for i in 0 ..< n {
		addr := i == 0 ? SP_OP() : ir.sub(b, SP_OP(), ir.imm(i, 16))
		ir.store(b, DMEM, addr, ir.imm(ret_words >> (8 * i), 8))
	}
	ir.write(b, SP_OP(), ir.sub(b, SP_OP(), ir.imm(n, 16)))
}

// Pops a return address and returns it as a byte address.
@(private)
pop_return :: proc(b: ^ir.Builder, cfg: ^Config) -> ir.Operand {
	n := u8(cfg.profile.pc_bytes)
	// lowest byte is deepest: at SP + n
	value := ir.load(b, DMEM, ir.add(b, SP_OP(), ir.imm(u64(n), 16)), 8)
	for i in 1 ..< n {
		byte := ir.load(b, DMEM, ir.add(b, SP_OP(), ir.imm(u64(n - i), 16)), 8)
		value = ir.concat(b, value, byte)
	}
	ir.write(b, SP_OP(), ir.add(b, SP_OP(), ir.imm(u64(n), 16)))
	return ir.shl(b, ir.fit(b, value, CODE_BITS), ir.imm(1, CODE_BITS))
}

// Z (or EIND:Z) as a byte address in program memory.
@(private)
indirect_target :: proc(b: ^ir.Builder, extended: bool) -> ir.Operand {
	words := pair(b, 30)
	if extended do words = ir.concat(b, words, ir.reg(EIND, 8))
	return ir.shl(b, ir.fit(b, words, CODE_BITS), ir.imm(1, CODE_BITS))
}

// `next_size` is the size of the following instruction, needed by the skip instructions.
lift :: proc(cfg: ^Config, inst: Instruction, addr: u64, next_size: u8, b: ^ir.Builder) -> bool {
	next := addr + u64(inst.size)
	skip_target := next + u64(next_size)
	d := inst.d
	r := inst.r

	#partial switch inst.mnemonic {
	case .Nop:

	// --- arithmetic --------------------------------------------------------------------
	case .Add:
		ir.write(b, R(d), add_flags(b, R(d), R(r), ZERO1(), true))
	case .Adc:
		ir.write(b, R(d), add_flags(b, R(d), R(r), F(.C), true))
	case .Sub:
		ir.write(b, R(d), sub_flags(b, R(d), R(r), ZERO1(), false))
	case .Subi:
		ir.write(b, R(d), sub_flags(b, R(d), k8(inst.k), ZERO1(), false))
	case .Sbc:
		ir.write(b, R(d), sub_flags(b, R(d), R(r), F(.C), true))
	case .Sbci:
		ir.write(b, R(d), sub_flags(b, R(d), k8(inst.k), F(.C), true))
	case .Cp:
		sub_flags(b, R(d), R(r), ZERO1(), false)
	case .Cpc:
		sub_flags(b, R(d), R(r), F(.C), true)
	case .Cpi:
		sub_flags(b, R(d), k8(inst.k), ZERO1(), false)
	case .Neg:
		ir.write(b, R(d), sub_flags(b, ir.imm(0, 8), R(d), ZERO1(), false))
	case .Adiw:
		write_pair(b, d, add_flags(b, pair(b, d), ir.imm(u64(inst.k), 16), ZERO1(), false))
	case .Sbiw:
		write_pair(b, d, sub_flags(b, pair(b, d), ir.imm(u64(inst.k), 16), ZERO1(), false, false))
	case .Inc, .Dec:
		res := inst.mnemonic == .Inc ? ir.add(b, R(d), ir.imm(1, 8)) : ir.sub(b, R(d), ir.imm(1, 8))
		f: Flag_Values
		f.v = ir.eq(b, res, ir.imm(inst.mnemonic == .Inc ? 0x80 : 0x7F, 8))
		f.n, f.z, f.s = nzs(b, res, f.v)
		write_flags(b, f)
		ir.write(b, R(d), res)
	case .Mul, .Muls, .Mulsu, .Fmul, .Fmuls, .Fmulsu:
		signed_d := inst.mnemonic == .Muls || inst.mnemonic == .Mulsu || inst.mnemonic == .Fmuls || inst.mnemonic == .Fmulsu
		signed_r := inst.mnemonic == .Muls || inst.mnemonic == .Fmuls
		x := signed_d ? ir.sext(b, R(d), 16) : ir.zext(b, R(d), 16)
		y := signed_r ? ir.sext(b, R(r), 16) : ir.zext(b, R(r), 16)
		p := ir.mul(b, x, y)
		f: Flag_Values
		f.c = ir.bit(b, p, 15)
		if inst.mnemonic == .Fmul || inst.mnemonic == .Fmuls || inst.mnemonic == .Fmulsu {
			p = ir.shl(b, p, ir.imm(1, 16))
		}
		f.z = ir.eq(b, p, ir.imm(0, 16))
		write_flags(b, f)
		write_pair(b, 0, p)

	// --- logic -------------------------------------------------------------------------
	case .And, .Andi, .Or, .Ori, .Eor:
		y := (inst.mnemonic == .Andi || inst.mnemonic == .Ori) ? k8(inst.k) : R(r)
		res: ir.Operand
		#partial switch inst.mnemonic {
		case .And, .Andi: res = ir.band(b, R(d), y)
		case .Or, .Ori:   res = ir.bor(b, R(d), y)
		case .Eor:        res = ir.bxor(b, R(d), y)
		}
		logic_flags(b, res)
		ir.write(b, R(d), res)
	case .Com:
		res := ir.bnot(b, R(d))
		logic_flags(b, res)
		ir.write(b, F(.C), ir.imm(1, 1))
		ir.write(b, R(d), res)
	case .Lsr:
		res := ir.lshr(b, R(d), ir.imm(1, 8))
		shift_right_flags(b, R(d), res)
		ir.write(b, R(d), res)
	case .Asr:
		res := ir.ashr(b, R(d), ir.imm(1, 8))
		shift_right_flags(b, R(d), res)
		ir.write(b, R(d), res)
	case .Ror:
		res := ir.concat(b, ir.extract(b, R(d), 1, 7), F(.C))
		shift_right_flags(b, R(d), res)
		ir.write(b, R(d), res)
	case .Swap:
		ir.write(b, R(d), ir.concat(b, ir.extract(b, R(d), 4, 4), ir.extract(b, R(d), 0, 4)))
	case .Bst:
		ir.write(b, F(.T), ir.bit(b, R(d), inst.b))
	case .Bld:
		cleared := ir.band(b, R(d), ir.imm(~(u64(1) << inst.b), 8))
		ir.write(b, R(d), ir.bor(b, cleared, ir.shl(b, ir.zext(b, F(.T), 8), ir.imm(u64(inst.b), 8))))
	case .Bset:
		ir.write(b, F(Flag(inst.b)), ir.imm(1, 1))
	case .Bclr:
		ir.write(b, F(Flag(inst.b)), ir.imm(0, 1))

	// --- moves -------------------------------------------------------------------------
	case .Mov:
		ir.write(b, R(d), R(r))
	case .Movw:
		ir.write(b, R(d), R(r))
		ir.write(b, R(d + 1), R(r + 1))
	case .Ldi:
		ir.write(b, R(d), k8(inst.k))
	case .In:
		ir.write(b, R(d), data_read(b, cfg, cfg.profile.io_base + u16(inst.io)))
	case .Out:
		data_write(b, cfg, cfg.profile.io_base + u16(inst.io), R(r))
	case .Lds:
		ir.write(b, R(d), data_read(b, cfg, u16(inst.k)))
	case .Sts:
		data_write(b, cfg, u16(inst.k), R(r))
	case .Ld, .Ldd, .St, .Std:
		base := ptr_base(inst.ptr)
		p := pair(b, base)
		addr := p
		#partial switch inst.mode {
		case .Pre_Dec: addr = ir.sub(b, p, ir.imm(1, 16))
		case .Disp:    addr = ir.add(b, p, ir.imm(u64(inst.k), 16))
		}
		is_load := inst.mnemonic == .Ld || inst.mnemonic == .Ldd
		// The manual leaves `ld r26, X+` and friends undefined; this order lets the loaded
		// value win over the pointer update.
		value: ir.Operand
		if is_load do value = ir.load(b, DMEM, addr, 8)
		else do ir.store(b, DMEM, addr, R(r))
		#partial switch inst.mode {
		case .Pre_Dec:  write_pair(b, base, addr)
		case .Post_Inc: write_pair(b, base, ir.add(b, p, ir.imm(1, 16)))
		}
		if is_load do ir.write(b, R(d), value)
	case .Lpm, .Elpm:
		p := pair(b, 30)
		addr := inst.mnemonic == .Elpm ? ir.concat(b, p, ir.reg(RAMPZ, 8)) : ir.zext(b, p, CODE_BITS)
		// Rd before the pointer update: for r30/r31 with Z+, which the manual leaves
		// undefined, the incremented pointer wins, as in simavr.
		ir.write(b, R(d), ir.load(b, PMEM, addr, 8))
		if inst.mode == .Post_Inc {
			inc := ir.add(b, addr, ir.imm(1, CODE_BITS))
			ir.write(b, R(30), ir.extract(b, inc, 0, 8))
			ir.write(b, R(31), ir.extract(b, inc, 8, 8))
			if inst.mnemonic == .Elpm do ir.write(b, ir.reg(RAMPZ, 8), ir.extract(b, inc, 16, 8))
		}
	case .Push:
		ir.store(b, DMEM, SP_OP(), R(r))
		ir.write(b, SP_OP(), ir.sub(b, SP_OP(), ir.imm(1, 16)))
	case .Pop:
		sp := ir.add(b, SP_OP(), ir.imm(1, 16))
		ir.write(b, SP_OP(), sp)
		ir.write(b, R(d), ir.load(b, DMEM, sp, 8))
	case .Cbi, .Sbi:
		io := cfg.profile.io_base + u16(inst.io)
		v := data_read(b, cfg, io)
		m := u64(1) << inst.b
		nv := inst.mnemonic == .Sbi ? ir.bor(b, v, ir.imm(m, 8)) : ir.band(b, v, ir.imm(~m, 8))
		data_write(b, cfg, io, nv)

	// --- control flow ------------------------------------------------------------------
	case .Rjmp, .Jmp:
		ir.jump(b, code_addr(jump_target(inst, addr, code_wrap(cfg.profile))))
	case .Ijmp, .Eijmp:
		ir.jump(b, indirect_target(b, inst.mnemonic == .Eijmp))
	case .Rcall, .Call:
		push_return(b, cfg, next)
		ir.jump(b, code_addr(jump_target(inst, addr, code_wrap(cfg.profile))), .Call)
	case .Icall, .Eicall:
		target := indirect_target(b, inst.mnemonic == .Eicall)
		push_return(b, cfg, next)
		ir.jump(b, target, .Call)
	case .Ret, .Reti:
		target := pop_return(b, cfg)
		if inst.mnemonic == .Reti do ir.write(b, F(.I), ir.imm(1, 1))
		ir.jump(b, target, .Return)
	case .Brbs:
		ir.branch(b, F(Flag(inst.b)), code_addr(jump_target(inst, addr, code_wrap(cfg.profile))))
	case .Brbc:
		ir.branch(b, ir.bnot(b, F(Flag(inst.b))), code_addr(jump_target(inst, addr, code_wrap(cfg.profile))))
	case .Cpse:
		ir.branch(b, ir.eq(b, R(d), R(r)), code_addr(skip_target))
	case .Sbrc, .Sbrs:
		v := ir.bit(b, R(d), inst.b)
		ir.branch(b, inst.mnemonic == .Sbrs ? v : ir.bnot(b, v), code_addr(skip_target))
	case .Sbic, .Sbis:
		v := ir.bit(b, data_read(b, cfg, cfg.profile.io_base + u16(inst.io)), inst.b)
		ir.branch(b, inst.mnemonic == .Sbis ? v : ir.bnot(b, v), code_addr(skip_target))

	// --- opaque ------------------------------------------------------------------------
	case .Sleep: ir.intrinsic(b, int(Intrinsic.Sleep))
	case .Wdr:   ir.intrinsic(b, int(Intrinsic.Wdr))
	case .Break: ir.intrinsic(b, int(Intrinsic.Break))
	case .Spm:   ir.intrinsic(b, int(Intrinsic.Spm))

	case:
		// .Des and anything new: not modelled yet. Better to stop than to guess.
		return false
	}
	return true
}
