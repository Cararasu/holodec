package avr

import "../arch"
import "../ir"

// The IR reads registers when each op executes. So a register may only be written once nothing
// needs its old value any more. `ir.carry` and `ir.overflow` may come later, they ask about an operation.

@(private) R :: proc(n: u8) -> ir.Operand { return ir.reg(arch.Reg_Id(n), 8) }
@(private) F :: proc(f: Flag) -> ir.Operand { return ir.reg(flag_reg(f), 1) }
@(private) SP_OP :: proc() -> ir.Operand { return ir.reg(SP, 16) }
@(private) k8 :: proc(v: i32) -> ir.Operand { return ir.imm(u64(v), 8) }
@(private) code_addr :: proc(v: u64) -> ir.Operand { return ir.imm(v, CODE_BITS) }

@(private)
pair :: proc(b: ^ir.Builder, lo: u8) -> ir.Operand {
	return ir.concat(b, R(lo), R(lo + 1))
}

// v must be a temporary, not a register that this changes.
@(private)
write_pair :: proc(b: ^ir.Builder, lo: u8, v: ir.Operand) {
	ir.write(b, R(lo), ir.extract(b, v, 0, 8))
	ir.write(b, R(lo + 1), ir.extract(b, v, 8, 8))
}

@(private)
ptr_base :: proc(p: Ptr) -> u8 {
	#partial switch p {
	case .X: return 26
	case .Y: return 28
	}
	return 30
}

// The flags of the add_carry or sub_borrow that made r. With keep_z (sbc, sbci, cpc) Z is only kept
// set, never newly set, so a chain of cp/cpc compares a multi-byte value. Returns r, which the
// caller writes.
@(private)
arith_flags :: proc(b: ^ir.Builder, r: ir.Operand, keep_z := false, with_h := true) -> ir.Operand {
	ir.write(b, F(.C), ir.carry(b, r, r.bits))
	if with_h do ir.write(b, F(.H), ir.carry(b, r, 4))
	ir.write(b, F(.V), ir.overflow(b, r))
	ir.write(b, F(.N), ir.bit(b, r, r.bits - 1))
	z := ir.eq(b, r, ir.imm(0, r.bits))
	if keep_z do z = ir.band(b, z, F(.Z))
	ir.write(b, F(.Z), z)
	ir.write(b, F(.S), ir.bxor(b, F(.N), F(.V)))
	return r
}

// and, or, eor, com: V cleared, so S = N. The result is in Rd already.
@(private)
logic_flags :: proc(b: ^ir.Builder, r: ir.Operand) {
	ir.write(b, F(.V), ir.imm(0, 1))
	ir.write(b, F(.N), ir.bit(b, r, 7))
	ir.write(b, F(.Z), ir.eq(b, r, ir.imm(0, 8)))
	ir.write(b, F(.S), F(.N))
}

// Shifts and rotates right: V = N ^ C. The result is in Rd already and C is written.
@(private)
shift_right_flags :: proc(b: ^ir.Builder, r: ir.Operand) {
	ir.write(b, F(.N), ir.bit(b, r, 7))
	ir.write(b, F(.V), ir.bxor(b, F(.N), F(.C)))
	ir.write(b, F(.Z), ir.eq(b, r, ir.imm(0, 8)))
	ir.write(b, F(.S), ir.bxor(b, F(.N), F(.V)))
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
	n := u64(cfg.profile.pc_bytes)
	// the highest byte is at SP + 1, the lowest at SP + n
	value: ir.Operand
	for i in 1 ..= n {
		addr := ir.add(b, SP_OP(), ir.imm(i, 16))
		if i == n {
			ir.write(b, SP_OP(), addr)
			addr = SP_OP()
		}
		byte := ir.load(b, DMEM, addr, 8)
		value = i == 1 ? byte : ir.concat(b, byte, value)
	}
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
		ir.write(b, R(d), arith_flags(b, ir.add_carry(b, R(d), R(r))))
	case .Adc:
		ir.write(b, R(d), arith_flags(b, ir.add_carry(b, R(d), R(r), F(.C))))
	case .Sub:
		ir.write(b, R(d), arith_flags(b, ir.sub_borrow(b, R(d), R(r))))
	case .Subi:
		ir.write(b, R(d), arith_flags(b, ir.sub_borrow(b, R(d), k8(inst.k))))
	case .Sbc:
		ir.write(b, R(d), arith_flags(b, ir.sub_borrow(b, R(d), R(r), F(.C)), keep_z = true))
	case .Sbci:
		ir.write(b, R(d), arith_flags(b, ir.sub_borrow(b, R(d), k8(inst.k), F(.C)), keep_z = true))
	case .Cp:
		arith_flags(b, ir.sub_borrow(b, R(d), R(r)))
	case .Cpc:
		arith_flags(b, ir.sub_borrow(b, R(d), R(r), F(.C)), keep_z = true)
	case .Cpi:
		arith_flags(b, ir.sub_borrow(b, R(d), k8(inst.k)))
	case .Neg:
		ir.write(b, R(d), arith_flags(b, ir.sub_borrow(b, ir.imm(0, 8), R(d))))
	case .Adiw:
		write_pair(b, d, arith_flags(b, ir.add_carry(b, pair(b, d), ir.imm(u64(inst.k), 16)), with_h = false))
	case .Sbiw:
		write_pair(b, d, arith_flags(b, ir.sub_borrow(b, pair(b, d), ir.imm(u64(inst.k), 16)), with_h = false))
	case .Inc, .Dec: // C and H stay as they are
		res := inst.mnemonic == .Inc ? ir.add_carry(b, R(d), ir.imm(1, 8)) : ir.sub_borrow(b, R(d), ir.imm(1, 8))
		ir.write(b, F(.V), ir.overflow(b, res))
		ir.write(b, F(.N), ir.bit(b, res, 7))
		ir.write(b, F(.Z), ir.eq(b, res, ir.imm(0, 8)))
		ir.write(b, F(.S), ir.bxor(b, F(.N), F(.V)))
		ir.write(b, R(d), res)
	case .Mul, .Muls, .Mulsu, .Fmul, .Fmuls, .Fmulsu:
		signed_d := inst.mnemonic == .Muls || inst.mnemonic == .Mulsu || inst.mnemonic == .Fmuls || inst.mnemonic == .Fmulsu
		signed_r := inst.mnemonic == .Muls || inst.mnemonic == .Fmuls
		x := signed_d ? ir.sext(b, R(d), 16) : ir.zext(b, R(d), 16)
		y := signed_r ? ir.sext(b, R(r), 16) : ir.zext(b, R(r), 16)
		p := ir.mul(b, x, y)
		ir.write(b, F(.C), ir.bit(b, p, 15))
		if inst.mnemonic == .Fmul || inst.mnemonic == .Fmuls || inst.mnemonic == .Fmulsu {
			p = ir.shl(b, p, ir.imm(1, 16))
		}
		ir.write(b, F(.Z), ir.eq(b, p, ir.imm(0, 16)))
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
		ir.write(b, R(d), res)
		logic_flags(b, R(d))
	case .Com:
		ir.write(b, R(d), ir.bnot(b, R(d)))
		ir.write(b, F(.C), ir.imm(1, 1))
		logic_flags(b, R(d))
	case .Lsr, .Asr:
		ir.write(b, F(.C), ir.bit(b, R(d), 0))
		ir.write(b, R(d), inst.mnemonic == .Lsr ? ir.lshr(b, R(d), ir.imm(1, 8)) : ir.ashr(b, R(d), ir.imm(1, 8)))
		shift_right_flags(b, R(d))
	case .Ror:
		res := ir.concat(b, ir.extract(b, R(d), 1, 7), F(.C)) // with the old C
		ir.write(b, F(.C), ir.bit(b, R(d), 0))
		ir.write(b, R(d), res)
		shift_right_flags(b, R(d))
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
		// The manual leaves `ld r26, X+` and `st X+, r26` and friends undefined. This order lets
		// the loaded value win over the pointer update, and stores the old one.
		if !is_load do ir.store(b, DMEM, addr, R(r))
		#partial switch inst.mode {
		case .Pre_Dec:  write_pair(b, base, addr)
		case .Post_Inc: write_pair(b, base, ir.add(b, p, ir.imm(1, 16)))
		}
		if is_load do ir.write(b, R(d), ir.load(b, DMEM, addr, 8))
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
		ir.write(b, SP_OP(), ir.add(b, SP_OP(), ir.imm(1, 16)))
		ir.write(b, R(d), ir.load(b, DMEM, SP_OP(), 8))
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
