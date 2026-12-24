package avr

import "core:fmt"
import "core:strings"

Mnemonic :: enum u8 {
	Invalid,
	Nop, Movw, Muls, Mulsu, Fmul, Fmuls, Fmulsu,
	Cpc, Sbc, Add, Cpse, Cp, Sub, Adc, And, Eor, Or, Mov,
	Cpi, Sbci, Subi, Ori, Andi, Ldi,
	Ld, Ldd, St, Std, Lds, Sts, Lpm, Elpm, Pop, Push,
	Com, Neg, Swap, Inc, Asr, Lsr, Ror, Dec,
	Bset, Bclr, Ret, Reti, Sleep, Break, Wdr, Spm,
	Ijmp, Eijmp, Icall, Eicall, Jmp, Call, Rjmp, Rcall,
	Adiw, Sbiw, Cbi, Sbic, Sbi, Sbis, Mul, In, Out,
	Brbs, Brbc, Bld, Bst, Sbrc, Sbrs,
	Des, // decoded so it is recognised, but not lifted
}

Ptr :: enum u8 {
	None,
	X,
	Y,
	Z,
}

Ptr_Mode :: enum u8 {
	Plain,    // X
	Post_Inc, // X+
	Pre_Dec,  // -X
	Disp,     // Y+q
}

Instruction :: struct {
	mnemonic: Mnemonic,
	size:     u8,  // bytes
	d, r:     u8,  // register numbers
	k:        i32, // immediate, displacement, or (relative / absolute) word offset
	io:       u8,  // I/O address 0..63
	b:        u8,  // bit number or SREG bit
	ptr:      Ptr,
	mode:     Ptr_Mode,
	implicit: bool, // lpm/elpm without operands (r0, Z)
}

// True for instructions that need the following word.
is_two_word :: proc(w0: u16) -> bool {
	if w0 & 0xFE0E == 0x940C || w0 & 0xFE0E == 0x940E do return true // jmp, call
	if w0 & 0xFC0F == 0x9000 do return true                          // lds, sts
	return false
}

decode :: proc(w0: u16, w1: u16) -> (inst: Instruction, ok: bool) {
	inst.size = 2
	d5 := u8((w0 >> 4) & 0x1F)
	r5 := u8((w0 & 0xF) | ((w0 >> 5) & 0x10))
	d_hi := u8(16 + ((w0 >> 4) & 0xF))
	k8 := i32(((w0 >> 4) & 0xF0) | (w0 & 0xF))

	set :: proc(inst: ^Instruction, m: Mnemonic) -> (Instruction, bool) {
		inst.mnemonic = m
		return inst^, true
	}
	rr :: proc(inst: ^Instruction, m: Mnemonic, d, r: u8) -> (Instruction, bool) {
		inst.d = d; inst.r = r
		return set(inst, m)
	}
	ri :: proc(inst: ^Instruction, m: Mnemonic, d: u8, k: i32) -> (Instruction, bool) {
		inst.d = d; inst.k = k
		return set(inst, m)
	}
	mem :: proc(inst: ^Instruction, m: Mnemonic, reg: u8, ptr: Ptr, mode: Ptr_Mode) -> (Instruction, bool) {
		inst.d = reg; inst.r = reg; inst.ptr = ptr; inst.mode = mode
		return set(inst, m)
	}

	switch w0 >> 12 {
	case 0x0:
		switch {
		case w0 == 0:             return set(&inst, .Nop)
		case w0 >> 8 == 0x01:     return rr(&inst, .Movw, u8((w0 >> 4) & 0xF) * 2, u8(w0 & 0xF) * 2)
		case w0 >> 8 == 0x02:     return rr(&inst, .Muls, d_hi, u8(16 + (w0 & 0xF)))
		case w0 >> 8 == 0x03:
			d := u8(16 + ((w0 >> 4) & 7))
			r := u8(16 + (w0 & 7))
			switch w0 & 0x88 {
			case 0x00: return rr(&inst, .Mulsu, d, r)
			case 0x08: return rr(&inst, .Fmul, d, r)
			case 0x80: return rr(&inst, .Fmuls, d, r)
			case 0x88: return rr(&inst, .Fmulsu, d, r)
			}
		case w0 >> 10 == 1:       return rr(&inst, .Cpc, d5, r5)
		case w0 >> 10 == 2:       return rr(&inst, .Sbc, d5, r5)
		case w0 >> 10 == 3:       return rr(&inst, .Add, d5, r5)
		}
	case 0x1:
		ms := [4]Mnemonic{.Cpse, .Cp, .Sub, .Adc}
		return rr(&inst, ms[(w0 >> 10) & 3], d5, r5)
	case 0x2:
		ms := [4]Mnemonic{.And, .Eor, .Or, .Mov}
		return rr(&inst, ms[(w0 >> 10) & 3], d5, r5)
	case 0x3: return ri(&inst, .Cpi, d_hi, k8)
	case 0x4: return ri(&inst, .Sbci, d_hi, k8)
	case 0x5: return ri(&inst, .Subi, d_hi, k8)
	case 0x6: return ri(&inst, .Ori, d_hi, k8)
	case 0x7: return ri(&inst, .Andi, d_hi, k8)
	case 0x8, 0xA:
		// 10q0 qqsd dddd yqqq
		q := i32(((w0 >> 8) & 0x20) | ((w0 >> 7) & 0x18) | (w0 & 7))
		is_store := (w0 >> 9) & 1 == 1
		ptr := (w0 >> 3) & 1 == 1 ? Ptr.Y : Ptr.Z
		inst.k = q
		if q == 0 do return mem(&inst, is_store ? .St : .Ld, d5, ptr, .Plain)
		return mem(&inst, is_store ? .Std : .Ldd, d5, ptr, .Disp)
	case 0x9:
		switch (w0 >> 9) & 7 {
		case 0: // 1001 000d dddd xxxx: loads
			switch w0 & 0xF {
			case 0x0:
				inst.size = 4
				inst.k = i32(w1)
				inst.d = d5
				return set(&inst, .Lds)
			case 0x1: return mem(&inst, .Ld, d5, .Z, .Post_Inc)
			case 0x2: return mem(&inst, .Ld, d5, .Z, .Pre_Dec)
			case 0x4: return mem(&inst, .Lpm, d5, .Z, .Plain)
			case 0x5: return mem(&inst, .Lpm, d5, .Z, .Post_Inc)
			case 0x6: return mem(&inst, .Elpm, d5, .Z, .Plain)
			case 0x7: return mem(&inst, .Elpm, d5, .Z, .Post_Inc)
			case 0x9: return mem(&inst, .Ld, d5, .Y, .Post_Inc)
			case 0xA: return mem(&inst, .Ld, d5, .Y, .Pre_Dec)
			case 0xC: return mem(&inst, .Ld, d5, .X, .Plain)
			case 0xD: return mem(&inst, .Ld, d5, .X, .Post_Inc)
			case 0xE: return mem(&inst, .Ld, d5, .X, .Pre_Dec)
			case 0xF:
				inst.d = d5
				return set(&inst, .Pop)
			}
		case 1: // 1001 001r rrrr xxxx: stores (xch/las/lac/lat are XMEGA only)
			switch w0 & 0xF {
			case 0x0:
				inst.size = 4
				inst.k = i32(w1)
				inst.r = d5
				return set(&inst, .Sts)
			case 0x1: return mem(&inst, .St, d5, .Z, .Post_Inc)
			case 0x2: return mem(&inst, .St, d5, .Z, .Pre_Dec)
			case 0x9: return mem(&inst, .St, d5, .Y, .Post_Inc)
			case 0xA: return mem(&inst, .St, d5, .Y, .Pre_Dec)
			case 0xC: return mem(&inst, .St, d5, .X, .Plain)
			case 0xD: return mem(&inst, .St, d5, .X, .Post_Inc)
			case 0xE: return mem(&inst, .St, d5, .X, .Pre_Dec)
			case 0xF:
				inst.r = d5
				return set(&inst, .Push)
			}
		case 2: // 1001 010x xxxx xxxx
			if w0 & 0xE == 0xC || w0 & 0xE == 0xE {
				inst.size = 4
				hi := i32(((w0 >> 3) & 0x3E) | (w0 & 1))
				inst.k = hi << 16 | i32(w1)
				return set(&inst, w0 & 0xE == 0xC ? .Jmp : .Call)
			}
			switch w0 & 0xF {
			case 0x0: inst.d = d5; return set(&inst, .Com)
			case 0x1: inst.d = d5; return set(&inst, .Neg)
			case 0x2: inst.d = d5; return set(&inst, .Swap)
			case 0x3: inst.d = d5; return set(&inst, .Inc)
			case 0x5: inst.d = d5; return set(&inst, .Asr)
			case 0x6: inst.d = d5; return set(&inst, .Lsr)
			case 0x7: inst.d = d5; return set(&inst, .Ror)
			case 0xA: inst.d = d5; return set(&inst, .Dec)
			case 0x8:
				if w0 & 0x100 == 0 {
					inst.b = u8((w0 >> 4) & 7)
					return set(&inst, w0 & 0x80 == 0 ? .Bset : .Bclr)
				}
				switch (w0 >> 4) & 0xF {
				case 0x0: return set(&inst, .Ret)
				case 0x1: return set(&inst, .Reti)
				case 0x8: return set(&inst, .Sleep)
				case 0x9: return set(&inst, .Break)
				case 0xA: return set(&inst, .Wdr)
				case 0xC:
					inst.implicit = true
					return mem(&inst, .Lpm, 0, .Z, .Plain)
				case 0xD:
					inst.implicit = true
					return mem(&inst, .Elpm, 0, .Z, .Plain)
				case 0xE: return set(&inst, .Spm)
				}
			case 0x9:
				switch w0 {
				case 0x9409: return set(&inst, .Ijmp)
				case 0x9419: return set(&inst, .Eijmp)
				case 0x9509: return set(&inst, .Icall)
				case 0x9519: return set(&inst, .Eicall)
				}
			case 0xB:
				if w0 & 0x100 == 0 {
					inst.k = i32((w0 >> 4) & 0xF)
					return set(&inst, .Des)
				}
			}
		case 3: // 1001 011x KKdd KKKK
			inst.d = u8(24 + ((w0 >> 4) & 3) * 2)
			inst.k = i32(((w0 >> 2) & 0x30) | (w0 & 0xF))
			return set(&inst, w0 & 0x100 == 0 ? .Adiw : .Sbiw)
		case 4, 5: // 1001 10xx AAAA Abbb
			inst.io = u8((w0 >> 3) & 0x1F)
			inst.b = u8(w0 & 7)
			ms := [4]Mnemonic{.Cbi, .Sbic, .Sbi, .Sbis}
			return set(&inst, ms[(w0 >> 8) & 3])
		case 6, 7:
			return rr(&inst, .Mul, d5, r5)
		}
	case 0xB:
		inst.io = u8(((w0 >> 5) & 0x30) | (w0 & 0xF))
		if w0 & 0x800 == 0 {
			inst.d = d5
			return set(&inst, .In)
		}
		inst.r = d5
		return set(&inst, .Out)
	case 0xC, 0xD:
		k := i32(w0 & 0xFFF)
		if k >= 0x800 do k -= 0x1000
		inst.k = k
		return set(&inst, w0 >> 12 == 0xC ? .Rjmp : .Rcall)
	case 0xE:
		return ri(&inst, .Ldi, d_hi, k8)
	case 0xF:
		inst.b = u8(w0 & 7)
		if w0 & 0x800 == 0 {
			k := i32((w0 >> 3) & 0x7F)
			if k >= 0x40 do k -= 0x80
			inst.k = k
			return set(&inst, w0 & 0x400 == 0 ? .Brbs : .Brbc)
		}
		if w0 & 0x8 != 0 do break
		inst.d = d5
		inst.r = d5
		ms := [4]Mnemonic{.Bld, .Bst, .Sbrc, .Sbrs}
		return set(&inst, ms[(w0 >> 9) & 3])
	}
	return inst, false
}

// The default wrap of code addresses: the 24-bit code space, for unknown devices.
CODE_WRAP :: u64(1) << CODE_BITS

// Where relative targets (rjmp, rcall, branches) wrap around: the PC of a device counts
// only up to its flash size (rounded up to a power of two, as the PC is a plain counter),
// so `rjmp .-3150` near the start of an 8 KiB attiny85 lands near the end of its flash.
// A generic core (an ELF without -device) wraps at the largest flash of its class: right
// for the largest devices, and on a smaller one a wrapped target lies beyond the image
// either way, so no target inside the image moves. A profile without a flash size (the
// unknown device, avr6, xmega6/7) keeps the 24-bit code space.
code_wrap :: proc(p: Profile) -> u64 {
	if p.flash_bytes == 0 do return CODE_WRAP
	w := u64(2)
	for w < u64(p.flash_bytes) do w <<= 1
	return min(w, CODE_WRAP)
}

// Destination of a relative or absolute jump, as a byte address. Relative targets wrap
// at `wrap`, which must be a power of two (code_wrap gives one); absolute ones do not.
jump_target :: proc(inst: Instruction, addr: u64, wrap: u64) -> u64 {
	#partial switch inst.mnemonic {
	case .Jmp, .Call:
		return u64(inst.k) * 2
	case .Rjmp, .Rcall, .Brbs, .Brbc:
		return u64(i64(addr) + 2 + i64(inst.k) * 2) & (wrap - 1)
	}
	return 0
}

@(private)
brbs_names := [8]string{"brcs", "breq", "brmi", "brvs", "brlt", "brhs", "brts", "brie"}
@(private)
brbc_names := [8]string{"brcc", "brne", "brpl", "brvc", "brge", "brhc", "brtc", "brid"}
@(private)
bset_names := [8]string{"sec", "sez", "sen", "sev", "ses", "seh", "set", "sei"}
@(private)
bclr_names := [8]string{"clc", "clz", "cln", "clv", "cls", "clh", "clt", "cli"}

// Writes objdump-style disassembly.
format :: proc(sb: ^strings.Builder, inst: Instruction, addr: u64, wrap: u64) {
	name := strings.to_lower(fmt.tprint(inst.mnemonic), context.temp_allocator)
	ptr_text :: proc(inst: Instruction) -> string {
		names := [Ptr]string{.None = "?", .X = "X", .Y = "Y", .Z = "Z"}
		p := names[inst.ptr]
		switch inst.mode {
		case .Plain:    return p
		case .Post_Inc: return fmt.tprintf("%s+", p)
		case .Pre_Dec:  return fmt.tprintf("-%s", p)
		case .Disp:     return fmt.tprintf("%s+%d", p, inst.k)
		}
		return p
	}
	#partial switch inst.mnemonic {
	case .Nop, .Ret, .Reti, .Sleep, .Break, .Wdr, .Spm, .Ijmp, .Eijmp, .Icall, .Eicall:
		strings.write_string(sb, name)
	case .Movw, .Muls, .Mulsu, .Fmul, .Fmuls, .Fmulsu, .Cpc, .Sbc, .Add, .Cpse, .Cp, .Sub, .Adc, .And, .Eor, .Or, .Mov, .Mul:
		fmt.sbprintf(sb, "%s r%d, r%d", name, inst.d, inst.r)
	case .Cpi, .Sbci, .Subi, .Ori, .Andi, .Ldi, .Adiw, .Sbiw:
		fmt.sbprintf(sb, "%s r%d, 0x%02x", name, inst.d, inst.k)
	case .Ld, .Ldd:
		fmt.sbprintf(sb, "%s r%d, %s", name, inst.d, ptr_text(inst))
	case .St, .Std:
		fmt.sbprintf(sb, "%s %s, r%d", name, ptr_text(inst), inst.r)
	case .Lpm, .Elpm:
		if inst.implicit do strings.write_string(sb, name)
		else do fmt.sbprintf(sb, "%s r%d, %s", name, inst.d, ptr_text(inst))
	case .Lds:
		fmt.sbprintf(sb, "lds r%d, 0x%04x", inst.d, inst.k)
	case .Sts:
		fmt.sbprintf(sb, "sts 0x%04x, r%d", inst.k, inst.r)
	case .Pop, .Com, .Neg, .Swap, .Inc, .Asr, .Lsr, .Ror, .Dec:
		fmt.sbprintf(sb, "%s r%d", name, inst.d)
	case .Push:
		fmt.sbprintf(sb, "push r%d", inst.r)
	case .Bset: strings.write_string(sb, bset_names[inst.b])
	case .Bclr: strings.write_string(sb, bclr_names[inst.b])
	case .Brbs: fmt.sbprintf(sb, "%s 0x%x", brbs_names[inst.b], jump_target(inst, addr, wrap))
	case .Brbc: fmt.sbprintf(sb, "%s 0x%x", brbc_names[inst.b], jump_target(inst, addr, wrap))
	case .Jmp, .Call, .Rjmp, .Rcall:
		fmt.sbprintf(sb, "%s 0x%x", name, jump_target(inst, addr, wrap))
	case .Cbi, .Sbic, .Sbi, .Sbis:
		fmt.sbprintf(sb, "%s 0x%02x, %d", name, inst.io, inst.b)
	case .In:
		fmt.sbprintf(sb, "in r%d, 0x%02x", inst.d, inst.io)
	case .Out:
		fmt.sbprintf(sb, "out 0x%02x, r%d", inst.io, inst.r)
	case .Bld, .Bst, .Sbrc, .Sbrs:
		fmt.sbprintf(sb, "%s r%d, %d", name, inst.d, inst.b)
	case .Des:
		fmt.sbprintf(sb, "des 0x%02x", inst.k)
	case:
		strings.write_string(sb, "(invalid)")
	}
}
