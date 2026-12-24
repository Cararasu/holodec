package avr

// Which instructions each core has. The decoder accepts every classic encoding; when the
// device is known, frontend_lift rejects the ones the core lacks, because the hardware
// leaves them undefined.
//
// The per-class split follows GCC gcc/config/avr/avr-devices.cc avr_arch_types (MUL,
// JMP_CALL, MOVW, LPMX, ELPMX) and binutils include/opcode/avr.h (AVR_ISA_SRAM, AVR_ISA_SPM,
// AVR_ISA_DES), cross-checked with avr-as 2.26 on real devices of each class. GCC's split
// is not the limit: by the project rule (src/README.md), a form is accepted if avr-as
// accepts it for a real device of the class or the profile's registers make it valid:
//   - lpm Rd, Z (no post-increment) on avr1 (attiny11, attiny12), avr2 (attiny26,
//     at90s8515, attiny22), avr3 (at43usb355, at76c711) and avr31 (atmega103, at43usb320),
//     and elpm Rd, Z on avr31 (atmega103, at43usb320). Only the Z+ forms are rejected there
//     ("postincrement not supported"), so Lpmx and Elpmx gate only the Z+ forms.
//   - XMEGA: binutils gives every XMEGA class AVR_ISA_XMEGA, so avr-as accepts all ELPM
//     forms on xmega2 (avrxmega2, atxmega32a4, atxmega16d4). GCC's have_elpm(x) = 0 for
//     xmega2 only says the compiler never emits ELPM below 64 KiB, so xmega2 gets Elpmx;
//     whether elpm runs then depends on RAMPZ, which the xmega2 profile has.
//   - xmega3 (AVRxt) gets Elpmx too: avr-as 2.26 accepts every elpm form on every xmega3
//     device it knows (attiny416/417/816/817). The generic xmega3 profile has no RAMPZ, so
//     elpm is allowed there only with -rampz or on a device profile that has RAMPZ.
//   - xmega3 gets Des: the AVR Instruction Set Manual lists DES for AVRxm only, but avr-as
//     2.26 accepts des on the same xmega3 devices, and the project rule is to accept a form
//     the assembler accepts for a real device.
// So every XMEGA class has every core feature; they differ only in the profile's registers.
// avr-as's generic -mmcu=avrN names are looser than real devices (-mmcu=avr2 accepts spm,
// -mmcu=avr5 accepts elpm), so the table was checked against real devices; do not
// re-verify it against the generic names.
// Not gated: break (binutils ties it to on-chip debug, which varies per device), implicit
// lpm and lpm Rd, Z. Some avr1 parts lack lpm (avr-as rejects both on at90s1200), others
// have it (attiny11, attiny12), so neither is gated.

Feature :: enum u8 {
	Sram,     // X/Y pointers, ld/st with -/+/displacement, lds/sts, push/pop, adiw/sbiw, ijmp/icall
	Movw,
	Lpmx,     // lpm Rd, Z+
	Mul,      // mul, muls, mulsu, fmul, fmuls, fmulsu
	Jmp_Call,
	Elpmx,    // elpm Rd, Z+
	Spm,
	Des,
}

Features :: bit_set[Feature; u8]

@(private = "file")
ALL_FEATURES :: Features{.Sram, .Movw, .Lpmx, .Mul, .Jmp_Call, .Elpmx, .Spm, .Des}

// avr1 has only ld Rd, Z / st Z, Rr and lpm (implicit or Rd, Z) beyond the basic ALU set.
@(rodata)
core_features := [Core]Features{
	.Unknown = ALL_FEATURES,
	.Avr1    = {},
	.Avr2    = {.Sram},
	.Avr25   = {.Sram, .Movw, .Lpmx, .Spm},
	.Avr3    = {.Sram, .Jmp_Call},
	.Avr31   = {.Sram, .Jmp_Call},
	.Avr35   = {.Sram, .Movw, .Lpmx, .Jmp_Call, .Spm},
	.Avr4    = {.Sram, .Movw, .Lpmx, .Mul, .Spm},
	.Avr5    = {.Sram, .Movw, .Lpmx, .Mul, .Jmp_Call, .Spm},
	.Avr51   = {.Sram, .Movw, .Lpmx, .Mul, .Jmp_Call, .Elpmx, .Spm},
	.Avr6    = {.Sram, .Movw, .Lpmx, .Mul, .Jmp_Call, .Elpmx, .Spm},
	.Xmega2  = ALL_FEATURES,
	.Xmega3  = ALL_FEATURES,
	.Xmega4  = ALL_FEATURES,
	.Xmega5  = ALL_FEATURES,
	.Xmega6  = ALL_FEATURES,
	.Xmega7  = ALL_FEATURES,
}

// The core feature an instruction needs, if any.
@(private = "file")
needed_feature :: proc(inst: Instruction) -> (f: Feature, gated: bool) {
	#partial switch inst.mnemonic {
	case .Movw:
		return .Movw, true
	case .Mul, .Muls, .Mulsu, .Fmul, .Fmuls, .Fmulsu:
		return .Mul, true
	case .Jmp, .Call:
		return .Jmp_Call, true
	case .Lpm:
		if inst.mode == .Post_Inc do return .Lpmx, true
	case .Elpm:
		if inst.mode == .Post_Inc do return .Elpmx, true
	case .Spm:
		return .Spm, true
	case .Des:
		return .Des, true
	case .Ldd, .Std, .Lds, .Sts, .Push, .Pop, .Adiw, .Sbiw, .Ijmp, .Icall:
		return .Sram, true
	case .Ld, .St:
		if inst.ptr != .Z || inst.mode != .Plain do return .Sram, true
	}
	return {}, false
}

// "" if the config's device can execute `inst`, else why not, phrased to be followed by
// the core and device name ("not in core avr4 (atmega8)"). elpm needs RAMPZ and
// eijmp/eicall need EIND; those are profile registers, not core features, so -rampz and
// -eind can allow them on a device that lacks them.
isa_check :: proc(cfg: ^Config, inst: Instruction) -> (reason: string) {
	p := &cfg.profile
	if f, gated := needed_feature(inst); gated && f not_in core_features[p.core] do return "not in core"
	#partial switch inst.mnemonic {
	case .Elpm:
		if !has_rampz(p^) do return "no RAMPZ on"
	case .Eijmp, .Eicall:
		if !has_eind(p^) do return "no EIND on"
	}
	return ""
}
