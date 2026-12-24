package avr

// ELF e_flags to core. The numbers are binutils include/elf/avr.h E_AVR_MACH_*; avr-gcc
// writes the -mmcu architecture class there. The ELF reader keeps the raw e_flags and this
// file owns their meaning.

// The architecture number. Bit 0x80 is EF_AVR_LINKRELAX_PREPARED, set by avr-gcc on
// relaxable objects (the thesis ELFs carry 0x82).
EF_AVR_MACH :: u32(0x7F)

// The generic profile for the core named in `e_flags`. False for avrtiny (100, a reduced
// core the decoder does not handle), xmega1 (101, never used by avr-gcc) and unknown numbers;
// elf_mach_name tells those apart.
profile_for_elf_flags :: proc(e_flags: u32) -> (p: Profile, ok: bool) {
	core := elf_mach_core(e_flags & EF_AVR_MACH)
	if core == .Unknown do return {}, false
	return find_profile(core_name(core))
}

// The binutils name of the architecture in `e_flags` (masked here too, so raw flags work),
// including the unsupported avrtiny and xmega1; "" for a number binutils does not define.
elf_mach_name :: proc(e_flags: u32) -> string {
	switch m := e_flags & EF_AVR_MACH; m {
	case 100: return "avrtiny"
	case 101: return "xmega1"
	case:
		core := elf_mach_core(m)
		return core_name(core) if core != .Unknown else ""
	}
}

@(private = "file")
elf_mach_core :: proc(mach: u32) -> Core {
	switch mach {
	case 1:   return .Avr1
	case 2:   return .Avr2
	case 25:  return .Avr25
	case 3:   return .Avr3
	case 31:  return .Avr31
	case 35:  return .Avr35
	case 4:   return .Avr4
	case 5:   return .Avr5
	case 51:  return .Avr51
	case 6:   return .Avr6
	case 102: return .Xmega2
	case 103: return .Xmega3
	case 104: return .Xmega4
	case 105: return .Xmega5
	case 106: return .Xmega6
	case 107: return .Xmega7
	}
	return .Unknown
}
