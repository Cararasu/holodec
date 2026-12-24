package tests

import "core:testing"
import "../src/avr"

// E_AVR_MACH_* from binutils include/elf/avr.h, written out here as a second source.
@(private = "file", rodata)
elf_machs := [?]struct {
	mach: u32,
	core: string,
}{
	{1, "avr1"}, {2, "avr2"}, {25, "avr25"}, {3, "avr3"}, {31, "avr31"}, {35, "avr35"},
	{4, "avr4"}, {5, "avr5"}, {51, "avr51"}, {6, "avr6"},
	{102, "xmega2"}, {103, "xmega3"}, {104, "xmega4"}, {105, "xmega5"}, {106, "xmega6"}, {107, "xmega7"},
}

@(test)
elf_flags_map_to_generic_cores :: proc(t: ^testing.T) {
	covered: bit_set[avr.Core]
	for row in elf_machs {
		// With and without EF_AVR_LINKRELAX_PREPARED: the bit must not change the core.
		for flags in ([2]u32{row.mach, row.mach | 0x80}) {
			p, ok := avr.profile_for_elf_flags(flags)
			if !testing.expectf(t, ok, "e_flags 0x%X: no profile", flags) do continue
			testing.expectf(t, p.generic, "e_flags 0x%X: %s is not a generic profile", flags, p.name)
			testing.expectf(t, p.name == row.core, "e_flags 0x%X: profile %s, want %s", flags, p.name, row.core)
			testing.expectf(t, avr.core_name(p.core) == row.core, "e_flags 0x%X: core %s, want %s", flags, avr.core_name(p.core), row.core)
			testing.expectf(t, avr.elf_mach_name(flags) == row.core, "e_flags 0x%X: name %q, want %s", flags, avr.elf_mach_name(flags), row.core)
			covered += {p.core}
		}
	}
	// Every core has an ELF number, so every generic profile is reachable from an ELF.
	for c in avr.Core {
		testing.expectf(t, (c in covered) == (c != .Unknown), "core %s: reached from ELF %v", avr.core_name(c), c in covered)
	}

	p, ok := avr.profile_for_elf_flags(0x82)
	testing.expect(t, ok && p.core == .Avr2, "e_flags 0x82 is not avr2")
}

@(test)
elf_flags_reject_unsupported :: proc(t: ^testing.T) {
	for flags in ([?]u32{0, 7, 100, 101, 0x7F, 0x80, 0x80 | 100}) {
		p, ok := avr.profile_for_elf_flags(flags)
		testing.expectf(t, !ok, "e_flags 0x%X: got profile %s, want none", flags, p.name)
	}
	testing.expect_value(t, avr.elf_mach_name(100), "avrtiny")
	testing.expect_value(t, avr.elf_mach_name(0xE4), "avrtiny") // as avr-gcc writes it for attiny10
	testing.expect_value(t, avr.elf_mach_name(101), "xmega1")
	testing.expect_value(t, avr.elf_mach_name(0), "")
	testing.expect_value(t, avr.elf_mach_name(7), "")
	testing.expect_value(t, avr.elf_mach_name(0x7F), "")
}

// The thesis ELFs were built for avr2. Read the header here, independent of the ELF reader.
@(test)
thesis_elfs_are_avr2 :: proc(t: ^testing.T) {
	images := [?]struct {
		name: string,
		data: []u8,
	}{
		{"fibrec.elf", #load("../workingdir/fibrec.elf")},
		{"fibseq.elf", #load("../workingdir/fibseq.elf")},
		{"notes.elf", #load("../workingdir/notes.elf")},
		{"plus.elf", #load("../workingdir/plus.elf")},
		{"prime.elf", #load("../workingdir/prime.elf")},
	}
	for img in images {
		d := img.data
		if !testing.expectf(t, len(d) >= 52 && string(d[:4]) == "\x7fELF", "%s: not an ELF32 file", img.name) do continue
		testing.expectf(t, d[4] == 1 && d[5] == 1, "%s: not ELF32 little endian", img.name)
		e_machine := u16(d[18]) | u16(d[19]) << 8
		testing.expectf(t, e_machine == 83, "%s: e_machine %d, want 83 (EM_AVR)", img.name, e_machine)
		e_flags := u32(d[36]) | u32(d[37]) << 8 | u32(d[38]) << 16 | u32(d[39]) << 24
		testing.expectf(t, e_flags == 0x82, "%s: e_flags 0x%X, want 0x82", img.name, e_flags)
		p, ok := avr.profile_for_elf_flags(e_flags)
		testing.expectf(t, ok && p.core == .Avr2 && p.name == "avr2", "%s: e_flags 0x%X maps to %s", img.name, e_flags, p.name)
	}
}
