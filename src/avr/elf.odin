package avr

import "../loader"

// ELF e_machine values for AVR. Old toolchains wrote the unofficial 0x1059.
EM_AVR     :: 83
EM_AVR_OLD :: 0x1059

@(private = "file")
elf_machines := [?]u16{EM_AVR, EM_AVR_OLD}

// avr-gcc links everything into one address space: flash at 0, data memory at 0x800000.
// The windows above (EEPROM 0x810000, fuses 0x820000, lock bits 0x830000, signature
// 0x840000) have no memory space here yet, so their segments are skipped.
@(private = "file")
elf_regions := [?]loader.Elf_Region {
	{lo = 0, hi = 0x800000, space = PMEM, bias = 0},
	{lo = 0x800000, hi = 0x810000, space = DMEM, bias = 0x800000},
}

elf_config :: proc() -> loader.Elf_Config {
	return {machines = elf_machines[:], regions = elf_regions[:], code_space = PMEM}
}
