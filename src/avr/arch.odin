// Package avr is the frontend for 8-bit AVR cores. The decoder covers the classic
// instruction set; the data-space layout follows the device profile.
//
// Modelling decisions (each one is an assumption a later layer may want to see):
//   * Code addresses are byte addresses in `pmem`; the hardware PC counts 16-bit words.
//   * Relative targets (`rjmp`, `rcall`, `brXX`) wrap at the device's flash size,
//     rounded up to a power of two (`code_wrap`), as the hardware and avr-ld do; a
//     generic core at the largest flash of its class; without a flash size they keep
//     CODE_BITS bits. Absolute and computed targets, the fall-through and skip
//     addresses and pushed return addresses do not wrap.
//   * Flags are separate 1-bit registers. SREG reads/writes are composed from them.
//   * Every write to the I flag orders memory accesses: it can begin or end a protected section.
//     On hardware `sei` only takes effect after the next instruction, which is not modelled.
//   * SP is a 16-bit register; SPL/SPH map onto it.
//   * The I/O map comes from the Config's device profile: I/O register n is at data
//     address io_base + n (0x20 on classic cores, 0 on XMEGA/AVRxt).
//   * Data-memory accesses with a *constant* address below 0x20 map to r0..r31 only if the
//     profile maps the register file into data space (classic cores). The SPL/SPH/SREG,
//     RAMPZ and EIND addresses map to their registers only if the profile has them.
//     Accesses through pointers do not map.
//   * RAMPD is not modelled: its address stays a plain data access.
//   * Cases the manual calls undefined, where the destination is also the pointer
//     being updated: `ld r26, X+` and the like let the loaded value win over the
//     pointer update; `lpm r30, Z+`, `lpm r31, Z+` and the same `elpm` forms let the
//     incremented pointer win. Both as in simavr 1.6.
package avr

import "../arch"

PMEM :: arch.Space_Id(0)
DMEM :: arch.Space_Id(1)

CODE_BITS :: 24

// r0..r31 have Reg_Id 0..31.
SP    :: arch.Reg_Id(32)
RAMPZ :: arch.Reg_Id(33)
EIND  :: arch.Reg_Id(34)
// Flags in SREG bit order: FLAG_BASE + bit.
FLAG_BASE :: 35

Flag :: enum u8 {
	C = 0,
	Z = 1,
	N = 2,
	V = 3,
	S = 4,
	H = 5,
	T = 6,
	I = 7,
}

flag_reg :: proc(f: Flag) -> arch.Reg_Id {
	return arch.Reg_Id(FLAG_BASE + int(f))
}

Intrinsic :: enum u8 {
	Sleep,
	Wdr,
	Break,
	Spm,
}

// A device profile plus session options. Build one with config_for, or start from
// DEFAULT_CONFIG and change cfg.profile. The profile is a named field, not `using`, so a
// literal like Config{pc_bytes = 3} (which would have an all-zero I/O map) fails to compile.
Config :: struct {
	profile:   Profile,
	// Reject instructions the profile's core lacks (isa_check, in frontend_lift only).
	check_isa: bool,
}

// No device data: classic layout, 2-byte return addresses, no RAMPZ/EIND.
DEFAULT_CONFIG :: Config{profile = UNKNOWN_PROFILE}

config_for :: proc(p: Profile, check_isa := false) -> Config {
	return Config{profile = p, check_isa = check_isa}
}

// Give the config RAMPZ/EIND if its profile lacks them. 0x3B/0x3C is their I/O number on
// every core that has them.
config_add_rampz :: proc(cfg: ^Config) {
	if !has_rampz(cfg.profile) do cfg.profile.io.rampz = 0x3B
}

config_add_eind :: proc(cfg: ^Config) {
	if !has_eind(cfg.profile) do cfg.profile.io.eind = 0x3C
}

@(private)
REG_NONE :: arch.REG_NONE

@(private)
registers := [?]arch.Register{
	{"r0", 8, REG_NONE, 0, false, false}, {"r1", 8, REG_NONE, 0, false, false},
	{"r2", 8, REG_NONE, 0, false, false}, {"r3", 8, REG_NONE, 0, false, false},
	{"r4", 8, REG_NONE, 0, false, false}, {"r5", 8, REG_NONE, 0, false, false},
	{"r6", 8, REG_NONE, 0, false, false}, {"r7", 8, REG_NONE, 0, false, false},
	{"r8", 8, REG_NONE, 0, false, false}, {"r9", 8, REG_NONE, 0, false, false},
	{"r10", 8, REG_NONE, 0, false, false}, {"r11", 8, REG_NONE, 0, false, false},
	{"r12", 8, REG_NONE, 0, false, false}, {"r13", 8, REG_NONE, 0, false, false},
	{"r14", 8, REG_NONE, 0, false, false}, {"r15", 8, REG_NONE, 0, false, false},
	{"r16", 8, REG_NONE, 0, false, false}, {"r17", 8, REG_NONE, 0, false, false},
	{"r18", 8, REG_NONE, 0, false, false}, {"r19", 8, REG_NONE, 0, false, false},
	{"r20", 8, REG_NONE, 0, false, false}, {"r21", 8, REG_NONE, 0, false, false},
	{"r22", 8, REG_NONE, 0, false, false}, {"r23", 8, REG_NONE, 0, false, false},
	{"r24", 8, REG_NONE, 0, false, false}, {"r25", 8, REG_NONE, 0, false, false},
	{"r26", 8, REG_NONE, 0, false, false}, {"r27", 8, REG_NONE, 0, false, false},
	{"r28", 8, REG_NONE, 0, false, false}, {"r29", 8, REG_NONE, 0, false, false},
	{"r30", 8, REG_NONE, 0, false, false}, {"r31", 8, REG_NONE, 0, false, false},
	{"sp", 16, REG_NONE, 0, false, false},
	{"rampz", 8, REG_NONE, 0, false, false},
	{"eind", 8, REG_NONE, 0, false, false},
	{"cf", 1, REG_NONE, 0, false, false},
	{"zf", 1, REG_NONE, 0, false, false},
	{"nf", 1, REG_NONE, 0, false, false},
	{"vf", 1, REG_NONE, 0, false, false},
	{"sf", 1, REG_NONE, 0, false, false},
	{"hf", 1, REG_NONE, 0, false, false},
	{"tf", 1, REG_NONE, 0, false, false},
	{"if", 1, REG_NONE, 0, false, true},
}

@(private)
spaces := [?]arch.Memory_Space{
	{name = "pmem", addr_bits = CODE_BITS},
	{name = "dmem", addr_bits = 16},
}

@(private)
intrinsic_names := [len(Intrinsic)]string{
	int(Intrinsic.Sleep) = "sleep",
	int(Intrinsic.Wdr)   = "wdr",
	int(Intrinsic.Break) = "break",
	int(Intrinsic.Spm)   = "spm",
}

// avr-gcc keeps 0 in r1, and its startup code sets EIND to 0.
@(private)
zero_at_entry := [?]arch.Reg_Id{1, EIND}

@(private)
the_arch := arch.Architecture{
	name       = "avr",
	registers  = registers[:],
	spaces     = spaces[:],
	code_space = PMEM,
	code_bits  = CODE_BITS,
	stack_pointer = SP,
	zero_at_entry = zero_at_entry[:],
	intrinsics = intrinsic_names[:],
}

architecture :: proc() -> ^arch.Architecture {
	return &the_arch
}
