// Package avr is the frontend for classic (non-XMEGA) 8-bit AVR cores.
//
// Modelling decisions (each one is an assumption a later layer may want to see):
//   * Code addresses are byte addresses in `pmem`; the hardware PC counts 16-bit words.
//   * Flags are separate 1-bit registers. SREG reads/writes (I/O 0x3F) are composed from them.
//   * SP is a 16-bit register; I/O 0x3D/0x3E (SPL/SPH) map onto it.
//   * Data-memory accesses with a *constant* address below 0x20 map to r0..r31, and the
//     SP/SREG I/O addresses map to their registers. Accesses through pointers do not.
//   * RAMPZ (I/O 0x3B) and EIND (I/O 0x3C) only exist if the Config says so.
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

Config :: struct {
	// Bytes pushed for a return address: 2 for devices with up to 128 KiB flash, 3 above.
	pc_bytes:  u8,
	has_rampz: bool,
	has_eind:  bool,
}

DEFAULT_CONFIG :: Config{pc_bytes = 2}

@(private)
REG_NONE :: arch.REG_NONE

@(private)
registers := [?]arch.Register{
	{"r0", 8, REG_NONE, 0, false}, {"r1", 8, REG_NONE, 0, false},
	{"r2", 8, REG_NONE, 0, false}, {"r3", 8, REG_NONE, 0, false},
	{"r4", 8, REG_NONE, 0, false}, {"r5", 8, REG_NONE, 0, false},
	{"r6", 8, REG_NONE, 0, false}, {"r7", 8, REG_NONE, 0, false},
	{"r8", 8, REG_NONE, 0, false}, {"r9", 8, REG_NONE, 0, false},
	{"r10", 8, REG_NONE, 0, false}, {"r11", 8, REG_NONE, 0, false},
	{"r12", 8, REG_NONE, 0, false}, {"r13", 8, REG_NONE, 0, false},
	{"r14", 8, REG_NONE, 0, false}, {"r15", 8, REG_NONE, 0, false},
	{"r16", 8, REG_NONE, 0, false}, {"r17", 8, REG_NONE, 0, false},
	{"r18", 8, REG_NONE, 0, false}, {"r19", 8, REG_NONE, 0, false},
	{"r20", 8, REG_NONE, 0, false}, {"r21", 8, REG_NONE, 0, false},
	{"r22", 8, REG_NONE, 0, false}, {"r23", 8, REG_NONE, 0, false},
	{"r24", 8, REG_NONE, 0, false}, {"r25", 8, REG_NONE, 0, false},
	{"r26", 8, REG_NONE, 0, false}, {"r27", 8, REG_NONE, 0, false},
	{"r28", 8, REG_NONE, 0, false}, {"r29", 8, REG_NONE, 0, false},
	{"r30", 8, REG_NONE, 0, false}, {"r31", 8, REG_NONE, 0, false},
	{"sp", 16, REG_NONE, 0, false},
	{"rampz", 8, REG_NONE, 0, false},
	{"eind", 8, REG_NONE, 0, false},
	{"cf", 1, REG_NONE, 0, false},
	{"zf", 1, REG_NONE, 0, false},
	{"nf", 1, REG_NONE, 0, false},
	{"vf", 1, REG_NONE, 0, false},
	{"sf", 1, REG_NONE, 0, false},
	{"hf", 1, REG_NONE, 0, false},
	{"tf", 1, REG_NONE, 0, false},
	{"if", 1, REG_NONE, 0, false},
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

@(private)
the_arch := arch.Architecture{
	name       = "avr",
	registers  = registers[:],
	spaces     = spaces[:],
	code_space = PMEM,
	code_bits  = CODE_BITS,
	intrinsics = intrinsic_names[:],
}

architecture :: proc() -> ^arch.Architecture {
	return &the_arch
}
