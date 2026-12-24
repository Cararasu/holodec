// Devices of the simavr oracle (oracle plan, decision 16). This is the only place
// that maps a device name to an `avr.Config`; when the profiles stream lands it
// becomes a profile lookup. RAM and flash bounds are not in a table here: they come
// from the harness `init` reply. The stand-in replies below exist only so the
// generator can be tested without the harness.
package tests

import "../src/avr"

// Devices that are single-stepped against simavr. attiny85 is only used for the
// corpus, disassembly and call mode: simavr runs MUL on any core, so single steps
// on it would add nothing.
oracle_step_devices := [?]string{"atmega328p", "atmega2560"}

// SPMCSR (I/O 0x37) is data address 0x57 on both step devices. spm states get a
// 1-byte window there with SPMEN clear, so the harness sets it for every spm state
// and no spm state depends on what an earlier state left in it.
ORACLE_SPMCSR       :: 0x57
ORACLE_SPMCSR_SPMEN :: 0x01

// The device's profile from devices.json, without the core check: the single-step and call
// tests lift every word the oracle may run, and the exclusions above decide what is compared.
oracle_device_config :: proc(mcu: string) -> (cfg: avr.Config, ok: bool) {
	switch mcu {
	case "atmega328p", "atmega2560", "attiny85":
		p := avr.find_profile(mcu) or_return
		return avr.config_for(p), true
	}
	return {}, false
}

// TEST-ONLY STAND-IN for the harness `init` reply, used by the tests that run
// without the oracle. Copied from the harness init reply, simavr 1.6
// (1.6+dfsg-3build2, Ubuntu 24.04); the oracle tests use the live reply. Never use
// these values against the real harness.
oracle_standin_init :: proc(mcu: string) -> (r: Oracle_Init_Reply, ok: bool) {
	switch mcu {
	case "atmega328p":
		return Oracle_Init_Reply {
			ok = true, mcu = "atmega328p",
			flashend = 0x7FFF, ramend = 0x08FF, ioend = 0xFF, ramstart = 0x100,
			pc_bytes = 2, rampz_addr = 0, eind_addr = 0,
			hooked_io = standin_hooked_328p[:],
		}, true
	case "atmega2560":
		return Oracle_Init_Reply {
			ok = true, mcu = "atmega2560",
			flashend = 0x3FFFF, ramend = 0x21FF, ioend = 0x1FF, ramstart = 0x200,
			pc_bytes = 3, rampz_addr = 0x5B, eind_addr = 0x5C,
			hooked_io = standin_hooked_2560[:],
		}, true
	}
	return {}, false
}

// Data addresses (I/O address + 0x20 for the low 64), in decimal as the reply
// gives them.
@(private="file")
standin_hooked_328p := [?]int{
	35, 36, 37, 38, 39, 40, 41, 42, 43, 53, 54, 55,
	63, 68, 69, 70, 71, 72, 78, 80, 87, 96, 100, 120,
	121, 122, 123, 124, 128, 129, 132, 136, 138, 176, 177, 178,
	179, 180, 182, 185, 187, 188, 192, 193, 196, 198,
}

@(private="file")
standin_hooked_2560 := [?]int{
	32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43,
	44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55,
	56, 57, 58, 63, 68, 69, 70, 71, 72, 78, 87, 96,
	120, 121, 122, 123, 128, 129, 132, 136, 138, 140, 144, 145,
	148, 152, 154, 156, 160, 161, 164, 168, 170, 172, 176, 177,
	178, 179, 180, 182, 185, 187, 188, 192, 193, 196, 198, 200,
	201, 204, 206, 208, 209, 212, 214, 256, 257, 258, 259, 260,
	261, 262, 263, 264, 265, 266, 267, 288, 289, 292, 296, 298,
	300, 304, 305, 308, 310,
}
