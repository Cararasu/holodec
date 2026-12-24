// Allow-list of the differential single-step test (oracle plan, decision 11): the
// differences between simavr and the lifted IR that are explained, as data.
//
// An entry applies to a state of its `run` when the instruction's mnemonic is in
// `mnemonics`, the device matches `only_mcu` ("" = every step device) and `match`
// (nil = always) holds. It then absorbs the differing fields in `ignore`, or all of
// them if `skip` is set, but only those differences whose values `check` (nil = any)
// accepts: a difference with other values than the explained ones stays a mismatch.
// An entry is used when it absorbed a difference that really occurred, not
// merely when it applied: so a fixed bug leaves its entry unused, and the run fails
// until the entry is removed (see oracle_allow_expect_used).
package tests

import "core:fmt"
import "core:slice"
import "core:strings"
import "core:testing"
import "../src/avr"

Oracle_Allow_Kind :: enum u8 {
	Modelling_Choice, // permanent; listed in src/README.md "AVR modelling assumptions"
	Known_Bug,        // a lifter bug, until it is fixed; listed in src/README.md "Known bugs"
	Oracle_Bug,       // simavr is wrong; the reason cites the manual
}

// The run whose states an entry is meant for, and which checks that it was used.
Oracle_Allow_Run :: enum u8 {
	Random_States, // oracle_single_step_<mcu>
	Pointer_Probe, // oracle_pointer_to_registers_diverges_as_documented
}

Oracle_Mnemonics :: bit_set[avr.Mnemonic; u128]

Oracle_Allow_Entry :: struct {
	name:      string,
	mnemonics: Oracle_Mnemonics,
	match:     proc(g: ^Oracle_Gen, s: ^Oracle_State) -> bool,
	ignore:    Oracle_Fields,
	check:     proc(g: ^Oracle_Gen, s: ^Oracle_State, d: Oracle_Diff) -> bool,
	skip:      bool,
	kind:      Oracle_Allow_Kind,
	run:       Oracle_Allow_Run,
	only_mcu:  string,
	// Modelling_Choice and Known_Bug: text that src/README.md has in the section of
	// the kind, so the entry and its documentation cannot drift apart.
	readme:    string,
	reason:    string,
}

ORACLE_SKIP_INSTRUCTIONS :: Oracle_Mnemonics{.Cpse, .Sbrc, .Sbrs, .Sbic, .Sbis}

ORACLE_ALL_REGISTERS :: Oracle_Fields{
	.R0, .R1, .R2, .R3, .R4, .R5, .R6, .R7, .R8, .R9, .R10, .R11, .R12, .R13, .R14, .R15,
	.R16, .R17, .R18, .R19, .R20, .R21, .R22, .R23, .R24, .R25, .R26, .R27, .R28, .R29, .R30, .R31,
}
ORACLE_ALL_FLAGS :: Oracle_Fields{.Flag_C, .Flag_Z, .Flag_N, .Flag_V, .Flag_S, .Flag_H, .Flag_T, .Flag_I}

oracle_allow_list := [?]Oracle_Allow_Entry {
	{
		name      = "taken skip over adiw/sbiw with K low nibble C..F",
		mnemonics = ORACLE_SKIP_INSTRUCTIONS,
		match     = oracle_allow_skip_over_adiw_sbiw_c_to_f,
		ignore    = {.Pc},
		check     = oracle_allow_skip_moves_4_bytes,
		kind      = .Oracle_Bug,
		reason    = "simavr 1.6 _avr_is_instruction_32_bits masks the following opcode with 0xFC0F, so adiw/sbiw " +
			"0x96xC..F and 0x97xC..F match its jmp/call patterns 0x940C..F and a taken skip moves 4 bytes instead " +
			"of 2. AVR Instruction Set Manual (DS40002198), ADIW and SBIW: 16-bit opcode, one word; only LDS, STS, " +
			"JMP and CALL are 32-bit.",
	},
	{
		name      = "lpm/elpm r30, Z+",
		mnemonics = {.Lpm, .Elpm},
		match     = oracle_allow_lpm_post_inc_into_r30,
		ignore    = {.R30},
		check     = oracle_allow_lpm_byte_vs_pointer,
		kind      = .Modelling_Choice,
		readme    = "lpm r30, Z+",
		reason    = "Undefined in the manual (LPM, ELPM: \"the result of these combinations is undefined\"). The " +
			"lifter lets the loaded byte win, as for ld r26, X+; simavr 1.6 writes Rd first and then the " +
			"incremented Z, so the pointer wins there.",
	},
	{
		name      = "lpm/elpm r31, Z+",
		mnemonics = {.Lpm, .Elpm},
		match     = oracle_allow_lpm_post_inc_into_r31,
		ignore    = {.R31},
		check     = oracle_allow_lpm_byte_vs_pointer,
		kind      = .Modelling_Choice,
		readme    = "lpm r31, Z+",
		reason    = "As lpm/elpm r30, Z+, for the high byte of Z.",
	},
	{
		name      = "pointer access to a register address",
		mnemonics = {.Ld, .Ldd, .St, .Std},
		match     = oracle_allow_pointer_hits_register,
		ignore    = ORACLE_ALL_REGISTERS | ORACLE_ALL_FLAGS | {.Sp, .Rampz, .Eind, .Ir_Stray},
		kind      = .Modelling_Choice,
		run       = .Pointer_Probe,
		readme    = "pointer-based accesses do not",
		reason    = "ld/st through X/Y/Z whose effective address is r0..r31, SPL/SPH/SREG or (where present) " +
			"RAMPZ/EIND: simavr reads and writes the register, the lifter plain data memory. The random states " +
			"keep pointers in SRAM; the probe test asserts the exact divergence.",
	},
}

// A taken skip whose following word is adiw or sbiw with a low K nibble of C..F.
// Only taken skips: on those the bug always shows, so an unused entry means a fix.
oracle_allow_skip_over_adiw_sbiw_c_to_f :: proc(g: ^Oracle_Gen, s: ^Oracle_State) -> bool {
	if s.next_size != 2 do return false
	w := oracle_next_word(s)
	return w & 0xFE00 == 0x9600 && w & 0xF >= 0xC && oracle_skip_taken(s)
}

// simavr skips the 2-byte following word as if it had 4 bytes; the IR skips 2.
oracle_allow_skip_moves_4_bytes :: proc(g: ^Oracle_Gen, s: ^Oracle_State, d: Oracle_Diff) -> bool {
	after := s.cpu.pc + int(s.inst.size)
	return d.field == .Pc && d.oracle == after + 4 && d.ir == after + 2
}

// The IR's r30/r31 is the byte loaded from flash (loaded value wins), simavr's the
// byte of the incremented pointer (pointer wins).
oracle_allow_lpm_byte_vs_pointer :: proc(g: ^Oracle_Gen, s: ^Oracle_State, d: Oracle_Diff) -> bool {
	a := int(s.cpu.regs[30]) | int(s.cpu.regs[31]) << 8
	if s.inst.mnemonic == .Elpm do a |= int(s.cpu.rampz) << 16
	loaded, found := oracle_window_byte(s, avr.PMEM, a)
	if !found do return false
	inc := a + 1
	#partial switch d.field {
	case .R30: return d.ir == int(loaded) && d.oracle == inc & 0xFF
	case .R31: return d.ir == int(loaded) && d.oracle == inc >> 8 & 0xFF
	}
	return false
}

oracle_allow_lpm_post_inc_into_r30 :: proc(g: ^Oracle_Gen, s: ^Oracle_State) -> bool {
	return s.inst.mode == .Post_Inc && s.inst.d == 30
}

oracle_allow_lpm_post_inc_into_r31 :: proc(g: ^Oracle_Gen, s: ^Oracle_State) -> bool {
	return s.inst.mode == .Post_Inc && s.inst.d == 31
}

// Whether a cpse/sbrc/sbrs/sbic/sbis skips, from the state before the step (the
// manual's condition, independent of the lifter).
oracle_skip_taken :: proc(s: ^Oracle_State) -> bool {
	#partial switch s.inst.mnemonic {
	case .Cpse:
		return s.cpu.regs[s.inst.d] == s.cpu.regs[s.inst.r]
	case .Sbrc, .Sbrs:
		set := s.cpu.regs[s.inst.d] >> s.inst.b & 1 == 1
		return set == (s.inst.mnemonic == .Sbrs)
	case .Sbic, .Sbis:
		if v, found := oracle_window_byte(s, avr.DMEM, int(s.inst.io) + 0x20); found {
			set := v >> s.inst.b & 1 == 1
			return set == (s.inst.mnemonic == .Sbis)
		}
	}
	return false
}

oracle_allow_pointer_hits_register :: proc(g: ^Oracle_Gen, s: ^Oracle_State) -> bool {
	return oracle_addr_is_register(g, oracle_pointer_ea(s))
}

// The data addresses that are registers in simavr and in the hardware, and that the
// lifter maps to registers for constant-address accesses: r0..r31, SPL, SPH, SREG,
// and RAMPZ/EIND where the device has them.
oracle_addr_is_register :: proc(g: ^Oracle_Gen, addr: int) -> bool {
	switch {
	case 0 <= addr && addr < 0x20:                  return true
	case 0x5D <= addr && addr <= 0x5F:              return true
	case g.rampz_addr != 0 && addr == g.rampz_addr: return true
	case g.eind_addr != 0 && addr == g.eind_addr:   return true
	}
	return false
}

// The effective data address of ld/ldd/st/std, from the state before the step.
oracle_pointer_ea :: proc(s: ^Oracle_State) -> int {
	base := 30
	#partial switch s.inst.ptr {
	case .X: base = 26
	case .Y: base = 28
	}
	p := int(s.cpu.regs[base]) | int(s.cpu.regs[base + 1]) << 8
	#partial switch s.inst.mode {
	case .Pre_Dec: p -= 1
	case .Disp:    p += int(s.inst.k)
	}
	return p & 0xFFFF
}

// --- call mode ----------------------------------------------------------------------

// What the bisection of a failed call found (oracle_call_test.odin): the first step of
// the call after which the machine states differ, and what differs then.
Oracle_Call_Divergence :: struct {
	found:       bool, // such a step was found
	step:        int,  // the states agree after step-1 steps of the call, differ after step
	pc:          int,  // the address of that step's instruction
	inst:        avr.Instruction,
	decoded:     bool,
	oracle_pc:   int, // the PC after it, in simavr and in the IR
	ir_pc:       int,
	only_pc:     bool, // the PC is the only field that differs after it
	flash_bytes: int,
}

// An expected failure of the call mode (oracle_corpus_functions_agree), as data. It
// applies to the calls of one function in one binary on one device. A failed call
// it applies to is explained only if the bisection's first divergence passes
// `check`, so another bug in the same function still fails the test. In the default
// run (oracle_call_allow_expect_used) an entry that explained no call fails the test.
Oracle_Call_Allow_Entry :: struct {
	name:     string,
	mcu:      string,
	program:  string,
	level:    string, // as in file names: O0, O1, O2, O3, Os
	function: string,
	check:    proc(d: Oracle_Call_Divergence) -> bool,
	kind:     Oracle_Allow_Kind,
	readme:   string, // Modelling_Choice and Known_Bug: text of src/README.md's section
	reason:   string,
}

ORACLE_CALL_WRAP_README :: "do not wrap at the end of flash"
ORACLE_CALL_WRAP_REASON :: "avr/decode.odin jump_target keeps 24 bits of a relative target " +
	"instead of wrapping at the flash size; avr-gcc relies on the wrap on the 8 KiB attiny85 " +
	"(rcall from the start of .text to libgcc at its end). Needs the flash size in avr.Config " +
	"(device profiles)."

oracle_call_allow_list := [?]Oracle_Call_Allow_Entry {
	{
		name = "relative wrap: arith64-O0 a64_add_sub on attiny85",
		mcu = "attiny85", program = "arith64", level = "O0", function = "a64_add_sub",
		check = oracle_call_allow_relative_wrap, kind = .Known_Bug,
		readme = ORACLE_CALL_WRAP_README, reason = ORACLE_CALL_WRAP_REASON,
	},
	{
		name = "relative wrap: arith64-O0 a64_mul on attiny85",
		mcu = "attiny85", program = "arith64", level = "O0", function = "a64_mul",
		check = oracle_call_allow_relative_wrap, kind = .Known_Bug,
		readme = ORACLE_CALL_WRAP_README, reason = ORACLE_CALL_WRAP_REASON,
	},
	{
		name = "relative wrap: arith64-O0 a64_mul_const on attiny85",
		mcu = "attiny85", program = "arith64", level = "O0", function = "a64_mul_const",
		check = oracle_call_allow_relative_wrap, kind = .Known_Bug,
		readme = ORACLE_CALL_WRAP_README, reason = ORACLE_CALL_WRAP_REASON,
	},
}

// The first divergence is a relative jump, call or branch whose target in the IR is
// the lifter's 24-bit target at or beyond the end of flash, simavr's the same target
// wrapped at the flash size (IR = simavr + 2^24 - flash size), and nothing but the PC
// differs after it.
oracle_call_allow_relative_wrap :: proc(d: Oracle_Call_Divergence) -> bool {
	if !d.found || !d.decoded || !d.only_pc || d.flash_bytes <= 0 do return false
	RELATIVE :: Oracle_Mnemonics{.Rjmp, .Rcall, .Brbs, .Brbc}
	if d.inst.mnemonic not_in RELATIVE do return false
	target := int(avr.jump_target(d.inst, u64(d.pc)))
	return d.ir_pc == target && d.ir_pc >= d.flash_bytes &&
		d.oracle_pc == d.ir_pc - (1 << avr.CODE_BITS) + d.flash_bytes
}

// How often a call-mode entry applied to a call, and how many failed calls it
// explained.
Oracle_Call_Allow_Use :: struct {
	applied: int,
	used:    int,
}

// The entry for a call of `function` in program-level on mcu, -1 if none.
oracle_call_allow_find :: proc(mcu, program, level, function: string) -> int {
	for e, i in oracle_call_allow_list {
		if e.mcu == mcu && e.program == program && e.level == level && e.function == function {
			return i
		}
	}
	return -1
}

// The stale-entry check for the entries of `mcu` at the end of its run, as
// oracle_allow_expect_used: in the default run (`default_run`: the default number of
// inputs and seed, which CI and the commits use) an entry that explained no failed
// call fails the test; otherwise it is only logged. Returns the use as text for the
// device's summary.
oracle_call_allow_expect_used :: proc(t: ^testing.T, mcu: string, use: []Oracle_Call_Allow_Use,
	default_run: bool, allocator := context.temp_allocator, loc := #caller_location) -> string {
	list := strings.builder_make(allocator)
	for e, i in oracle_call_allow_list {
		if e.mcu != mcu do continue
		u := use[i]
		strings.write_string(&list, "\n  ")
		strings.write_string(&list, fmt_allow_use(e, u, allocator))
		if u.used > 0 do continue
		if default_run {
			testing.expectf(t, false, "%s: call allow-list entry %q (%v) applied to %d calls but " +
				"explained no failure in the default run: remove or fix it", mcu, e.name, e.kind,
				u.applied, loc = loc)
		}
	}
	return strings.to_string(list)
}

@(private="file")
fmt_allow_use :: proc(e: Oracle_Call_Allow_Entry, u: Oracle_Call_Allow_Use,
	allocator := context.temp_allocator) -> string {
	return fmt.aprintf("%v %q: applied to %d calls, explained %d failed calls", e.kind, e.name,
		u.applied, u.used, allocator = allocator)
}

// The first word placed after the instruction.
oracle_next_word :: proc(s: ^Oracle_State) -> u16 {
	code := s.windows[0]
	i := int(s.inst.size)
	return u16(code.bytes[i]) | u16(code.bytes[i + 1]) << 8
}

// --- the list's own checks (no oracle needed) ------------------------------------

@(private="file")
oracle_readme := string(#load("../src/README.md"))

// The text of the `## <title>` section of src/README.md, "" if it is missing. Line
// ends are normalised: a Windows checkout may have CRLF.
@(private="file")
oracle_readme_section :: proc(title: string) -> string {
	text, _ := strings.replace_all(oracle_readme, "\r\n", "\n", context.temp_allocator)
	head := strings.concatenate({"\n## ", title, "\n"}, context.temp_allocator)
	i := strings.index(text, head)
	if i < 0 do return ""
	rest := text[i + len(head):]
	if j := strings.index(rest, "\n## "); j >= 0 do rest = rest[:j]
	return rest
}

// The call-mode entries need no oracle for these checks: each names a manifest
// function that the device builds, appears once, has a check, and is documented
// like the single-step entries. Whether it was used is checked by the oracle run.
@(test)
oracle_call_allow_list_is_documented :: proc(t: ^testing.T) {
	modelling := oracle_readme_section("AVR modelling assumptions")
	known := oracle_readme_section("Known bugs")
	fns, merr := corpus_parse_manifest(oracle_manifest, context.temp_allocator)
	if !testing.expectf(t, merr.kind == .None, "%s:%d: %v", CORPUS_MANIFEST, merr.line, merr.kind) {
		return
	}
	for e, i in oracle_call_allow_list {
		testing.expectf(t, e.name != "" && e.reason != "", "call entry %d has no name or reason", i)
		testing.expectf(t, e.check != nil, "%q has no check", e.name)
		for j in 0 ..< i {
			o := oracle_call_allow_list[j]
			testing.expectf(t, o.name != e.name, "call entry %q is listed twice", e.name)
			same := o.mcu == e.mcu && o.program == e.program && o.level == e.level &&
				o.function == e.function
			testing.expectf(t, !same, "%q and %q are for the same calls", o.name, e.name)
		}
		dev, dev_ok := corpus_parse_device(e.mcu)
		testing.expectf(t, dev_ok, "%q: unknown device %q", e.name, e.mcu)
		testing.expectf(t, slice.contains(corpus_levels[:], e.level), "%q: unknown level %q", e.name,
			e.level)
		found := false
		for f in fns {
			if f.program == e.program && f.name == e.function && (!dev_ok || dev in f.devices) {
				found = true
			}
		}
		testing.expectf(t, found, "%q: %s %s on %s is not in %s", e.name, e.program, e.function,
			e.mcu, CORPUS_MANIFEST)
		switch e.kind {
		case .Modelling_Choice:
			testing.expectf(t, e.readme != "" && strings.contains(modelling, e.readme),
				"%q: src/README.md \"AVR modelling assumptions\" does not mention %q", e.name,
				e.readme)
		case .Known_Bug:
			testing.expectf(t, e.readme != "" && strings.contains(known, e.readme),
				"%q: src/README.md \"Known bugs\" does not mention %q", e.name, e.readme)
		case .Oracle_Bug:
			testing.expectf(t, strings.contains(e.reason, "AVR Instruction Set Manual"),
				"%q: an oracle bug must cite the manual", e.name)
		}
	}

	// The check accepts exactly the wrap: rcall .-3980 at 0x2be on 8 KiB of flash.
	inst, ok := avr.decode(0xD83A, 0)
	if !testing.expect(t, ok && inst.mnemonic == .Rcall, "rcall decodes") do return
	d := Oracle_Call_Divergence {
		found = true, step = 60, pc = 0x2BE, inst = inst, decoded = true,
		oracle_pc = 0x1334, ir_pc = 0xFFF334, only_pc = true, flash_bytes = 8192,
	}
	testing.expect(t, oracle_call_allow_relative_wrap(d), "the wrap is explained")
	bad := d
	bad.only_pc = false
	testing.expect(t, !oracle_call_allow_relative_wrap(bad),
		"a wrap with another difference is explained")
	bad = d
	bad.oracle_pc = 0x1336
	testing.expect(t, !oracle_call_allow_relative_wrap(bad), "a wrong simavr target is explained")
	bad = d
	bad.flash_bytes = 0x8000
	testing.expect(t, !oracle_call_allow_relative_wrap(bad),
		"a wrap on another flash size is explained")
	bad = d
	bad.inst, _ = avr.decode(0x0C00, 0) // add r0, r0
	testing.expect(t, !oracle_call_allow_relative_wrap(bad), "a non-jump is explained")
}

@(private="file")
oracle_manifest := string(#load("../corpus/manifest.txt"))

// Whether every entry was used is only known where the states ran: the oracle runs
// count each entry's use (oracle_allow_apply) and check it at their end
// (oracle_allow_expect_used), each for the entries meant for its run and device. So a
// Random_States entry for all devices must be used on each device, and a
// Pointer_Probe entry by the probe test. This test needs no oracle: it checks that
// every entry is well-formed and reachable by one of those checks, and that its
// documentation exists, so the run-time check is the only thing left to the oracle.
@(test)
oracle_allow_list_entries_all_used :: proc(t: ^testing.T) {
	modelling := oracle_readme_section("AVR modelling assumptions")
	known := oracle_readme_section("Known bugs")
	testing.expect(t, modelling != "", "src/README.md has no \"AVR modelling assumptions\" section")
	for &e, i in oracle_allow_list {
		testing.expectf(t, e.name != "" && e.reason != "", "entry %d has no name or reason", i)
		for j in 0 ..< i {
			testing.expectf(t, oracle_allow_list[j].name != e.name, "entry %q is listed twice", e.name)
		}
		testing.expectf(t, e.mnemonics != {}, "%q applies to no mnemonic", e.name)
		testing.expectf(t, e.skip || e.ignore != {}, "%q ignores nothing", e.name)
		testing.expectf(t, e.only_mcu == "" || slice.contains(oracle_step_devices[:], e.only_mcu),
			"%q is for %q, which is not single-stepped, so no run would check its use", e.name, e.only_mcu)
		switch e.kind {
		case .Modelling_Choice:
			testing.expectf(t, e.readme != "" && strings.contains(modelling, e.readme),
				"%q: src/README.md \"AVR modelling assumptions\" does not mention %q", e.name, e.readme)
		case .Known_Bug:
			testing.expectf(t, e.readme != "" && strings.contains(known, e.readme),
				"%q: src/README.md \"Known bugs\" does not mention %q", e.name, e.readme)
		case .Oracle_Bug:
			testing.expectf(t, strings.contains(e.reason, "AVR Instruction Set Manual"), "%q: an oracle bug must cite the manual", e.name)
		}
	}
}
