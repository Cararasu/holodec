package tests

// When the device is known, instructions its core lacks are rejected as unliftable.

import "core:strings"
import "core:testing"
import "../src/avr"
import "../src/blocks"
import "../src/facts"
import "../src/ir"
import "../src/loader"

// The profile with the ISA check on; fails the test when the profile is missing.
@(private = "file")
checked_config :: proc(t: ^testing.T, name: string, loc := #caller_location) -> (cfg: avr.Config, ok: bool) {
	p: avr.Profile
	p, ok = avr.find_profile(name)
	if !testing.expectf(t, ok, "no profile %q", name, loc = loc) do return
	return avr.config_for(p, check_isa = true), true
}

@(private = "file")
Gate_Row :: struct {
	w0, w1:  u16,
	device:  string,
	eind:    bool, // add EIND to the profile, like -eind
	rampz:   bool, // add RAMPZ to the profile, like -rampz
	allowed: bool,
}

// Expected results follow binutils include/opcode/avr.h and avr-as 2.26 on a real device of
// the same class (see src/avr/isa.odin). Two kinds of row differ from avr-as, each noted
// where it occurs: break is never gated, and elpm/eijmp/eicall follow the profile's
// RAMPZ/EIND, not the device the assembler knows.
@(test)
isa_gating_per_core :: proc(t: ^testing.T) {
	MOVW_R0_R2 :: 0x0101
	LPM_R24_ZP :: 0x9185
	LPM_R5_Z   :: 0x9054
	LPM_R5_ZP  :: 0x9055
	LPM        :: 0x95C8
	JMP        :: 0x940C
	CALL       :: 0x940E
	ELPM       :: 0x95D8
	ELPM_R0_ZP :: 0x9007
	ELPM_R0_Z  :: 0x9006
	ELPM_R5_Z  :: 0x9056
	ELPM_R5_ZP :: 0x9057
	EIJMP      :: 0x9419
	EICALL     :: 0x9519
	LD_R0_XP   :: 0x900D
	LD_R0_Z    :: 0x8000
	LD_R0_Y    :: 0x8008
	LDD_R0_Y1  :: 0x8009
	PUSH_R0    :: 0x920F
	LDS_R0     :: 0x9000
	IJMP       :: 0x9409
	ADIW       :: 0x9601
	SPM        :: 0x95E8
	BREAK      :: 0x9598
	DES_0      :: 0x940B
	mul := enc_rr(MUL, 24, 22)
	rows := []Gate_Row{
		{mul, 0, "attiny85", false, false, false},
		{mul, 0, "avr2", false, false, false},
		{mul, 0, "atmega8", false, false, true},
		{MOVW_R0_R2, 0, "avr2", false, false, false},
		{MOVW_R0_R2, 0, "avr25", false, false, true},
		{LPM_R24_ZP, 0, "avr2", false, false, false},
		{LPM_R24_ZP, 0, "avr25", false, false, true},
		{LPM, 0, "avr2", false, false, true},
		{LPM, 0, "avr1", false, false, true},
		// lpm Rd, Z without post-increment: avr-as 2.26 accepts it on attiny11 (avr1),
		// attiny26 (avr2), at43usb355 (avr3) and atmega103 (avr31), and rejects only Z+.
		{LPM_R5_Z, 0, "avr1", false, false, true},
		{LPM_R5_Z, 0, "avr2", false, false, true},
		{LPM_R5_Z, 0, "avr3", false, false, true},
		{LPM_R5_Z, 0, "avr31", false, false, true},
		{LPM_R5_ZP, 0, "avr2", false, false, false},
		{JMP, 0, "atmega8", false, false, false},
		{CALL, 0, "atmega8", false, false, false},
		{JMP, 0, "atmega16", false, false, true},
		{CALL, 0, "atmega16", false, false, true},
		{ELPM, 0, "atmega328p", false, false, false},
		{ELPM, 0, "avr31", false, false, true},
		{ELPM_R0_ZP, 0, "avr31", false, false, false},
		// elpm Rd, Z: avr-as 2.26 accepts it on atmega103 (avr31) and rejects only Z+.
		{ELPM_R5_Z, 0, "avr31", false, false, true},
		{ELPM_R5_ZP, 0, "avr31", false, false, false},
		{ELPM_R5_Z, 0, "atmega328p", false, false, false},
		{ELPM_R0_ZP, 0, "atmega128", false, false, true},
		// Every XMEGA class has all ELPM forms (binutils, avr-as 2.26 on atxmega32a4); the
		// xmega2 profile has RAMPZ.
		{ELPM, 0, "xmega2", false, false, true},
		{ELPM_R0_Z, 0, "xmega2", false, false, true},
		{ELPM_R0_ZP, 0, "xmega2", false, false, true},
		// xmega3 has every ELPM form (avr-as 2.26 on attiny416/417/816/817), but the generic
		// xmega3 profile has no RAMPZ, so elpm is rejected there unless RAMPZ is added.
		{ELPM, 0, "xmega3", false, false, false},
		{ELPM_R0_Z, 0, "xmega3", false, false, false},
		{ELPM_R5_Z, 0, "xmega3", false, false, false},
		{ELPM_R5_ZP, 0, "xmega3", false, false, false},
		{ELPM_R5_Z, 0, "xmega3", false, true, true},
		{ELPM_R5_ZP, 0, "xmega3", false, true, true},
		{EIJMP, 0, "atmega128", false, false, false},
		{EICALL, 0, "atmega128", false, false, false},
		{EIJMP, 0, "atmega2560", false, false, true},
		{EICALL, 0, "atmega2560", false, false, true},
		// atmega328p has no EIND (avr-as rejects eijmp there); -eind makes it valid.
		{EIJMP, 0, "atmega328p", true, false, true},
		{EICALL, 0, "atmega328p", true, false, true},
		// avr1 has no SRAM: of the pointer forms only ld Rd, Z / st Z, Rr remain.
		{LD_R0_XP, 0, "avr1", false, false, false},
		{PUSH_R0, 0, "avr1", false, false, false},
		{LDS_R0, 0x0100, "avr1", false, false, false},
		{LD_R0_Y, 0, "avr1", false, false, false},
		{LDD_R0_Y1, 0, "avr1", false, false, false},
		{IJMP, 0, "avr1", false, false, false},
		{ADIW, 0, "avr1", false, false, false},
		{LD_R0_Z, 0, "avr1", false, false, true},
		{LD_R0_XP, 0, "avr2", false, false, true},
		{PUSH_R0, 0, "avr2", false, false, true},
		{SPM, 0, "avr2", false, false, false},
		{SPM, 0, "avr31", false, false, false},
		{SPM, 0, "avr25", false, false, true},
		{SPM, 0, "atmega8", false, false, true},
		// break is never gated, although binutils ties it to on-chip debug: avr-as 2.26
		// rejects it on attiny11 (avr1).
		{BREAK, 0, "avr1", false, false, true},
		// des: the AVR Instruction Set Manual lists it for AVRxm only, but avr-as 2.26
		// accepts it on attiny416/417/816/817 (xmega3), so xmega3 allows it.
		{DES_0, 0, "xmega2", false, false, true},
		{DES_0, 0, "xmega3", false, false, true},
		{DES_0, 0, "atmega2560", false, false, false},
	}
	for row in rows {
		cfg, ok := checked_config(t, row.device)
		if !ok do continue
		if row.eind do avr.config_add_eind(&cfg)
		if row.rampz do avr.config_add_rampz(&cfg)
		inst, decoded := avr.decode(row.w0, row.w1)
		if !testing.expectf(t, decoded, "%04x does not decode", row.w0) do continue
		reason := avr.isa_check(&cfg, inst)
		testing.expectf(t, (reason == "") == row.allowed, "%v (%04x) on %s (eind %v, rampz %v): reason %q, want allowed %v",
			inst.mnemonic, row.w0, row.device, row.eind, row.rampz, reason, row.allowed)
	}
}

@(test)
every_opcode_allowed_on_full_profiles :: proc(t: ^testing.T) {
	avr6, ok6 := checked_config(t, "avr6")
	xmega7, ok7 := checked_config(t, "xmega7")
	if !ok6 || !ok7 do return
	// UNKNOWN_PROFILE has every core feature but no RAMPZ/EIND, so with the check forced on
	// it would reject elpm, eijmp and eicall. That is expected and not tested here.
	unchecked := avr.DEFAULT_CONFIG

	// Each first word at 4*w, followed by a constant second word.
	data := make([]u8, 4 * 0x10000)
	for w in 0 ..= 0xFFFF {
		data[4 * w] = u8(w)
		data[4 * w + 1] = u8(w >> 8)
		data[4 * w + 2] = 0x34
		data[4 * w + 3] = 0x12
	}
	mem: loader.Memory_Map
	defer loader.memory_destroy(&mem)
	loader.add_segment(&mem, loader.Segment{space = avr.PMEM, base = 0, data = data, perms = {.Read, .Exec}})
	fe := avr.make_frontend(&unchecked, &mem)

	ops := make([dynamic]ir.Op)
	defer delete(ops)
	text := strings.builder_make()
	defer strings.builder_destroy(&text)
	decoded := 0
	for w in 0 ..= 0xFFFF {
		inst, ok := avr.decode(u16(w), 0x1234)
		if !ok do continue
		decoded += 1
		r6 := avr.isa_check(&avr6, inst)
		if inst.mnemonic == .Des {
			testing.expectf(t, r6 != "", "%04x: des allowed on avr6", w)
		} else {
			testing.expectf(t, r6 == "", "%04x (%v): rejected on avr6: %s", w, inst.mnemonic, r6)
		}
		r7 := avr.isa_check(&xmega7, inst)
		testing.expectf(t, r7 == "", "%04x (%v): rejected on xmega7: %s", w, inst.mnemonic, r7)

		addr := u64(4 * w)
		clear(&ops)
		b := ir.Builder{ops = &ops}
		lifted := avr.lift(&unchecked, inst, addr, 2, &b)
		clear(&ops)
		strings.builder_reset(&text)
		size, fe_ok := fe.lift(&fe, addr, &b, &text)
		testing.expectf(t, fe_ok == lifted, "%04x (%v): frontend_lift %v, lift %v without the check", w, inst.mnemonic, fe_ok, lifted)
		testing.expectf(t, size == u32(inst.size), "%04x: frontend size %d, decoder %d", w, size, inst.size)
	}
	testing.expectf(t, decoded > 60000, "only %d opcodes decoded", decoded)
}

@(test)
rejected_instruction_reports_core :: proc(t: ^testing.T) {
	cfg, ok := checked_config(t, "atmega8")
	if !ok do return
	f: Fixture
	// jmp 0x104; nop
	fixture_init(&f, {0x940C, 0x0082, 0x0000}, cfg)
	defer fixture_destroy(&f)

	idx, lifted := blocks.get(&f.store, BASE)
	i := blocks.instr(&f.store, idx)
	testing.expect(t, !lifted, "jmp lifted on atmega8")
	testing.expect_value(t, i.size, 4)
	testing.expectf(t, strings.contains(i.text, "not in core avr4 (atmega8)"), "text %q", i.text)
	testing.expect_value(t, len(blocks.instr_ops(&f.store, idx)), 0)

	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	d := discover_from(t, &f, &fs, {BASE})
	defer blocks.discovery_destroy(&d)
	testing.expect_value(t, len(d.failed), 1)
	if len(d.failed) == 1 do testing.expect_value(t, d.failed[0], BASE)
}

@(test)
missing_register_is_named :: proc(t: ^testing.T) {
	cfg, ok := checked_config(t, "atmega328p")
	if !ok do return
	f: Fixture
	fixture_init(&f, {0x95D8}, cfg) // elpm
	defer fixture_destroy(&f)
	idx, lifted := blocks.get(&f.store, BASE)
	i := blocks.instr(&f.store, idx)
	testing.expect(t, !lifted, "elpm lifted on atmega328p")
	testing.expectf(t, strings.contains(i.text, "no RAMPZ on avr5 (atmega328p)"), "text %q", i.text)

	g: Fixture
	fixture_init(&g, {0x9419}, cfg) // eijmp
	defer fixture_destroy(&g)
	idx, lifted = blocks.get(&g.store, BASE)
	i = blocks.instr(&g.store, idx)
	testing.expect(t, !lifted, "eijmp lifted on atmega328p")
	testing.expectf(t, strings.contains(i.text, "no EIND on avr5 (atmega328p)"), "text %q", i.text)
}

@(test)
thesis_binaries_lift_cleanly_on_avr2 :: proc(t: ^testing.T) {
	cfg, ok := checked_config(t, "avr2")
	if !ok do return
	for hex in ([]string{FIBREC_HEX, FIBSEQ_HEX}) {
		f: Fixture
		testing.expect(t, fixture_init_hex(&f, hex, cfg))
		fs: facts.Store
		facts.store_init(&fs)
		d := discover_from(t, &f, &fs, {0})
		testing.expect_value(t, len(d.failed), 0)
		testing.expect(t, len(d.blocks) > 1, "nothing discovered")
		blocks.discovery_destroy(&d)
		facts.store_destroy(&fs)
		fixture_destroy(&f)
	}
}
