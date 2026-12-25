package tests

import "core:reflect"
import "core:strings"
import "core:testing"
import "../src/avr"
import "../src/ir"

@(test)
resolve_config_precedence :: proc(t: ^testing.T) {
	cfg, note, ok := avr.resolve_config("", nil, {})
	testing.expect(t, ok && note == "", "no inputs failed or said something")
	testing.expect(t, cfg == avr.DEFAULT_CONFIG, "no inputs is not DEFAULT_CONFIG")
	testing.expect(t, cfg.profile == avr.UNKNOWN_PROFILE && !cfg.check_isa, "no inputs: not the unknown profile with the check off")

	// 0x85: avr5 with the link-relax bit, as avr-gcc writes it.
	cfg, note, ok = avr.resolve_config("", u32(0x85), {})
	testing.expect(t, ok && note == "", "ELF 0x85 failed or said something")
	testing.expectf(t, cfg.profile.name == "avr5" && cfg.profile.core == .Avr5, "ELF 0x85 gave %s", cfg.profile.name)
	testing.expect(t, cfg.check_isa, "ELF core: check off")

	cfg, note, ok = avr.resolve_config("atmega2560", u32(0x85), {})
	testing.expect(t, ok, "-device plus ELF failed")
	testing.expectf(t, cfg.profile.name == "atmega2560" && cfg.check_isa, "-device plus ELF gave %s, check %v", cfg.profile.name, cfg.check_isa)
	testing.expectf(t, strings.contains(note, "avr6") && strings.contains(note, "avr5"), "note does not name both cores: %q", note)

	// Same core in both: nothing to say.
	cfg, note, ok = avr.resolve_config("atmega328p", u32(0x85), {})
	testing.expectf(t, ok && note == "" && cfg.profile.name == "atmega328p", "same core: ok %v, note %q, %s", ok, note, cfg.profile.name)

	cfg, note, ok = avr.resolve_config("atmega328p", nil, {no_isa_check = true})
	testing.expect(t, ok && cfg.profile.name == "atmega328p" && !cfg.check_isa, "-no-isa-check with -device: check on")
	cfg, note, ok = avr.resolve_config("", u32(0x85), {no_isa_check = true})
	testing.expect(t, ok && cfg.profile.name == "avr5" && !cfg.check_isa, "-no-isa-check with ELF: check on")
	testing.expect(t, cfg.profile.core == .Avr5, "-no-isa-check changed the profile")
}

@(test)
resolve_config_overrides_apply_on_top :: proc(t: ^testing.T) {
	all := avr.Overrides{pc3 = true, rampz = true, eind = true}
	cfg, note, ok := avr.resolve_config("atmega328p", nil, all)
	testing.expect(t, ok && note == "", "atmega328p with overrides failed or said something")
	testing.expectf(t, cfg.profile.name == "atmega328p", "name became %s", cfg.profile.name)
	testing.expect_value(t, cfg.profile.pc_bytes, 3)
	testing.expect(t, avr.has_rampz(cfg.profile) && avr.has_eind(cfg.profile), "RAMPZ/EIND missing")
	testing.expect_value(t, cfg.profile.io.rampz, 0x3B)
	testing.expect_value(t, cfg.profile.io.eind, 0x3C)
	testing.expect(t, cfg.check_isa, "overrides turned the check off")

	// The overrides keep the profile's own addresses when it has them.
	cfg, _, ok = avr.resolve_config("atmega2560", nil, all)
	want, _ := avr.find_profile("atmega2560")
	testing.expect(t, ok && cfg.profile == want, "overrides changed atmega2560")

	// On the unknown profile they give what -pc3 -rampz -eind gave before -device existed.
	old := avr.DEFAULT_CONFIG
	old.profile.pc_bytes = 3
	avr.config_add_rampz(&old)
	avr.config_add_eind(&old)
	cfg, note, ok = avr.resolve_config("", nil, all)
	testing.expect(t, ok && note == "", "overrides alone failed or said something")
	testing.expect(t, cfg == old, "overrides alone differ from the old -pc3 -rampz -eind config")
	testing.expect(t, !cfg.check_isa, "overrides alone turned the check on")

	// And that config still runs call_and_return with 3-byte return addresses ...
	f: Fixture
	// rcall .+10 ; 5 x nop ; ret
	fixture_init(&f, {0xD005, 0, 0, 0, 0, 0, 0x9508}, cfg)
	defer fixture_destroy(&f)
	set_sp(&f, 0x0400)
	testing.expect_value(t, step(t, &f, BASE), 0x10C)
	testing.expect_value(t, get_sp(&f), 0x0400 - 3)
	testing.expect_value(t, peek(&f, 0x0400), 0x81)
	testing.expect_value(t, peek(&f, 0x03FF), 0x00)
	testing.expect_value(t, peek(&f, 0x03FE), 0x00)
	testing.expect_value(t, step(t, &f, 0x10C), 0x102)
	testing.expect_value(t, get_sp(&f), 0x0400)

	// ... and lifts every opcode but des to valid IR.
	ops := make([dynamic]ir.Op)
	defer delete(ops)
	for w in 0 ..= 0xFFFF {
		inst, decoded := avr.decode(u16(w), 0x1234)
		if !decoded do continue
		clear(&ops)
		b := ir.Builder{ops = &ops}
		if !avr.lift(&cfg, inst, 0x100, 2, &b) {
			testing.expectf(t, inst.mnemonic == .Des, "%04x (%v) not lifted", w, inst.mnemonic)
			continue
		}
		valid, msg := ir.validate(avr.architecture(), ops[:])
		testing.expectf(t, valid, "%04x (%v): %s", w, inst.mnemonic, msg)
	}
}

@(test)
unknown_device_lists_known_names :: proc(t: ^testing.T) {
	_, note, ok := avr.resolve_config("foo", nil, {})
	testing.expect(t, !ok, "unknown device accepted")
	for name in ([]string{"foo", "atmega328p", "attiny85", "avr5"}) {
		testing.expectf(t, strings.contains(note, name), "note lacks %s: %q", name, note)
	}
	// The ELF does not rescue a bad -device name.
	_, _, ok = avr.resolve_config("foo", u32(0x85), {})
	testing.expect(t, !ok, "unknown device accepted with an ELF core")

	cfg: avr.Config
	cfg, _, ok = avr.resolve_config("ATmega328P", nil, {})
	testing.expect(t, ok && cfg.profile.name == "atmega328p", "lookup is not case-insensitive")
}

@(test)
unsupported_elf_core_is_reported :: proc(t: ^testing.T) {
	// avrtiny: fatal without -device, with or without the link-relax bit.
	for flags in ([]u32{100, 100 | 0x80}) {
		_, note, ok := avr.resolve_config("", flags, {})
		testing.expectf(t, !ok, "e_flags 0x%X accepted", flags)
		testing.expectf(t, strings.contains(note, "avrtiny"), "e_flags 0x%X: note %q", flags, note)
	}

	// xmega1 and unknown numbers: a warning, then no device data and no check.
	for flags in ([]u32{101, 7, 0}) {
		cfg, note, ok := avr.resolve_config("", flags, {})
		testing.expectf(t, ok, "e_flags 0x%X rejected", flags)
		testing.expectf(t, cfg == avr.DEFAULT_CONFIG, "e_flags 0x%X: not DEFAULT_CONFIG", flags)
		testing.expectf(t, note != "", "e_flags 0x%X: no warning", flags)
	}
	_, note, _ := avr.resolve_config("", u32(101), {})
	testing.expectf(t, strings.contains(note, "xmega1"), "note does not name xmega1: %q", note)

	// avrtiny stays fatal with -device: the code in the file is still avrtiny code.
	for flags in ([]u32{100, 100 | 0x80}) {
		_, note2, ok := avr.resolve_config("atmega328p", flags, {})
		testing.expectf(t, !ok, "-device accepted over avrtiny e_flags 0x%X", flags)
		testing.expectf(t, strings.contains(note2, "avrtiny"), "note does not name avrtiny: %q", note2)
	}
}

@(test)
device_wins_over_unknown_elf_core :: proc(t: ^testing.T) {
	// xmega1 and numbers binutils does not define: -device is used, with a warning.
	cases := []struct {
		flags: u32,
		label: string,
	}{
		{101, "xmega1"},
		{101 | 0x80, "xmega1"},
		{7, "unknown architecture 7"},
	}
	for c in cases {
		cfg, note, ok := avr.resolve_config("atmega328p", c.flags, {})
		testing.expectf(t, ok, "-device rejected with e_flags 0x%X", c.flags)
		testing.expectf(t, cfg.profile.name == "atmega328p" && cfg.check_isa, "e_flags 0x%X gave %s, check %v", c.flags, cfg.profile.name, cfg.check_isa)
		testing.expectf(t, strings.contains(note, c.label) && strings.contains(note, "atmega328p"), "e_flags 0x%X: note %q", c.flags, note)
	}
}

@(test)
resolve_note_names_the_source :: proc(t: ^testing.T) {
	FROM :: "project file device"
	_, note, ok := avr.resolve_config("atmega2560", u32(0x85), {}, FROM)
	testing.expect(t, ok, "rejected")
	testing.expect_value(t, note, "project file device atmega2560 (avr6) overrides the ELF core avr5")
	_, note, ok = avr.resolve_config("atmega328p", u32(7), {}, FROM)
	testing.expect(t, ok, "rejected")
	testing.expect_value(t, note, "project file device atmega328p (avr5) overrides the ELF e_flags 0x7 (unknown architecture 7)")
	_, note, ok = avr.resolve_config("atmega328p", u32(100), {}, FROM)
	testing.expect(t, !ok, "accepted")
	testing.expect_value(t, note, "avrtiny (reduced core) is not supported; project file device does not change the code in the file")

	// Without a source it is the command line.
	_, note, _ = avr.resolve_config("atmega2560", u32(0x85), {})
	testing.expect_value(t, note, "-device atmega2560 (avr6) overrides the ELF core avr5")
	_, note, _ = avr.resolve_config("atmega328p", u32(100), {})
	testing.expect_value(t, note, "avrtiny (reduced core) is not supported; -device does not change the code in the file")
}

@(test)
override_names_are_complete :: proc(t: ^testing.T) {
	// The names are in saved files, so they are written out here once more.
	want := [?]struct { name, flag: string, o: avr.Overrides }{
		{"pc3", "-pc3", {pc3 = true}},
		{"rampz", "-rampz", {rampz = true}},
		{"eind", "-eind", {eind = true}},
		{"no_isa_check", "-no-isa-check", {no_isa_check = true}},
	}
	testing.expect_value(t, len(want), reflect.struct_field_count(avr.Overrides))
	testing.expect_value(t, len(want), avr.OVERRIDE_COUNT)
	all: avr.Overrides
	for w, i in want {
		testing.expect_value(t, avr.override_names[i], avr.Override_Name{w.name, w.flag})
		o, ok := avr.override_from_name(w.name)
		testing.expectf(t, ok && o == w.o, "%s is %v", w.name, o)
		for on, j in avr.overrides_set(w.o) do testing.expectf(t, on == (i == j), "%s: number %d is %v", w.name, j, on)
		all = avr.overrides_union(all, o)
		testing.expect_value(t, avr.overrides_union(all, o), all)
	}
	testing.expect_value(t, all, avr.Overrides{pc3 = true, rampz = true, eind = true, no_isa_check = true})
	for name in ([?]string{"", "-pc3", "PC3", "no-isa-check"}) {
		_, ok := avr.override_from_name(name)
		testing.expectf(t, !ok, "%q is accepted", name)
	}
}
