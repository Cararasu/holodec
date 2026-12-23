package tests

// The lifter takes the register window and the I/O addresses from the device profile.

import "core:testing"
import "../src/arch"
import "../src/avr"
import "../src/ir"

// Fails the test when the profile is missing; callers stop on ok == false rather than run
// with an all-zero profile.
@(private = "file")
profile_config :: proc(t: ^testing.T, name: string, loc := #caller_location) -> (cfg: avr.Config, ok: bool) {
	p: avr.Profile
	p, ok = avr.find_profile(name)
	if !testing.expectf(t, ok, "no profile %q", name, loc = loc) do return
	return avr.config_for(p), true
}

// The byte at data address `addr`, and whether anything was stored there.
@(private = "file")
stored :: proc(f: ^Fixture, addr: u64) -> (v: u8, ok: bool) {
	return ir.read_byte(&f.m, avr.DMEM, addr)
}

@(private = "file")
Classic_Io_Result :: struct {
	r28, r0, r1, r3: u64,
	sp:              u64,
	flags:           [avr.Flag]bool,
	dmem_written:    bool,
}

// The io_maps_to_sp_and_sreg program plus two accesses to the register window.
@(private = "file")
run_classic_io :: proc(t: ^testing.T, cfg: avr.Config) -> (res: Classic_Io_Result) {
	f: Fixture
	// in r28, 0x3d ; out 0x3e, r29 ; in r0, 0x3f ; sts 0x005f, r16 ; lds r1, 0x0005 ;
	// sts 0x0003, r16
	fixture_init(&f, {0xB7CD, 0xBFDE, 0xB60F, 0x9300, 0x005F, 0x9010, 0x0005, 0x9300, 0x0003}, cfg)
	defer fixture_destroy(&f)

	set_sp(&f, 0x1234)
	step(t, &f, BASE)
	set_r(&f, 29, 0x08)
	step(t, &f, BASE + 2)
	set_flag(&f, .C, true); set_flag(&f, .N, true)
	step(t, &f, BASE + 4)
	set_r(&f, 16, 0x81)
	step(t, &f, BASE + 6)
	set_r(&f, 5, 0x55)
	step(t, &f, BASE + 10)
	step(t, &f, BASE + 14)

	res.r28, res.r0, res.r1, res.r3 = get_r(&f, 28), get_r(&f, 0), get_r(&f, 1), get_r(&f, 3)
	res.sp = get_sp(&f)
	for fl in avr.Flag do res.flags[fl] = get_flag(&f, fl)
	for addr in ([]u64{0x03, 0x05, 0x5D, 0x5E, 0x5F}) {
		if _, ok := stored(&f, addr); ok do res.dmem_written = true
	}
	return
}

@(test)
classic_io_same_for_all_classic_profiles :: proc(t: ^testing.T) {
	want := Classic_Io_Result{r28 = 0x34, r0 = 0x05, r1 = 0x55, r3 = 0x81, sp = 0x0834}
	want.flags[.C] = true
	want.flags[.I] = true
	// DEFAULT_CONFIG first: `want` is what the fixed classic layout gave before profiles, so
	// this row is the regression check against it.
	got := run_classic_io(t, avr.DEFAULT_CONFIG)
	testing.expectf(t, got == want, "default: got %v, want %v", got, want)
	for name in ([]string{"atmega8", "atmega328p", "atmega2560"}) {
		cfg := profile_config(t, name) or_continue
		got = run_classic_io(t, cfg)
		testing.expectf(t, got == want, "%s: got %v, want %v", name, got, want)
	}
}

// out 0x3b/0x3c, r16 then in r17 from the same I/O number. With the register the value lands
// in RAMPZ/EIND and data memory stays untouched; without it, it is a plain store and load.
@(test)
rampz_and_eind_follow_profile :: proc(t: ^testing.T) {
	atmega2560, ok1 := profile_config(t, "atmega2560")
	atmega328p, ok2 := profile_config(t, "atmega328p")
	atmega128, ok3 := profile_config(t, "atmega128")
	if !ok1 || !ok2 || !ok3 do return
	with_rampz := avr.DEFAULT_CONFIG
	avr.config_add_rampz(&with_rampz) // what -rampz does
	with_eind := avr.DEFAULT_CONFIG
	avr.config_add_eind(&with_eind) // what -eind does
	Case :: struct {
		name:     string,
		cfg:      avr.Config,
		out, in_: u16,
		addr:     u64,
		reg:      arch.Reg_Id,
		mapped:   bool,
	}
	cases := [?]Case{
		{"atmega2560", atmega2560, 0xBF0B, 0xB71B, 0x5B, avr.RAMPZ, true},
		{"atmega328p", atmega328p, 0xBF0B, 0xB71B, 0x5B, avr.RAMPZ, false},
		{"default -rampz", with_rampz, 0xBF0B, 0xB71B, 0x5B, avr.RAMPZ, true},
		{"atmega2560", atmega2560, 0xBF0C, 0xB71C, 0x5C, avr.EIND, true},
		{"atmega328p", atmega328p, 0xBF0C, 0xB71C, 0x5C, avr.EIND, false},
		{"atmega128", atmega128, 0xBF0C, 0xB71C, 0x5C, avr.EIND, false},
		{"default -eind", with_eind, 0xBF0C, 0xB71C, 0x5C, avr.EIND, true},
	}
	for c in cases {
		f: Fixture
		fixture_init(&f, {c.out, c.in_}, c.cfg)
		defer fixture_destroy(&f)
		set_r(&f, 16, 0x5A)
		step(t, &f, BASE)
		step(t, &f, BASE + 2)
		v, written := stored(&f, c.addr)
		reg := ir.read_reg(&f.m, c.reg)
		if c.mapped {
			testing.expectf(t, reg == 0x5A && !written, "%s %04x: reg %x, dmem written %v", c.name, c.out, reg, written)
		} else {
			testing.expectf(t, reg == 0 && written && v == 0x5A, "%s %04x: reg %x, dmem %x (written %v)", c.name, c.out, reg, v, written)
		}
		testing.expectf(t, get_r(&f, 17) == 0x5A, "%s %04x: read back %x", c.name, c.in_, get_r(&f, 17))
	}
}

// XMEGA: I/O 0 is data address 0 and r0..r31 are not in data space.
@(test)
xmega_io_has_no_register_window :: proc(t: ^testing.T) {
	f: Fixture
	// in r0, 0x3f ; lds r1, 0x003f ; out 0x3d, r16 ; lds r0, 0x0005 ; sts 0x005f, r16 ;
	// sts 0x0003, r16 ; in r17, 0x3b
	words := []u16{0xB60F, 0x9010, 0x003F, 0xBF0D, 0x9000, 0x0005, 0x9300, 0x005F, 0x9300, 0x0003, 0xB71B}
	cfg, ok := profile_config(t, "xmega2")
	if !ok do return
	fixture_init(&f, words, cfg)
	defer fixture_destroy(&f)

	set_flag(&f, .C, true); set_flag(&f, .N, true)
	step(t, &f, BASE)
	testing.expect_value(t, get_r(&f, 0), 0x05)
	step(t, &f, BASE + 2)
	testing.expect_value(t, get_r(&f, 1), 0x05)

	set_sp(&f, 0x1234)
	set_r(&f, 16, 0x78)
	step(t, &f, BASE + 6)
	testing.expect_value(t, get_sp(&f), 0x1278)

	set_r(&f, 5, 0x11)
	poke(&f, 0x0005, 0x77)
	step(t, &f, BASE + 8)
	testing.expect_value(t, get_r(&f, 0), 0x77)

	set_r(&f, 16, 0x81)
	step(t, &f, BASE + 12)
	v, written := stored(&f, 0x5F)
	testing.expectf(t, written && v == 0x81, "sts 0x005f: dmem %x (written %v)", v, written)
	expect_flags(t, &f, "CN")

	set_r(&f, 3, 0x22)
	step(t, &f, BASE + 16)
	v, written = stored(&f, 0x03)
	testing.expectf(t, written && v == 0x81, "sts 0x0003: dmem %x (written %v)", v, written)
	testing.expect_value(t, get_r(&f, 3), 0x22)

	ir.write_reg(&f.m, avr.RAMPZ, 0x03)
	step(t, &f, BASE + 20)
	testing.expect_value(t, get_r(&f, 17), 0x03)
}

// avr1 has SREG but no SPL/SPH: their addresses are plain data memory.
@(test)
absent_io_registers_are_memory :: proc(t: ^testing.T) {
	f: Fixture
	// out 0x3d, r16 ; out 0x3f, r16
	cfg, ok := profile_config(t, "avr1")
	if !ok do return
	fixture_init(&f, {0xBF0D, 0xBF0F}, cfg)
	defer fixture_destroy(&f)

	set_sp(&f, 0x1234)
	set_r(&f, 16, 0x01)
	step(t, &f, BASE)
	testing.expect_value(t, get_sp(&f), 0x1234)
	v, written := stored(&f, 0x5D)
	testing.expectf(t, written && v == 0x01, "out 0x3d: dmem %x (written %v)", v, written)

	step(t, &f, BASE + 2)
	expect_flags(t, &f, "Cz")
	_, written = stored(&f, 0x5F)
	testing.expect(t, !written, "out 0x3f stored to data memory")
}

// XMEGA: the bit instructions address I/O n at data address n too, not n + 0x20.
@(test)
xmega_bit_io_uses_io_base :: proc(t: ^testing.T) {
	f: Fixture
	// sbi 0x05, 3 ; cbi 0x05, 0 ; sbic 0x05, 3 ; nop ; sbis 0x05, 3 ; nop
	cfg, ok := profile_config(t, "xmega2")
	if !ok do return
	fixture_init(&f, {0x9A2B, 0x9828, 0x992B, 0x0000, 0x9B2B, 0x0000}, cfg)
	defer fixture_destroy(&f)

	poke(&f, 0x05, 0x01)
	step(t, &f, BASE)
	testing.expect_value(t, peek(&f, 0x05), 0x09)
	step(t, &f, BASE + 2)
	testing.expect_value(t, peek(&f, 0x05), 0x08)
	_, written := stored(&f, 0x25)
	testing.expect(t, !written, "sbi/cbi 0x05 stored to data address 0x25")

	// sbic skips when the bit is clear, sbis when it is set.
	testing.expect_value(t, step(t, &f, BASE + 4), BASE + 6)
	testing.expect_value(t, step(t, &f, BASE + 8), BASE + 12)
	poke(&f, 0x05, 0x00)
	testing.expect_value(t, step(t, &f, BASE + 4), BASE + 8)
	testing.expect_value(t, step(t, &f, BASE + 8), BASE + 10)
}
