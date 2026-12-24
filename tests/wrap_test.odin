package tests

import "core:strings"
import "core:testing"
import "../src/avr"
import "../src/blocks"

// rjmp/rcall with word offset k (signed 12 bits), brbc s with word offset k (signed 7 bits).
@(private = "file")
enc_rjmp :: proc(k: int) -> u16 { return 0xC000 | u16(k & 0xFFF) }
@(private = "file")
enc_rcall :: proc(k: int) -> u16 { return 0xD000 | u16(k & 0xFFF) }
@(private = "file")
enc_brbc :: proc(s: u8, k: int) -> u16 { return 0xF400 | u16(k & 0x7F) << 3 | u16(s) }

// One instruction word as program memory at `base`.
@(private = "file")
wrap_init_at :: proc(f: ^Fixture, w: u16, base: u64, cfg: avr.Config) {
	data := make([]u8, 2)
	data[0], data[1] = u8(w), u8(w >> 8)
	fixture_init_bytes(f, data, base, cfg)
}

// The instruction at addr disassembles as `want`, followed by nothing or a comment.
@(private = "file")
expect_text :: proc(t: ^testing.T, f: ^Fixture, addr: u64, want: string, loc := #caller_location) {
	idx, lifted := blocks.get(&f.store, addr)
	if !testing.expectf(t, lifted, "0x%x did not lift", addr, loc = loc) do return
	text := blocks.instr(&f.store, idx).text
	ok := strings.has_prefix(text, want) && (len(text) == len(want) || text[len(want)] == ' ')
	testing.expectf(t, ok, "disassembly %q, want %q", text, want, loc = loc)
}

// The PC of a device only counts up to its flash size, so a relative jump below 0 lands
// near the end of flash (avr-ld relies on this on 8 KiB parts: `rjmp .-3150` from 0x52
// to _exit at 0x1406 in the attiny85 corpus). Found by the oracle's call mode.
@(test)
relative_jump_wraps_at_device_flash :: proc(t: ^testing.T) {
	p, ok := avr.find_profile("attiny85")
	if !testing.expect(t, ok, "attiny85 profile missing") do return
	f: Fixture
	fixture_init(&f, {enc_rjmp(-0x100)}, avr.config_for(p))
	defer fixture_destroy(&f)
	// 0x100 + 2 - 0x200 = -0xFE, which wraps to 0x2000 - 0xFE on an 8 KiB device.
	testing.expect_value(t, step(t, &f), u64(0x1F02))
	expect_text(t, &f, BASE, "rjmp 0x1f02")
}

// Forward over the end of flash: `rjmp .+2` in the last word of an attiny85 goes to 2.
@(test)
relative_jump_wraps_forward :: proc(t: ^testing.T) {
	p, ok := avr.find_profile("attiny85")
	if !testing.expect(t, ok, "attiny85 profile missing") do return
	f: Fixture
	wrap_init_at(&f, enc_rjmp(1), 0x1FFE, avr.config_for(p))
	defer fixture_destroy(&f)
	testing.expect_value(t, step(t, &f, 0x1FFE), u64(0x2))
	expect_text(t, &f, 0x1FFE, "rjmp 0x2")
}

// rcall and the branches wrap like rjmp.
@(test)
relative_call_and_branch_wrap :: proc(t: ^testing.T) {
	p, ok := avr.find_profile("attiny85")
	if !testing.expect(t, ok, "attiny85 profile missing") do return
	cfg := avr.config_for(p)
	{
		f: Fixture
		fixture_init(&f, {enc_rcall(-0x100)}, cfg)
		defer fixture_destroy(&f)
		set_sp(&f, 0x25F)
		testing.expect_value(t, step(t, &f), u64(0x1F02))
		testing.expect_value(t, get_sp(&f), u64(0x25D))
		expect_text(t, &f, BASE, "rcall 0x1f02")
	}
	{
		// brne .-128 at 0: 0 + 2 - 128 = -126, which wraps to 0x2000 - 0x7E.
		f: Fixture
		wrap_init_at(&f, enc_brbc(1, -64), 0, cfg)
		defer fixture_destroy(&f)
		set_flag(&f, .Z, false)
		testing.expect_value(t, step(t, &f, 0), u64(0x1F82))
		expect_text(t, &f, 0, "brne 0x1f82")
	}
}

// atmega2560: 256 KiB of flash, so the PC wraps at 0x40000.
@(test)
relative_jump_wraps_at_large_device_flash :: proc(t: ^testing.T) {
	p, ok := avr.find_profile("atmega2560")
	if !testing.expect(t, ok, "atmega2560 profile missing") do return
	f: Fixture
	fixture_init(&f, {enc_rjmp(-0x100)}, avr.config_for(p))
	defer fixture_destroy(&f)
	testing.expect_value(t, step(t, &f), u64(0x40000 - 0xFE))
}

// An ELF without -device gets the generic core of its e_flags, which wraps at the largest
// flash of its class: avr25 (the core of attiny85) at 8 KiB, so the corpus ELFs wrap
// without -device too. Without a flash size (the unknown device, avr6) the target keeps
// the 24-bit code space.
@(test)
relative_jump_wrap_without_device :: proc(t: ^testing.T) {
	cfg, _, ok := avr.resolve_config("", u32(25), {})
	if !testing.expectf(t, ok && cfg.profile.generic && cfg.profile.name == "avr25", "ELF flags 25 gave %q", cfg.profile.name) do return
	{
		f: Fixture
		fixture_init(&f, {enc_rjmp(-0x100)}, cfg)
		defer fixture_destroy(&f)
		testing.expect_value(t, step(t, &f), u64(0x1F02))
	}
	{
		f: Fixture
		fixture_init(&f, {enc_rjmp(-0x100)})
		defer fixture_destroy(&f)
		testing.expect_value(t, step(t, &f), u64(0x1000000 - 0xFE))
	}
	avr6, avr6_ok := avr.find_profile("avr6")
	if testing.expect(t, avr6_ok, "avr6 profile missing") {
		testing.expect_value(t, avr.code_wrap(avr6), avr.CODE_WRAP)
	}
	testing.expect_value(t, avr.code_wrap(avr.UNKNOWN_PROFILE), avr.CODE_WRAP)
	m, m_ok := avr.find_profile("atmega328p")
	if testing.expect(t, m_ok, "atmega328p profile missing") {
		testing.expect_value(t, avr.code_wrap(m), u64(0x8000))
	}
	// Sizes that are not a power of two round up (the PC is a plain counter), and the
	// wrap never exceeds the 24-bit code space.
	testing.expect_value(t, avr.code_wrap(avr.Profile{flash_bytes = 36864}), u64(0x10000)) // 32 KiB + 4 KiB boot
	testing.expect_value(t, avr.code_wrap(avr.Profile{flash_bytes = 24576}), u64(0x8000))
	testing.expect_value(t, avr.code_wrap(avr.Profile{flash_bytes = 1 << 25}), avr.CODE_WRAP)
}
