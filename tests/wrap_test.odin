package tests

import "core:strings"
import "core:testing"
import "../src/avr"
import "../src/blocks"

// rjmp with word offset k (signed 12 bits).
@(private = "file")
enc_rjmp :: proc(k: int) -> u16 { return 0xC000 | u16(k & 0xFFF) }

// The PC of a known device only counts up to its flash size, so a relative jump below 0
// lands near the end of flash (avr-ld relies on this on 8 KiB parts: `rjmp .-3150` from
// 0x52 to _exit at 0x1406 in the attiny85 corpus). Found by the oracle's call mode.
@(test)
relative_jump_wraps_at_device_flash :: proc(t: ^testing.T) {
	p, ok := avr.find_profile("attiny85")
	if !testing.expect(t, ok, "attiny85 profile missing") do return
	f: Fixture
	fixture_init(&f, {enc_rjmp(-0x100)}, avr.config_for(p))
	defer fixture_destroy(&f)
	// 0x100 + 2 - 0x200 = -0xFE, which wraps to 0x2000 - 0xFE on an 8 KiB device.
	testing.expect_value(t, step(t, &f), u64(0x1F02))
	idx, lifted := blocks.get(&f.store, BASE)
	if !testing.expect(t, lifted, "rjmp did not lift") do return
	text := blocks.instr(&f.store, idx).text
	testing.expectf(t, strings.contains(text, "0x1f02"), "disassembly %q does not show the wrapped target", text)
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

// Without device data, and for a generic core (whose flash size is only an upper bound over
// its devices), the target keeps the 24-bit code space, as before.
@(test)
relative_jump_without_device_keeps_24_bits :: proc(t: ^testing.T) {
	f: Fixture
	fixture_init(&f, {enc_rjmp(-0x100)})
	defer fixture_destroy(&f)
	testing.expect_value(t, step(t, &f), u64(0x1000000 - 0xFE))

	p, ok := avr.find_profile("avr25")
	if !testing.expect(t, ok, "avr25 profile missing") do return
	testing.expect_value(t, avr.code_wrap(p), avr.CODE_WRAP)
	d, d_ok := avr.find_profile("atmega328p")
	if !testing.expect(t, d_ok, "atmega328p profile missing") do return
	testing.expect_value(t, avr.code_wrap(d), u64(0x8000))
}
