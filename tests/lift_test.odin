package tests

import "core:testing"
import "../src/avr"
import "../src/blocks"
import "../src/ir"

// Every possible first word: decode it, lift it, and check the IR is well-formed.
@(test)
every_opcode_lifts_to_valid_ir :: proc(t: ^testing.T) {
	// avr6 has 3-byte return addresses, RAMPZ and EIND; DEFAULT has none of them.
	avr6, found := avr.find_profile("avr6")
	if !testing.expect(t, found, "no avr6 profile") do return
	cfg3 := avr.config_for(avr6)
	cfg := avr.DEFAULT_CONFIG
	ops := make([dynamic]ir.Op)
	defer delete(ops)
	decoded, unsupported := 0, 0
	for w in 0 ..= 0xFFFF {
		w0 := u16(w)
		inst, ok := avr.decode(w0, 0x1234)
		if !ok do continue
		decoded += 1
		testing.expectf(t, avr.is_two_word(w0) == (inst.size == 4), "%04x: size %d disagrees with is_two_word", w0, inst.size)
		for c in ([]^avr.Config{&cfg, &cfg3}) {
			clear(&ops)
			b := ir.Builder{ops = &ops}
			if !avr.lift(c, inst, 0x100, 2, &b) {
				unsupported += 1
				testing.expectf(t, inst.mnemonic == .Des, "%04x (%v) not lifted", w0, inst.mnemonic)
				continue
			}
			valid, msg := ir.validate(avr.architecture(), ops[:])
			testing.expectf(t, valid, "%04x (%v): %s", w0, inst.mnemonic, msg)
		}
	}
	// 65536 minus the reserved encodings of the classic core
	testing.expectf(t, decoded > 60000, "only %d opcodes decoded", decoded)
}

@(test)
add_and_adc_flags :: proc(t: ^testing.T) {
	f: Fixture
	fixture_init(&f, {enc_rr(ADD, 24, 22), enc_rr(ADC, 24, 22)})
	defer fixture_destroy(&f)

	set_r(&f, 24, 0x7F); set_r(&f, 22, 0x01)
	step(t, &f)
	testing.expect_value(t, get_r(&f, 24), 0x80)
	expect_flags(t, &f, "czNVsH")

	set_r(&f, 24, 0xFF); set_r(&f, 22, 0x01)
	step(t, &f)
	testing.expect_value(t, get_r(&f, 24), 0x00)
	expect_flags(t, &f, "CZnvsH")

	set_r(&f, 24, 0x0F); set_r(&f, 22, 0x00); set_flag(&f, .C, true)
	step(t, &f, BASE + 2)
	testing.expect_value(t, get_r(&f, 24), 0x10)
	expect_flags(t, &f, "cznvsH")

	// add r24, r24 reads the old value for both operands and the flags
	f2: Fixture
	fixture_init(&f2, {enc_rr(ADD, 24, 24)})
	defer fixture_destroy(&f2)
	set_r(&f2, 24, 0x88)
	step(t, &f2)
	testing.expect_value(t, get_r(&f2, 24), 0x10)
	expect_flags(t, &f2, "CznVSH")
}

@(test)
sub_flags_and_cpc_chain :: proc(t: ^testing.T) {
	f: Fixture
	fixture_init(&f, {enc_rr(SUB, 24, 22)})
	defer fixture_destroy(&f)

	set_r(&f, 24, 0x00); set_r(&f, 22, 0x01)
	step(t, &f)
	testing.expect_value(t, get_r(&f, 24), 0xFF)
	expect_flags(t, &f, "CzNvSH")

	set_r(&f, 24, 0x80); set_r(&f, 22, 0x01)
	step(t, &f)
	testing.expect_value(t, get_r(&f, 24), 0x7F)
	expect_flags(t, &f, "cznVSH")

	// 32-bit compare r25:r22 against r21:r18
	g: Fixture
	fixture_init(&g, {enc_rr(CP, 22, 18), enc_rr(CPC, 23, 19), enc_rr(CPC, 24, 20), enc_rr(CPC, 25, 21)})
	defer fixture_destroy(&g)
	compare :: proc(t: ^testing.T, g: ^Fixture, a, b: u32) {
		for i in 0 ..< u8(4) {
			set_r(g, 22 + i, u64(a >> (8 * i)) & 0xFF)
			set_r(g, 18 + i, u64(b >> (8 * i)) & 0xFF)
		}
		for i in 0 ..< u64(4) do step(t, g, BASE + 2 * i)
	}
	compare(t, &g, 0x01000000, 0x01000000)
	expect_flags(t, &g, "cZ")
	compare(t, &g, 0x00FFFFFF, 0x01000000)
	expect_flags(t, &g, "Cz")
	compare(t, &g, 0x01000000, 0x00000001)
	expect_flags(t, &g, "cz")
}

@(test)
neg_inc_dec_com :: proc(t: ^testing.T) {
	f: Fixture
	fixture_init(&f, {enc_one(NEG, 16), enc_one(INC, 16), enc_one(DEC, 16), enc_one(COM, 16)})
	defer fixture_destroy(&f)

	set_r(&f, 16, 0x80)
	step(t, &f, BASE)
	testing.expect_value(t, get_r(&f, 16), 0x80)
	expect_flags(t, &f, "CzNVsh")

	set_r(&f, 16, 0x00)
	step(t, &f, BASE)
	expect_flags(t, &f, "cZnv")

	set_r(&f, 16, 0x7F); set_flag(&f, .C, true)
	step(t, &f, BASE + 2)
	testing.expect_value(t, get_r(&f, 16), 0x80)
	expect_flags(t, &f, "CzNVs") // inc leaves C alone

	set_r(&f, 16, 0x80)
	step(t, &f, BASE + 4)
	testing.expect_value(t, get_r(&f, 16), 0x7F)
	expect_flags(t, &f, "znVS")

	set_r(&f, 16, 0x0F)
	step(t, &f, BASE + 6)
	testing.expect_value(t, get_r(&f, 16), 0xF0)
	expect_flags(t, &f, "CzNvS")
}

@(test)
shifts_right :: proc(t: ^testing.T) {
	f: Fixture
	fixture_init(&f, {enc_one(LSR, 17), enc_one(ROR, 17), enc_one(ASR, 17)})
	defer fixture_destroy(&f)

	set_r(&f, 17, 0x01)
	step(t, &f, BASE)
	testing.expect_value(t, get_r(&f, 17), 0x00)
	expect_flags(t, &f, "CZnVS")

	set_r(&f, 17, 0x02); set_flag(&f, .C, true)
	step(t, &f, BASE + 2)
	testing.expect_value(t, get_r(&f, 17), 0x81)
	expect_flags(t, &f, "czNVs")

	set_r(&f, 17, 0x81)
	step(t, &f, BASE + 4)
	testing.expect_value(t, get_r(&f, 17), 0xC0)
	expect_flags(t, &f, "CzNvS")
}

@(test)
multiply :: proc(t: ^testing.T) {
	f: Fixture
	fixture_init(&f, {enc_rr(MUL, 24, 22), 0x0201 /* muls r16, r17 */})
	defer fixture_destroy(&f)

	set_r(&f, 24, 0xFF); set_r(&f, 22, 0xFF)
	step(t, &f, BASE)
	testing.expect_value(t, get_r(&f, 0), 0x01)
	testing.expect_value(t, get_r(&f, 1), 0xFE)
	expect_flags(t, &f, "Cz")

	set_r(&f, 16, 0xFF); set_r(&f, 17, 0x02)
	step(t, &f, BASE + 2)
	testing.expect_value(t, get_r(&f, 0), 0xFE)
	testing.expect_value(t, get_r(&f, 1), 0xFF)
	expect_flags(t, &f, "Cz")
}

@(test)
logic_and_bits :: proc(t: ^testing.T) {
	f: Fixture
	// eor r1, r1; bst r3, 7; bld r4, 0
	fixture_init(&f, {enc_rr(EOR, 1, 1), 0xFA37, 0xF840})
	defer fixture_destroy(&f)

	set_r(&f, 1, 0x5A)
	step(t, &f, BASE)
	testing.expect_value(t, get_r(&f, 1), 0)
	expect_flags(t, &f, "Znvs")

	set_r(&f, 3, 0x80); set_r(&f, 4, 0xF0)
	step(t, &f, BASE + 2)
	step(t, &f, BASE + 4)
	testing.expect_value(t, get_r(&f, 4), 0xF1)
}

@(test)
push_pop :: proc(t: ^testing.T) {
	f: Fixture
	fixture_init(&f, {0x925F /* push r5 */, 0x906F /* pop r6 */})
	defer fixture_destroy(&f)
	set_sp(&f, 0x045F)
	set_r(&f, 5, 0xAA)
	step(t, &f, BASE)
	testing.expect_value(t, peek(&f, 0x045F), 0xAA)
	testing.expect_value(t, get_sp(&f), 0x045E)
	step(t, &f, BASE + 2)
	testing.expect_value(t, get_r(&f, 6), 0xAA)
	testing.expect_value(t, get_sp(&f), 0x045F)
}

@(test)
call_and_return :: proc(t: ^testing.T) {
	for pc_bytes in ([]u8{2, 3}) {
		f: Fixture
		// rcall .+10 ; 5 x nop ; ret
		cfg := avr.DEFAULT_CONFIG
		cfg.profile.pc_bytes = pc_bytes
		fixture_init(&f, {0xD005, 0, 0, 0, 0, 0, 0x9508}, cfg)
		defer fixture_destroy(&f)
		set_sp(&f, 0x0400)
		next := step(t, &f, BASE)
		testing.expect_value(t, next, 0x10C)
		testing.expect_value(t, get_sp(&f), 0x0400 - u64(pc_bytes))
		// return address 0x102 is word 0x81, pushed low byte first
		testing.expect_value(t, peek(&f, 0x0400), 0x81)
		testing.expect_value(t, peek(&f, 0x03FF), 0x00)
		back := step(t, &f, 0x10C)
		testing.expect_value(t, back, 0x102)
		testing.expect_value(t, get_sp(&f), 0x0400)
	}

	// ret reads the return address big-endian: high byte at SP+1
	g: Fixture
	fixture_init(&g, {0x9508})
	defer fixture_destroy(&g)
	set_sp(&g, 0x0400)
	poke(&g, 0x0401, 0x12)
	poke(&g, 0x0402, 0x34)
	testing.expect_value(t, step(t, &g), 0x2468)
	testing.expect_value(t, get_sp(&g), 0x0402)
}

// `rcall .+0` is straight-line code for discovery, but it still pushes its return address.
@(test)
call_to_next_instruction_reserves_stack :: proc(t: ^testing.T) {
	for pc_bytes in ([]u8{2, 3}) {
		f: Fixture
		cfg := avr.DEFAULT_CONFIG
		cfg.profile.pc_bytes = pc_bytes
		fixture_init(&f, {0xD000, 0xD000, 0x9508}, cfg)
		defer fixture_destroy(&f)
		set_sp(&f, 0x0400)
		testing.expect_value(t, step(t, &f, BASE), 0x102)
		testing.expect_value(t, get_sp(&f), 0x0400 - u64(pc_bytes))
		testing.expect_value(t, peek(&f, 0x0400), 0x81) // 0x102 as a word address, low byte first
		end, steps, result := blocks.run(&f.store, &f.m, 0x102, 0x104, 10)
		testing.expect_value(t, result, blocks.Run_Result.Reached_Stop)
		testing.expect_value(t, end, 0x104)
		testing.expect_value(t, steps, 1)
		testing.expect_value(t, get_sp(&f), 0x0400 - 2 * u64(pc_bytes))
	}
}

@(test)
pointer_loads_and_stores :: proc(t: ^testing.T) {
	f: Fixture
	// ld r0, X+ ; ld r0, -Y ; ldd r0, Y+3 ; st -Z, r24
	fixture_init(&f, {0x900D, 0x900A, 0x800B, 0x9382})
	defer fixture_destroy(&f)

	poke(&f, 0x200, 0x42)
	poke(&f, 0x203, 0x77)
	set_r(&f, 26, 0x00); set_r(&f, 27, 0x02)
	step(t, &f, BASE)
	testing.expect_value(t, get_r(&f, 0), 0x42)
	testing.expect_value(t, get_r(&f, 26) | get_r(&f, 27) << 8, 0x201)

	set_r(&f, 28, 0x01); set_r(&f, 29, 0x02)
	step(t, &f, BASE + 2)
	testing.expect_value(t, get_r(&f, 0), 0x42)
	testing.expect_value(t, get_r(&f, 28) | get_r(&f, 29) << 8, 0x200)

	step(t, &f, BASE + 4)
	testing.expect_value(t, get_r(&f, 0), 0x77)
	testing.expect_value(t, get_r(&f, 28) | get_r(&f, 29) << 8, 0x200)

	set_r(&f, 30, 0x00); set_r(&f, 31, 0x03); set_r(&f, 24, 0x99)
	step(t, &f, BASE + 6)
	testing.expect_value(t, peek(&f, 0x2FF), 0x99)
	testing.expect_value(t, get_r(&f, 30) | get_r(&f, 31) << 8, 0x2FF)
}

@(test)
lpm_and_word_ops :: proc(t: ^testing.T) {
	f: Fixture
	// lpm r24, Z+ ; adiw r24, 1 ; sbiw r24, 1
	fixture_init(&f, {0x9185, 0x9601, 0x9701})
	defer fixture_destroy(&f)

	set_r(&f, 30, 0x00); set_r(&f, 31, 0x01) // Z = 0x100: the lpm reads its own encoding
	step(t, &f, BASE)
	testing.expect_value(t, get_r(&f, 24), 0x85)
	testing.expect_value(t, get_r(&f, 30), 0x01)

	set_r(&f, 24, 0xFF); set_r(&f, 25, 0x7F)
	step(t, &f, BASE + 2)
	testing.expect_value(t, get_r(&f, 24) | get_r(&f, 25) << 8, 0x8000)
	expect_flags(t, &f, "czNVs")

	set_r(&f, 24, 0x00); set_r(&f, 25, 0x00)
	step(t, &f, BASE + 4)
	testing.expect_value(t, get_r(&f, 24) | get_r(&f, 25) << 8, 0xFFFF)
	expect_flags(t, &f, "CzNvS")
}

// lpm/elpm r30 or r31 with Z+: the manual leaves the result undefined. As in simavr 1.6
// (Rd is written first, then the incremented Z), the pointer wins over the loaded byte.
@(test)
lpm_into_z_takes_the_incremented_pointer :: proc(t: ^testing.T) {
	p, ok := avr.find_profile("atmega2560")
	if !testing.expect(t, ok, "atmega2560 profile missing") do return
	f: Fixture
	// lpm r30, Z+ ; lpm r31, Z+ ; elpm r31, Z+
	fixture_init(&f, {0x91E5, 0x91F5, 0x91F7}, avr.config_for(p))
	defer fixture_destroy(&f)

	set_r(&f, 30, 0x00); set_r(&f, 31, 0x01) // loads 0xE5 from 0x100
	step(t, &f, BASE)
	testing.expect_value(t, get_r(&f, 30) | get_r(&f, 31) << 8, 0x0101)

	set_r(&f, 30, 0x03); set_r(&f, 31, 0x01) // loads 0x91 from 0x103
	step(t, &f, BASE + 2)
	testing.expect_value(t, get_r(&f, 30) | get_r(&f, 31) << 8, 0x0104)

	ir.write_reg(&f.m, avr.RAMPZ, 0)
	set_r(&f, 30, 0x05); set_r(&f, 31, 0x01) // loads 0x91 from 0x105
	step(t, &f, BASE + 4)
	testing.expect_value(t, get_r(&f, 30) | get_r(&f, 31) << 8, 0x0106)
	testing.expect_value(t, ir.read_reg(&f.m, avr.RAMPZ), 0)
}

@(test)
io_maps_to_sp_and_sreg :: proc(t: ^testing.T) {
	f: Fixture
	// in r28, 0x3d ; out 0x3e, r29 ; in r0, 0x3f ; sts 0x005f, r16
	fixture_init(&f, {0xB7CD, 0xBFDE, 0xB60F, 0x9300, 0x005F})
	defer fixture_destroy(&f)

	set_sp(&f, 0x1234)
	step(t, &f, BASE)
	testing.expect_value(t, get_r(&f, 28), 0x34)

	set_r(&f, 29, 0x08)
	step(t, &f, BASE + 2)
	testing.expect_value(t, get_sp(&f), 0x0834)

	set_flag(&f, .C, true); set_flag(&f, .N, true)
	step(t, &f, BASE + 4)
	testing.expect_value(t, get_r(&f, 0), 0x05)

	set_r(&f, 16, 0x81)
	step(t, &f, BASE + 6)
	expect_flags(t, &f, "CznvshtI")
}

@(test)
skips_and_branches :: proc(t: ^testing.T) {
	f: Fixture
	// sbrc r0, 0 ; call 0 (two words) ; nop
	fixture_init(&f, {0xFC00, 0x940E, 0x0000, 0x0000})
	defer fixture_destroy(&f)
	set_r(&f, 0, 0x00)
	testing.expect_value(t, step(t, &f), 0x106) // skips the whole two-word call
	set_r(&f, 0, 0x01)
	testing.expect_value(t, step(t, &f), 0x102)

	g: Fixture
	fixture_init(&g, {0xF7E9}) // brne .-6
	defer fixture_destroy(&g)
	set_flag(&g, .Z, false)
	testing.expect_value(t, step(t, &g), 0xFC)
	set_flag(&g, .Z, true)
	testing.expect_value(t, step(t, &g), 0x102)
}
