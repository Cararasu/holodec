package tests

import "core:fmt"
import "core:log"
import "core:math/bits"
import "core:math/rand"
import "core:slice"
import "core:testing"
import "core:time"
import "../src/facts"
import "../src/functions"
import "../src/ssa"
import "../src/tables"

// Jump tables in AVR code as a compiler writes it, one instruction after the other, over an index in r24 or r25:r24. The table is at
// 0x8000, and what is read there is a word address.

@(private = "file")
RET :: u16(0x9508)
@(private = "file")
IJMP :: u16(0x9409)
@(private = "file")
ANDI :: 0x7000
@(private = "file")
SBCI :: 0x4000
@(private = "file")
MOV :: 0x2C00
@(private = "file")
OR :: 0x2800
@(private = "file")
SWAP_R24 :: u16(0x9582)
@(private = "file")
SWAP_R18 :: u16(0x9522)
@(private = "file")
LSR_R24 :: u16(0x9586)
@(private = "file")
COM_R24 :: u16(0x9580)
@(private = "file")
TABLE :: 0x4000 // as a word address
@(private = "file")
Branch :: enum u16 {
	Below     = 0xF000, // brcs
	Same_Up   = 0xF400, // brcc
	Less      = 0xF004, // brlt
	Not_Less  = 0xF404, // brge
	Not_Equal = 0xF401, // brne
	Equal     = 0xF001, // breq
}

// The answer about the jump at the byte address `jump` in the function at `entry`.
@(private = "file")
look :: proc(t: ^testing.T, data: []u8, base, entry, jump: u64, loc := #caller_location) -> tables.Result {
	x: Fixture
	fixture_init_bytes(&x, slice.clone(data), base)
	defer fixture_destroy(&x)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	entries := make(map[u64]bool, context.temp_allocator)
	entries[entry] = true
	rs, reads: facts.Read_Set
	facts.read_set_init(&rs)
	facts.read_set_init(&reads)
	defer facts.read_set_destroy(&reads)
	fn := functions.build(&x.store, &fs, entry, entries, &rs)
	fn.reads = rs
	defer functions.function_destroy(&fn)
	f, err := ssa.build(&x.store, &fn)
	testing.expectf(t, err.kind == .None, "%v", err, loc = loc)
	defer ssa.destroy(f)
	start := time.tick_now()
	r := tables.find(f, &x.store, &fs, &reads, jump)
	took := time.duration_seconds(time.tick_since(start))
	testing.expectf(t, took < 5, "%v after %.2f s", r.refusal, took, loc = loc) // much more than it takes, for a machine that is busy
	return r
}

@(private = "file")
bytes_of :: proc(words: []u16) -> []u8 {
	data := make([]u8, 2 * len(words), context.temp_allocator)
	for w, i in words do data[2 * i], data[2 * i + 1] = u8(w), u8(w >> 8)
	return data
}

// The parts of a program.
@(private = "file")
join :: proc(parts: ..[]u16) -> []u16 { return slice.concatenate(parts, context.temp_allocator) }
@(private = "file")
words :: proc(list: ..u16) -> []u16 { return slice.clone(list, context.temp_allocator) }
@(private = "file")
otherwise_return :: proc(b: Branch) -> []u16 { return words(u16(b) | 1 << 3, RET) }
// Compares r25:r24 or, from `lo` on, another pair with `n`.
@(private = "file")
compare_16 :: proc(n: u16, lo := u16(24)) -> []u16 { return words(enc_ri(CPI, lo, n & 0xFF), enc_ri(LDI, 20, n >> 8), enc_rr(CPC, lo + 1, 20)) }
// goto *table[r25:r24], or with r24 alone
@(private = "file")
JUMP_16 := []u16{0x01FC, 0x0FEE, 0x1FFF, 0x50E0, 0x48F0, 0x9005, 0x91F4, 0x2DE0, IJMP} // movw r30, r24; add r30, r30; adc r31, r31; subi; sbci; lpm r0, Z+; lpm r31, Z; mov r30, r0
@(private = "file")
JUMP_8 := []u16{0x2FE8, 0x27FF, 0x0FEE, 0x1FFF, 0x50E0, 0x48F0, 0x9005, 0x91F4, 0x2DE0, IJMP} // mov r30, r24; eor r31, r31; ...

// A table with 0x200 + i in the first `n` entries, and what looks like others behind it. `n` = 0: a refusal. `left_out`: so many checks are left
// out. The entries that the jump uses can begin at `first`. What lies behind the table is `behind` + 0 to 7.
// `r1_is_0`: whether that has to be assumed, if it is asked.
@(private = "file")
expect :: proc(t: ^testing.T, program: []u16, n: int, refusal := tables.Refusal.None, left_out := 0, first := 0, only_type := false, behind := u16(0x280), r1_is_0: Maybe(bool) = nil, loc := #caller_location) {
	image := make([]u16, 0x8000, context.temp_allocator)
	slice.fill(image, RET)
	copy(image, program)
	for i in 0 ..< 0x3000 do image[TABLE + i] = i < max(first + n, 5) ? 0x200 + u16(i) : behind + u16(i % 8)
	jump, _ := slice.linear_search(program, IJMP)
	r := look(t, bytes_of(image), 0, 0, u64(jump) * 2, loc = loc)
	defer tables.result_destroy(&r)
	good := r.refusal == refusal && len(r.targets) == n && len(r.left_out) == left_out && r.only_type == only_type && (refusal != .None || (left_out > 0 || only_type) == (r.source == .Heuristic))
	for to, i in r.targets do if to != 0x400 + 2 * u64(first + i) do good = false
	if assumed, asked := r1_is_0.?; asked && len(r.assumed) != (assumed ? 1 : 0) do good = false
	testing.expectf(t, good, "%v with %x, %v, %v, only the type: %v, want %v with %d", r.refusal, r.targets, r.source, r.assumed, r.only_type, refusal, n, loc = loc)
}

// The two switches of an ELF that avr-gcc 7.3 made from the assembler code of `switch (x & 15)` over an int and of a switch over a
// byte, with ten cases each. The second table follows the first one.
@(private = "file")
TWO_SWITCHES := []u8{
	0x77, 0x00, 0x79, 0x00, 0x7B, 0x00, 0x7D, 0x00, 0x7F, 0x00, 0x81, 0x00, 0x83, 0x00, 0x85, 0x00, 0x87, 0x00, 0x89, 0x00,
	0x8B, 0x00, 0x8D, 0x00, 0x8F, 0x00, 0x91, 0x00, 0x93, 0x00, 0x95, 0x00, 0x97, 0x00, 0x99, 0x00, 0x9B, 0x00, 0x9D, 0x00,
	0x11, 0x24, 0x1F, 0xBE, 0xCF, 0xEF, 0xD8, 0xE0, 0xDE, 0xBF, 0xCD, 0xBF, 0x0E, 0x94, 0x54, 0x00, 0x0C, 0x94, 0x9F, 0x00,
	0x0C, 0x94, 0x00, 0x00, 0x83, 0xB1, 0x96, 0xB1, 0x03, 0xD0, 0x83, 0xB1, 0x0B, 0xD0, 0xFF, 0xCF, 0x8F, 0x70, 0x99, 0x27,
	0x8A, 0x30, 0x91, 0x05, 0x08, 0xF0, 0x08, 0x95, 0xFC, 0x01, 0xEC, 0x5C, 0xFF, 0x4F, 0x0D, 0xC0, 0x8A, 0x30, 0x08, 0xF0,
	0x08, 0x95, 0xE8, 0x2F, 0xFF, 0x27, 0xE2, 0x5C, 0xFF, 0x4F, 0xEE, 0x0F, 0xFF, 0x1F, 0x05, 0x90, 0xF4, 0x91, 0xE0, 0x2D,
	0x09, 0x94, 0xEE, 0x0F, 0xFF, 0x1F, 0x05, 0x90, 0xF4, 0x91, 0xE0, 0x2D, 0x09, 0x94, 0x83, 0x95, 0x08, 0x95, 0x83, 0x95,
	0x08, 0x95, 0x83, 0x95, 0x08, 0x95, 0x83, 0x95, 0x08, 0x95, 0x83, 0x95, 0x08, 0x95, 0x83, 0x95, 0x08, 0x95, 0x83, 0x95,
	0x08, 0x95, 0x83, 0x95, 0x08, 0x95, 0x83, 0x95, 0x08, 0x95, 0x83, 0x95, 0x08, 0x95, 0x8A, 0x95, 0x08, 0x95, 0x8A, 0x95,
	0x08, 0x95, 0x8A, 0x95, 0x08, 0x95, 0x8A, 0x95, 0x08, 0x95, 0x8A, 0x95, 0x08, 0x95, 0x8A, 0x95, 0x08, 0x95, 0x8A, 0x95,
	0x08, 0x95, 0x8A, 0x95, 0x08, 0x95, 0x8A, 0x95, 0x08, 0x95, 0x8A, 0x95, 0x08, 0x95,
}

@(test)
tables_avr_conditions_that_must_be_used :: proc(t: ^testing.T) {
	// brcs after cpi r24, 10; cpc r25, r1: without r1 = 0, the mask alone would give 16 entries.
	for jump, i in ([]u64{0xEC, 0xE0}) {
		r := look(t, TWO_SWITCHES, 0x68, i == 0 ? 0xB4 : 0xC8, jump)
		defer tables.result_destroy(&r)
		want: [10]u64
		for &to, k in want do to = (i == 0 ? 0xEE : 0x116) + 4 * u64(k)
		testing.expectf(t, r.refusal == .None && slice.equal(r.targets, want[:]), "%v %x", r.refusal, r.targets)
		testing.expectf(t, r.source == .Calling_Convention && len(r.assumed) == 1 - i, "%v %v", r.source, r.assumed)
	}
	and_7 := words(enc_ri(ANDI, 24, 7), enc_rr(EOR, 25, 25))
	below_5 := words(enc_ri(CPI, 24, 5), enc_rr(CPC, 25, 1))
	expect(t, join(and_7, below_5, otherwise_return(.Below), JUMP_16), 5)
	expect(t, join(words(enc_rr(EOR, 1, 1)), and_7, below_5, otherwise_return(.Below), JUMP_16), 5)
	expect(t, join(below_5, otherwise_return(.Below), JUMP_16), 5)
	// A weaker check that needs no r1, before it.
	expect(t, join(compare_16(0x80), otherwise_return(.Below), below_5, otherwise_return(.Below), JUMP_16), 5)

	// All of many conditions, or none: 0 < x < 5, then checks that say nothing, then x < 0x100.
	list := make([dynamic]u16, context.temp_allocator)
	append(&list, ..join(compare_16(5), otherwise_return(.Below)))
	for n in 0 ..< 40 {
		if n == 0 || n == 8 || n == 20 do expect(t, join(list[:], compare_16(0x100), otherwise_return(.Below), JUMP_16), 5)
		append(&list, ..join(compare_16(u16(1000 + n)), otherwise_return(.Not_Equal)))
	}

	// (r22 & 0) | r24 < 5 depends on r24 alone.
	nothing := words(enc_ri(ANDI, 22, 0), enc_rr(OR, 22, 24), enc_ri(CPI, 22, 5))
	expect(t, join(words(enc_ri(ANDI, 24, 7)), nothing, otherwise_return(.Below), JUMP_8), 5)
	// r18 = r24 & 15 on two ways that meet: a check of it is one of r24, but nobody sees what it says.
	low := words(enc_rr(MOV, 18, 24), enc_ri(ANDI, 18, 15))
	expect(t, join(low, words(enc_ri(CPI, 22, 1), u16(Branch.Below) | 2 << 3), low, words(enc_ri(CPI, 18, 5)), otherwise_return(.Below), words(enc_ri(ANDI, 24, 15)), JUMP_8), 0, .Unknown_Condition)
	expect(t, join(low, words(enc_ri(CPI, 18, 5)), otherwise_return(.Below), words(enc_ri(ANDI, 24, 15)), JUMP_8), 5)
	// tst r1; brne: whoever checks that r1 is not 0 does not keep the convention. Then (r24 & 7) + r1 can be anything.
	plus_r1 := words(enc_ri(ANDI, 24, 7), enc_rr(ADD, 24, 1))
	expect(t, join(words(enc_rr(0x2000, 1, 1)), otherwise_return(.Not_Equal), plus_r1, JUMP_8), 0, .No_Values)
	expect(t, join(words(enc_rr(0x2000, 1, 1), 0xF001 | 1 << 3, RET), plus_r1, JUMP_8), 8)
	// r24 < r22 is about r24, too, but nobody knows r22. r22 < 5 is about something else.
	below_r22 := join(words(enc_rr(0x1400, 24, 22)), otherwise_return(.Below))
	expect(t, join(words(enc_ri(ANDI, 24, 7)), below_r22, JUMP_8), 8, left_out = 1)
	expect(t, join(below_r22, JUMP_8), 0, .Unknown_Condition)
	// cpc r25, r1 needs a 0, and is no check of something else then. In both orders, and with a mask that would be enough without it.
	expect(t, join(below_r22, below_5, otherwise_return(.Below), JUMP_16), 5, left_out = 1)
	expect(t, join(below_5, otherwise_return(.Below), below_r22, JUMP_16), 5, left_out = 1)
	expect(t, join(and_7, below_r22, below_5, otherwise_return(.Below), JUMP_16), 5, left_out = 1)
	expect(t, join(and_7, below_5, otherwise_return(.Below), below_r22, JUMP_16), 5, left_out = 1)
	expect(t, join(words(enc_ri(ANDI, 24, 7), enc_ri(CPI, 22, 5)), otherwise_return(.Below), JUMP_8), 8)
}

@(test)
tables_avr_limits :: proc(t: ^testing.T) {
	expect(t, join(words(enc_ri(CPI, 24, 5)), otherwise_return(.Below), JUMP_8), 5)
	expect(t, join(compare_16(300), otherwise_return(.Below), JUMP_16), 300)
	// The word address of a table is twice the index, so the highest bit of that gets lost: all entries are below 0x8003.
	expect(t, join(compare_16(0x8003), otherwise_return(.Below), JUMP_16), 0, .Unlimited)
	expect(t, join(compare_16(0x7FF0), otherwise_return(.Same_Up), JUMP_16), 0, .Unlimited)
	expect(t, join(compare_16(0x8003), otherwise_return(.Below), compare_16(5), otherwise_return(.Below), JUMP_16), 5)
	expect(t, join(JUMP_8), 0, .Unlimited)
	expect(t, join(JUMP_16), 0, .Unlimited)
	// table[(r24 & 15) * 10 + (r24 >> 4)], where only r24 & 15 has a check
	ten := words(enc_rr(MOV, 18, 24), enc_ri(ANDI, 18, 15), enc_ri(CPI, 18, 3), u16(Branch.Below) | 1 << 3, RET,
		enc_rr(MOV, 30, 18), enc_rr(ADD, 30, 30), enc_rr(ADD, 30, 30), enc_rr(ADD, 30, 18), enc_rr(ADD, 30, 30), SWAP_R24, enc_ri(ANDI, 24, 15), enc_rr(ADD, 30, 24))
	expect(t, join(ten, JUMP_8[1:]), 0, .Unlimited)
	// Masks after a calculation: what they clear is no part of the index.
	expect(t, join(words(LSR_R24, COM_R24, enc_ri(ANDI, 24, 0x7E)), JUMP_8), 0, .Unlimited)
	expect(t, join(words(enc_rr(MOV, 25, 24), enc_rr(ADD, 25, 25), enc_rr(SBC, 25, 25), enc_ri(ANDI, 24, 0xFE), enc_ri(ANDI, 25, 1)), JUMP_16), 0, .Unlimited)
	// r24 >> 4 with a mask, as gcc writes it, and without.
	expect(t, join(words(SWAP_R24, enc_ri(ANDI, 24, 15)), JUMP_8), 16)
	expect(t, join(words(LSR_R24, LSR_R24, LSR_R24, LSR_R24), JUMP_8), 0, .Unlimited)
	// Only one byte has a mask, or a check.
	expect(t, join(words(enc_ri(ANDI, 25, 1)), JUMP_16), 0, .Unlimited)
	expect(t, join(words(enc_ri(CPI, 25, 1)), otherwise_return(.Below), JUMP_16), 0, .Unlimited)
	// A check of the sign in all forms: tst r24; cpi r24, 0; cp r24, r1; cpi r24, 0x80; the same and lsl with a copy. It leaves 128 values.
	copy_24 := enc_rr(MOV, 18, 24)
	signs := [][]u16{
		join(words(0x2388), otherwise_return(.Not_Less)),
		join(words(enc_ri(CPI, 24, 0)), otherwise_return(.Not_Less)),
		join(words(enc_rr(0x1400, 24, 1)), otherwise_return(.Not_Less)),
		join(words(enc_ri(CPI, 24, 0x80)), otherwise_return(.Below)),
		join(words(copy_24, enc_ri(SUBI, 18, 0x80)), otherwise_return(.Below)),
		join(words(copy_24, enc_rr(ADD, 18, 18)), otherwise_return(.Same_Up)),
	}
	for sign in signs {
		expect(t, join(sign, JUMP_8), 0, .Unlimited)
		expect(t, join(sign, words(enc_ri(CPI, 24, 5)), otherwise_return(.Below), JUMP_8), 5)
	}
	// The same for the int in r25:r24, of which the address has only 15 bits.
	expect(t, join(words(enc_rr(0x1400, 24, 1), enc_rr(CPC, 25, 1)), otherwise_return(.Not_Less), JUMP_16), 0, .Unlimited)
	expect(t, join(compare_16(0x4000), otherwise_return(.Below), JUMP_16), 0, .Unlimited)
	// r24 >> 1 in two pieces, each with a mask.
	pieces := words(LSR_R24, copy_24, SWAP_R18, enc_ri(ANDI, 18, 4), SWAP_R18, enc_ri(ANDI, 24, 0x3F), enc_rr(OR, 24, 18))
	expect(t, join(pieces, JUMP_8), 0, .Unlimited)
}

// Checks of a signed char and an int as gcc writes them. Whether the end is that of the type only changes the source.
@(test)
tables_avr_end_of_the_type :: proc(t: ^testing.T) {
	at_least :: proc(n: u16) -> []u16 { return join(words(enc_ri(CPI, 24, n)), otherwise_return(.Not_Less)) }
	less :: proc(n: u16) -> []u16 { return join(words(enc_ri(CPI, 24, n)), otherwise_return(.Less)) }
	expect(t, join(at_least(1), JUMP_8), 127, first = 1, only_type = true)
	expect(t, join(words(enc_rr(0x1400, 1, 24)), otherwise_return(.Less), JUMP_8), 127, first = 1, only_type = true) // cp r1, r24
	expect(t, join(at_least(32), JUMP_8), 96, first = 32, only_type = true)
	expect(t, join(at_least(0), less(10), JUMP_8), 10)
	expect(t, join(less(10), at_least(3), JUMP_8), 7, first = 3)
	// case 32 ... 127 is one check of x - 32, which is also the index.
	expect(t, join(words(enc_ri(SUBI, 24, 32), enc_ri(CPI, 24, 96)), otherwise_return(.Below), JUMP_8), 96)
	// k = x - 1; if (k > 0) t[k]. The end is that of k. In the row of x it would be 128.
	minus_1 := words(enc_ri(SUBI, 24, 1))
	expect(t, join(minus_1, at_least(1), JUMP_8), 127, first = 1, only_type = true)
	expect(t, join(at_least(1), minus_1, less(10), JUMP_8), 10)
	// signed char y = x - 1; long k = y + 3; if (k > 5) t[k]: 4 bytes are compared, and y ends k at 130. Another check does better, and if it has to be left
	// out, there is no list.
	as_long := words(enc_rr(MOV, 0, 24), enc_rr(ADD, 0, 0), enc_rr(SBC, 25, 25), enc_rr(SBC, 26, 26), enc_rr(SBC, 27, 27))
	plus_3 := words(0x9603, enc_rr(ADC, 26, 1), enc_rr(ADC, 27, 1)) // adiw r24, 3
	long :: proc(n: u16, good: Branch) -> []u16 { return join(words(enc_ri(CPI, 24, n), enc_rr(CPC, 25, 1), enc_rr(CPC, 26, 1), enc_rr(CPC, 27, 1)), otherwise_return(good)) }
	k_below_r22 := join(words(enc_rr(0x1400, 24, 22), enc_rr(CPC, 25, 23)), otherwise_return(.Less))
	hundred_minus := words(0x9581, enc_ri(SUBI, 24, 0x9C)) // neg r24; r24 + 100
	for y, i in ([][]u16{minus_1, hundred_minus, words(enc_rr(ADD, 24, 22))}) {
		k := join(y, as_long, plus_3)
		expect(t, join(y, at_least(4), as_long, plus_3, long(30, .Less), JUMP_16), 23, first = 7) // y > 3 && k < 30
		if i == 2 do continue // a sum is only an index if a check looks at it itself
		expect(t, join(k, long(6, .Not_Less), JUMP_16), 125, first = 6, only_type = true)
		expect(t, join(k, long(6, .Not_Less), long(20, .Less), JUMP_16), 14, first = 6)
		expect(t, join(k, long(6, .Not_Less), k_below_r22, JUMP_16), 0, .Unknown_Condition)
		expect(t, join(k, long(6, .Not_Less), k_below_r22, long(20, .Less), JUMP_16), 14, first = 6, left_out = 1)
		expect(t, join(k, long(0, .Not_Less), JUMP_16), 0, .Unlimited) // 0 to 130 is more than half
		// t[(unsigned char)k], a known limit: the byte goes on to 131, which is k = -125, and the check refuses that.
		expect(t, join(k, long(6, .Not_Less), JUMP_8), 125, first = 6)
	}
	// 0 <= x < 5 for an int, in two checks. The address loses the highest bit, so neither says anything about the other 15 alone. gcc makes
	// one check without a sign of them.
	not_negative := join(words(enc_rr(0x2000, 25, 25)), otherwise_return(.Not_Less))
	below_5 := join(compare_16(5), otherwise_return(.Less))
	expect(t, join(not_negative, below_5, JUMP_16), 0, .Unlimited)
	expect(t, join(compare_16(5), otherwise_return(.Below), JUMP_16), 5)
	// With a check that has to be left out, that one is the more likely end.
	below_r22 := join(words(enc_rr(0x1400, 24, 22)), otherwise_return(.Less))
	expect(t, join(at_least(1), below_r22, JUMP_8), 0, .Unknown_Condition)
	expect(t, join(at_least(1), below_r22, less(10), JUMP_8), 9, first = 1, left_out = 1)
	expect(t, join(minus_1, at_least(1), below_r22, JUMP_8), 0, .Unknown_Condition)
	// x < 10, k = x + r1 and 1 <= k. If r1 can be anything, only the type ends k, and that is too far: some targets are in the table. The second
	// attempt, with r1 = 0, must not keep the first part of that.
	expect(t, join(words(enc_rr(MOV, 18, 24), enc_rr(ADD, 24, 1)), at_least(1), words(enc_ri(CPI, 18, 10)), otherwise_return(.Less), JUMP_8), 9, first = 1, behind = TABLE)
}

// Code of avr-gcc -O2 that uses r1 as 0 in the upper byte of an int. There is a list if r1 can be anything, too, but a worse one.
@(test)
tables_avr_zeros_for_a_better_list :: proc(t: ^testing.T) {
	sign := words(enc_rr(MOV, 0, 24), enc_rr(ADD, 0, 0), enc_rr(SBC, 25, 25))
	used := words(0x9010, 0x0100) // lds r1, 0x0100: r1 holds data then, and nothing is assumed about it
	// int c = (int8_t)x; if ((unsigned)(c - 100) < 8) goto *table[c - 3]. The end of c - 3 is chosen only if it is known to be next to c.
	three_less := join(sign, words(0x019C, enc_ri(SUBI, 18, 3), enc_rr(SBC, 19, 1), enc_ri(SUBI, 24, 100), enc_rr(SBC, 25, 1), 0x9708), otherwise_return(.Below), words(0x01F9), JUMP_16[1:])
	expect(t, three_less, 8, first = 97, r1_is_0 = true)
	expect(t, join(used, three_less), 8, first = 97, only_type = true, r1_is_0 = false)
	// k = (int8_t)(127 - x); 100 <= k && k < 110 && k < 107 in front of table[k - 100]
	from_127 := join(words(enc_ri(LDI, 18, 127), enc_rr(SUB, 18, 24), enc_rr(MOV, 24, 18)), sign,
		words(0x01FC, enc_ri(SUBI, 30, 100), enc_rr(SBC, 31, 1), enc_ri(CPI, 30, 10), enc_rr(CPC, 31, 1)), otherwise_return(.Below),
		words(enc_ri(CPI, 24, 107), enc_rr(CPC, 25, 1)), otherwise_return(.Less), JUMP_16[1:])
	expect(t, from_127, 7, r1_is_0 = true)
	// c = (15 - x) >> 1 as a byte, c < 40, table[c ^ 1]: c is 0 to 7 or at least 0x78, unless r1 brings in other bits.
	half := join(words(enc_ri(LDI, 30, 15), enc_ri(LDI, 31, 0), enc_rr(SUB, 30, 24), enc_rr(SBC, 31, 1), 0x95F5, 0x95E7, enc_ri(CPI, 30, 40)), otherwise_return(.Below),
		words(enc_ri(LDI, 24, 1), enc_rr(EOR, 30, 24), enc_rr(MOV, 24, 30), enc_ri(LDI, 25, 0)), JUMP_16)
	expect(t, half, 8, only_type = true, r1_is_0 = true)
	expect(t, join(used, half), 40, r1_is_0 = false)
	// Whoever checks that r1 is not 0 does not keep the convention: then the second attempt has no list, and the first one stays.
	expect(t, join(words(0x2011), otherwise_return(.Not_Equal), half), 40, r1_is_0 = false)
	// k = -x for a byte, + 32 in the lower one only, 28 <= k && k < 200: that is x = 0.
	negative := join(words(enc_ri(LDI, 25, 0), 0x9591, 0x9581, enc_rr(SBC, 25, 1), enc_ri(SUBI, 24, 0xE0)), compare_16(28), otherwise_return(.Not_Less), compare_16(200), otherwise_return(.Below), JUMP_16)
	expect(t, negative, 1, first = 32, only_type = true, r1_is_0 = true)
	// The same list both ways: nothing is assumed. The second one is k = x + r1; k > 0, a guess both ways.
	expect(t, join(words(enc_ri(CPI, 24, 5)), otherwise_return(.Below), words(enc_rr(MOV, 25, 1), enc_ri(ANDI, 25, 0)), JUMP_16), 5, r1_is_0 = false)
	expect(t, join(words(enc_rr(ADD, 24, 1), enc_ri(CPI, 24, 1)), otherwise_return(.Not_Less), JUMP_8), 127, first = 1, only_type = true, r1_is_0 = false)
}

// Answers that are not the best ones, see "Known limits" and "An end that only the type gives" in the README. They are here so that a change is noticed.
@(test)
tables_avr_known_limits :: proc(t: ^testing.T) {
	// int c = -x; if (c < 1 || c > 3) return; goto *table[c - 1]. gcc checks x >= 0xFFFD and jumps with ~x. The check names the lowest x, but x ends at its
	// highest number, which is the first entry.
	expect(t, join(words(0x01FC, 0x95E0, 0x95F0, enc_ri(CPI, 24, 0xFD), enc_ri(SBCI, 25, 0xFF)), otherwise_return(.Same_Up), JUMP_16[1:]), 3, only_type = true)
	// k = x - 1 for a signed byte, k < 199: k ends where x does. If only bit 8 of k is the sign, k is 0 to 126 or 0x17F to 0x1FE. Then the check
	// refuses 0x17F, which looks like a number that comes next.
	below_199 := join(words(enc_ri(SUBI, 24, 1), enc_ri(SBCI, 25, 0)), compare_16(199), otherwise_return(.Below), JUMP_16)
	expect(t, join(words(enc_rr(MOV, 25, 24), enc_rr(ADD, 25, 25), enc_rr(SBC, 25, 25)), below_199), 127, only_type = true)
	expect(t, join(words(enc_ri(LDI, 25, 0), 0xFB87, 0xF990), below_199), 127) // bst r24, 7; bld r25, 0
	// (int8_t)x + (int8_t)y, where the upper bytes are made by sbrc and dec: they are phis, and could be anything.
	signs := words(enc_ri(LDI, 25, 0), 0xFD87, 0x959A, enc_rr(MOV, 18, 22), enc_ri(LDI, 19, 0), 0xFD27, 0x953A)
	expect(t, join(signs, words(enc_rr(ADD, 24, 18), enc_rr(ADC, 25, 19)), compare_16(5), otherwise_return(.Below), JUMP_16), 0, .Too_Many_Unknowns)
}

// An index of 16 bits that is made from r24 and r22 first.
@(test)
tables_avr_index_of_two_parts :: proc(t: ^testing.T) {
	below_12 := words(enc_ri(CPI, 24, 12), enc_rr(CPC, 25, 1))
	// (r24 & 15) * 4 + (r24 >> 4), as avr-gcc writes it, with and without the checks of the two digits
	low := words(enc_rr(MOV, 22, 24), 0x9562, enc_ri(ANDI, 22, 15), enc_ri(ANDI, 24, 15))
	digits := words(enc_rr(EOR, 25, 25), enc_rr(ADD, 24, 24), enc_rr(ADC, 25, 25), enc_rr(ADD, 24, 24), enc_rr(ADC, 25, 25), enc_rr(ADD, 24, 22), enc_rr(ADC, 25, 1))
	checks := join(words(enc_ri(CPI, 24, 3)), otherwise_return(.Below), words(enc_ri(CPI, 22, 4)), otherwise_return(.Below))
	expect(t, join(low, checks, digits, below_12, otherwise_return(.Below), JUMP_16), 12)
	expect(t, join(low, digits, below_12, otherwise_return(.Below), JUMP_16), 12)
	expect(t, join(low, checks, digits, JUMP_16), 0, .Unlimited)
	// r24 + r22, and with a constant between the check and the jump
	sum := words(enc_rr(EOR, 25, 25), enc_rr(ADD, 24, 22), enc_rr(ADC, 25, 25))
	minus :: proc(n: u16) -> []u16 { return words(enc_ri(SUBI, 24, n & 0xFF), enc_ri(SBCI, 25, n >> 8)) }
	expect(t, join(sum, below_12, otherwise_return(.Below), JUMP_16), 12)
	expect(t, join(sum, minus(100), below_12, otherwise_return(.Below), JUMP_16), 12)
	expect(t, join(sum, compare_16(112), otherwise_return(.Below), minus(100), below_12, otherwise_return(.Below), JUMP_16), 12)
	// Less than 512 is true for every sum.
	expect(t, join(sum, compare_16(512), otherwise_return(.Below), JUMP_16), 0, .Unlimited)
	// Only one byte, only r22, or a sum that is no more the index.
	expect(t, join(sum, words(enc_ri(CPI, 24, 12)), otherwise_return(.Below), JUMP_16), 0, .Unlimited)
	expect(t, join(sum, words(enc_ri(CPI, 25, 1)), otherwise_return(.Below), JUMP_16), 0, .Unlimited)
	expect(t, join(sum, words(enc_ri(CPI, 22, 12)), otherwise_return(.Below), JUMP_16), 0, .Unlimited)
	expect(t, join(sum, below_12, otherwise_return(.Below), words(enc_rr(ADD, 24, 22), enc_rr(ADC, 25, 1)), JUMP_16), 0, .Unlimited)
	// r24 with its sign, as for a switch over a char
	signed := words(enc_rr(MOV, 25, 24), enc_rr(ADD, 25, 25), enc_rr(SBC, 25, 25))
	expect(t, join(signed, below_12, otherwise_return(.Below), JUMP_16), 12)
	expect(t, join(signed, compare_16(128), otherwise_return(.Below), JUMP_16), 0, .Unlimited)
	// (x & mask) == n for that index looks at the sign and a few low bits, not at the whole index: movw r18, r24; andi; andi; cpi; cpc
	for m in ([][2]u16{{0x8001, 1}, {0x8007, 3}, {0x8003, 0}, {0xFF81, 1}, {0x4001, 1}, {0x800F, 5}}) {
		some := words(0x019C, enc_ri(ANDI, 18, m[0] & 0xFF), enc_ri(ANDI, 19, m[0] >> 8), enc_ri(CPI, 18, m[1]), enc_rr(CPC, 19, 1))
		expect(t, join(signed, some, otherwise_return(.Equal), JUMP_16), 0, .Unlimited)
	}
}

// r1 after a call and after a mul, as avr-gcc uses it.
@(test)
tables_avr_calls_before_the_switch :: proc(t: ^testing.T) {
	call := words(0xD000 | 0x7F0) // rcall, to a ret
	mul := enc_rr(MUL, 22, 23)
	clear := enc_rr(EOR, 1, 1)
	below_5 := join(words(enc_ri(CPI, 24, 5), enc_rr(CPC, 25, 1)), otherwise_return(.Below), JUMP_16)
	expect(t, join(call, below_5), 5)
	expect(t, join(words(mul), call, below_5), 5)
	expect(t, join(call, words(mul), below_5), 0, .Unknown_Condition)
	expect(t, join(call, words(mul, clear), below_5), 5)
	// tst r24; breq over it
	skip :: proc(list: []u16) -> []u16 { return join(words(0x2388, 0xF001 | u16(len(list)) << 3), list) }
	expect(t, join(skip(call), below_5), 5)
	expect(t, join(call, skip(words(mul, clear)), below_5), 5)
	expect(t, join(call, skip(words(mul)), below_5), 0, .Unknown_Condition)
	expect(t, join(skip(call), skip(words(mul, clear)), skip(call), below_5), 5)
	// inc r18; brne: a loop with a call, and one that begins at the entry and has none.
	back :: proc(n: u16) -> []u16 { return words(0x9523, 0xF401 | (-n & 0x7F) << 3) }
	expect(t, join(skip(words(mul, clear)), call, back(3), below_5), 5)
	expect(t, join(words(clear, mul, clear), back(5), below_5), 5)
	expect(t, join(words(mul), back(3), below_5), 0, .Unknown_Condition)
}

// --- random programs ------------------------------------------------------------------------------

@(private = "file")
Step_Kind :: enum {
	Check,
	Offset, // x -= c
	Mask,   // x &= c
	Not,    // x = ~x
	Half,   // x >>= 1
	Loaded, // the entry is not 0
	Other,  // a check of r22
	Mixed,  // a check of x against r22
}
@(private = "file")
Step :: struct {
	kind:    Step_Kind,
	derived: int, // what a check looks at: x, x >> 1, x - c, x ~ c, x & c
	branch:  Branch,
	c, n:    u16,
	skipped: bool, // both ways go on
	r1:      bool, // compares with r1
	alone:   bool, // subi instead of cpi
}

@(private = "file")
after_step :: proc(s: Step, x: u16, all: u16) -> u16 {
	#partial switch s.kind {
	case .Offset: return (x - s.c) & all
	case .Mask:   return x & s.c
	case .Not:    return ~x & all
	case .Half:   return x >> 1
	}
	return x
}
@(private = "file")
passes :: proc(s: Step, x: u16, all: u16) -> bool {
	v := x
	switch s.derived {
	case 1: v = x >> 1
	case 2: v = (x - s.c) & all
	case 3: v = x ~ s.c
	case 4: v = x & s.c
	}
	sign := (all >> 1) + 1
	switch s.branch {
	case .Below:     return v < s.n
	case .Same_Up:   return v >= s.n
	case .Less:      return v ~ sign < s.n ~ sign
	case .Not_Less:  return v ~ sign >= s.n ~ sign
	case .Not_Equal: return v != s.n
	case .Equal:     return v == s.n
	}
	return true
}

@(private = "file")
random_step :: proc(wide: bool) -> (s: Step) {
	one_in :: proc(n: int) -> bool { return rand.int_max(n) == 0 }
	switch rand.int_max(18) {
	case 0, 1: s = {kind = .Offset, c = u16(1 + rand.int_max(300))}
	case 2, 3: s = {kind = .Mask, c = rand.choice([]u16{7, 0x1F, 0x3F, 0x7F, 0x7E, 0xFE, 0xF0, 0xFFFE, 0x0FF0})}
	case 4:    s.kind = .Not
	case 5:    s.kind = .Half
	case 6:    s.kind = .Loaded
	case 7:    s = {kind = .Other, n = 5}
	case 8:    s.kind = one_in(2) ? .Mixed : .Other
	case:
		s = {kind = .Check, derived = one_in(2) ? 0 : rand.int_max(5), n = u16(1 + rand.int_max(one_in(4) ? 300 : 40)), alone = one_in(2)}
		s.branch = rand.choice([]Branch{.Below, .Below, .Same_Up, .Less, .Not_Less, .Not_Equal, .Not_Equal})
		s.c = s.derived == 4 ? rand.choice([]u16{0x0F, 0xFFF0, 0xFFFC}) : u16(rand.int_max(300))
		s.skipped = one_in(s.branch == .Below ? 5 : 10)
		if !wide do s.n = one_in(6) ? 0x80 : min(s.n, 100) // 0x80 makes some of them a check of the sign, as 0 does
		else if one_in(6) do s.n += 0x8000 // a bit that gets lost in the word address
		if one_in(12) do s.n = 0
		s.r1 = s.n < 0x100 && !s.alone && !one_in(4)
	}
	if !wide do s.c &= 0xFF
	return
}

// Appends the code of a step. A check that fails goes to OUT.
@(private = "file")
OUT :: 0x1F8 // as a word address
@(private = "file")
step_code :: proc(w: ^[dynamic]u16, s: Step, wide: bool) {
	lo, hi := s.c & 0xFF, s.c >> 8
	go_on :: proc(w: ^[dynamic]u16, b: Branch, skipped: bool) {
		append(w, skipped ? u16(b) : u16(b) | 1 << 3)
		if !skipped do append(w, 0xC000 | u16(OUT - len(w) - 1) & 0xFFF) // rjmp
	}
	switch s.kind {
	case .Loaded: // behind the load
	case .Offset:
		append(w, enc_ri(SUBI, 24, lo))
		if wide do append(w, enc_ri(SBCI, 25, hi))
	case .Mask:
		append(w, enc_ri(ANDI, 24, lo))
		if wide do append(w, enc_ri(ANDI, 25, hi))
	case .Not:
		append(w, COM_R24)
		if wide do append(w, COM_R24 | 1 << 4)
	case .Half:
		if wide do append(w, LSR_R24 | 1 << 4, 0x9587) // lsr r25; ror r24
		else do append(w, LSR_R24)
	case .Other:
		append(w, enc_ri(CPI, 22, s.n))
		go_on(w, .Below, false)
	case .Mixed:
		append(w, enc_rr(0x1400, 24, 22)) // cp
		go_on(w, .Below, false)
	case .Check:
		append(w, 0x019C) // movw r18, r24
		switch s.derived {
		case 1:
			if wide do append(w, 0x9536, 0x9527) // lsr r19; ror r18
			else do append(w, 0x9526)
		case 2:
			append(w, enc_ri(SUBI, 18, lo))
			if wide do append(w, enc_ri(SBCI, 19, hi))
		case 3:
			append(w, enc_ri(LDI, 20, lo), enc_rr(EOR, 18, 20))
			if wide do append(w, enc_ri(LDI, 20, hi), enc_rr(EOR, 19, 20))
		case 4:
			append(w, enc_ri(ANDI, 18, lo))
			if wide do append(w, enc_ri(ANDI, 19, hi))
		}
		append(w, enc_ri(s.alone ? SUBI : CPI, 18, s.n & 0xFF))
		if wide {
			if s.alone do append(w, enc_ri(SBCI, 19, s.n >> 8))
			else if s.r1 do append(w, enc_rr(CPC, 19, 1))
			else do append(w, enc_ri(LDI, 20, s.n >> 8), enc_rr(CPC, 19, 20))
		}
		go_on(w, s.branch, s.skipped)
	}
}

// How many different values `x` has without its lowest `drop` bits.
@(private = "file")
count_different :: proc(x: []u16, drop: uint, seen: []bool) -> (n: int) {
	slice.zero(seen)
	for v in x do if !seen[v >> drop] {
		seen[v >> drop] = true
		n += 1
	}
	return
}

// Checks, masks and calculations in any order, and then the jump. The index is computed here again for every x, so
// it is known where the table ends: it has only the entries that a real x gets to, and as good ones are behind it. Without
// a mask or a check that limits anything there must be no list.
@(test)
tables_avr_random :: proc(t: ^testing.T) {
	SEEDS :: u64(#config(TABLES_AVR_SEEDS, 250))
	lists, lists_16, lists_r1, lists_loaded, without, mixed, weaker: int
	refusals: [tables.Refusal]int
	x_all, seen, passed := make([]u16, 0x10000), make([]bool, 0x10000), make([]bool, 0x10000)
	image := make([]u16, 0x8000)
	defer {
		delete(x_all)
		delete(seen)
		delete(passed)
		delete(image)
	}
	for seed in 1 ..= SEEDS {
		free_all(context.temp_allocator)
		gen := rand.create(seed)
		context.random_generator = rand.default_random_generator(&gen)
		wide := rand.int_max(3) > 0
		signed := !wide && rand.int_max(3) == 0 // the byte is made an int with its sign
		last_mask := u16(0xFFFF) // on that int
		if signed do last_mask = rand.choice([]u16{0xFFFF, 0xFFFF, 0x01FE, 0x007F})
		steps := make([]Step, 1 + rand.int_max(5), context.temp_allocator)
		for &s in steps do s = random_step(wide)

		all := wide ? u16(0xFFFF) : 0xFF
		x := x_all[:int(all) + 1]
		pass := passed[:len(x)]
		for &v, i in x do v = u16(i)
		slice.fill(pass, true)
		limited, loaded, is_mixed, r1 := false, false, false, false
		mask_limits :: proc(x: []u16, mask: u16, seen: []bool) -> bool {
			low := uint(bits.count_trailing_zeros(mask))
			before := count_different(x, low, seen)
			for &v in x do v &= mask
			return mask == 0 || 2 * count_different(x, low, seen) <= before
		}
		for s in steps do #partial switch s.kind {
		case .Mask:
			if mask_limits(x, s.c, seen) do limited = true
		case .Offset, .Not, .Half:
			for &v in x do v = after_step(s, v, all)
		case .Loaded: loaded = true
		case .Mixed:  is_mixed = true
		case .Check:
			if s.skipped do continue
			cuts := false
			for v, i in x do if !passes(s, v, all) {
				pass[i] = false
				cuts = true
			}
			may_be_long := s.branch == .Less || s.branch == .Same_Up || s.n >= 0x8000 || s.n == 0 || (!wide && s.n == 0x80)
			if may_be_long && cuts {
				// These leave a range up to the end of all values or from their begin on, or are a check of the sign. Only a
				// short range says something.
				left := make([dynamic]u16, context.temp_allocator)
				total := make([dynamic]u16, context.temp_allocator)
				for v, i in x {
					append(&total, v & 0x7FFF)
					if pass[i] do append(&left, v & 0x7FFF)
				}
				if 2 * count_different(left[:], 0, seen) < count_different(total[:], 0, seen) do limited = true
			}
			if cuts && !may_be_long && (s.branch == .Below || s.branch == .Not_Less) && !(s.derived == 4 && s.c == 0x0F) do limited = true
			if s.r1 && wide do r1 = true
		}
		if signed {
			for &v in x do v = u16(i16(i8(v)))
			if mask_limits(x, last_mask, seen) do limited = true
		}
		// The jump is never reached. `find` leaves a check out that shares no bits with the index, and gives a list.
		if !slice.contains(pass, true) do continue

		w := make([dynamic]u16, context.temp_allocator)
		for s in steps do step_code(&w, s, wide)
		if wide do append(&w, 0x01FC)
		else if signed do append(&w, enc_rr(MOV, 30, 24), enc_rr(MOV, 31, 24), enc_rr(ADD, 31, 31), enc_rr(SBC, 31, 31))
		else do append(&w, enc_rr(MOV, 30, 24), enc_rr(EOR, 31, 31))
		if last_mask != 0xFFFF do append(&w, enc_ri(ANDI, 30, last_mask & 0xFF), enc_ri(ANDI, 31, last_mask >> 8))
		append(&w, ..JUMP_16[1:len(JUMP_16) - 1])
		for s in steps do if s.kind == .Loaded {
			append(&w, enc_rr(MOV, 18, 30), enc_rr(OR, 18, 31), u16(Branch.Not_Equal) | 1 << 3)
			append(&w, 0xC000 | u16(OUT - len(w) - 1) & 0xFFF)
		}
		jump := u64(len(w)) * 2
		append(&w, IJMP)

		// The cases at 0x200, others at 0x220.
		CODE_END :: 0x240
		for &v in image do v = loaded && rand.int_max(4) == 0 ? 0 : u16(0x220 + rand.int_max(32))
		slice.fill(image[:CODE_END], RET)
		copy(image, w[:])
		slot :: proc(x: u16) -> int { return int((x + TABLE) & 0x7FFF) }
		for v, i in x do if pass[i] && slot(v) >= CODE_END do image[slot(v)] = loaded && rand.int_max(5) == 0 ? 0 : u16(0x200 + rand.int_max(32))
		want := make([dynamic]u64, context.temp_allocator)
		slice.zero(seen)
		for v, i in x do if pass[i] && !(loaded && image[slot(v)] == 0) do seen[image[slot(v)]] = true
		for s, at in seen do if s do append(&want, 2 * u64(at))

		r := look(t, bytes_of(image), 0, 0, jump)
		defer tables.result_destroy(&r)
		refusals[r.refusal] += 1
		if !limited do without += 1
		if is_mixed do mixed += 1
		if r.refusal != .None do continue
		lists += 1
		if wide do lists_16 += 1
		if r1 do lists_r1 += 1
		if loaded do lists_loaded += 1
		// x against r22, or a check of all of x if the jump only has a part of it. What the others leave is not known here.
		if len(r.left_out) > 0 {
			weaker += 1
			for to in want do testing.expectf(t, slice.contains(r.targets, to), "seed %d: %x, but goes to %x, %v", seed, r.targets, want, steps)
			continue
		}
		testing.expectf(t, limited, "seed %d: %x without a limit, signed %v, last mask %x, %v", seed, r.targets, signed, last_mask, steps)
		testing.expectf(t, slice.equal(r.targets, want[:]), "seed %d: %x, but goes to %x, wide %v, signed %v, last mask %x, %v", seed, r.targets, want, wide, signed, last_mask, steps)
	}
	log.infof("%d lists, %d with 16 bits, %d with r1, %d with a check of the entry; %d of %d without a limit, %d with an unknown bound, %d without a check; %v",
		lists, lists_16, lists_r1, lists_loaded, without, SEEDS, mixed, weaker, refusals)
	testing.expect(t, lists > 30 && lists_16 > 12 && lists_r1 > 3 && lists_loaded > 4 && without > 50 && mixed > 8)
}

// Where the number in r1 or r3 comes from.
@(private = "file")
From :: enum u8 {
	Entry,
	Call,
	Number, // eor r1, r1
	Changed, // by something else: it can be anything
}
@(private = "file")
Held :: struct {
	from:  From,
	value: u8, // if every callee and the caller keep the convention; 0 for Changed
}

@(private = "file")
R1_Op :: enum {
	Call,
	Clear,   // eor r1, r1
	Mul,
	Restore, // mov r1, r3
	Save,    // mov r3, r1
	Copy,    // mov r1, r24
	Load,    // lds r1, 0x0100
	Inc,
	Same,    // or r1, r1
	Fetch,   // lds r24, 0x0100
}

@(private = "file")
r1_step :: proc(o: R1_Op, r1, r3: Held) -> (Held, Held) {
	switch o {
	case .Call:             return {from = .Call}, {from = .Changed}
	case .Clear:            return {from = .Number}, r3
	case .Mul, .Copy, .Load: return {from = .Changed}, r3
	case .Restore:          return r3, r3
	case .Save:             return r1, r1
	case .Inc:              return {r1.from, r1.from == .Changed ? 0 : r1.value + 1}, r3
	case .Same, .Fetch:
	}
	return r1, r3
}

// Blocks in any order, loops too, that call, use r1 for something else and clear it again, and at the end a switch whose check or
// address uses r1. Every way through the program is followed here with the origin of r1, so it is known what it can be if everybody
// keeps the convention, and what has to be assumed for that. If an instruction that is no call has left something else on one of
// the ways, there must be no list.
@(test)
tables_avr_random_calls :: proc(t: ^testing.T) {
	SEEDS :: u64(#config(TABLES_AVR_CALL_SEEDS, 500))
	RETURN :: 0x3F0 // as a word address
	CASES :: 0x400
	image := make([]u16, 0x8000)
	defer delete(image)
	notes: [8]int // by the origins that a list rests on
	lists, wide_lists, changed, different, other_numbers: int
	for seed in 1 ..= SEEDS {
		free_all(context.temp_allocator)
		gen := rand.create(seed)
		context.random_generator = rand.default_random_generator(&gen)

		Part :: struct {
			ops:  []R1_Op,
			to:   int, // else the next part
			both: bool, // it goes to one of the two
			at:   int,
		}
		parts := make([]Part, 1 + rand.int_max(6), context.temp_allocator)
		usual := rand.int_max(3) > 0 // what a compiler does
		for &p, i in parts {
			ops := make([dynamic]R1_Op, context.temp_allocator)
			for _ in 0 ..< rand.int_max(4) {
				if usual {
					switch rand.int_max(5) {
					case 0, 1: append(&ops, R1_Op.Call)
					case 2:    append(&ops, R1_Op.Mul, R1_Op.Clear)
					case 3:    append(&ops, R1_Op.Save, R1_Op.Mul, R1_Op.Restore)
					case 4:    append(&ops, rand.choice([]R1_Op{.Same, .Clear, .Fetch}))
					}
				} else do append(&ops, rand.choice_enum(R1_Op))
			}
			p = {ops = ops[:], to = rand.int_max(len(parts) + 1), both = rand.int_max(4) > 0}
			if i == len(parts) - 1 && !p.both do p.to = len(parts)
		}
		wide := rand.int_max(16) == 0 // takes much longer
		n := 2 + rand.int_max(60)
		again := rand.int_max(3) == 0 ? rand.int_max(len(parts)) : -1 // where a failed check goes, or it returns

		// The code: twice, as the first time the addresses are not known.
		w: [dynamic]u16
		end, jump := 0, 0
		for _ in 0 ..< 2 {
			w = make([dynamic]u16, context.temp_allocator)
			go_to :: proc(w: ^[dynamic]u16, op: u16, at: int) { append(w, op | u16(at - len(w) - 1) & 0xFFF) }
			for &p in parts {
				p.at = len(w)
				for o in p.ops do switch o {
				case .Call:    go_to(&w, 0xD000, RETURN)
				case .Clear:   append(&w, enc_rr(EOR, 1, 1))
				case .Mul:     append(&w, enc_rr(MUL, 24, 25))
				case .Restore: append(&w, enc_rr(MOV, 1, 3))
				case .Save:    append(&w, enc_rr(MOV, 3, 1))
				case .Copy:    append(&w, enc_rr(MOV, 1, 24))
				case .Load:    append(&w, 0x9010, 0x0100)
				case .Inc:     append(&w, 0x9413)
				case .Same:    append(&w, enc_rr(OR, 1, 1))
				case .Fetch:   append(&w, 0x9180, 0x0100)
				}
				if p.both do append(&w, 0x2388, u16(Branch.Not_Equal) | 1 << 3) // tst r24
				go_to(&w, 0xC000, p.to == len(parts) ? end : parts[p.to].at)
			}
			end = len(w)
			append(&w, 0x9180, 0x0100, 0x9190, 0x0101) // lds r24 and r25
			append(&w, enc_ri(CPI, 24, u16(n)))
			if wide do append(&w, enc_rr(CPC, 25, 1))
			append(&w, u16(Branch.Below) | 1 << 3)
			go_to(&w, 0xC000, again < 0 ? RETURN : parts[again].at)
			if wide do append(&w, JUMP_16[0])
			else do append(&w, enc_rr(MOV, 30, 24), enc_rr(MOV, 31, 1))
			append(&w, ..JUMP_16[1:])
			jump = len(w) - 1
		}

		// Every way.
		State :: struct {
			part:   int,
			r1, r3: Held,
		}
		seen := make(map[State]bool, context.temp_allocator)
		todo := make([dynamic]State, context.temp_allocator)
		at_switch := make(map[Held]bool, context.temp_allocator)
		append(&todo, State{0, {from = .Entry}, {from = .Changed}})
		for len(todo) > 0 {
			s := pop(&todo)
			if s in seen do continue
			seen[s] = true
			if s.part == len(parts) {
				at_switch[s.r1] = true
				if again >= 0 do append(&todo, State{again, s.r1, s.r3})
				continue
			}
			p := &parts[s.part]
			for o in p.ops do s.r1, s.r3 = r1_step(o, s.r1, s.r3)
			append(&todo, State{p.to, s.r1, s.r3})
			if p.both do append(&todo, State{s.part + 1, s.r1, s.r3})
		}
		origins: bit_set[From]
		number := -1
		one_number := true
		for held in at_switch {
			origins += {held.from}
			if number >= 0 && number != int(held.value) do one_number = false
			number = int(held.value)
		}
		reached := len(at_switch) > 0

		slice.fill(image, RET)
		copy(image, w[:])
		for i in 0 ..< 0x3000 do image[TABLE + i] = u16(CASES + i)
		r := look(t, bytes_of(image), 0, 0, u64(jump) * 2)
		defer tables.result_destroy(&r)
		what := fmt.tprintf("seed %d, n %d, wide %v, %v, r1 %v: %v with %d", seed, n, wide, parts, at_switch, r.refusal, len(r.targets))
		if !reached || .Changed in origins || !one_number {
			testing.expectf(t, r.refusal != .None, "%s, and there is no such list", what)
			if .Changed in origins do changed += 1
			else if reached do different += 1
			continue
		}
		if number > 8 do continue // the table is too long for a list
		first, length := number * 0x100, n
		if wide do first, length = 0, first + n
		good := r.refusal == .None && len(r.targets) == length
		for to, i in r.targets do if to != 2 * u64(CASES + first + i) do good = false
		places: bit_set[tables.Assumed_Place]
		if .Entry in origins do places += {.Entry}
		if .Call in origins do places += {.After_Calls}
		if places == {} do good &&= len(r.assumed) == 0
		else do good &&= len(r.assumed) == 1 && r.assumed[0] == {reg = 1, value = 0, source = .Calling_Convention, places = places}
		testing.expectf(t, good && r.source == .Calling_Convention, "%s, %v", what, r.assumed)
		lists += 1
		if wide do wide_lists += 1
		if number > 0 do other_numbers += 1
		notes[transmute(u8)origins] += 1
	}
	log.infof("%d lists of %d, %d with 16 bits, %d with another number than 0; by entry, call and number: %v; refused: %d changed, %d with two numbers",
		lists, SEEDS, wide_lists, other_numbers, notes, changed, different)
	enough := lists > 200 && wide_lists > 8 && other_numbers > 1 && changed > 50 && different > 1
	for n in notes[1:] do if n < 1 do enough = false
	testing.expect(t, enough, "this tests little")
}
