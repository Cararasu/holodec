package tests

import "core:mem/virtual"
import "core:slice"
import "core:testing"
import "../src/arch"
import "../src/avr"
import "../src/blocks"
import "../src/facts"
import "../src/functions"
import "../src/ir"

// Tail calls to addresses that are not known entries, on hand-assembled programs. 0xFFFF
// cannot be lifted and fills gaps nothing may run into.

@(private = "file")
Prog :: struct {
	f:       Fixture,
	fs:      facts.Store,
	d:       blocks.Discovery,
	p:       functions.Program,
	entries: map[u64]bool, // of p
	open:    map[u64]bool,
}

// `x` must not move afterwards: the fixture's store points into it.
@(private = "file")
prog_init :: proc(t: ^testing.T, x: ^Prog, words: []u16, seeds: []u64, base := BASE, cfg := avr.DEFAULT_CONFIG, loc := #caller_location) {
	data := make([]u8, len(words) * 2)
	for w, i in words {
		data[2 * i] = u8(w)
		data[2 * i + 1] = u8(w >> 8)
	}
	fixture_init_bytes(&x.f, data, base, cfg)
	facts.store_init(&x.fs)
	x.d = discover_from(t, &x.f, &x.fs, seeds, loc)
	prog_compose(x)
}

@(private = "file")
prog_compose :: proc(x: ^Prog) {
	x.p = functions.compose(&x.d, &x.f.store, &x.fs)
	for f in x.p.list do x.entries[f.entry] = true
	x.open = functions.function_open(&x.p)
}

@(private = "file")
prog_results_destroy :: proc(x: ^Prog) {
	delete(x.open)
	delete(x.entries)
	x.entries = nil
	functions.program_destroy(&x.p)
	blocks.discovery_destroy(&x.d)
}

@(private = "file")
prog_destroy :: proc(x: ^Prog) {
	prog_results_destroy(x)
	facts.store_destroy(&x.fs)
	fixture_destroy(&x.f)
}

// Discovers and composes again with the facts as they are now.
@(private = "file")
recompose :: proc(x: ^Prog) {
	prog_results_destroy(x)
	x.d = blocks.discover_facts(&x.f.store, &x.fs)
	prog_compose(x)
}

// Proposes for `entry` and compares with `want`. Lifting must be done already, by discovery.
@(private = "file")
expect_guesses :: proc(t: ^testing.T, x: ^Prog, entry: u64, want: []functions.Guess, loc := #caller_location) {
	reads: facts.Read_Set
	facts.read_set_init(&reads)
	defer facts.read_set_destroy(&reads)
	lifted := len(x.f.store.instrs)
	got, jumps := functions.propose(&x.f.store, &x.fs, entry, x.entries, x.open, &reads)
	defer delete(got)
	defer delete(jumps)
	testing.expectf(t, slice.equal(got[:], want), "guesses of 0x%x: %v, want %v", entry, got, want, loc = loc)
	testing.expect_value(t, len(x.f.store.instrs), lifted, loc = loc)
	expect_no_entry_reads(t, &reads, loc)
}

// The jump targets the guesses for `entry` depend on.
@(private = "file")
expect_guess_jumps :: proc(t: ^testing.T, x: ^Prog, entry: u64, want: []u64, loc := #caller_location) {
	reads: facts.Read_Set
	facts.read_set_init(&reads)
	defer facts.read_set_destroy(&reads)
	got, jumps := functions.propose(&x.f.store, &x.fs, entry, x.entries, x.open, &reads)
	defer delete(got)
	defer delete(jumps)
	testing.expectf(t, slice.equal(jumps[:], want), "jump targets for 0x%x: %x, want %x", entry, jumps, want, loc = loc)
}

// add_derived refuses a guess if its producer has read a Function_Entry fact.
@(private = "file")
expect_no_entry_reads :: proc(t: ^testing.T, reads: ^facts.Read_Set, loc := #caller_location) {
	testing.expect_value(t, reads.kinds, bit_set[facts.Kind]{}, loc = loc)
	for key in reads.points do testing.expect(t, key.kind != .Function_Entry, "read a Function_Entry fact", loc = loc)
}

// No function has a guess. `jumps` are targets the function at `entry` must jump to, so that
// the test cannot pass because the program is not what it should be.
@(private = "file")
expect_no_guesses :: proc(t: ^testing.T, x: ^Prog, entry: u64, jumps: []u64, loc := #caller_location) {
	i, ok := x.p.index[entry]
	if !testing.expectf(t, ok, "no function at 0x%x", entry, loc = loc) do return
	testing.expectf(t, slice.equal(x.p.list[i].jumps[:], jumps), "function 0x%x: jumps %x, want %x", entry, x.p.list[i].jumps, jumps, loc = loc)
	for f in x.p.list do expect_guesses(t, x, f.entry, {}, loc)
}

@(private = "file")
expect_none_in :: proc(t: ^testing.T, words: []u16, jumps: []u64, base := BASE, loc := #caller_location) {
	x: Prog
	prog_init(t, &x, words, {base}, base, loc = loc)
	defer prog_destroy(&x)
	expect_no_guesses(t, &x, base, jumps, loc)
}

@(private = "file")
add_targets :: proc(t: ^testing.T, x: ^Prog, addr: u64, targets: []u64, loc := #caller_location) {
	_, err := facts.set_user(&x.fs, facts.make_key(.Jump_Targets, facts.code(addr)), facts.Targets{addrs = targets, complete = true})
	testing.expect_value(t, err, facts.Error.None, loc = loc)
}

// mutual.c of the corpus: is_odd at 0xa6 and is_even at 0xb4 tail-call each other, and only
// is_even is called. The code of avr-gcc for atmega328p, then a caller at 0xc2.
@(private = "file")
IS_ODD_O2 := [?]u16{
	0x9700, 0xF411, 0xE080, 0x9508, 0x9701, 0x940C, 0x005A, // is_odd, ends with jmp 0xb4
	0x9700, 0xF411, 0xE081, 0x9508, 0x9701, 0x940C, 0x0053, // is_even, ends with jmp 0xa6
	0x940E, 0x005A, 0x9508, // call 0xb4; ret
}

@(private = "file")
IS_ODD_OS := [?]u16{
	0x9700, 0xF019, 0x9701, 0x940C, 0x005A, 0xE080, 0x9508,
	0x9700, 0xF019, 0x9701, 0x940C, 0x0053, 0xE081, 0x9508,
	0x940E, 0x005A, 0x9508,
}

@(test)
tail_guess_is_odd_o2 :: proc(t: ^testing.T) {
	x: Prog
	prog_init(t, &x, IS_ODD_O2[:], {0xc2}, base = 0xa6)
	defer prog_destroy(&x)
	testing.expect_value(t, len(x.p.list), 2)
	expect_guesses(t, &x, 0xb4, {{0xbe, 0xa6}})
	expect_guesses(t, &x, 0xc2, {})
}

@(test)
tail_guess_is_odd_os :: proc(t: ^testing.T) {
	x: Prog
	prog_init(t, &x, IS_ODD_OS[:], {0xc2}, base = 0xa6)
	defer prog_destroy(&x)
	testing.expect_value(t, len(x.p.list), 2)
	expect_guesses(t, &x, 0xb4, {{0xba, 0xa6}})
	expect_guesses(t, &x, 0xc2, {})
}

// The guess must not depend on whether it has become an entry already.
@(test)
tail_guess_ignores_guessed_entries :: proc(t: ^testing.T) {
	x: Prog
	prog_init(t, &x, IS_ODD_O2[:], {0xc2, 0xa6}, base = 0xa6)
	defer prog_destroy(&x)
	testing.expect_value(t, len(x.p.list), 3)
	// Known for another reason: an ordinary tail call.
	expect_guesses(t, &x, 0xb4, {})
	// Known only as a guess, so the caller leaves it out.
	delete_key(&x.entries, 0xa6)
	expect_guesses(t, &x, 0xb4, {{0xbe, 0xa6}})
}

@(test)
tail_guess_chain :: proc(t: ^testing.T) {
	{
		// 0x100  F:  nop
		// 0x102      jmp T
		// 0x108  T:  nop
		// 0x10a      jmp T2
		// 0x110  T2: ret
		x: Prog
		prog_init(t, &x, {0x0000, 0x940C, 0x0084, 0xFFFF, 0x0000, 0x940C, 0x0088, 0xFFFF, 0x9508}, {0x100})
		defer prog_destroy(&x)
		expect_guesses(t, &x, 0x100, {{0x102, 0x108}, {0x10a, 0x110}})
		expect_guesses(t, &x, 0x108, {}) // no known entry, so F has to find T2
	}
	// Reached in another order than the addresses have.
	// 0x100  T:  nop
	// 0x102      rjmp T2
	// 0x106  F:  nop
	// 0x108      rjmp T
	// 0x10c  T2: ret
	x: Prog
	prog_init(t, &x, {0x0000, 0xC004, 0xFFFF, 0x0000, 0xCFFB, 0xFFFF, 0x9508}, {0x106})
	defer prog_destroy(&x)
	expect_guesses(t, &x, 0x106, {{0x102, 0x10c}, {0x108, 0x100}})
}

// Whether T2 is an entry decides about a guess, but once T is an entry, the function F has no
// jump to T2 any more: the caller has to watch the jumps propose lists, not Function.jumps.
@(test)
tail_guess_lists_the_jumps_it_depends_on :: proc(t: ^testing.T) {
	// tail_guess_chain's program: F at 0x100 jumps to T at 0x108, T to T2 at 0x110.
	words := [?]u16{0x0000, 0x940C, 0x0084, 0xFFFF, 0x0000, 0x940C, 0x0088, 0xFFFF, 0x9508}
	x: Prog
	prog_init(t, &x, words[:], {0x100, 0x108, 0x110})
	defer prog_destroy(&x)
	testing.expect(t, slice.equal(x.p.list[x.p.index[0x100]].jumps[:], []u64{0x108}))

	delete_key(&x.entries, 0x108) // only guessed
	expect_guesses(t, &x, 0x100, {{0x102, 0x108}})
	expect_guess_jumps(t, &x, 0x100, {0x108, 0x110})
	delete_key(&x.entries, 0x110)
	expect_guesses(t, &x, 0x100, {{0x102, 0x108}, {0x10a, 0x110}})
	expect_guess_jumps(t, &x, 0x100, {0x108, 0x110})
	// T proposes nothing whatever T2 is.
	expect_guess_jumps(t, &x, 0x108, {})
}

@(test)
tail_guess_lists_jumps_without_guesses :: proc(t: ^testing.T) {
	{
		// 0x100  breq 0x106
		// 0x102  nop
		// 0x104  rjmp 0x10c
		// 0x106  nop
		// 0x108  rjmp 0x10e
		// 0x10c  ijmp
		// 0x10e  ret
		// Open, but closed once 0x10c is a closed function's entry.
		x: Prog
		prog_init(t, &x, {0xF011, 0x0000, 0xC003, 0x0000, 0xC002, 0xFFFF, 0x9409, 0x9508}, {0x100})
		defer prog_destroy(&x)
		expect_guesses(t, &x, 0x100, {})
		expect_guess_jumps(t, &x, 0x100, {0x10c, 0x10e})
		x.entries[0x10c] = true
		expect_guesses(t, &x, 0x100, {})
		expect_guess_jumps(t, &x, 0x100, {0x10c, 0x10e})
		x.open[0x10c] = false
		expect_guesses(t, &x, 0x100, {{0x108, 0x10e}})
		expect_guess_jumps(t, &x, 0x100, {0x10c, 0x10e})
	}
	{
		// A loop: no jump is a candidate.
		x: Prog
		prog_init(t, &x, {0x958A, 0xF009, 0xCFFD, 0x9508}, {0x100})
		defer prog_destroy(&x)
		expect_guess_jumps(t, &x, 0x100, {0x100})
	}
	// A stub has no guesses whatever is behind it.
	// 0x100  rjmp 0x104
	// 0x104  nop
	// 0x106  rjmp 0x10a
	// 0x10a  ret
	x: Prog
	prog_init(t, &x, {0xC001, 0xFFFF, 0x0000, 0xC001, 0xFFFF, 0x9508}, {0x100})
	defer prog_destroy(&x)
	expect_guesses(t, &x, 0x100, {})
	expect_guess_jumps(t, &x, 0x100, {})
}

// The scratch memory of one call must grow with the size of the function, not its square. One
// loop at the start and then many if/elses: no jump is a guess.
@(test)
tail_guess_scratch_is_linear :: proc(t: ^testing.T) {
	scratch :: proc(t: ^testing.T, blocks: int) -> uint {
		words := make([dynamic]u16)
		defer delete(words)
		// ldi r24, 0; rjmp test; body: nop; test: dec r24; brne body
		append(&words, 0xE080, 0xC001, 0x0000, 0x958A, 0xF7E9)
		// breq else; ldi r24, 0; rjmp join; else: ldi r24, 0; join: nop
		for _ in 0 ..< blocks do append(&words, 0xF011, 0xE080, 0xC001, 0xE080, 0x0000)
		append(&words, 0x9508)
		x: Prog
		prog_init(t, &x, words[:], {BASE})
		defer prog_destroy(&x)

		arena: virtual.Arena
		if !testing.expect(t, virtual.arena_init_growing(&arena) == nil) do return 0
		defer virtual.arena_destroy(&arena)
		context.temp_allocator = virtual.arena_allocator(&arena)
		expect_guesses(t, &x, BASE, {})
		return arena.total_used
	}
	small, large := scratch(t, 50), scratch(t, 200)
	testing.expectf(t, small > 0 && large < 8 * small, "%d bytes for 50 blocks, %d for 200", small, large)
}

// Rule 7 forbids the instruction after the jump, unless it is the target.
@(test)
tail_guess_next_instruction :: proc(t: ^testing.T) {
	// 0x100  nop
	// 0x102  rjmp 0x104
	// 0x104  ret
	x: Prog
	prog_init(t, &x, {0x0000, 0xC000, 0x9508}, {0x100})
	defer prog_destroy(&x)
	expect_guesses(t, &x, 0x100, {{0x102, 0x104}})
}

@(test)
tail_guess_skips_rotated_loop :: proc(t: ^testing.T) {
	// __do_copy_data of avr-gcc: the jump goes to the test, the loop body follows the jump.
	expect_none_in(t, {
		0xE011, 0xE0A0, 0xE0B1, 0xE5E2, 0xE0F1,
		0xC002,         // 0x10a  rjmp 0x110
		0x9005, 0x920D, // 0x10c  body
		0x30A2, 0x07B1, // 0x110  test
		0xF7D9,         // 0x114  brne 0x10c
		0x9508,
	}, {0x110})
	// The same with a jump of two words.
	// 0x100  nop
	// 0x102  jmp 0x108
	// 0x106  nop          (body)
	// 0x108  dec r24      (test)
	// 0x10a  brne 0x106
	// 0x10c  ret
	expect_none_in(t, {0x0000, 0x940C, 0x0084, 0x0000, 0x958A, 0xF7E9, 0x9508}, {0x108})
}

@(test)
tail_guess_skips_loop_back_jump :: proc(t: ^testing.T) {
	// 0x100  dec r24
	// 0x102  breq 0x106
	// 0x104  rjmp 0x100    (the function's own entry)
	// 0x106  ret
	expect_none_in(t, {0x958A, 0xF009, 0xCFFD, 0x9508}, {0x100})
	// 0x100  nop
	// 0x102  dec r24
	// 0x104  breq 0x10c
	// 0x106  nop
	// 0x108  rjmp 0x102
	// 0x10c  ret
	expect_none_in(t, {0x0000, 0x958A, 0xF019, 0x0000, 0xCFFC, 0xFFFF, 0x9508}, {0x102})
}

@(test)
tail_guess_skips_in_function_forward_jump :: proc(t: ^testing.T) {
	// An if/else: the join is also reached by falling through.
	// 0x100  breq 0x106
	// 0x102  ldi r24, 0
	// 0x104  rjmp 0x108
	// 0x106  ldi r24, 0
	// 0x108  ret
	expect_none_in(t, {0xF011, 0xE080, 0xC001, 0xE080, 0x9508}, {0x108})
	// An epilogue only reached by jumps, so leaving out both at once would hide it.
	// 0x100  breq 0x106
	// 0x102  nop
	// 0x104  rjmp 0x10c
	// 0x106  nop
	// 0x108  rjmp 0x10c
	// 0x10c  ret
	expect_none_in(t, {0xF011, 0x0000, 0xC003, 0x0000, 0xC001, 0xFFFF, 0x9508}, {0x10c})
}

@(test)
tail_guess_skips_block_that_comes_back :: proc(t: ^testing.T) {
	// 0x100  breq 0x106
	// 0x102  nop
	// 0x104  rjmp 0x10c
	// 0x106  nop
	// 0x108  ret
	// 0x10c  nop
	// 0x10e  rjmp 0x108
	expect_none_in(t, {0xF011, 0x0000, 0xC003, 0x0000, 0x9508, 0xFFFF, 0x0000, 0xCFFC}, {0x108, 0x10c})
}

@(test)
tail_guess_skips_long_branch :: proc(t: ^testing.T) {
	// 0x100  brne or a skip, to 0x104
	// 0x102  rjmp 0x108
	// 0x104  ret
	// 0x108  ret
	for first in ([]u16{
		0xF409, // brne .+2
		0xF009, // breq .+2
		0xFF80, // sbrs r24, 0
		0xFD80, // sbrc r24, 0
		0x9B00, // sbis 0x00, 0
		0x9900, // sbic 0x00, 0
		0x1389, // cpse r24, r25
	}) {
		expect_none_in(t, {first, 0xC002, 0x9508, 0xFFFF, 0x9508}, {0x108})
	}
	// 0x100  sbrs r24, 0
	// 0x102  jmp 0x10a
	// 0x106  ret
	// 0x10a  ret
	expect_none_in(t, {0xFF80, 0x940C, 0x0085, 0x9508, 0xFFFF, 0x9508}, {0x10a})
}

@(test)
tail_guess_skips_interleaved_code :: proc(t: ^testing.T) {
	// 0x100  breq 0x10a
	// 0x102  nop
	// 0x104  rjmp 0x108
	// 0x108  ret    (between two parts of the function)
	// 0x10a  nop
	// 0x10c  ret
	expect_none_in(t, {0xF021, 0x0000, 0xC001, 0xFFFF, 0x9508, 0x0000, 0x9508}, {0x108})
	// The target is outside, but not all of its code.
	// 0x100  breq 0x10a
	// 0x102  nop
	// 0x104  rjmp 0x10e
	// 0x108  ret
	// 0x10a  nop
	// 0x10c  ret
	// 0x10e  breq 0x108
	// 0x110  ret
	expect_none_in(t, {0xF021, 0x0000, 0xC004, 0xFFFF, 0x9508, 0x0000, 0x9508, 0xF3E1, 0x9508}, {0x10e})
}

@(test)
tail_guess_skips_stubs :: proc(t: ^testing.T) {
	// 0x00  jmp 0x10    (reset)
	// 0x04  jmp 0x20
	// 0x08  jmp 0x24
	// 0x10  ldi r17, 1
	// 0x12  call 0x1c
	// 0x16  jmp 0x1e
	// 0x1c  ret         (main)
	// 0x1e  rjmp 0x1e   (_exit)
	// 0x20  nop         (interrupt handler)
	// 0x22  reti
	// 0x24  jmp 0x00    (__bad_interrupt)
	words := [?]u16{
		0x940C, 0x0008, 0x940C, 0x0010, 0x940C, 0x0012, 0xFFFF, 0xFFFF,
		0xE011, 0x940E, 0x000E, 0x940C, 0x000F, 0xFFFF, 0x9508, 0xCFFF,
		0x0000, 0x9518, 0x940C, 0x0000,
	}
	{
		x: Prog
		prog_init(t, &x, words[:], {0x00, 0x04, 0x08}, base = 0)
		defer prog_destroy(&x)
		expect_no_guesses(t, &x, 0x00, {0x10, 0x1e})
	}
	// Without the reset entry, 0 is only reached through a slot.
	x: Prog
	prog_init(t, &x, words[:], {0x04, 0x08}, base = 0)
	defer prog_destroy(&x)
	expect_no_guesses(t, &x, 0x08, {0x00, 0x10, 0x1e, 0x24})
}

// 0x100  breq 0x106
// 0x102  nop
// 0x104  rjmp 0x10e    (another function)
// 0x106  nop
// 0x108  rjmp 0x10c
// 0x10c  ret
// 0x10e  the other function
@(private = "file")
two_tail_calls :: proc(other: u16) -> [8]u16 {
	return {0xF011, 0x0000, 0xC004, 0x0000, 0xC001, 0xFFFF, 0x9508, other}
}

@(test)
tail_guess_skips_open_functions :: proc(t: ^testing.T) {
	IJMP :: 0x9409
	// 0x100  breq 0x106
	// 0x102  nop
	// 0x104  ijmp
	// 0x106  nop
	// 0x108  rjmp 0x10c
	// 0x10c  ret
	expect_none_in(t, {0xF011, 0x0000, IJMP, 0x0000, 0xC001, 0xFFFF, 0x9508}, {0x10c})
	// The same with something that cannot be lifted instead of the ijmp.
	expect_none_in(t, {0xF011, 0x0000, 0xFFFF, 0x0000, 0xC001, 0xFFFF, 0x9508}, {0x10c})

	{
		words := two_tail_calls(IJMP)
		x: Prog
		prog_init(t, &x, words[:], {0x100, 0x10e})
		defer prog_destroy(&x)
		expect_no_guesses(t, &x, 0x100, {0x10c, 0x10e})
	}
	// Closed, but not if the tail-called function is unknown.
	words := two_tail_calls(0x9508)
	x: Prog
	prog_init(t, &x, words[:], {0x100, 0x10e})
	defer prog_destroy(&x)
	expect_guesses(t, &x, 0x100, {{0x108, 0x10c}})
	delete_key(&x.open, 0x10e)
	expect_no_guesses(t, &x, 0x100, {0x10c, 0x10e})
}

// Control comes back from a call, whatever the callee does before.
@(test)
tail_guess_allows_calls_to_open_functions :: proc(t: ^testing.T) {
	// 0x100  rcall 0x10a
	// 0x102  nop
	// 0x104  rjmp 0x108
	// 0x108  ret
	// 0x10a  ijmp
	x: Prog
	prog_init(t, &x, {0xD004, 0x0000, 0xC001, 0xFFFF, 0x9508, 0x9409}, {0x100})
	defer prog_destroy(&x)
	testing.expect(t, x.open[0x10a])
	expect_guesses(t, &x, 0x100, {{0x104, 0x108}})
}

@(test)
tail_guess_skips_fact_jump_targets :: proc(t: ^testing.T) {
	{
		// 0x100  nop
		// 0x102  ijmp   -> 0x106
		// 0x106  ret
		x: Prog
		prog_init(t, &x, {0x0000, 0x9409, 0xFFFF, 0x9508}, {0x100})
		defer prog_destroy(&x)
		add_targets(t, &x, 0x102, {0x106})
		recompose(&x)
		testing.expect(t, !x.open[0x100])
		expect_no_guesses(t, &x, 0x100, {0x106})
	}
	// It is still a way in, which rules out the constant jump.
	// 0x100  breq 0x106
	// 0x102  nop
	// 0x104  rjmp 0x10c
	// 0x106  nop
	// 0x108  ijmp   -> 0x10c
	// 0x10c  ret
	x: Prog
	prog_init(t, &x, {0xF011, 0x0000, 0xC003, 0x0000, 0x9409, 0xFFFF, 0x9508}, {0x100})
	defer prog_destroy(&x)
	add_targets(t, &x, 0x108, {0x10c})
	recompose(&x)
	expect_no_guesses(t, &x, 0x100, {0x10c})
}

@(test)
tail_guess_skips_overlap :: proc(t: ^testing.T) {
	// 0x100  lds r24, 0x9508    (the second word is a ret)
	// 0x104  nop
	// 0x106  rjmp 0x102
	expect_none_in(t, {0x9180, 0x9508, 0x0000, 0xCFFD}, {0x102})
	// The same with the last instruction of the function.
	// 0x300  breq 0x308
	// 0x302  nop
	// 0x304  rjmp 0x30a
	// 0x308  jmp 0x300     (the second word is movw r16, r0)
	// 0x30c  ret
	expect_none_in(t, {0xF019, 0x0000, 0xC002, 0xFFFF, 0x940C, 0x0180, 0x9508}, {0x300, 0x30a}, base = 0x300)

	// The target starts before the function, but its second word is the function's first.
	// 0x2f0  jmp 0x300
	// 0x2f2  movw r16, r0    (entry)
	// 0x2f4  nop
	// 0x2f6  rjmp 0x2f0
	// 0x300  ret             (entry)
	x: Prog
	prog_init(t, &x, {0x940C, 0x0180, 0x0000, 0xCFFC, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0x9508}, {0x2f2, 0x300}, base = 0x2f0)
	defer prog_destroy(&x)
	expect_no_guesses(t, &x, 0x2f2, {0x2f0, 0x300})
}

@(test)
tail_guess_skips_epilogue :: proc(t: ^testing.T) {
	// An endless loop with one return in it. The registers are restored behind the only jump
	// there, so rules 1 to 7 hold.
	// 0x100  push r28
	// 0x102  dec r24
	// 0x104  brne 0x10a
	// 0x106  nop
	// 0x108  rjmp 0x10e
	// 0x10a  nop
	// 0x10c  rjmp 0x102
	// 0x10e  pop r28
	// 0x110  ret
	expect_none_in(t, {0x93CF, 0x958A, 0xF411, 0x0000, 0xC002, 0x0000, 0xCFFA, 0x91CF, 0x9508}, {0x102, 0x10e})
}

// Rule 8, with a function that is nothing but `nop; rjmp target`.
@(test)
tail_guess_stack :: proc(t: ^testing.T) {
	NOP      :: 0x0000
	RET      :: 0x9508
	PUSH_R28 :: 0x93CF
	PUSH_R29 :: 0x93DF
	POP_R28  :: 0x91CF
	POP_R29  :: 0x91DF
	DEC_R24  :: 0x958A
	BREQ_1   :: 0xF009 // over the next instruction
	Row :: struct {
		name:   string,
		target: []u16, // at 0x106
		guess:  bool,
	}
	for row in ([]Row{
		{"pushes and pops", {PUSH_R28, PUSH_R29, POP_R29, POP_R28, RET}, true},
		{"one pop too many", {PUSH_R28, POP_R28, POP_R29, RET}, false},
		{"returns with something pushed", {PUSH_R28, RET}, true},
		{"reti", {PUSH_R28, POP_R28, 0x9518}, true},
		{"tail-calls the function itself", {POP_R28, 0xCFFB}, false},

		{"balanced branch", {BREQ_1, NOP, PUSH_R28, BREQ_1, NOP, POP_R28, RET}, true},
		// The deeper way into the join comes last, or first.
		{"pop on the way not taken", {PUSH_R28, BREQ_1, POP_R28, POP_R28, RET}, false},
		{"pop on the way taken", {PUSH_R28, 0xF011, NOP, 0xC001, POP_R28, POP_R28, RET}, false},
		{"pop at depth 0 on one way only", {BREQ_1, POP_R28, RET}, false},

		{"loop that pushes", {PUSH_R28, DEC_R24, 0xF7E9, RET}, true},
		{"loop that pushes, one pop", {PUSH_R28, DEC_R24, 0xF7E9, POP_R28, RET}, true},
		{"loop that pops", {PUSH_R28, PUSH_R28, PUSH_R28, POP_R28, DEC_R24, 0xF7E9, RET}, false},
		{"loop that pushes and pops", {PUSH_R28, POP_R28, DEC_R24, 0xF7E1, RET}, true},

		// rcall to a ret behind the target's own
		{"call", {PUSH_R28, 0xD002, POP_R28, RET, RET}, true},
		{"call, then a pop", {0xD002, POP_R28, RET, RET}, false},

		{"reads SP", {PUSH_R28, 0xB7CD, 0xB7DE, POP_R28, RET}, true},
		{"writes SPL", {PUSH_R28, 0xBFCD, RET}, false},
		{"writes SPH", {PUSH_R28, 0xBFDE, RET}, false},
		{"writes SPL with sts", {PUSH_R28, 0x93C0, 0x005D, RET}, false},
	}) {
		words := make([dynamic]u16)
		defer delete(words)
		append(&words, NOP, 0xC001, 0xFFFF) // rjmp 0x106
		append(&words, ..row.target)
		x: Prog
		prog_init(t, &x, words[:], {0x100})
		defer prog_destroy(&x)
		reads: facts.Read_Set
		facts.read_set_init(&reads)
		defer facts.read_set_destroy(&reads)
		got, jumps := functions.propose(&x.f.store, &x.fs, 0x100, x.entries, x.open, &reads)
		defer delete(got)
		defer delete(jumps)
		testing.expectf(t, slice.contains(jumps[:], 0x106), "%s: no jump to the target", row.name)
		want: []functions.Guess = {{0x102, 0x106}}
		testing.expectf(t, slice.equal(got[:], row.guess ? want : {}), "%s: guesses %x", row.name, got)
	}

	// The first target pushes what the second one pops: only the second one is no function.
	// 0x100  nop
	// 0x102  rjmp 0x106
	// 0x106  push r28
	// 0x108  rjmp 0x10c
	// 0x10c  pop r28
	// 0x10e  ret
	x: Prog
	prog_init(t, &x, {NOP, 0xC001, 0xFFFF, PUSH_R28, 0xC001, 0xFFFF, POP_R28, RET}, {0x100})
	defer prog_destroy(&x)
	expect_guesses(t, &x, 0x100, {{0x102, 0x106}})
}

// Two `rcall .+0` push two return addresses that nothing uses, and pops release them.
@(test)
tail_guess_counts_stack_reserved_with_calls :: proc(t: ^testing.T) {
	for pc_bytes in ([]u8{2, 3}) {
		cfg := avr.DEFAULT_CONFIG
		cfg.profile.pc_bytes = pc_bytes
		reserved := 2 * int(pc_bytes)
		for pops in reserved - 1 ..= reserved + 1 {
			// 0x100  nop
			// 0x102  rjmp 0x106
			// 0x106  rcall 0x108
			// 0x108  rcall 0x10a
			// 0x10a  pop r0, `pops` times
			//        ret
			words := make([dynamic]u16)
			defer delete(words)
			append(&words, 0x0000, 0xC001, 0xFFFF, 0xD000, 0xD000)
			for _ in 0 ..< pops do append(&words, 0x900F)
			append(&words, 0x9508)
			x: Prog
			prog_init(t, &x, words[:], {0x100}, cfg = cfg)
			defer prog_destroy(&x)
			want: []functions.Guess = {{0x102, 0x106}}
			expect_guesses(t, &x, 0x100, pops <= reserved ? want : {})
			expect_guess_jumps(t, &x, 0x100, {0x106, 0x108, 0x10a})

			// With a function at 0x10a, the second one is a call, and the callee pops its own
			// return address.
			x.entries[0x10a] = true
			expect_guesses(t, &x, 0x100, pops <= int(pc_bytes) ? want : {})
			expect_guess_jumps(t, &x, 0x100, {0x106, 0x108, 0x10a})
		}
	}
}

@(test)
stack_effect_of_avr_instructions :: proc(t: ^testing.T) {
	three_bytes := avr.DEFAULT_CONFIG
	three_bytes.profile.pc_bytes = 3
	Row :: struct {
		word:   u16,
		pushed: [2]i64, // with 2 and 3 byte return addresses
		known:  bool,
	}
	for row in ([]Row{
		{0x0000, {0, 0}, true},   // nop
		{0x93CF, {1, 1}, true},   // push r28
		{0x91CF, {-1, -1}, true}, // pop r28
		{0xD002, {2, 3}, true},   // rcall
		{0x9509, {2, 3}, true},   // icall
		{0x9508, {-2, -3}, true}, // ret
		{0x9518, {-2, -3}, true}, // reti
		{0xB7CD, {0, 0}, true},   // in r28, SPL
		{0xBFCD, {0, 0}, false},  // out SPL, r28
		{0xBFDE, {0, 0}, false},  // out SPH, r29
	}) {
		for cfg, i in ([]avr.Config{avr.DEFAULT_CONFIG, three_bytes}) {
			f: Fixture
			fixture_init(&f, {row.word}, cfg)
			defer fixture_destroy(&f)
			idx, ok := blocks.get(&f.store, BASE)
			testing.expect(t, ok)
			pushed, known := functions.stack_effect(f.fe.arch, blocks.instr_ops(&f.store, idx))
			testing.expectf(t, pushed == row.pushed[i] && known == row.known, "%04x: %d %v", row.word, pushed, known)
		}
	}
}

// Shapes AVR does not have, on a stack pointer with a lower half of its own.
@(test)
stack_effect_of_other_shapes :: proc(t: ^testing.T) {
	registers := [?]arch.Register{
		{name = "sp", bits = 32, parent = arch.REG_NONE},
		{name = "spl", bits = 16, parent = 0},
		{name = "fp", bits = 32, parent = arch.REG_NONE},
	}
	a := arch.Architecture{registers = registers[:], stack_pointer = 0}
	SP, SPL, FP := ir.reg(0, 32), ir.reg(1, 16), ir.reg(2, 32)
	T0 := ir.Operand{kind = .Temp, bits = 32, index = 0}
	T1 := ir.Operand{kind = .Temp, bits = 32, index = 1}
	n :: proc(v: i64) -> ir.Operand { return ir.imm(u64(v), 32) }
	Row :: struct {
		name:   string,
		ops:    []ir.Op,
		pushed: i64,
		known:  bool,
	}
	for row in ([]Row{
		{"none", {}, 0, true},
		{"constant first", {{code = .Add, dst = SP, a = n(8), b = SP}}, -8, true},
		{"add a negative constant", {{code = .Add, dst = SP, a = SP, b = n(-8)}}, 8, true},
		{"twice", {{code = .Sub, dst = SP, a = SP, b = n(4)}, {code = .Sub, dst = SP, a = SP, b = n(4)}}, 8, true},
		{"back to the old value", {{code = .Copy, dst = T0, a = SP}, {code = .Sub, dst = SP, a = SP, b = n(4)}, {code = .Copy, dst = SP, a = T0}}, 0, true},
		{"through two temporaries", {{code = .Sub, dst = T0, a = SP, b = n(4)}, {code = .Sub, dst = T1, a = T0, b = n(4)}, {code = .Copy, dst = SP, a = T1}}, 8, true},
		{"another register changes", {{code = .Copy, dst = FP, a = SP}}, 0, true},
		{"another register", {{code = .Copy, dst = SP, a = FP}}, 0, false},
		{"another register plus a constant", {{code = .Add, dst = SP, a = FP, b = n(4)}}, 0, false},
		{"a constant", {{code = .Copy, dst = SP, a = n(4)}}, 0, false},
		{"minus itself", {{code = .Sub, dst = SP, a = n(4), b = SP}}, 0, false},
		{"minus a register", {{code = .Sub, dst = SP, a = SP, b = FP}}, 0, false},
		{"plus a register", {{code = .Add, dst = SP, a = SP, b = FP}}, 0, false},
		{"aligned", {{code = .And, dst = SP, a = SP, b = n(-16)}}, 0, false},
		{"undefined", {{code = .Undefined, dst = SP}}, 0, false},
		{"a part", {{code = .Copy, dst = SPL, a = ir.imm(0, 16)}}, 0, false},
		{"a part, then a push", {{code = .Copy, dst = SPL, a = ir.imm(0, 16)}, {code = .Sub, dst = SP, a = SP, b = n(4)}}, 0, false},
		{"skipped by a branch", {{code = .Branch, a = ir.imm(1, 1), b = n(0)}, {code = .Sub, dst = SP, a = SP, b = n(4)}}, 0, false},
		{"before a branch", {{code = .Sub, dst = SP, a = SP, b = n(4)}, {code = .Branch, a = ir.imm(1, 1), b = n(0)}}, 4, true},
	}) {
		pushed, known := functions.stack_effect(&a, row.ops)
		testing.expectf(t, pushed == row.pushed && known == row.known, "%s: %d %v", row.name, pushed, known)
	}
	a.stack_pointer = arch.REG_NONE
	_, known := functions.stack_effect(&a, nil)
	testing.expect(t, !known)
}

// A fact that changes a walk must make the guesses stale, an entry must not.
@(test)
tail_guess_records_its_reads :: proc(t: ^testing.T) {
	no_return :: proc(entry: u64) -> facts.Key { return facts.make_key(.No_Return, facts.function(entry)) }
	{
		// 0x100  rcall 0x10a
		// 0x102  nop
		// 0x104  rjmp 0x108
		// 0x108  ret
		// 0x10a  ret
		x: Prog
		prog_init(t, &x, {0xD004, 0x0000, 0xC001, 0xFFFF, 0x9508, 0x9508}, {0x100})
		defer prog_destroy(&x)
		reads: facts.Read_Set
		facts.read_set_init(&reads)
		defer facts.read_set_destroy(&reads)
		got, jumps := functions.propose(&x.f.store, &x.fs, 0x100, x.entries, x.open, &reads)
		defer delete(got)
		defer delete(jumps)
		testing.expect(t, slice.equal(got[:], []functions.Guess{{0x104, 0x108}}))
		testing.expect_value(t, len(reads.points), 1)
		testing.expect(t, no_return(0x10a) in reads.points)

		_, err := facts.set_user(&x.fs, facts.make_key(.Function_Entry, facts.code(0x108)), facts.Entry_Info{is_entry = true})
		testing.expect_value(t, err, facts.Error.None)
		testing.expect(t, !facts.is_stale(&x.fs, &reads))
		_, err = facts.set_user(&x.fs, no_return(0x10a), facts.No_Return_Info{no_return = true})
		testing.expect_value(t, err, facts.Error.None)
		testing.expect(t, facts.is_stale(&x.fs, &reads))
		expect_guesses(t, &x, 0x100, {})
	}
	// is_odd jumps back to is_even. No rule asks whether is_even returns, so an answer to that
	// must not make its guesses stale.
	x: Prog
	prog_init(t, &x, IS_ODD_O2[:], {0xc2}, base = 0xa6)
	defer prog_destroy(&x)
	reads: facts.Read_Set
	facts.read_set_init(&reads)
	defer facts.read_set_destroy(&reads)
	got, jumps := functions.propose(&x.f.store, &x.fs, 0xb4, x.entries, x.open, &reads)
	defer delete(got)
	defer delete(jumps)
	testing.expect(t, slice.equal(got[:], []functions.Guess{{0xbe, 0xa6}}))
	testing.expect_value(t, len(reads.points), 0)
}

@(test)
function_open_follows_tail_calls :: proc(t: ^testing.T) {
	Row :: struct {
		calls:   []u64,
		tails:   []u64,
		unknown: bool,
		open:    bool,
	}
	// The entry of row i is i.
	rows := []Row{
		0  = {unknown = true, open = true},
		1  = {tails = {0}, open = true},
		2  = {tails = {1}, open = true},       // through several tail calls
		3  = {calls = {0}},                    // a plain call comes back
		4  = {tails = {3}},
		5  = {tails = {99}, open = true},      // no such function
		6  = {calls = {99}},
		7  = {tails = {8}},                    // a closed cycle
		8  = {tails = {7}},
		9  = {tails = {10}, open = true},      // an open one, from its last member
		10 = {tails = {11}, open = true},
		11 = {tails = {9, 0}, open = true},
		12 = {calls = {13}},                   // one SCC, but only 13 is open
		13 = {tails = {12}, unknown = true, open = true},
		14 = {calls = {15}, unknown = true, open = true}, // one SCC, open through the tail call
		15 = {tails = {14}, open = true},
	}
	p: functions.Program
	defer functions.program_destroy(&p)
	for row, i in rows {
		f := functions.Function{entry = u64(i), unknown_exit = row.unknown}
		for target in row.calls do append(&f.calls, functions.Call{target = target})
		for target in row.tails do append(&f.calls, functions.Call{target = target, tail = true})
		p.index[f.entry] = len(p.list)
		append(&p.list, f)
	}
	open := functions.function_open(&p)
	defer delete(open)
	testing.expect_value(t, len(open), len(rows))
	for row, i in rows {
		is_open, known := open[u64(i)]
		testing.expectf(t, known && is_open == row.open, "function %d: open is %v, want %v", i, is_open, row.open)
	}
}
