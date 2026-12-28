package tests

import "core:fmt"
import "core:log"
import "core:math/rand"
import "core:mem/virtual"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"
import "../src/arch"
import "../src/avr"
import "../src/blocks"
import "../src/facts"
import "../src/functions"
import "../src/tables"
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
	fixture_init(&x.f, words, cfg, base)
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
		{"plus a constant and a carry", {{code = .Add, dst = SP, a = SP, b = n(4), c = ir.imm(1, 1)}}, 0, false},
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

// --- guesses as facts, through functions.update -------------------------------------------
//
// `settle` (in no_return_test.odin) also compares every result with that of a new analysis, and
// the guesses with those `propose` gives without any guess in the store.

@(private = "file")
Expected_Guess :: struct {
	target: u64,
	note:   string,
}

// The facts for guessed entries are the ones in `want`, in any order. Disabled ones count.
@(private = "file")
expect_guess_facts :: proc(t: ^testing.T, x: ^Claim_Prog, want: []Expected_Guess, loc := #caller_location) {
	got := make([dynamic]Expected_Guess, context.temp_allocator)
	for f in guess_facts(x) {
		testing.expect_value(t, f.source, facts.Source.Heuristic, loc = loc)
		testing.expect_value(t, f.value.(facts.Entry_Info), facts.Entry_Info{is_entry = true}, loc = loc)
		append(&got, Expected_Guess{f.key.subject.addr, f.note})
	}
	slice.sort_by(got[:], proc(a, b: Expected_Guess) -> bool {
		return a.target < b.target || (a.target == b.target && a.note < b.note)
	})
	testing.expectf(t, slice.equal(got[:], want), "guess facts %v, want %v", got, want, loc = loc)
}

// The id of guess fact number `i`, in the order they were added.
@(private = "file")
guess_id :: proc(t: ^testing.T, x: ^Claim_Prog, i := 0, loc := #caller_location) -> facts.Fact_Id {
	list := guess_facts(x)
	if !testing.expect(t, i < len(list), "there are fewer guesses", loc = loc) do return 0
	return list[i].id
}

@(private = "file")
entry_key :: proc(addr: u64) -> facts.Key {
	return facts.make_key(.Function_Entry, facts.code(addr))
}

@(private = "file")
add_entry :: proc(t: ^testing.T, x: ^Claim_Prog, addr: u64, is_entry: bool, source: facts.Source, loc := #caller_location) -> facts.Fact_Id {
	id, err := facts.add(&x.fs, entry_key(addr), facts.Entry_Info{is_entry = is_entry}, source)
	testing.expect_value(t, err, facts.Error.None, loc = loc)
	return id
}

@(private = "file")
fn_at :: proc(x: ^Claim_Prog, entry: u64) -> functions.Function {
	i, ok := x.a.fns.index[entry]
	return ok ? x.a.fns.list[i] : {}
}

// IS_ODD_O2 and a function that has nothing to do with it, at 0xc8.
@(private = "file")
is_odd_init :: proc(t: ^testing.T, x: ^Claim_Prog, loc := #caller_location) {
	words := make([dynamic]u16, context.temp_allocator)
	append(&words, ..IS_ODD_O2[:])
	append(&words, 0x9508)
	claim_prog_init(t, x, words[:], {0xc2, 0xc8}, base = 0xa6, loc = loc)
}

@(private = "file")
IS_ODD_GUESS := [?]Expected_Guess{{0xa6, "tail call from 0x00be"}}

@(test)
tail_guess_adds_heuristic_entry :: proc(t: ^testing.T) {
	x: Claim_Prog
	is_odd_init(t, &x)
	defer claim_prog_destroy(&x)
	first := blocks.discover_facts(&x.f.store, &x.fs)
	blocks.discovery_destroy(&first)
	lifted := len(x.f.store.instrs)

	settle(t, &x)
	expect_guess_facts(t, &x, IS_ODD_GUESS[:])
	f, ok := facts.peek(&x.fs, entry_key(0xa6))
	testing.expect(t, ok && f.producer == x.a.guesser, "the guess does not win")
	expect_entries(t, &x, {0xa6, 0xb4, 0xc2, 0xc8})
	testing.expect(t, slice.equal(fn_at(&x, 0xa6).calls[:], []functions.Call{{0xb0, 0xb4, true}}))
	testing.expect(t, slice.equal(fn_at(&x, 0xb4).calls[:], []functions.Call{{0xbe, 0xa6, true}}))
	testing.expect_value(t, len(x.f.store.instrs), lifted)
	expect_claims(t, &x, {})

	recursive := 0
	for scc in x.a.graph.sccs do if scc.recursive {
		recursive += 1
		testing.expect(t, slice.equal(functions.scc_members(&x.a.graph, scc), []u32{0, 1}))
	}
	testing.expect_value(t, recursive, 1)

	sb := strings.builder_make(context.temp_allocator)
	for start in x.a.discovery.functions do if start.addr == 0xa6 do blocks.write_entry_reasons(&sb, &x.fs, start)
	testing.expect_value(t, strings.to_string(sb), " (Heuristic: tail call from 0x00be)")
}

@(test)
tail_guess_is_stable :: proc(t: ^testing.T) {
	{
		x: Claim_Prog
		is_odd_init(t, &x)
		defer claim_prog_destroy(&x)
		settle(t, &x)
		id := guess_id(t, &x)
		for change in 0 ..< 2 {
			if change == 1 do user_says(t, &x, 0xc8, false) // the first time, no fact changes
			settle(t, &x)
			testing.expect_value(t, len(x.a.built), 0)
			testing.expect_value(t, guess_id(t, &x), id)
		}
	}
	// Two functions guess the same entry. Each has a fact of its own.
	// 0x100  F: nop
	// 0x102     rjmp T
	// 0x104  G: nop
	// 0x106     rjmp T
	// 0x10a  T: ret
	x: Claim_Prog
	claim_prog_init(t, &x, {0x0000, 0xC003, 0x0000, 0xC001, 0xFFFF, 0x9508}, {0x100, 0x104})
	defer claim_prog_destroy(&x)
	both := [?]Expected_Guess{{0x10a, "tail call from 0x0102"}, {0x10a, "tail call from 0x0106"}}
	settle(t, &x)
	expect_guess_facts(t, &x, both[:])
	of_f, of_g := guess_id(t, &x), guess_id(t, &x, 1)
	for _ in 0 ..< 3 {
		user_says(t, &x, 0x104, false)
		settle(t, &x)
		testing.expect_value(t, guess_id(t, &x), of_f)
		testing.expect_value(t, guess_id(t, &x, 1), of_g)
	}
	// Without F the other one is enough.
	facts.retract(&x.fs, facts.winner(&x.fs, entry_key(0x100)))
	settle(t, &x)
	expect_guess_facts(t, &x, both[1:])
	testing.expect_value(t, guess_id(t, &x), of_g)
	expect_entries(t, &x, {0x104, 0x10a})
}

@(test)
tail_guess_user_noentry_wins :: proc(t: ^testing.T) {
	x: Claim_Prog
	is_odd_init(t, &x)
	defer claim_prog_destroy(&x)
	settle(t, &x)
	id := guess_id(t, &x)
	user := user_denies_entry(t, &x, 0xa6)
	settle(t, &x)
	expect_entries(t, &x, {0xb4, 0xc2, 0xc8})
	testing.expect_value(t, len(fn_at(&x, 0xb4).instrs), 12) // is_odd's code too
	testing.expect_value(t, guess_id(t, &x), id)
	sb := strings.builder_make(context.temp_allocator)
	facts.explain(&x.fs, entry_key(0xa6), &sb)
	testing.expect_value(t, strings.to_string(sb), "Function_Entry 0x00a6: User says not an entry; overrides Heuristic entry (tail call from 0x00be)")

	user_says(t, &x, 0xc8, false) // any change
	settle(t, &x)
	testing.expect_value(t, len(x.a.built), 0)
	testing.expect_value(t, guess_id(t, &x), id)

	facts.retract(&x.fs, user)
	settle(t, &x)
	expect_entries(t, &x, {0xa6, 0xb4, 0xc2, 0xc8})
	testing.expect_value(t, guess_id(t, &x), id)
}

@(test)
tail_guess_hidden_by_no_heuristic :: proc(t: ^testing.T) {
	x: Claim_Prog
	is_odd_init(t, &x)
	defer claim_prog_destroy(&x)
	add_entry(t, &x, 0xc6, true, .Heuristic) // stands for the vector table heuristic
	facts.set_source_enabled(&x.fs, .Heuristic, false)
	settle(t, &x)
	expect_entries(t, &x, {0xb4, 0xc2, 0xc8})
	expect_guess_facts(t, &x, IS_ODD_GUESS[:]) // there, but it does not count
	id := guess_id(t, &x)
	user_says(t, &x, 0xc8, false)
	settle(t, &x)
	testing.expect_value(t, len(x.a.built), 0)

	facts.set_source_enabled(&x.fs, .Heuristic, true)
	settle(t, &x)
	expect_entries(t, &x, {0xa6, 0xb4, 0xc2, 0xc6, 0xc8})
	facts.set_source_enabled(&x.fs, .Proven, false)
	settle(t, &x)
	expect_entries(t, &x, {0xa6, 0xb4, 0xc2, 0xc6, 0xc8})
	testing.expect_value(t, guess_id(t, &x), id)
	facts.set_source_enabled(&x.fs, .Heuristic, false)
	settle(t, &x)
	expect_entries(t, &x, {0xb4, 0xc2, 0xc8})
}

// `no_guesses` alone changes, no fact does, and still the next update notices.
@(test)
tail_guess_switched_off_and_on :: proc(t: ^testing.T) {
	x: Claim_Prog
	is_odd_init(t, &x)
	defer claim_prog_destroy(&x)
	add_entry(t, &x, 0xc6, true, .Heuristic) // stands for the vector table heuristic
	settle(t, &x)
	expect_entries(t, &x, {0xa6, 0xb4, 0xc2, 0xc6, 0xc8})
	proposed := x.a.proposed
	for _ in 0 ..< 2 {
		x.a.no_guesses = true
		testing.expect(t, !functions.is_up_to_date(&x.a, &x.fs), "the switch does not count as a change")
		settle(t, &x)
		testing.expect(t, functions.is_up_to_date(&x.a, &x.fs), "not up to date after an update")
		expect_guess_facts(t, &x, {})
		expect_entries(t, &x, {0xb4, 0xc2, 0xc6, 0xc8})
		testing.expect(t, slice.equal(x.a.built[:], []u64{0xb4}))
		testing.expect_value(t, len(fn_at(&x, 0xb4).instrs), 12) // is_odd's code too
		generation := x.fs.generation
		settle(t, &x)
		testing.expect_value(t, len(x.a.built), 0)
		testing.expect_value(t, x.fs.generation, generation)

		x.a.no_guesses = false
		testing.expect(t, !functions.is_up_to_date(&x.a, &x.fs), "the switch does not count as a change")
		settle(t, &x)
		expect_guess_facts(t, &x, IS_ODD_GUESS[:])
		expect_entries(t, &x, {0xa6, 0xb4, 0xc2, 0xc6, 0xc8})
		testing.expect(t, slice.equal(x.a.built[:], []u64{0xa6, 0xb4}))
	}
	testing.expect_value(t, x.a.proposed, proposed) // what was found before is still right

	// Facts that change while it is off count when it is on again.
	x.a.no_guesses = true
	settle(t, &x)
	facts.retract(&x.fs, facts.winner(&x.fs, entry_key(0xc2)))
	settle(t, &x)
	expect_entries(t, &x, {0xc6, 0xc8})
	x.a.no_guesses = false
	settle(t, &x)
	expect_guess_facts(t, &x, {})
	expect_entries(t, &x, {0xc6, 0xc8})
}

// With is_odd an entry for another reason, both jumps go to known entries. They stay tail calls.
@(test)
tail_guess_switch_keeps_other_tail_calls :: proc(t: ^testing.T) {
	x: Claim_Prog
	is_odd_init(t, &x)
	defer claim_prog_destroy(&x)
	x.a.no_guesses = true
	add_entry(t, &x, 0xa6, true, .Heuristic)
	settle(t, &x)
	expect_entries(t, &x, {0xa6, 0xb4, 0xc2, 0xc8})
	testing.expect(t, slice.equal(fn_at(&x, 0xa6).calls[:], []functions.Call{{0xb0, 0xb4, true}}))
	testing.expect(t, slice.equal(fn_at(&x, 0xb4).calls[:], []functions.Call{{0xbe, 0xa6, true}}))
}

@(test)
tail_guess_rebuilds_only_the_caller :: proc(t: ^testing.T) {
	x: Claim_Prog
	is_odd_init(t, &x)
	defer claim_prog_destroy(&x)
	settle(t, &x)
	// In the first update is_even was built with is_odd's code, and again without it.
	for f in x.a.fns.list do testing.expect_value(t, f.builds, f.entry == 0xb4 ? 2 : 1)

	facts.set_source_enabled(&x.fs, .Heuristic, false)
	settle(t, &x)
	testing.expect(t, slice.equal(x.a.built[:], []u64{0xb4}))
	facts.set_source_enabled(&x.fs, .Heuristic, true)
	settle(t, &x)
	testing.expect(t, slice.equal(x.a.built[:], []u64{0xa6, 0xb4}))
	testing.expect_value(t, fn_at(&x, 0xc2).builds, 1)
	testing.expect_value(t, fn_at(&x, 0xc8).builds, 1)
}

// No read set is stale when a guess is gone, and still the next update notices.
@(test)
tail_guess_retracted_by_others :: proc(t: ^testing.T) {
	x: Claim_Prog
	is_odd_init(t, &x)
	defer claim_prog_destroy(&x)
	settle(t, &x)
	first := guess_id(t, &x)
	facts.retract_by_producer(&x.fs, x.a.guesser)
	settle(t, &x)
	expect_guess_facts(t, &x, IS_ODD_GUESS[:])
	second := guess_id(t, &x)
	testing.expect(t, second != first)
	testing.expect_value(t, facts.retract(&x.fs, second), facts.Error.None)
	settle(t, &x)
	expect_guess_facts(t, &x, IS_ODD_GUESS[:])

	// A disabled one is kept, so that it can be enabled again.
	third := guess_id(t, &x)
	testing.expect_value(t, facts.disable(&x.fs, third), facts.Error.None)
	settle(t, &x)
	expect_entries(t, &x, {0xb4, 0xc2, 0xc8})
	expect_guess_facts(t, &x, IS_ODD_GUESS[:])
	testing.expect_value(t, facts.enable(&x.fs, third), facts.Error.None)
	settle(t, &x)
	expect_entries(t, &x, {0xa6, 0xb4, 0xc2, 0xc8})
	testing.expect_value(t, guess_id(t, &x), third)
}

@(test)
tail_guess_goes_with_its_function :: proc(t: ^testing.T) {
	x: Claim_Prog
	is_odd_init(t, &x)
	defer claim_prog_destroy(&x)
	settle(t, &x)
	// 0xc2 is what calls is_even.
	facts.retract(&x.fs, facts.winner(&x.fs, entry_key(0xc2)))
	settle(t, &x)
	expect_entries(t, &x, {0xc8})
	expect_guess_facts(t, &x, {})
}

// F jumps to T and T calls F. Once nobody else needs F, the two must not keep each other.
@(test)
tail_guess_does_not_support_itself :: proc(t: ^testing.T) {
	// 0x100  F: breq 0x106
	// 0x102     nop
	// 0x104     rjmp T
	// 0x106     ret
	// 0x108  T: rcall F
	// 0x10a     ret
	// 0x10c     ret       (unrelated)
	F, T :: u64(0x100), u64(0x108)
	x: Claim_Prog
	claim_prog_init(t, &x, {0xF011, 0x0000, 0xC001, 0x9508, 0xDFFB, 0x9508, 0x9508}, {F, 0x10c})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_guess_facts(t, &x, {{T, "tail call from 0x0104"}})
	expect_entries(t, &x, {F, T, 0x10c})
	facts.retract(&x.fs, facts.winner(&x.fs, entry_key(F)))
	settle(t, &x)
	expect_entries(t, &x, {0x10c})
	expect_guess_facts(t, &x, {})
}

// F's guess goes and G guesses the same entry: the same keys as before, but not a state that
// comes back. update must not think so and start again without the claims.
@(test)
tail_guess_changes_its_owner :: proc(t: ^testing.T) {
	// 0x100  F: nop
	// 0x102     rjmp T
	// 0x104  G: nop
	// 0x106     rjmp T
	// 0x108  L: rjmp L
	// 0x10a  T: ret
	L, T :: u64(0x108), u64(0x10a)
	x: Claim_Prog
	claim_prog_init(t, &x, {0x0000, 0xC003, 0x0000, 0xC001, 0xCFFF, 0x9508}, {0x100, L})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_guess_facts(t, &x, {{T, "tail call from 0x0102"}})
	expect_claims(t, &x, {L})
	claim, discoveries := claim_id(&x, L), x.a.discoveries
	facts.retract(&x.fs, facts.winner(&x.fs, entry_key(0x100)))
	add_entry(t, &x, 0x104, true, .Binary_Metadata)
	settle(t, &x)
	expect_guess_facts(t, &x, {{T, "tail call from 0x0106"}})
	testing.expect_value(t, claim_id(&x, L), claim)
	testing.expect_value(t, x.a.discoveries, discoveries + 2)
}

// What a guess depends on besides the facts read: which addresses are entries, also ones only
// the code of a guessed function jumps to, and which functions are open.
@(test)
tail_guess_is_looked_for_again :: proc(t: ^testing.T) {
	{
		// 0x100  F:  nop
		// 0x102      jmp T
		// 0x108  T:  nop
		// 0x10a      jmp T2
		// 0x110  T2: ret
		T, T2 :: u64(0x108), u64(0x110)
		chain := [?]Expected_Guess{{T, "tail call from 0x0102"}, {T2, "tail call from 0x010a"}}
		x: Claim_Prog
		claim_prog_init(t, &x, {0x0000, 0x940C, 0x0084, 0xFFFF, 0x0000, 0x940C, 0x0088, 0xFFFF, 0x9508}, {0x100})
		defer claim_prog_destroy(&x)
		settle(t, &x)
		expect_guess_facts(t, &x, chain[:])
		expect_entries(t, &x, {0x100, T, T2})
		testing.expect(t, slice.equal(fn_at(&x, 0x100).jumps[:], []u64{T}))

		user := add_entry(t, &x, T2, true, .User)
		settle(t, &x)
		expect_guess_facts(t, &x, chain[:1])
		facts.retract(&x.fs, user)
		settle(t, &x)
		expect_guess_facts(t, &x, chain[:])

		// T is an entry for another reason and finds T2 itself. The jump is the same.
		user = add_entry(t, &x, T, true, .User)
		settle(t, &x)
		expect_guess_facts(t, &x, chain[1:])
		facts.retract(&x.fs, user)
		settle(t, &x)
		expect_guess_facts(t, &x, chain[:])
	}
	{
		// The other function is an ijmp. Once its target is known, the first one is closed, but
		// it has not read that fact, and that the other one returns is no news.
		words := two_tail_calls(0x9409)
		x: Claim_Prog
		claim_prog_init(t, &x, words[:], {0x100, 0x10e})
		defer claim_prog_destroy(&x)
		settle(t, &x)
		expect_guess_facts(t, &x, {})
		id, err := facts.set_user(&x.fs, facts.make_key(.Jump_Targets, facts.code(0x10e)), facts.Targets{addrs = {0x10c}, complete = true})
		testing.expect_value(t, err, facts.Error.None)
		settle(t, &x)
		expect_guess_facts(t, &x, {{0x10c, "tail call from 0x0108"}})
		facts.retract(&x.fs, id)
		settle(t, &x)
		expect_guess_facts(t, &x, {})
	}
	// 0x100  rcall 0x10a
	// 0x102  nop
	// 0x104  rjmp 0x108
	// 0x108  ret
	// 0x10a  ret
	x: Claim_Prog
	claim_prog_init(t, &x, {0xD004, 0x0000, 0xC001, 0xFFFF, 0x9508, 0x9508}, {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_guess_facts(t, &x, {{0x108, "tail call from 0x0104"}})
	// A fact it has read changes, but the guess does not, so the fact stays the same.
	id := guess_id(t, &x)
	user_says(t, &x, 0x10a, false)
	settle(t, &x)
	testing.expect_value(t, guess_id(t, &x), id)
	user := user_says(t, &x, 0x10a, true)
	settle(t, &x)
	expect_guess_facts(t, &x, {})
	facts.retract(&x.fs, user)
	settle(t, &x)
	expect_guess_facts(t, &x, {{0x108, "tail call from 0x0104"}})
}

// On a tie the first fact wins, but a guess must not win because the update came first.
@(test)
tail_guess_loses_against_heuristic_input :: proc(t: ^testing.T) {
	for is_entry in ([]bool{false, true}) {
		x: Claim_Prog
		is_odd_init(t, &x)
		defer claim_prog_destroy(&x)
		settle(t, &x)
		input := add_entry(t, &x, 0xa6, is_entry, .Heuristic)
		settle(t, &x)
		testing.expect_value(t, facts.winner(&x.fs, entry_key(0xa6)), input)
		testing.expect_value(t, 0xa6 in x.a.fns.index, is_entry)
		expect_guess_facts(t, &x, is_entry ? {} : IS_ODD_GUESS[:])
		if !is_entry {
			id := guess_id(t, &x)
			user_says(t, &x, 0xc8, false)
			settle(t, &x)
			testing.expect_value(t, guess_id(t, &x), id)
		}
		facts.retract(&x.fs, input)
		settle(t, &x)
		expect_guess_facts(t, &x, IS_ODD_GUESS[:])
		testing.expect(t, 0xa6 in x.a.fns.index)
	}
}

// With the claim on T switched off, T counts as returning while it is an entry. H guesses it, so
// F returns, and H reaches the branch: a second way to T, so no tail call. Then T is no entry, F
// loops, and H does not get to the branch.
@(test)
tail_guess_contradiction_falls_back :: proc(t: ^testing.T) {
	// 0x100  H: nop
	// 0x102     breq 0x108
	// 0x104     nop
	// 0x106     rjmp T
	// 0x108     rcall F
	// 0x10a     breq T
	// 0x10c     ret
	// 0x10e  F: rjmp T
	// 0x110  T: rjmp T
	// 0x112  K: nop        has nothing to do with it, but its guess goes too
	// 0x114     rjmp 0x118
	// 0x118     ret
	H, F, T, K :: u64(0x100), u64(0x10e), u64(0x110), u64(0x112)
	x: Claim_Prog
	claim_prog_init(t, &x, {0x0000, 0xF011, 0x0000, 0xC004, 0xD002, 0xF011, 0x9508, 0xC000, 0xCFFF, 0x0000, 0xC001, 0xFFFF, 0x9508}, {H, K})
	defer claim_prog_destroy(&x)
	guess := [?]Expected_Guess{{T, "tail call from 0x0106"}, {0x118, "tail call from 0x0114"}}
	settle(t, &x)
	expect_guess_facts(t, &x, guess[:])
	expect_claims(t, &x, {H, F, T})
	testing.expect_value(t, facts.suppress(&x.fs, no_return_key(T), .Proven), facts.Error.None)
	expect_fallback(t, &x)
	expect_guess_facts(t, &x, {})
	expect_entries(t, &x, {H, F, K})

	// It takes a guess to get there, so without guesses there is an answer. T is no entry then.
	x.a.no_guesses = true
	settle(t, &x)
	expect_entries(t, &x, {H, F, K})
	expect_claims(t, &x, {H, F})
	x.a.no_guesses = false
	expect_fallback(t, &x)
	expect_guess_facts(t, &x, {})

	testing.expect_value(t, facts.unsuppress(&x.fs, no_return_key(T), .Proven), facts.Error.None)
	settle(t, &x)
	expect_guess_facts(t, &x, guess[:])
	expect_claims(t, &x, {H, F, T})
}

// T's claim is switched off again. If T is an entry, F returns and H gets to the jump that makes
// T one. If not, F loops and H does not. A new analysis finds the second answer, so a guess from
// before must not lead to the first one.
@(test)
tail_guess_old_guesses_do_not_choose_the_answer :: proc(t: ^testing.T) {
	// 0x100  H: rcall F
	// 0x102     nop
	// 0x104     rjmp T
	// 0x106  F: rjmp T
	// 0x108  T: rjmp T
	H, F, T :: u64(0x100), u64(0x106), u64(0x108)
	x: Claim_Prog
	claim_prog_init(t, &x, {0xD002, 0x0000, 0xC001, 0xC000, 0xCFFF}, {H})
	defer claim_prog_destroy(&x)
	testing.expect_value(t, facts.suppress(&x.fs, no_return_key(T), .Proven), facts.Error.None)
	user := user_says(t, &x, F, false)
	settle(t, &x)
	expect_guess_facts(t, &x, {{T, "tail call from 0x0104"}})
	facts.retract(&x.fs, user)
	settle(t, &x)
	expect_guess_facts(t, &x, {})
	expect_entries(t, &x, {H, F})
}

// G's `rcall .+0` right before T is a call because F's guess makes T an entry. It must not count
// as a reason of its own: then F would not guess T, and T would be no entry.
@(test)
tail_guess_behind_call_to_next :: proc(t: ^testing.T) {
	// 0x100  F: nop
	// 0x102     rjmp T
	// 0x104  G: nop
	// 0x106     rcall T
	// 0x108  T: ret
	F, G, T :: u64(0x100), u64(0x104), u64(0x108)
	x: Claim_Prog
	claim_prog_init(t, &x, {0x0000, 0xC002, 0x0000, 0xD000, 0x9508}, {F, G})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_guess_facts(t, &x, {{T, "tail call from 0x0102"}})
	expect_entries(t, &x, {F, G, T})
	testing.expect(t, slice.equal(fn_at(&x, G).calls[:], []functions.Call{{0x106, T, false}}))
}

// A chain of functions that close or open each other, linked by calls to the next instruction,
// which hide the open code behind them while a guess is there. So old wrong guesses go one per
// pass, not all at once. That is still within the bound of update: each link has three functions.
@(test)
tail_guess_wrong_ones_go_one_by_one :: proc(t: ^testing.T) {
	// 0x100  X:  ijmp         to X, until the fact goes
	// 0x102  H1: nop
	// 0x104      rjmp V1
	// 0x106  G1: nop
	// 0x108      rcall V1
	// 0x10a  V1: rjmp X
	// 0x10c  H2, G2 and V2, which jumps to G1, and so on
	LINKS :: 6
	X     :: u64(0x100)
	words := make([dynamic]u16, context.temp_allocator)
	seeds := make([dynamic]u64, context.temp_allocator)
	guesses := make([dynamic]Expected_Guess, context.temp_allocator)
	append(&words, 0x9409)
	append(&seeds, X)
	for i in u64(0) ..< LINKS {
		h := X + 2 + 10 * i
		g, v := h + 4, h + 8
		back := i == 0 ? i64(X) - i64(v) - 2 : -16 // to the G before
		append(&words, 0x0000, 0xC002, 0x0000, 0xD000, 0xC000 | u16(back / 2) & 0xFFF)
		append(&seeds, h, g)
		append(&guesses, Expected_Guess{v, fmt.tprintf("tail call from 0x%04x", h + 2)})
	}
	x: Claim_Prog
	claim_prog_init(t, &x, words[:], seeds[:])
	defer claim_prog_destroy(&x)
	user_says(t, &x, X, true)
	id, err := facts.set_user(&x.fs, facts.make_key(.Jump_Targets, facts.code(X)), facts.Targets{addrs = {X}, complete = true})
	testing.expect_value(t, err, facts.Error.None)
	settle(t, &x)
	expect_guess_facts(t, &x, guesses[:])

	before := x.a.discoveries
	facts.retract(&x.fs, id)
	settle(t, &x)
	expect_guess_facts(t, &x, {})
	expect_entries(t, &x, seeds[:])
	testing.expect_value(t, x.a.discoveries, before + LINKS + 1)
}

// Rule 9: the code behind the jump goes on to a switch, whose targets are known. The same with a return is a guess.
@(test)
tail_guess_not_a_switch :: proc(t: ^testing.T) {
	// 0x100  nop
	// 0x102  rjmp 0x108
	// 0x108  ijmp, or a nop before it; or ret
	// 0x10c  ret, a case
	// 0x10e  ret, a case
	for code in ([][2]u16{{0x9409, 0xFFFF}, {0x0000, 0x9409}, {0x9508, 0xFFFF}}) {
		x: Claim_Prog
		claim_prog_init(t, &x, {0x0000, 0xC002, 0xFFFF, 0xFFFF, code[0], code[1], 0x9508, 0x9508}, {0x100})
		defer claim_prog_destroy(&x)
		is_switch := code[0] != 0x9508
		for word, i in code do if word == 0x9409 {
			_, err := facts.set_user(&x.fs, facts.make_key(.Jump_Targets, facts.code(0x108 + 2 * u64(i))), facts.Targets{addrs = {0x10c, 0x10e}, complete = true})
			testing.expect_value(t, err, facts.Error.None)
		}
		settle(t, &x)
		expect_guess_facts(t, &x, is_switch ? {} : {{0x108, "tail call from 0x0102"}})
		testing.expect(t, !x.a.fns.list[0].unknown_exit)
	}
}

// Asking every function again on every update would give the same results, so only the count
// shows it.
@(test)
tail_guess_asks_only_affected_functions :: proc(t: ^testing.T) {
	x: Claim_Prog
	is_odd_init(t, &x)
	defer claim_prog_destroy(&x)
	settle(t, &x)
	testing.expect_value(t, x.a.proposed, 3) // the entries without the guess, once each

	user_says(t, &x, 0xc8, false) // a fact nobody reads
	settle(t, &x)
	testing.expect_value(t, x.a.proposed, 3)
	user_says(t, &x, 0xb4, false) // only the call at 0xc2 reads it
	settle(t, &x)
	testing.expect_value(t, x.a.proposed, 4)
	user := user_denies_entry(t, &x, 0xc2)
	settle(t, &x)
	facts.retract(&x.fs, user)
	settle(t, &x)
	testing.expect_value(t, x.a.proposed, 5) // 0xb4 was an entry all the time, by the user's fact
}

@(test)
tail_guess_refused_fact_is_an_error :: proc(t: ^testing.T) {
	x: Claim_Prog
	is_odd_init(t, &x)
	defer claim_prog_destroy(&x)
	guesser := x.a.guesser
	x.a.guesser = 99 // the store never gave this out
	err := functions.update(&x.a, &x.f.store, &x.fs)
	testing.expect_value(t, err, functions.Update_Error{kind = .Fact, fact = .Bad_Producer, entry = 0xa6})
	testing.expect_value(t, len(x.a.fns.list), 0)
	x.a.guesser = guesser
	settle(t, &x)
	expect_guess_facts(t, &x, IS_ODD_GUESS[:])
}

// Programs made of short pieces of code that mostly end with a jump to another piece, and facts
// that come and go. Guessing is switched off and on, too. update_checked compares every result
// with that of a new analysis and with the definition of a guess.
@(test)
tail_guess_random_programs :: proc(t: ^testing.T) {
	PIECES     :: 6
	PIECE_SIZE :: 4
	PROGRAMS   :: 300
	CHANGES    :: 12
	state := rand.create(4)
	context.random_generator = rand.default_random_generator(&state)
	piece :: proc() -> u64 { return BASE + 2 * PIECE_SIZE * u64(rand.int_max(PIECES)) }

	guesses, with_guesses, fell_back, lost_guesses, changed := 0, 0, 0, 0, 0
	switched_off, off_fell_back := 0, 0
	for n in 0 ..< PROGRAMS {
		// Half of the programs get suppressed claims, and addresses that the user says do not
		// return and are no entries. Both can leave no answer.
		wild := n % 2 == 0
		words: [PIECES * PIECE_SIZE]u16
		for &w, i in words {
			at := BASE + 2 * u64(i)
			offset := u16((i64(piece()) - i64(at) - 2) / 2)
			if i % PIECE_SIZE == PIECE_SIZE - 1 {
				kind := rand.int_max(17)
				if kind == 16 && i == len(words) - 1 do kind = 9
				switch kind {
				case 0 ..< 9:  w = 0xC000 | offset & 0xFFF // rjmp
				case 9 ..< 15: w = 0x9508                  // ret
				case 15:       w = 0x9409                  // ijmp
				case 16:       w = 0xD000                  // rcall .+0, into the next piece
				}
				continue
			}
			switch rand.int_max(16) {
			case 0 ..< 11: w = 0x0000                        // nop
			case 11, 12:   w = 0xD000 | offset & 0xFFF       // rcall
			case 13:       w = 0xF001 | (offset & 0x7F) << 3 // breq
			case 14:       w = 0x93CF                        // push r28
			case 15:       w = 0x91CF                        // pop r28
			}
		}
		// That needs code of a certain shape, which chance hardly ever makes: the first piece calls
		// A and then T, and A jumps to T. The call makes T an entry. If T then does not return, A
		// does not either, and the call is not reached.
		T := 1 + rand.int_max(PIECES - 1)
		if wild {
			A := 1 + (T + rand.int_max(PIECES - 2)) % (PIECES - 1)
			words[0] = 0xD000 | u16(A * PIECE_SIZE - 1)
			words[1] = 0xD000 | u16(T * PIECE_SIZE - 2)
			for &w in words[A * PIECE_SIZE:][:PIECE_SIZE - 1] do w = 0x0000
			words[A * PIECE_SIZE + PIECE_SIZE - 1] = 0xC000 | u16((T - A - 1) * PIECE_SIZE) & 0xFFF
		}
		x: Claim_Prog
		claim_prog_init(t, &x, words[:], {BASE, piece()})
		defer claim_prog_destroy(&x)
		last := make([dynamic]string, context.temp_allocator)
		for step in 0 ..= CHANGES {
			err := update_checked(t, &x)
			if err.kind != .None {
				fell_back += 1
				if len(last) > 0 do lost_guesses += 1
				if x.a.no_guesses do off_fell_back += 1
			}
			if x.a.no_guesses && len(last) > 0 do switched_off += 1
			if !wild do testing.expect_value(t, err, functions.Update_Error{})
			if testing.failed(t) {
				log.errorf("program %d, step %d: %04x", n, step, words)
				for key in facts.keys(&x.fs, context.temp_allocator) {
					sb := strings.builder_make(context.temp_allocator)
					facts.explain(&x.fs, key, &sb)
					log.error(strings.to_string(sb))
				}
				return
			}
			now := guess_facts(&x)
			guesses += len(now)
			if len(now) > 0 do with_guesses += 1
			notes := make([dynamic]string, context.temp_allocator)
			for f in now do append(&notes, f.note)
			slice.sort(notes[:])
			if step > 0 && !slice.equal(notes[:], last[:]) do changed += 1
			last = notes

			addr := piece()
			switch rand.int_max(wild ? 17 : 13) {
			case 0, 1:
				add_entry(t, &x, addr, rand.int_max(2) == 0, .User)
			case 2, 3:
				if f, ok := facts.peek(&x.fs, entry_key(addr)); ok do facts.retract(&x.fs, f.id)
			case 4:
				add_entry(t, &x, addr, rand.int_max(2) == 0, .Heuristic)
			case 5:
				// The user must not deny the entry at the same time, see claims_decide_what_counts.
				if f, ok := facts.peek(&x.fs, entry_key(addr)); ok && f.source == .User do facts.retract(&x.fs, f.id)
				user_says(t, &x, addr, rand.int_max(2) == 0)
			case 6:
				if f, ok := facts.peek(&x.fs, no_return_key(addr)); ok do facts.retract(&x.fs, f.id)
			case 7:
				facts.set_source_enabled(&x.fs, .Heuristic, !facts.source_enabled(&x.fs, .Heuristic))
			case 8:
				facts.set_source_enabled(&x.fs, .Proven, !facts.source_enabled(&x.fs, .Proven))
			case 9:
				facts.retract_by_producer(&x.fs, rand.int_max(2) == 0 ? x.a.guesser : x.a.producer)
			case 10:
				if facts.is_suppressed(&x.fs, entry_key(addr), .Heuristic) do facts.unsuppress(&x.fs, entry_key(addr), .Heuristic)
				else do facts.suppress(&x.fs, entry_key(addr), .Heuristic)
			case 11:
				for w, i in words {
					if w != 0x9409 || rand.int_max(2) == 0 do continue
					key := facts.make_key(.Jump_Targets, facts.code(BASE + 2 * u64(i)))
					if f, ok := facts.peek(&x.fs, key); ok do facts.retract(&x.fs, f.id)
					else do facts.set_user(&x.fs, key, facts.Targets{addrs = {addr}, complete = true})
				}
			case 12:
				x.a.no_guesses = !x.a.no_guesses
			case 13:
				if facts.is_suppressed(&x.fs, no_return_key(addr), .Proven) do facts.unsuppress(&x.fs, no_return_key(addr), .Proven)
				else do facts.suppress(&x.fs, no_return_key(addr), .Proven)
			case 14 ..< 17:
				addr = BASE + 2 * PIECE_SIZE * u64(T)
				user_says(t, &x, addr, true)
				user_denies_entry(t, &x, addr)
			}
		}
	}
	log.infof("%d updates, %d with guesses (%d in all), the guesses changed %d times, %d updates fell back, %d of them with guesses before and %d with guessing off; guessing was switched off %d times when there were guesses",
		PROGRAMS * (CHANGES + 1), with_guesses, guesses, changed, fell_back, lost_guesses, off_fell_back, switched_off)
	testing.expect(t, with_guesses > 500 && changed > 50, "too few guesses")
	testing.expect(t, lost_guesses > 0, "no update with guesses fell back")
	testing.expect(t, switched_off > 20 && off_fell_back > 0, "guessing was switched off too rarely")
}

@(test)
tail_guess_media_unit_fw :: proc(t: ^testing.T) {
	x: Claim_Prog
	defer claim_prog_destroy(&x)
	facts.store_init(&x.fs)
	functions.analysis_init(&x.a, &x.fs)
	if !testing.expect(t, fixture_init_hex(&x.f, MEDIA_UNIT_FW), "media_unit_fw.hex does not load") do return
	add_session_entries(t, &x.f, &x.fs)
	settle(t, &x)
	expect_guess_facts(t, &x, {{0x5658, "tail call from 0x4f96"}})
	testing.expect(t, 0x5658 in x.a.fns.index)

	count := len(x.a.fns.list)
	x.a.no_guesses = true
	settle(t, &x)
	expect_guess_facts(t, &x, {})
	testing.expect_value(t, len(x.a.fns.list), count - 1)
	testing.expect(t, 0x5658 not_in x.a.fns.index)
	testing.expect(t, slice.equal(x.a.built[:], []u64{0, 0x4f90})) // the two that jump there
}

// Every build of the corpus, with the entries the CLI starts from. is_odd is found where only a
// tail call reaches it, and every guess is a code symbol.
@(test)
tail_guesses_on_corpus :: proc(t: ^testing.T) {
	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	builds, mutual_builds, guesses := 0, 0, 0
	names: map[string]int // how often each symbol was guessed
	defer {
		for name in names do delete(name)
		delete(names)
	}
	for dev in Corpus_Device {
		mcu := corpus_device_names[dev]
		profile, found := avr.find_profile(mcu)
		if !testing.expectf(t, found, "no profile for %s", mcu) do continue
		dir := fmt.tprintf("%s/%s", CORPUS_OUT, mcu)
		infos, derr := os.read_all_directory_by_path(dir, context.allocator)
		defer os.file_info_slice_delete(infos, context.allocator)
		if !testing.expectf(t, derr == nil, "cannot list %s: %v", dir, derr) do continue
		for fi in infos {
			if !strings.has_suffix(fi.name, ".hex") do continue
			name := strings.trim_suffix(fi.name, ".hex")
			program, _, level := strings.partition(name, "-")
			hex_path := corpus_output_path(dev, program, level, "hex", context.temp_allocator)
			sym_path := corpus_output_path(dev, program, level, "sym", context.temp_allocator)
			hex, herr := os.read_entire_file(hex_path, context.allocator)
			defer delete(hex)
			sym, serr := os.read_entire_file(sym_path, context.allocator)
			defer delete(sym)
			if !testing.expectf(t, herr == nil && serr == nil, "cannot read %s/%s: %v, %v", dir, name, herr, serr) do continue
			syms, line, symok := corpus_parse_sym(string(sym))
			defer delete(syms)
			if !testing.expectf(t, symok, "%s:%d: malformed line", sym_path, line) do continue

			x: Claim_Prog
			defer claim_prog_destroy(&x)
			facts.store_init(&x.fs)
			functions.analysis_init(&x.a, &x.fs)
			if !testing.expectf(t, fixture_init_hex(&x.f, string(hex), avr.config_for(profile)), "%s does not load", hex_path) do continue
			add_session_entries(t, &x.f, &x.fs)
			// As a session does it: once the cases of a jump table are known, its function is not open any more.
			jump_tables: tables.Updater
			tables.updater_init(&jump_tables, &x.fs)
			testing.expect_value(t, tables.update(&jump_tables, &x.a, &x.f.store, &x.fs), functions.Update_Error{})
			builds += 1

			for f in guess_facts(&x) {
				guesses += 1
				symbol := ""
				for s in syms {
					switch s.kind {
					case 'T', 't', 'W', 'w':
						if s.addr == f.key.subject.addr && symbol == "" do symbol = s.name
					}
				}
				if symbol in names do names[symbol] += 1
				else if symbol != "" do names[strings.clone(symbol)] = 1
				testing.expectf(t, symbol != "", "%s/%s: 0x%x (%s) is no code symbol", mcu, name, f.key.subject.addr, f.note)
				testing.expectf(t, f.key.subject.addr in x.a.fns.index, "%s/%s: no function at 0x%x", mcu, name, f.key.subject.addr)
			}
			if program == "mutual" && (level == "O2" || level == "O3" || level == "Os") {
				mutual_builds += 1
				s, has := corpus_symbol_lookup(syms, "is_odd")
				testing.expectf(t, has && s.addr in x.a.fns.index, "%s/%s: is_odd is no function", mcu, name)
			}
			free_all(context.temp_allocator)
		}
	}
	list := make([dynamic]string, context.temp_allocator)
	for name, n in names do append(&list, fmt.tprintf("%s %d", name, n))
	slice.sort(list[:])
	log.infof("%d guesses in %d corpus builds: %s", guesses, builds, strings.join(list[:], ", ", context.temp_allocator))
	testing.expect_value(t, mutual_builds, 9)
}

// A constant jump whose own fact says where it goes through shared code is a computed jump for the
// guesses: code with one is no guess (rule 9), and its constant target is not looked at.
@(test)
tail_guess_with_a_jump_through_shared_code :: proc(t: ^testing.T) {
	// 0x100  nop
	// 0x102  rjmp 0x106
	// 0x104  -
	// 0x106  rjmp 0x10c   with the target 0x108
	// 0x108  ret
	// 0x10a  -
	// 0x10c  nop
	// 0x10e  ijmp
	{
		x: Prog
		prog_init(t, &x, {0x0000, 0xC001, 0xFFFF, 0xC002, 0x9508, 0xFFFF, 0x0000, 0x9409}, {0x100})
		defer prog_destroy(&x)
		add_targets(t, &x, 0x106, {0x108})
		recompose(&x)
		expect_no_guesses(t, &x, 0x100, {0x106, 0x108})
	}
	// 0x100  nop
	// 0x102  rjmp 0x10a   with the target 0x104
	// 0x104  rjmp 0x108
	// 0x106  -
	// 0x108  ret
	// 0x10a  nop
	// 0x10c  ijmp
	{
		x: Prog
		prog_init(t, &x, {0x0000, 0xC003, 0xC001, 0xFFFF, 0x9508, 0x0000, 0x9409}, {0x100})
		defer prog_destroy(&x)
		add_targets(t, &x, 0x102, {0x104})
		recompose(&x)
		expect_guesses(t, &x, 0x100, {{site = 0x104, target = 0x108}})
		expect_guess_jumps(t, &x, 0x100, {0x104, 0x108})
	}
}
