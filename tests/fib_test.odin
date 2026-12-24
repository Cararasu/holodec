package tests

import "core:testing"
import "../src/blocks"
import "../src/facts"

// End to end: run the compiled fibonacci functions from the thesis test binaries through
// the lifted IR and compare with the C source's results. This checks decoder, lifter and
// interpreter together against ground truth that does not come from this code.

FIB_ENTRY :: u64(0x28)
RETURN_SENTINEL :: u64(0xFFF0) // a byte address with no code: reaching it means "returned"

@(private = "file")
fib :: proc(n: u32) -> u32 {
	a, b: u32 = 0, 1
	for _ in 0 ..< n do a, b = b, a + b
	return a
}

@(private = "file")
SP_TOP :: 0x045F

// Pushes RETURN_SENTINEL as the return address, like a call instruction would.
@(private = "file")
enter_fib :: proc(f: ^Fixture) {
	set_sp(f, SP_TOP)
	// ABI assumption (avr-gcc): r1 is the always-zero register. The function relies on it.
	set_r(f, 1, 0)
	ret_word := RETURN_SENTINEL / 2
	poke(f, SP_TOP, u8(ret_word))
	poke(f, SP_TOP - 1, u8(ret_word >> 8))
	set_sp(f, SP_TOP - 2)
}

// Runs from FIB_ENTRY until the function returns to RETURN_SENTINEL with a balanced stack.
@(private = "file")
run_fib :: proc(t: ^testing.T, f: ^Fixture, n: u32) -> (steps: int, ok: bool) {
	pc, n_steps, res := blocks.run(&f.store, &f.m, FIB_ENTRY, RETURN_SENTINEL, 5_000_000)
	if !testing.expectf(t, res == .Reached_Stop, "fib(%d): stopped with %v at 0x%x after %d steps", n, res, pc, n_steps) do return n_steps, false
	testing.expect_value(t, get_sp(f), SP_TOP)
	return n_steps, true
}

// Calls the function at FIB_ENTRY like avr-gcc code would: argument in r25:r22, result in
// r25:r22, return address on the stack.
@(private = "file")
call_fib :: proc(t: ^testing.T, f: ^Fixture, n: u32) -> (result: u32, steps: int, ok: bool) {
	enter_fib(f)
	for i in 0 ..< u8(4) do set_r(f, 22 + i, u64(n >> (8 * i)) & 0xFF)
	steps = run_fib(t, f, n) or_return
	for i in 0 ..< u8(4) do result |= u32(get_r(f, 22 + i)) << (8 * i)
	return result, steps, true
}

// The same for a 16-bit int argument and result in r25:r24 (fibrec.elf was built that way).
@(private = "file")
call_fib16 :: proc(t: ^testing.T, f: ^Fixture, n: u16) -> (result: u16, ok: bool) {
	enter_fib(f)
	set_r(f, 24, u64(n & 0xFF))
	set_r(f, 25, u64(n >> 8))
	_ = run_fib(t, f, u32(n)) or_return
	return u16(get_r(f, 24)) | u16(get_r(f, 25)) << 8, true
}

@(test)
fibonacci_iterative_runs_correctly :: proc(t: ^testing.T) {
	f: Fixture
	testing.expect(t, fixture_init_hex(&f, FIBSEQ_HEX))
	defer fixture_destroy(&f)
	for n in u32(0) ..= 40 {
		got, _, ok := call_fib(t, &f, n)
		if ok do testing.expectf(t, got == fib(n), "fib(%d): got %d, want %d", n, got, fib(n))
	}
}

@(test)
fibonacci_recursive_runs_correctly :: proc(t: ^testing.T) {
	f: Fixture
	testing.expect(t, fixture_init_hex(&f, FIBREC_HEX))
	defer fixture_destroy(&f)
	for n in u32(0) ..= 15 {
		got, _, ok := call_fib(t, &f, n)
		if ok do testing.expectf(t, got == fib(n), "fib(%d): got %d, want %d", n, got, fib(n))
	}
}

@(test)
fibonacci_recursive_runs_from_elf :: proc(t: ^testing.T) {
	f: Fixture
	testing.expect(t, fixture_init_elf(&f, FIBREC_ELF))
	defer fixture_destroy(&f)
	for n in u16(0) ..= 15 {
		got, ok := call_fib16(t, &f, n)
		if ok do testing.expectf(t, u32(got) == fib(u32(n)), "fib(%d): got %d, want %d", n, got, fib(u32(n)))
	}
}

@(test)
discovery_finds_fibonacci_blocks :: proc(t: ^testing.T) {
	f: Fixture
	testing.expect(t, fixture_init_hex(&f, FIBREC_HEX))
	defer fixture_destroy(&f)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	d := discover_from(t, &f, &fs, {0})
	defer blocks.discovery_destroy(&d)

	testing.expect_value(t, len(d.failed), 0)
	// the recursive call is found and marked as a function entry
	found := false
	for e in d.functions do if e.addr == FIB_ENTRY && e.call_target do found = true
	testing.expect(t, found)
	// blocks start at every branch target and after every call
	for start in ([]u64{0x28, 0x42, 0x4c, 0x5e, 0x78, 0x82, 0x8c, 0x94}) {
		testing.expectf(t, start in d.block_at, "no block at 0x%x", start)
	}
	last := d.blocks[d.block_at[0x94]]
	testing.expect(t, last.is_return)
}
