package tests

import "core:slice"
import "core:strings"
import "core:testing"
import "../src/blocks"
import "../src/facts"
import "../src/functions"

// The texts of functions/print.odin, on hand-assembled programs at BASE (0x100) unless a test
// says otherwise.

@(private = "file")
RET :: u16(0x9508)
@(private = "file")
NOP :: u16(0x0000)
@(private = "file")
IJMP :: u16(0x9409)
@(private = "file")
UNLIFTABLE :: u16(0xFFFF)

@(private = "file")
rcall :: proc(at, to: u64) -> u16 { return 0xD000 | u16((i64(to) - i64(at) - 2) / 2) & 0xFFF }
@(private = "file")
rjmp :: proc(at, to: u64) -> u16 { return 0xC000 | u16((i64(to) - i64(at) - 2) / 2) & 0xFFF }
@(private = "file")
brne :: proc(at, to: u64) -> u16 { return 0xF401 | (u16((i64(to) - i64(at) - 2) / 2) & 0x7F) << 3 }

@(private = "file")
expect_summary :: proc(t: ^testing.T, x: ^Claim_Prog, want: string, loc := #caller_location) {
	sb := strings.builder_make(context.temp_allocator)
	functions.write_summary(&sb, &x.a, &x.fs)
	testing.expect_value(t, strings.to_string(sb), want, loc = loc)
}

// What main prints after "entry" on the label of the function at `entry`.
@(private = "file")
expect_label :: proc(t: ^testing.T, x: ^Claim_Prog, entry: u64, want: string, loc := #caller_location) {
	sb := strings.builder_make(context.temp_allocator)
	for start in x.a.discovery.functions do if start.addr == entry do blocks.write_entry_reasons(&sb, &x.fs, start)
	functions.write_no_return_note(&sb, &x.fs, entry)
	testing.expect_value(t, strings.to_string(sb), want, loc = loc)
}

@(private = "file")
expect_shared_by :: proc(t: ^testing.T, x: ^Claim_Prog, start: u64, want: string, loc := #caller_location) {
	testing.expectf(t, start in x.a.discovery.block_at, "no block at 0x%x", start, loc = loc)
	sb := strings.builder_make(context.temp_allocator)
	functions.write_shared_by(&sb, &x.a, start)
	testing.expect_value(t, strings.to_string(sb), want, loc = loc)
}

// `site` must be the last instruction of a block with a Jump edge to `target`.
@(private = "file")
expect_jump_note :: proc(t: ^testing.T, x: ^Claim_Prog, site, target: u64, want: string, loc := #caller_location) {
	found := false
	for b in x.a.discovery.blocks {
		if x.f.store.instrs[b.instrs[len(b.instrs) - 1]].addr != site do continue
		for e in b.edges do if e == (blocks.Edge{.Jump, target}) do found = true
	}
	testing.expectf(t, found, "no jump from 0x%x to 0x%x", site, target, loc = loc)
	sb := strings.builder_make(context.temp_allocator)
	functions.write_tail_call_note(&sb, &x.a, site, target)
	testing.expect_value(t, strings.to_string(sb), want, loc = loc)
}

@(private = "file")
expect_functions :: proc(t: ^testing.T, x: ^Claim_Prog, want: string, names: map[u64]string = nil, loc := #caller_location) {
	sb := strings.builder_make(context.temp_allocator)
	functions.write_functions(&sb, &x.a, &x.f.store, &x.fs, names)
	testing.expect_value(t, strings.to_string(sb), want, loc = loc)
}

@(private = "file")
add_targets :: proc(t: ^testing.T, x: ^Claim_Prog, site: u64, targets: []u64, complete := true, loc := #caller_location) {
	_, err := facts.set_user(&x.fs, facts.make_key(.Jump_Targets, facts.code(site)), facts.Targets{addrs = targets, complete = complete})
	testing.expect_value(t, err, facts.Error.None, loc = loc)
}

// is_even and is_odd, which only is_even's tail call reaches (see tail_guess_test.odin), and an
// endless loop:
//   0x0a6  is_odd: sbiw r24, 0; brne 0xae; ldi r24, 0; ret; 0x0ae: sbiw r24, 1; jmp 0xb4
//   0x0b4  is_even: the same shape, ends with jmp 0xa6 at 0xbe
//   0x0c2  main: call 0xb4; ret
//   0x0c8  rjmp 0xc8
@(test)
print_guessed_entry :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, {
		0x9700, 0xF411, 0xE080, RET, 0x9701, 0x940C, 0x005A,
		0x9700, 0xF411, 0xE081, RET, 0x9701, 0x940C, 0x0053,
		0x940E, 0x005A, RET,
		rjmp(0xc8, 0xc8),
	}, {0xc2, 0xc8}, base = 0xa6)
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_summary(t, &x, "; 4 functions (1 from a tail call), 1 does not return, 0 shared blocks, 1 recursive SCC")
	expect_label(t, &x, 0xa6, " (Heuristic: tail call from 0x00be)")
	expect_label(t, &x, 0xb4, " (Call_Target)")
	expect_label(t, &x, 0xc8, " (Binary_Metadata) (no return: Proven)")
	expect_jump_note(t, &x, 0xbe, 0xa6, " (tail call)")
	expect_jump_note(t, &x, 0xc8, 0xc8, "")
	names := make(map[u64]string, context.temp_allocator)
	names[0xb4] = "is_even"
	names[0xae] = "no_entry"
	expect_functions(t, &x, `; function 0x00a6: 3 blocks, 0x00a6-0x00b4; tail calls 0x00b4; recursive (with 0x00b4); guessed (tail call from 0x00be)
; function 0x00b4 is_even: 3 blocks, 0x00b4-0x00c2; tail calls 0x00a6; recursive (with 0x00a6)
; function 0x00c2: 2 blocks, 0x00c2-0x00c8; calls 0x00b4
; function 0x00c8: 1 block, 0x00c8-0x00ca; does not return (Proven: no reachable return)
`, names)
}

// Jumps with targets of their own into shared code, which is in no function then.
//   0x100  brne 0x104; 0x102: rjmp 0x10a; 0x104: rjmp 0x10a
//   0x106  ret
//   0x108  ret
//   0x10a  nop; ijmp
@(test)
print_jumps_through_shared_code :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, {brne(0x100, 0x104), rjmp(0x102, 0x10a), rjmp(0x104, 0x10a), RET, RET, NOP, IJMP}, {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	testing.expect(t, !functions.in_no_function(&x.a, 0x10a))
	add_targets(t, &x, 0x102, {0x106})
	settle(t, &x)
	expect_shared_by(t, &x, 0x10a, "")
	expect_functions(t, &x, "; function 0x0100: 5 blocks, 0x0100-0x0108, 0x010a-0x010e; jumps through 0x010a; may continue in unknown code\n")
	add_targets(t, &x, 0x104, {0x106, 0x108})
	settle(t, &x)
	testing.expect(t, functions.in_no_function(&x.a, 0x10a) && !functions.in_no_function(&x.a, 0x106))
	expect_shared_by(t, &x, 0x10a, "    ; in no function")
	expect_shared_by(t, &x, 0x106, "")
	expect_functions(t, &x, "; function 0x0100: 5 blocks, 0x0100-0x010a; jumps through 0x010a\n")
}

// Two guesses. Without the Heuristic source there are none, and nothing in parentheses.
//   0x100  nop; rjmp 0x108
//   0x104  nop; rjmp 0x10a
//   0x108  ret
//   0x10a  ret
@(test)
print_summary_without_guesses :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, {NOP, rjmp(0x102, 0x108), NOP, rjmp(0x106, 0x10a), RET, RET}, {0x100, 0x104})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_summary(t, &x, "; 4 functions (2 from tail calls), 0 do not return, 0 shared blocks, 0 recursive SCCs")
	facts.set_source_enabled(&x.fs, .Heuristic, false)
	settle(t, &x)
	expect_summary(t, &x, "; 2 functions, 0 do not return, 0 shared blocks, 0 recursive SCCs")
	expect_jump_note(t, &x, 0x102, 0x108, "")
	expect_functions(t, &x, `; function 0x0100: 2 blocks, 0x0100-0x0104, 0x0108-0x010a
; function 0x0104: 2 blocks, 0x0104-0x0108, 0x010a-0x010c
`)
}

// A tail-called function that is also called, here by itself, is there without a guess, so it does
// not count as one.
//   0x100  nop; rjmp 0x104
//   0x104  rcall 0x104; ret
@(test)
print_tail_called_and_called :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, {NOP, rjmp(0x102, 0x104), rcall(0x104, 0x104), RET}, {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_label(t, &x, 0x104, " (Call_Target) (no return: Proven)")
	expect_summary(t, &x, "; 2 functions, 2 do not return, 0 shared blocks, 1 recursive SCC")
	expect_functions(t, &x, `; function 0x0100: 1 block, 0x0100-0x0104; tail calls 0x0104; does not return (Proven: no reachable return)
; function 0x0104: 1 block, 0x0104-0x0106; calls 0x0104; recursive; does not return (Proven: no reachable return)
`)
}

// The winning fact decides, whoever is right: 0x100 loops, but the user says that it returns, and
// 0x102 returns, but the user says that it does not.
@(test)
print_user_no_return :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, {rjmp(0x100, 0x100), RET}, {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_label(t, &x, 0x100, " (Binary_Metadata) (no return: Proven)")
	expect_summary(t, &x, "; 1 function, 1 does not return, 0 shared blocks, 0 recursive SCCs")

	user_says(t, &x, 0x100, false)
	_, err := facts.set_user(&x.fs, no_return_key(0x102), facts.No_Return_Info{no_return = true}, "command line")
	testing.expect_value(t, err, facts.Error.None)
	settle(t, &x)
	expect_label(t, &x, 0x100, " (Binary_Metadata) (User: No_Return fact)")
	expect_label(t, &x, 0x102, " (User: No_Return fact) (no return: User)")
	expect_summary(t, &x, "; 2 functions, 1 does not return, 0 shared blocks, 0 recursive SCCs")
	expect_functions(t, &x, `; function 0x0100: 1 block, 0x0100-0x0102; returns (User)
; function 0x0102: 1 block, 0x0102-0x0104; does not return (User: command line)
`)
}

//   0x100  brne 0x106
//   0x102  ret
//   0x104  T: nop
//   0x106  rjmp T        a loop in T, a tail call in the function at 0x100
@(test)
print_shared_jump :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, {brne(0x100, 0x106), RET, NOP, rjmp(0x106, 0x104)}, {0x100, 0x104})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_shared_by(t, &x, 0x104, "")
	expect_shared_by(t, &x, 0x106, "    ; shared by 0x0100, 0x0104")
	expect_jump_note(t, &x, 0x106, 0x104, " (tail call except in 0x0104)")
	expect_summary(t, &x, "; 2 functions, 1 does not return, 1 shared block, 0 recursive SCCs")
	// T's own blocks: it does not start a new one at 0x106, where only the other function jumps to.
	expect_functions(t, &x, `; function 0x0100: 3 blocks, 0x0100-0x0104, 0x0106-0x0108; tail calls 0x0104
; function 0x0104: 1 block, 0x0104-0x0108; does not return (Proven: no reachable return)
`)
}

// `n` functions that only jump to one block, which tail-calls a function behind it.
@(test)
print_many_owners :: proc(t: ^testing.T) {
	cases := [?]struct {n: int, want: string}{
		{1, ""},
		{2, "    ; shared by 0x0100, 0x0102"},
		{8, "    ; shared by 0x0100, 0x0102, 0x0104, 0x0106, 0x0108, 0x010a, 0x010c, 0x010e"},
		{9, "    ; shared by 0x0100, 0x0102, 0x0104, 0x0106, 0x0108, 0x010a, 0x010c, 0x010e and 1 more"},
		{12, "    ; shared by 0x0100, 0x0102, 0x0104, 0x0106, 0x0108, 0x010a, 0x010c, 0x010e and 4 more"},
	}
	for c in cases {
		x: Claim_Prog
		shared := BASE + 2 * u64(c.n)
		words := make([dynamic]u16, context.temp_allocator)
		seeds := make([dynamic]u64, context.temp_allocator)
		for i in 0 ..< c.n {
			append(&seeds, BASE + 2 * u64(i))
			append(&words, rjmp(seeds[i], shared))
		}
		append(&words, rjmp(shared, shared + 2), RET)
		append(&seeds, shared + 2)
		claim_prog_init(t, &x, words[:], seeds[:])
		defer claim_prog_destroy(&x)
		settle(t, &x)
		expect_shared_by(t, &x, shared, c.want)
		expect_jump_note(t, &x, BASE, shared, "")
		expect_jump_note(t, &x, shared, shared + 2, " (tail call)")
	}
}

// Targets are sorted and listed once, whatever the order of the calls; tail calls are a list of
// their own, also those of a computed jump.
//   0x100  rcall 0x10c; rcall 0x10a; rcall 0x10c; rcall 0x100; ijmp
//   0x10a  ret
//   0x10c  ret
//   0x10e  rcall 0x112; ret
//   0x112  rcall 0x116; ret
//   0x116  rcall 0x10e; rcall 0x116; ret
@(test)
print_calls_and_recursion :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, {
		rcall(0x100, 0x10c), rcall(0x102, 0x10a), rcall(0x104, 0x10c), rcall(0x106, 0x100), IJMP,
		RET, RET,
		rcall(0x10e, 0x112), RET, rcall(0x112, 0x116), RET, rcall(0x116, 0x10e), rcall(0x118, 0x116), RET,
	}, {0x100, 0x10e})
	defer claim_prog_destroy(&x)
	add_targets(t, &x, 0x108, {0x10e, 0x10c, 0x10e})
	// Without these, the cycles have no way out.
	user_says(t, &x, 0x100, false)
	user_says(t, &x, 0x112, false)
	user_says(t, &x, 0x116, false)
	settle(t, &x)
	expect_jump_note(t, &x, 0x108, 0x10c, " (tail call)")
	expect_jump_note(t, &x, 0x108, 0x10e, " (tail call)")
	expect_summary(t, &x, "; 6 functions, 0 do not return, 0 shared blocks, 2 recursive SCCs")
	expect_functions(t, &x, `; function 0x0100: 5 blocks, 0x0100-0x010a; calls 0x0100, 0x010a, 0x010c; tail calls 0x010c, 0x010e; recursive; returns (User)
; function 0x010a: 1 block, 0x010a-0x010c
; function 0x010c: 1 block, 0x010c-0x010e
; function 0x010e: 2 blocks, 0x010e-0x0112; calls 0x0112; recursive (with 0x0112, 0x0116)
; function 0x0112: 2 blocks, 0x0112-0x0116; calls 0x0116; recursive (with 0x010e, 0x0116); returns (User)
; function 0x0116: 3 blocks, 0x0116-0x011c; calls 0x010e, 0x0116; recursive (with 0x010e, 0x0112); returns (User)
`)
}

// A function that can leave to somewhere unknown is marked, as its blocks and calls may be
// incomplete: behind a jump without targets, one whose targets may not be all, or code that cannot
// be lifted.
//   0x100  rcall 0x104; ijmp
//   0x104  nop; (cannot be lifted)
//   0x108  ret
@(test)
print_unknown_exit :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, {rcall(0x100, 0x104), IJMP, NOP, UNLIFTABLE, RET}, {0x100, 0x108})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_functions(t, &x, `; function 0x0100: 2 blocks, 0x0100-0x0104; calls 0x0104; may continue in unknown code
; function 0x0104: 1 block, 0x0104-0x0106; may continue in unknown code
; function 0x0108: 1 block, 0x0108-0x010a
`)
	add_targets(t, &x, 0x102, {0x108}, complete = false)
	settle(t, &x)
	expect_functions(t, &x, `; function 0x0100: 2 blocks, 0x0100-0x0104; calls 0x0104; tail calls 0x0108; may continue in unknown code
; function 0x0104: 1 block, 0x0104-0x0106; may continue in unknown code
; function 0x0108: 1 block, 0x0108-0x010a
`)
	add_targets(t, &x, 0x102, {0x108})
	settle(t, &x)
	expect_functions(t, &x, `; function 0x0100: 2 blocks, 0x0100-0x0104; calls 0x0104; tail calls 0x0108
; function 0x0104: 1 block, 0x0104-0x0106; may continue in unknown code
; function 0x0108: 1 block, 0x0108-0x010a
`)
}

// "Could not lift" says it all: nothing more about unknown code.
@(test)
print_function_without_blocks :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, {RET, UNLIFTABLE}, {0x100, 0x102})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_summary(t, &x, "; 2 functions, 0 do not return, 0 shared blocks, 0 recursive SCCs")
	expect_functions(t, &x, `; function 0x0100: 1 block, 0x0100-0x0102
; function 0x0102: no blocks, could not lift 0x0102
`)
	user_says(t, &x, 0x102, true)
	settle(t, &x)
	expect_functions(t, &x, `; function 0x0100: 1 block, 0x0100-0x0102
; function 0x0102: no blocks, could not lift 0x0102; does not return (User)
`)
}

@(test)
print_update_errors :: proc(t: ^testing.T) {
	cases := [?]struct {err: functions.Update_Error, want: string}{
		{{}, ""},
		{{kind = .Not_Converged}, "warning: the user facts contradict each other or the code (for example -noreturn and -noentry on one address); continuing without proven no-return functions and guessed entries"},
		{{kind = .Fact, fact = .Self_Dependency, entry = 0x106}, "internal error: the function analysis cannot add a fact about 0x0106: Self_Dependency"},
	}
	for c in cases {
		sb := strings.builder_make(context.temp_allocator)
		functions.write_update_error(&sb, c.err)
		testing.expect_value(t, strings.to_string(sb), c.want)
	}
}

// Claims the analysis took back are not shown as facts, however often it tried them. Here all of
// them are, because the user's facts contradict each other (no_return_test.odin has more on this
// program).
@(test)
print_facts_without_discarded_claims :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, {
		rcall(0x100, 0x106), rcall(0x102, 0x10a), RET,
		rjmp(0x106, 0x108), rjmp(0x108, 0x10a), RET, rjmp(0x10c, 0x10c),
	}, {0x100, 0x108, 0x10c})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_explained(t, &x, 0x10c, "No_Return function 0x010c: Proven says does not return (no reachable return)")
	user_says(t, &x, 0x10a, true)
	user_denies_entry(t, &x, 0x10a)
	testing.expect_value(t, update_checked(t, &x).kind, functions.Update_Error_Kind.Not_Converged)
	expect_explained(t, &x, 0x10c, "No_Return function 0x010c: no active fact")
	for id in facts.facts_of(&x.fs, no_return_key(0x10c)) {
		f, _ := facts.get(&x.fs, id)
		testing.expect(t, facts.is_discarded(f))
	}

	// A fact the user replaced is still shown.
	user_says(t, &x, 0x10a, false)
	expect_explained(t, &x, 0x10a, "No_Return function 0x010a: User says returns; retracted User does not return")
}

@(private = "file")
expect_explained :: proc(t: ^testing.T, x: ^Claim_Prog, entry: u64, want: string, loc := #caller_location) {
	sb := strings.builder_make(context.temp_allocator)
	facts.explain(&x.fs, no_return_key(entry), &sb)
	testing.expect_value(t, strings.to_string(sb), want, loc = loc)
}

// The lookup behind the jump notes: all calls of a site, at both ends of the list and between.
@(test)
calls_at_a_site :: proc(t: ^testing.T) {
	f: functions.Function
	defer functions.function_destroy(&f)
	testing.expect_value(t, len(functions.calls_at(&f, 0x100)), 0)
	append(&f.calls, functions.Call{0x100, 0x200, false})
	append(&f.calls, functions.Call{0x104, 0x200, true}, functions.Call{0x104, 0x300, true}, functions.Call{0x104, 0x400, true})
	append(&f.calls, functions.Call{0x108, 0x200, false}, functions.Call{0x108, 0x200, true})
	testing.expect(t, slice.equal(functions.calls_at(&f, 0x100), f.calls[:1]))
	testing.expect(t, slice.equal(functions.calls_at(&f, 0x104), f.calls[1:4]))
	testing.expect(t, slice.equal(functions.calls_at(&f, 0x108), f.calls[4:]))
	for site in ([?]u64{0xfe, 0x102, 0x106, 0x10a}) do testing.expect_value(t, len(functions.calls_at(&f, site)), 0)
}
