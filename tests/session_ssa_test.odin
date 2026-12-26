// The SSA forms that a session keeps (src/session/ssa.odin). Whether they are freed is seen by
// ssa.live_functions, which counts those of the test's own thread. Tests before it on the thread may have left
// some, so each compares with the count at its start.
package tests

import "core:fmt"
import "core:math/rand"
import "core:slice"
import "core:strings"
import "core:testing"
import "../src/facts"
import "../src/functions"
import "../src/ir"
import "../src/session"
import "../src/ssa"

@(private = "file")
INETSEC :: #load("../workingdir/inetsec-challenge.ino.hex")

@(private = "file")
rcall :: proc(at, to: u64) -> u16 { return 0xD000 | u16((i64(to) - i64(at) - 2) / 2) & 0xFFF }
@(private = "file")
rjmp :: proc(at, to: u64) -> u16 { return 0xC000 | u16((i64(to) - i64(at) - 2) / 2) & 0xFFF }
@(private = "file")
brne :: proc(at, to: u64) -> u16 { return 0xF401 | (u16((i64(to) - i64(at) - 2) / 2) & 0x7F) << 3 }
@(private = "file")
RET :: u16(0x9508)
@(private = "file")
IJMP :: u16(0x9409)
@(private = "file")
ICALL :: u16(0x9509)

@(private = "file")
open_words :: proc(t: ^testing.T, words: []u16, loc := #caller_location) -> ^session.Session {
	return open_bytes(t, make_hex(words), loc)
}

@(private = "file")
open_bytes :: proc(t: ^testing.T, binary: []u8, loc := #caller_location) -> ^session.Session {
	s, err := session.open({binary = binary})
	defer session.error_destroy(&err)
	testing.expectf(t, s != nil, "open failed: %s", err.text, loc = loc)
	return s
}

@(private = "file")
ssa_text :: proc(t: ^testing.T, s: ^session.Session, detail := ssa.Detail.Complete, loc := #caller_location) -> string {
	sb := strings.builder_make(context.temp_allocator)
	err := session.write_ssa(&sb, s, detail)
	defer session.error_destroy(&err)
	testing.expectf(t, err.kind == .None, "%s", err.text, loc = loc)
	return strings.to_string(sb)
}

@(private = "file")
entry_fact :: proc(s: ^session.Session, addr: u64, is_entry: bool) -> facts.Error {
	return session.set_fact(s, facts.make_key(.Function_Entry, facts.code(addr)), facts.Entry_Info{is_entry = is_entry})
}

@(private = "file")
no_return_fact :: proc(s: ^session.Session, addr: u64, no_return: bool) -> facts.Error {
	return session.set_fact(s, facts.make_key(.No_Return, facts.function(addr)), facts.No_Return_Info{no_return = no_return})
}

// What -ssa prints. Checked by hand against the code.
@(test)
session_ssa_text :: proc(t: ^testing.T) {
	words := [?]u16{
		0xE083,           // 0x00: ldi r24, 3
		rcall(0x2, 0x8),
		0xB985,           // 0x04: out 0x05, r24
		RET,
		0x958A,           // 0x08: dec r24
		brne(0xa, 0x8),
		RET,
	}
	s := open_words(t, words[:])
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, ssa_text(t, s), "") // nothing before the first update
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	testing.expect_value(t, len(s.ssa_forms), 0) // update makes none
	testing.expect_value(t, ssa_text(t, s, .Short), GOLDEN)
	complete := ssa_text(t, s, .Complete)
	testing.expect(t, strings.contains(complete, "zf = ") && !strings.contains(complete, "..."), "not the complete text")
	testing.expect_value(t, ssa_text(t, s, .Short), GOLDEN)
}

@(private = "file")
GOLDEN :: `
; function 0x0000: 2 blocks, 0x0000-0x0008; calls 0x0008
b0:  0x0000
  store dmem[sp.0] = 0x2
  t1:16 = sub sp.0, 0x1
  store dmem[t1] = 0x0
  sp.1  = sub sp.0, 0x2
  call 0x0008  r24 = 0x3, sp = sp.1, ...
  r24.1 = result r24
  goto b1
b1:  0x0004  from b0
  store dmem[0x25] = r24.1
  return  ...

; function 0x0008: 2 blocks, 0x0008-0x000e
b0:  0x0008
  goto b1
b1:  0x0008  from b0, b1
  r24.1 = phi  b0: r24.0, b1: r24.2
  r24.2 = sub r24.1, 0x1
  zf.1  = eq r24.2, 0x0
  t1    = not zf.1
  if t1 goto b1 else b2
b2:  0x000c  from b1
  return  r24 = r24.2, ...
`

//   0x00  rcall F; rcall G; rjmp H
//   0x06  F: rjmp S            shares S with G
//   0x08  G: nop; 0x0a S: ret
//   0x0c  H: ijmp
//   0x0e  X: ret
@(private = "file")
open_cache_words :: proc(t: ^testing.T) -> ^session.Session {
	return open_words(t, {
		rcall(0x0, 0x6), rcall(0x2, 0x8), rjmp(0x4, 0xc),
		rjmp(0x6, 0xa), 0x0000, RET,
		IJMP, RET,
	})
}

@(private = "file")
expect_kept :: proc(t: ^testing.T, s: ^session.Session, at_start: int, want: []u64, loc := #caller_location) {
	kept := make([dynamic]u64, context.temp_allocator)
	for entry in s.ssa_forms do append(&kept, entry)
	slice.sort(kept[:])
	testing.expectf(t, slice.equal(kept[:], want), "forms of %x are kept, want %x", kept[:], want, loc = loc)
	testing.expect_value(t, ssa.live_functions - at_start, len(want), loc = loc)
}

@(test)
session_ssa_keeps_what_is_current :: proc(t: ^testing.T) {
	at_start := ssa.live_functions
	s := open_cache_words(t)
	if s == nil do return
	for addr in ([?]u64{0xc, 0xe}) do testing.expect_value(t, entry_fact(s, addr, true), facts.Error.None)
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	expect_kept(t, s, at_start, {})

	f, err := session.function_ssa(s, 0x6)
	testing.expect_value(t, err.kind, session.Error_Kind.None)
	expect_kept(t, s, at_start, {0x6}) // only the one asked for
	ssa_text(t, s)
	expect_kept(t, s, at_start, {0x0, 0x6, 0x8, 0xc, 0xe})
	session.update(s)
	again, _ := session.function_ssa(s, 0x6)
	testing.expect(t, f == again, "built again without a change")
	expect_kept(t, s, at_start, {0x0, 0x6, 0x8, 0xc, 0xe})

	// Each change drops the forms that depend on it, and only at the update.
	before := ssa_text(t, s)
	jump := facts.make_key(.Jump_Targets, facts.code(0xc))
	testing.expect_value(t, session.set_fact(s, jump, facts.Targets{addrs = {0xe}, complete = true}), facts.Error.None)
	testing.expect_value(t, ssa_text(t, s), before)
	session.update(s)
	expect_kept(t, s, at_start, {0x0, 0x6, 0x8, 0xe})
	testing.expect(t, strings.contains(ssa_text(t, s), "switch"), "the jump has no targets")

	// S is shared by F and G. As an entry it stops F, which jumps there; G runs into it.
	testing.expect_value(t, entry_fact(s, 0xa, true), facts.Error.None)
	session.update(s)
	expect_kept(t, s, at_start, {0x0, 0x8, 0xc, 0xe})
	ssa_text(t, s)
	testing.expect_value(t, session.remove_fact(s, facts.make_key(.Function_Entry, facts.code(0xa))), facts.Error.None)
	session.update(s)
	expect_kept(t, s, at_start, {0x0, 0x8, 0xc, 0xe}) // S is gone, F another one

	// The caller of G ends there.
	testing.expect_value(t, no_return_fact(s, 0x8, true), facts.Error.None)
	ssa_text(t, s)
	session.update(s)
	_, kept := s.ssa_forms[0x0]
	testing.expect(t, !kept, "the caller does not know that its call does not return")

	// An import leaves no results at once, not only at the next update.
	ssa_text(t, s)
	decisions, json_err := session.decisions_to_json(s, context.temp_allocator)
	testing.expect_value(t, json_err.kind, session.Error_Kind.None)
	import_err := session.import_decisions(s, decisions)
	testing.expect_value(t, import_err.kind, session.Error_Kind.None)
	expect_kept(t, s, at_start, {})
	session.update(s)
	ssa_text(t, s)
	testing.expect(t, ssa.live_functions - at_start >= 5)
	session.close(s)
	testing.expect_value(t, ssa.live_functions, at_start)
}

@(test)
session_ssa_errors :: proc(t: ^testing.T) {
	at_start := ssa.live_functions
	s := open_cache_words(t)
	if s == nil do return
	session.update(s)
	f, err := session.function_ssa(s, 0x2)
	testing.expect(t, f == nil)
	testing.expect_value(t, err.kind, session.Error_Kind.No_Function)
	testing.expect_value(t, err.text, "there is no function at 0x0002")
	session.error_destroy(&err)

	// Lifted code is valid, so this breaks it.
	ops := s.code.ops[s.code.instrs[s.code.by_addr[0x6]].first_op:]
	saved := ops[0]
	ops[0] = ir.Op{code = .Invalid}
	for _ in 0 ..< 2 { // the error is not remembered as a form
		f, err = session.function_ssa(s, 0x6)
		testing.expect(t, f == nil)
		testing.expect_value(t, err.kind, session.Error_Kind.Ssa)
		testing.expect_value(t, err.ssa, ssa.Build_Error{kind = .Bad_Op, addr = 0x6})
		testing.expect_value(t, err.text, "no SSA form of the function at 0x0006: the instruction at 0x0006 has an invalid operation")
		session.error_destroy(&err)
		expect_kept(t, s, at_start, {})
	}
	sb := strings.builder_make(context.temp_allocator)
	err = session.write_ssa(&sb, s)
	testing.expect_value(t, err.kind, session.Error_Kind.Ssa)
	text := strings.to_string(sb)
	line := fmt.tprintf("\n; %s\n", err.text)
	testing.expect_value(t, strings.count(text, line), 1)
	testing.expect_value(t, strings.count(text, "\n; function "), len(s.analysis.fns.list))
	testing.expect_value(t, ssa.live_functions - at_start, len(s.analysis.fns.list) - 1)
	session.error_destroy(&err)

	ops[0] = saved
	f, err = session.function_ssa(s, 0x6)
	testing.expect(t, f != nil && err.kind == .None, "the error was remembered")
	session.close(s)
	testing.expect_value(t, ssa.live_functions, at_start)
}

// The table of the forms has no room for another one.
@(test)
session_ssa_out_of_memory :: proc(t: ^testing.T) {
	at_start := ssa.live_functions
	words: [32]u16 // 16 calls, each to a ret of its own
	for i in 0 ..< 16 do words[i], words[16 + i] = rcall(u64(2 * i), u64(32 + 2 * i)), RET
	s := open_words(t, words[:])
	if s == nil do return
	failing := Failing_Allocator{backing = s.allocator}
	defer session.close(s)
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	s.allocator = {failing_allocator_proc, &failing}

	failed := 0
	for fn, i in s.analysis.fns.list {
		failing.fail_at = failing.calls + 1
		f, err := session.function_ssa(s, fn.entry)
		if err.kind != .None {
			failed += 1
			testing.expect(t, f == nil)
			testing.expect_value(t, err.kind, session.Error_Kind.Ssa)
			testing.expect_value(t, err.ssa, ssa.Build_Error{kind = .Out_Of_Memory})
			testing.expect_value(t, err.text, fmt.tprintf("no SSA form of the function at 0x%04x: out of memory", fn.entry))
			session.error_destroy(&err)
			testing.expect_value(t, len(s.ssa_forms), i)
			testing.expect_value(t, ssa.live_functions - at_start, i) // nothing half-built, and the others are still there
			f, err = session.function_ssa(s, fn.entry)
		}
		testing.expect(t, f != nil && err.kind == .None && s.ssa_forms[fn.entry] == f, "the form is not kept")
		testing.expect_value(t, ssa.live_functions - at_start, i + 1)
	}
	testing.expectf(t, failed >= 2, "the table was full only %d times", failed)
}

// The text without what the lines of the functions say behind the address: which of two functions has
// guessed an entry can differ from a new session, see session.update.
@(private = "file")
without_notes :: proc(text: string) -> string {
	sb := strings.builder_make(context.temp_allocator)
	for line in strings.split_lines(text, context.temp_allocator) {
		is_head := strings.has_prefix(line, "; function ")
		strings.write_string(&sb, is_head ? line[:len("; function 0x0000")] : line)
		strings.write_byte(&sb, '\n')
	}
	return strings.to_string(sb)
}

@(private = "file")
Counts :: struct {
	kept, dropped, replaced: int,
}

// One random change of the facts about the program's first `size` bytes.
@(private = "file")
random_change :: proc(s: ^session.Session, size: int) {
	addr :: proc(size: int) -> u64 { return u64(2 * rand.int_max(size / 2)) }
	target :: proc(s: ^session.Session, size: int) -> u64 {
		if n := len(s.analysis.fns.list); n > 0 && rand.int_max(2) == 0 do return s.analysis.fns.list[rand.int_max(n)].entry
		return addr(size)
	}
	at := target(s, size)
	kinds := [?]facts.Key{
		facts.make_key(.Function_Entry, facts.code(at)),
		facts.make_key(.No_Return, facts.function(at)),
		facts.make_key(.Jump_Targets, facts.code(at)),
		facts.make_key(.Call_Target, facts.call_site(at)),
	}
	computed := make([dynamic]u64, context.temp_allocator)
	for i in s.code.instrs do if i.text == "ijmp" || i.text == "icall" do append(&computed, i.addr)

	switch rand.int_max(8) {
	case 0: entry_fact(s, at, rand.int_max(3) > 0)
	case 1: no_return_fact(s, at, rand.int_max(2) == 0)
	case 2, 3:
		if len(computed) == 0 do return
		site := computed[rand.int_max(len(computed))]
		list := make([]u64, 1 + rand.int_max(2), context.temp_allocator)
		for &to in list do to = target(s, size)
		value := facts.Targets{addrs = list, complete = rand.int_max(2) == 0}
		session.set_fact(s, facts.make_key(.Jump_Targets, facts.code(site)), value)
		session.set_fact(s, facts.make_key(.Call_Target, facts.call_site(site)), value)
	case 4: // take one back
		user := facts.user_facts(&s.fs, context.temp_allocator)
		if len(user) == 0 do return
		f, _ := facts.get(&s.fs, user[rand.int_max(len(user))])
		session.remove_fact(s, f.key)
	case 5: // or switch it
		user := facts.user_facts(&s.fs, context.temp_allocator)
		if len(user) == 0 do return
		f, _ := facts.get(&s.fs, user[rand.int_max(len(user))])
		session.set_fact_enabled(s, f.key, .User, f.state != .Active)
	case 6: session.set_fact_enabled(s, kinds[rand.int_max(len(kinds))], rand.choice([]facts.Source{.Proven, .Heuristic, .Binary_Metadata}), rand.int_max(3) == 0)
	case 7: session.set_source_enabled(s, rand.choice([]facts.Source{.Proven, .Heuristic}), rand.int_max(3) > 0)
	}
}

// Changes facts `edits` times. After each update the forms, kept or new, must be the ones of a new session
// with the same decisions.
@(private = "file")
compare_with_fresh :: proc(t: ^testing.T, binary: []u8, size, edits: int, name: string, counts: ^Counts) -> bool {
	s := open_bytes(t, binary)
	if s == nil do return false
	defer session.close(s)
	at_start := ssa.live_functions
	s.growth_limit = 4 // the store is replaced now and then
	session.update(s)
	for edit in 0 ..< edits {
		ssa_text(t, s) // so that there are forms to be wrong
		had := len(s.ssa_forms)
		for _ in 0 ..= rand.int_max(3) do random_change(s, size)
		n_facts := len(s.fs.facts)
		err := session.update(s)
		if len(s.fs.facts) < n_facts do counts.replaced += 1
		counts.kept += len(s.ssa_forms)
		counts.dropped += had - len(s.ssa_forms)
		testing.expect_value(t, ssa.live_functions - at_start, len(s.ssa_forms))
		got := without_notes(ssa_text(t, s))

		decisions, json_err := session.decisions_to_json(s, context.temp_allocator)
		defer session.error_destroy(&json_err)
		fresh := open_bytes(t, binary)
		if fresh == nil do return false
		import_err := session.import_decisions(fresh, decisions)
		defer session.error_destroy(&import_err)
		testing.expect(t, json_err.kind == .None && import_err.kind == .None, "the decisions cannot be copied")
		testing.expect_value(t, session.update(fresh), err)
		want := without_notes(ssa_text(t, fresh))
		session.close(fresh)
		if got != want {
			g, w := got, want
			for {
				gl, g_more := strings.split_lines_iterator(&g)
				wl, w_more := strings.split_lines_iterator(&w)
				if gl == wl && g_more && w_more do continue
				testing.expectf(t, false, "%s, edit %d: the SSA forms differ, first here:\n  got  %s\n  want %s", name, edit, gl, wl)
				return false
			}
		}
	}
	return true
}

@(test)
session_ssa_matches_a_new_session :: proc(t: ^testing.T) {
	at_start := ssa.live_functions
	state := rand.create(5)
	context.random_generator = rand.default_random_generator(&state)
	counts: Counts
	for program in 0 ..< 150 {
		words: [24]u16
		for &w, i in words {
			at, to := u64(2 * i), u64(2 * rand.int_max(len(words)))
			switch rand.int_max(12) {
			case 0, 1: w = rcall(at, to)
			case 2:    w = rjmp(at, to)
			case 3, 4: w = brne(at, to)
			case 5, 6: w = RET
			case 7:    w = IJMP
			case 8:    w = ICALL
			case 9:    w = 0x958A // dec r24
			case 10:   w = 0x938F // push r24
			case 11:   w = 0x9180 // lds r24, with the next word
			}
		}
		if !compare_with_fresh(t, make_hex(words[:]), size_of(words), 8, fmt.tprintf("program %d", program), &counts) do return
		free_all(context.temp_allocator)
	}
	compare_with_fresh(t, INETSEC, 0x800, 12, "inetsec", &counts)
	testing.expectf(t, counts.kept > 1000 && counts.dropped > 500 && counts.replaced > 10, "this tests little: %v", counts)
	testing.expect_value(t, ssa.live_functions, at_start)
}

// An update that ends in .Not_Converged has results too, so it must drop the old forms like any other.
@(test)
session_ssa_after_a_contradiction :: proc(t: ^testing.T) {
	// 0x00: rcall 0x6, rcall 0xa, ret; 0x06: rjmp 0x8; 0x08: rjmp 0xa; 0x0a: ret
	words := []u16{rcall(0x0, 0x6), rcall(0x2, 0xa), RET, rjmp(0x6, 0x8), rjmp(0x8, 0xa), RET}
	s := open_words(t, words)
	if s == nil do return
	defer session.close(s)
	s.analysis.no_guesses = true
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	before := without_notes(ssa_text(t, s))

	// As in session_long_contradiction_stays_small.
	testing.expect_value(t, no_return_fact(s, 0xa, true), facts.Error.None)
	testing.expect_value(t, entry_fact(s, 0xa, false), facts.Error.None)
	testing.expect_value(t, entry_fact(s, 0x8, true), facts.Error.None)
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.Not_Converged)
	got := without_notes(ssa_text(t, s))
	testing.expect(t, got != before, "the change shows nowhere, so this tests nothing")

	fresh := open_words(t, words)
	if fresh == nil do return
	defer session.close(fresh)
	fresh.analysis.no_guesses = true
	testing.expect_value(t, no_return_fact(fresh, 0xa, true), facts.Error.None)
	testing.expect_value(t, entry_fact(fresh, 0xa, false), facts.Error.None)
	testing.expect_value(t, entry_fact(fresh, 0x8, true), facts.Error.None)
	testing.expect_value(t, session.update(fresh).kind, functions.Update_Error_Kind.Not_Converged)
	testing.expect_value(t, got, without_notes(ssa_text(t, fresh)))
}

@(test)
session_ssa_flag :: proc(t: ^testing.T) {
	Case :: struct {
		args:   []string,
		result: session.Flag_Result, // of the last one, the others are .Handled
		show:   Maybe(ssa.Detail),
		text:   string,
	}
	cases := [?]Case{
		{{"-ssa"}, .Handled, .Short, ""},
		{{"-ssa=all"}, .Handled, .Complete, ""},
		// The last one counts.
		{{"-ssa", "-ssa=all"}, .Handled, .Complete, ""},
		{{"-ssa=all", "-ssa"}, .Handled, .Short, ""},
		{{"-ssa", "-ssa"}, .Handled, .Short, ""},

		{{"-ssa="}, .Unknown_Word, nil, "unknown name in -ssa=; known: all"},
		{{"-ssa=All"}, .Unknown_Word, nil, "unknown name in -ssa=All; known: all"},
		{{"-ssa=all", "-ssa=short"}, .Unknown_Word, .Complete, "unknown name in -ssa=short; known: all"},

		{{"-ssa-all"}, .Not_Ours, nil, ""},
		{{"-ssaall"}, .Not_Ours, nil, ""},
		{{"-SSA"}, .Not_Ours, nil, ""},
		{{"ssa"}, .Not_Ours, nil, ""},
	}
	for c in cases {
		show: Maybe(ssa.Detail)
		for arg, i in c.args {
			result := session.parse_ssa_flag(&show, arg)
			last := i == len(c.args) - 1
			testing.expectf(t, result == (last ? c.result : .Handled), "%v: %s gives %v", c.args, arg, result)
			if !last do continue
			sb := strings.builder_make(context.temp_allocator)
			session.write_flag_error(&sb, result, arg, "")
			testing.expect_value(t, strings.to_string(sb), c.text)
		}
		testing.expectf(t, show == c.show, "%v gives %v", c.args, show)
	}
	o: session.Open_Options
	result, _ := session.parse_open_flag(&o, "-ssa")
	testing.expect_value(t, result, session.Flag_Result.Not_Ours) // the website has none
}
