package tests

import "core:encoding/hex"
import "core:fmt"
import "core:log"
import "core:math/rand"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"
import "../src/arch"
import "../src/avr"
import "../src/blocks"
import "../src/export"
import "../src/facts"
import "../src/functions"
import "../src/ir"
import "../src/loader"
import "../src/session"
import "../src/ssa"
import "../src/tables"

// Jump tables in a session: tables.update on made-up AVR programs and on the corpus. What `find` answers for one
// form is in tables_test.odin.

@(private = "file")
RET :: u16(0x9508)
@(private = "file")
IJMP :: u16(0x9409)
@(private = "file")
INC :: u16(0x9403 | 24 << 4) // inc r24
@(private = "file")
R1 :: arch.Reg_Id(1)

// --- a small assembler --------------------------------------------------------------------------

@(private = "file")
Fix_Kind :: enum u8 {
	Relative, // rjmp, rcall
	Branch,   // brxx, 7 bits
	Low,      // subi and sbci with the negative word address
	High,
}

@(private = "file")
Fix :: struct {
	at:    int,
	label: string,
	kind:  Fix_Kind,
}

// A program at 0. All in the temporary allocator.
@(private = "file")
Asm :: struct {
	words:  [dynamic]u16,
	labels: map[string]u64,
	fixes:  [dynamic]Fix,
}

@(private = "file")
asm_make :: proc() -> (a: Asm) {
	a.words = make([dynamic]u16, context.temp_allocator)
	a.labels = make(map[string]u64, context.temp_allocator)
	a.fixes = make([dynamic]Fix, context.temp_allocator)
	return
}

@(private = "file")
put :: proc(a: ^Asm, words: ..u16) { append(&a.words, ..words) }
@(private = "file")
mark :: proc(a: ^Asm, label: string) { a.labels[label] = u64(2 * len(a.words)) }
@(private = "file")
put_fix :: proc(a: ^Asm, word: u16, label: string, kind := Fix_Kind.Relative) {
	append(&a.fixes, Fix{len(a.words), label, kind})
	append(&a.words, word)
}
@(private = "file")
go :: proc(a: ^Asm, label: string) { put_fix(a, 0xC000, label) }
@(private = "file")
call :: proc(a: ^Asm, label: string) { put_fix(a, 0xD000, label) }
// A new value in r24, from data memory.
@(private = "file")
fetch :: proc(a: ^Asm) { put(a, 0x9180, 0x0100) }
@(private = "file")
branch :: proc(a: ^Asm, op: u16, label: string) { put_fix(a, op, label, .Branch) }
// Goes to `other` if r24 >= n.
@(private = "file")
check :: proc(a: ^Asm, n: u16, other: string) {
	put(a, enc_ri(CPI, 24, n), 0xF008) // brcs over the next one
	go(a, other)
}
// Goes to `other` if r24 >= r22. Nobody knows what r22 is. The branch is at the label `name`.
@(private = "file")
check_r22 :: proc(a: ^Asm, name, other: string) {
	put(a, enc_rr(0x1400, 24, 22))
	mark(a, name)
	put(a, 0xF008)
	go(a, other)
}
// Puts the word address `table` + r24 into Z. With `zero` its high byte starts from r1, which only then has to be 0.
@(private = "file")
point :: proc(a: ^Asm, table: string, zero := false) {
	put(a, enc_rr(0x2C00, 30, 24)) // mov
	put(a, zero ? enc_rr(0x2C00, 31, 1) : enc_ri(LDI, 31, 0))
	put_fix(a, SUBI | (30 - 16) << 4, table, .Low)
	put_fix(a, 0x4000 | (31 - 16) << 4, table, .High) // sbci
}
@(private = "file")
dispatch :: proc(a: ^Asm, table: string, zero := false) {
	point(a, table, zero)
	mark(a, fmt.tprintf("%s.j", table))
	put(a, IJMP)
}
// A jump that several functions go to. The branch to the next instruction keeps it from being copied for each of them,
// so there is one fact for all.
@(private = "file")
split_jump :: proc(a: ^Asm, name: string) {
	mark(a, name)
	put(a, 0xF001) // breq .+0
	mark(a, fmt.tprintf("%s.j", name))
	put(a, IJMP)
}
// A table of rjmp.
@(private = "file")
entries :: proc(a: ^Asm, table: string, cases: ..string) {
	mark(a, table)
	for c in cases do go(a, c)
}
@(private = "file")
switch_on :: proc(a: ^Asm, table, other: string, cases: ..string) {
	check(a, u16(len(cases)), other)
	dispatch(a, table)
	entries(a, table, ..cases)
}
// The same through the shared code at `to`. Here "<table>.j" is the constant jump that leads there.
@(private = "file")
switch_by :: proc(a: ^Asm, table, to, other: string, cases: ..string) {
	check(a, u16(len(cases)), other)
	point(a, table)
	mark(a, fmt.tprintf("%s.j", table))
	go(a, to)
	entries(a, table, ..cases)
}

@(private = "file")
asm_words :: proc(a: ^Asm) -> []u16 {
	for f in a.fixes {
		to, known := a.labels[f.label]
		assert(known, f.label)
		w := &a.words[f.at]
		minus := -u16(to / 2)
		switch f.kind {
		case .Relative: w^ |= u16(i64(to / 2) - i64(f.at) - 1) & 0xFFF
		case .Branch:   w^ |= u16(i64(to / 2) - i64(f.at) - 1) & 0x7F << 3
		case .Low:      w^ |= minus & 0xF0 << 4 | minus & 0xF
		case .High:     w^ |= minus >> 8 & 0xF0 << 4 | minus >> 8 & 0xF
		}
	}
	clear(&a.fixes)
	return a.words[:]
}

@(private = "file")
hex_of :: proc(words: []u16) -> []u8 {
	sb := strings.builder_make(context.temp_allocator)
	for at := 0; at < len(words); at += 8 {
		part := words[at:min(at + 8, len(words))]
		sum := u8(2 * len(part)) + u8(2 * at) + u8(2 * at >> 8)
		fmt.sbprintf(&sb, ":%02X%04X00", 2 * len(part), 2 * at)
		for w in part {
			fmt.sbprintf(&sb, "%02X%02X", u8(w), u8(w >> 8))
			sum += u8(w) + u8(w >> 8)
		}
		fmt.sbprintf(&sb, "%02X\n", -sum)
	}
	strings.write_string(&sb, ":00000001FF\n")
	return sb.buf[:]
}

// --- sessions -----------------------------------------------------------------------------------

@(private = "file")
open_data :: proc(t: ^testing.T, o: session.Open_Options, loc := #caller_location) -> ^session.Session {
	s, err := session.open(o)
	defer session.error_destroy(&err)
	testing.expectf(t, s != nil, "open failed: %s", err.text, loc = loc)
	return s
}

// The program in a session, with results.
@(private = "file")
start :: proc(t: ^testing.T, a: ^Asm, loc := #caller_location) -> ^session.Session {
	s := open_data(t, {binary = hex_of(asm_words(a))}, loc)
	if s != nil do settle(t, s, loc)
	return s
}

// Updates, and checks what must always hold afterwards.
@(private = "file")
settle :: proc(t: ^testing.T, s: ^session.Session, loc := #caller_location) {
	forms := ssa.live_functions
	testing.expect_value(t, session.update(s), functions.Update_Error{}, loc = loc)
	testing.expect(t, ssa.live_functions <= forms, "a form was not freed", loc = loc)
	expect_facts_agree(t, s, loc = loc)
}

@(private = "file")
targets_key :: proc(jump: u64) -> facts.Key { return facts.make_key(.Jump_Targets, facts.code(jump)) }

// The fact that the session has found for the jump, also one that is switched off.
@(private = "file")
found_fact :: proc(s: ^session.Session, jump: u64) -> (fact: facts.Fact, ok: bool) {
	for id in facts.facts_of(&s.fs, targets_key(jump)) {
		f := facts.get(&s.fs, id) or_continue
		if f.producer == s.tables.producer && f.state != .Retracted do return f, true
	}
	return
}

// The constant jumps into straight code with a computed jump at its end that nobody has given targets, and nobody has
// said anything about the jumps behind them. `find` has seen each with a copy of that code, unless one of the jumps
// behind it has a list, as the code up to there is a whole switch.
@(private = "file")
copied_jumps :: proc(s: ^session.Session) -> map[u64]bool {
	out := make(map[u64]bool, context.temp_allocator)
	for f in s.analysis.fns.list do for b in f.blocks {
		last := b.instrs[len(b.instrs) - 1]
		way := blocks.way_of(&s.code, last)
		jump := blocks.instr(&s.code, last).addr
		if len(way) == 0 || facts.winner(&s.fs, targets_key(jump)) != 0 do continue
		said := false
		for idx, i in way {
			if i < len(way) - 1 && len(blocks.way_of(&s.code, idx)) == 0 do continue
			_, ours := found_fact(s, blocks.instr(&s.code, idx).addr)
			key := targets_key(blocks.instr(&s.code, idx).addr)
			said ||= ours || facts.winner(&s.fs, key) != 0
			said ||= facts.is_suppressed(&s.fs, key, .Calling_Convention) || facts.is_suppressed(&s.fs, key, .Heuristic)
		}
		if !said do out[jump] = true
	}
	return out
}

// The form in which `find` has to see the jump: the function, or with a fact for a jump into shared code that does not
// count, the function with copies.
@(private = "file")
form_for :: proc(s: ^session.Session, fn: ^functions.Function, jump: u64, copied: map[u64]bool) -> (^ssa.Function, ssa.Build_Error) {
	if jump not_in copied do return ssa.build(&s.code, fn)
	entries := functions.known_entries(&s.analysis.discovery, context.temp_allocator)
	rs: facts.Read_Set
	facts.read_set_init(&rs, context.temp_allocator)
	copy := functions.build(&s.code, &s.fs, fn.entry, entries, &rs, copied = copied, allocator = context.temp_allocator)
	return ssa.build(&s.code, &copy)
}

// Every fact there is must be what `find` says about the final functions, all of them that have the jump. This is
// written without the code of tables.update.
@(private = "file")
expect_facts_agree :: proc(t: ^testing.T, s: ^session.Session, name := "", loc := #caller_location) -> (count: int) {
	seen := make(map[u64]bool, context.temp_allocator)
	copied := copied_jumps(s)
	for fact in s.fs.facts {
		if fact.producer != s.tables.producer || fact.state == .Retracted do continue
		jump := fact.key.subject.addr
		testing.expectf(t, jump not_in seen, "%s: two facts for 0x%x", name, jump, loc = loc)
		seen[jump] = true
		count += 1
		all := make([dynamic]u64, context.temp_allocator)
		source := facts.Source.Calling_Convention
		Number :: struct {
			reg:   arch.Reg_Id,
			value: u64,
		}
		places := make(map[Number]bit_set[tables.Assumed_Place], context.temp_allocator)
		left_out := make([dynamic]u64, context.temp_allocator)
		only_type := false
		for m in functions.owners(&s.analysis.fns, jump) {
			fn := &s.analysis.fns.list[m.fn]
			f, err := form_for(s, fn, jump, copied)
			defer ssa.destroy(f)
			if !testing.expect_value(t, err.kind, ssa.Build_Error_Kind.None, loc = loc) do return
			rs: facts.Read_Set
			facts.read_set_init(&rs, context.temp_allocator)
			r := tables.find(f, &s.code, &s.fs, &rs, jump, context.temp_allocator)
			testing.expectf(t, r.refusal == .None, "%s: 0x%x in the function at 0x%x has a fact, but %v", name, jump, fn.entry, r.refusal, loc = loc)
			append(&all, ..r.targets)
			source = min(source, r.source)
			for x in r.assumed do places[{x.reg, x.value}] += x.places
			append(&left_out, ..r.left_out)
			only_type ||= r.only_type
			testing.expect(t, !r.unknown_ways || strings.contains(fact.note, "no way back"), fact.note, loc = loc)
		}
		// The note names each number once, with all places where one of them needs it.
		testing.expectf(t, strings.count(fact.note, " = ") == len(places), "%s: %s, but it is %v", name, fact.note, places, loc = loc)
		for number, at in places {
			where_ := at == {.Entry} ? "" : at == {.After_Calls} ? " after calls" : " also after calls"
			text := fmt.tprintf(", %s = %d%s,", s.fe.arch.registers[number.reg].name, number.value, where_)
			testing.expectf(t, strings.contains(fmt.tprintf("%s,", fact.note), text), "%s: %s does not say %s", name, fact.note, text, loc = loc)
		}
		// So does it each check that one of them does without.
		slice.sort(left_out[:])
		checks := strings.builder_make(context.temp_allocator)
		for at, i in slice.unique(left_out[:]) do fmt.sbprintf(&checks, i == 0 ? " 0x%04x" : ", 0x%04x", at)
		if len(left_out) == 0 do testing.expectf(t, !strings.contains(fact.note, "leaves out"), "%s: %s", name, fact.note, loc = loc)
		else do testing.expectf(t, source == .Heuristic && strings.contains(fact.note, strings.to_string(checks)), "%s: %s does not say %s", name, fact.note, strings.to_string(checks), loc = loc)
		testing.expectf(t, strings.count(fact.note, "nothing but the type of its index") == int(only_type) && (!only_type || source == .Heuristic), "%s: %s", name, fact.note, loc = loc)
		slice.sort(all[:])
		list := slice.unique(all[:])
		value := fact.value.(facts.Targets)
		testing.expectf(t, slice.equal(value.addrs, list) && value.complete, "%s: 0x%x has %x, want %x", name, jump, value.addrs, list, loc = loc)
		testing.expect_value(t, fact.source, source, loc = loc)
	}
	return
}

@(private = "file")
NOTE :: "jump table, assumes its index is limited to its length"

// The fact of `table`, and its targets are the first `n` entries.
@(private = "file")
expect_table :: proc(t: ^testing.T, s: ^session.Session, a: ^Asm, table: string, n: int, note := NOTE, source := facts.Source.Calling_Convention, loc := #caller_location) {
	f, ok := found_fact(s, a.labels[fmt.tprintf("%s.j", table)])
	if !testing.expectf(t, ok, "no fact for %s", table, loc = loc) do return
	expect_entries(t, f, a, {{table, n}}, loc)
	testing.expect_value(t, f.source, source, loc = loc)
	testing.expect_value(t, f.note, note, loc = loc)
}

@(private = "file")
Entries :: struct {
	table: string,
	n:     int,
}

@(private = "file")
expect_entries :: proc(t: ^testing.T, f: facts.Fact, a: ^Asm, list: []Entries, loc := #caller_location) {
	want := make([dynamic]u64, context.temp_allocator)
	for e in list do for i in 0 ..< e.n do append(&want, a.labels[e.table] + 2 * u64(i))
	slice.sort(want[:])
	got := f.value.(facts.Targets).addrs
	testing.expectf(t, slice.equal(got, want[:]), "0x%x: %x, want %x", f.key.subject.addr, got, want, loc = loc)
}

// The jump of `table` has no fact, and the listing and the lines of the functions say that it is unknown.
@(private = "file")
expect_unknown :: proc(t: ^testing.T, s: ^session.Session, a: ^Asm, table: string, loc := #caller_location) {
	jump := a.labels[fmt.tprintf("%s.j", table)]
	f, ok := found_fact(s, jump)
	testing.expectf(t, !ok, "%s: %v", table, f, loc = loc)
	expect_reported(t, s, jump, loc)
}

@(private = "file")
expect_reported :: proc(t: ^testing.T, s: ^session.Session, jump: u64, loc := #caller_location) {
	owners := functions.owners(&s.analysis.fns, jump)
	testing.expect(t, len(owners) > 0, "nothing leads to the jump", loc = loc)
	for m in owners do testing.expect(t, s.analysis.fns.list[m.fn].unknown_exit, "the function looks closed", loc = loc)
	sb := strings.builder_make(context.temp_allocator)
	session.write_listing(&sb, s, false)
	functions.write_functions(&sb, &s.analysis, &s.code, &s.fs, s.names)
	text := strings.to_string(sb)
	testing.expect(t, strings.contains(text, "unresolved") && strings.contains(text, "may continue in unknown code"), "not reported", loc = loc)
}

@(private = "file")
is_closed :: proc(s: ^session.Session, entry: u64) -> bool {
	at, ok := s.analysis.fns.index[entry]
	return ok && !s.analysis.fns.list[at].unknown_exit
}

@(private = "file")
has_code :: proc(s: ^session.Session, entry, addr: u64) -> bool {
	for m in functions.owners(&s.analysis.fns, addr) do if s.analysis.fns.list[m.fn].entry == entry do return true
	return false
}

// Everything that has been found, without history and ids. Which of two functions has guessed an entry may differ
// from a fresh session, see session.update.
@(private = "file")
all_text :: proc(t: ^testing.T, s: ^session.Session) -> string {
	context.allocator = context.temp_allocator
	sb := strings.builder_make()
	listing := strings.builder_make()
	session.write_listing(&listing, s, true)
	text := strings.to_string(listing)
	for line in strings.split_lines_iterator(&text) {
		if strings.has_prefix(line, "; project: ") do continue
		counts := strings.index(line, " instructions lifted") // also those of earlier results
		fmt.sbprintln(&sb, counts < 0 ? line : line[:strings.last_index(line[:counts], ",")])
	}
	functions.write_functions(&sb, &s.analysis, &s.code, &s.fs, s.names)
	err := session.write_ssa(&sb, s, .Complete)
	testing.expectf(t, err.kind == .None, "%s", err.text)
	lines := make([dynamic]string)
	for f in s.fs.facts do if f.state != .Retracted {
		append(&lines, fmt.aprintf("%v %v: %v %v %v %s", f.key.kind, f.key.subject, f.source, f.state, f.value, f.note))
	}
	slice.sort(lines[:])
	for line in lines do fmt.sbprintln(&sb, line)
	out := strings.builder_make()
	rest := strings.to_string(sb)
	GUESS :: "tail call from 0x"
	for {
		at := strings.index(rest, GUESS)
		if at < 0 do break
		strings.write_string(&out, rest[:at])
		rest = rest[at + len(GUESS):]
		for len(rest) > 0 && strings.contains_rune("0123456789abcdef", rune(rest[0])) do rest = rest[1:]
	}
	strings.write_string(&out, rest)
	return strings.to_string(out)
}

@(private = "file")
expect_same :: proc(t: ^testing.T, got, want, name: string, loc := #caller_location) -> bool {
	if got == want do return true
	g, w := got, want
	for {
		gl, g_more := strings.split_lines_iterator(&g)
		wl, w_more := strings.split_lines_iterator(&w)
		if gl == wl && g_more && w_more do continue
		testing.expectf(t, false, "%s: differs, first here:\n  got  %s\n  want %s", name, gl, wl, loc = loc)
		return false
	}
}

// The session is what a new one with the same decisions gives.
@(private = "file")
expect_like_fresh :: proc(t: ^testing.T, s: ^session.Session, binary: []u8, name: string, loc := #caller_location) -> bool {
	decisions, json_err := session.decisions_to_json(s, context.temp_allocator)
	defer session.error_destroy(&json_err)
	fresh := open_data(t, {binary = binary, device = s.device}, loc)
	if fresh == nil do return false
	defer session.close(fresh)
	import_err := session.import_decisions(fresh, decisions)
	defer session.error_destroy(&import_err)
	testing.expect(t, json_err.kind == .None && import_err.kind == .None, "the decisions cannot be copied", loc = loc)
	fresh.analysis.no_guesses = s.analysis.no_guesses
	fresh.tables.max_rounds, fresh.tables.max_shared = s.tables.max_rounds, s.tables.max_shared
	testing.expect_value(t, session.update(fresh), s.analysis.outcome, loc = loc)
	return expect_same(t, all_text(t, s), all_text(t, fresh), name, loc)
}

// --- single programs ----------------------------------------------------------------------------

@(private = "file")
one_switch :: proc() -> (a: Asm) {
	a = asm_make()
	switch_on(&a, "t", "end", "a", "b", "a")
	mark(&a, "a")
	put(&a, INC)
	go(&a, "end")
	mark(&a, "b")
	fetch(&a)
	mark(&a, "end")
	put(&a, RET)
	return
}

@(test)
tables_session_one_switch :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := one_switch()
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	jump := a.labels["t.j"]
	expect_table(t, s, &a, "t", 3)
	testing.expect(t, is_closed(s, 0) && has_code(s, 0, a.labels["b"]), "the cases are not in the function")
	testing.expect_value(t, s.tables.runs, 2)
	testing.expect_value(t, s.tables.forms, 2) // to find it, and to check it
	known := all_text(t, s)

	// Nothing has changed.
	testing.expect_value(t, session.update(s), functions.Update_Error{})
	testing.expect_value(t, s.tables.runs, 2)
	testing.expect_value(t, len(s.analysis.built), 0)

	// Switched off by its key, and by its source. It stays to be seen.
	for by_key in ([]bool{true, false}) {
		if by_key do testing.expect_value(t, session.set_fact_enabled(s, targets_key(jump), .Calling_Convention, false), facts.Error.None)
		else do session.set_source_enabled(s, .Calling_Convention, false)
		settle(t, s)
		expect_table(t, s, &a, "t", 3)
		f, _ := found_fact(s, jump)
		testing.expect_value(t, f.state, by_key ? facts.Fact_State.Disabled : .Active)
		expect_reported(t, s, jump)
		testing.expect(t, !has_code(s, 0, a.labels["b"]), "the cases are still there")
		expect_like_fresh(t, s, hex_of(asm_words(&a)), "switched off")
		if by_key do testing.expect_value(t, session.set_fact_enabled(s, targets_key(jump), .Calling_Convention, true), facts.Error.None)
		else do session.set_source_enabled(s, .Calling_Convention, true)
		settle(t, s)
		expect_same(t, all_text(t, s), known, "switched on again")
	}

	// Somebody else takes it back: it is found again.
	f, _ := found_fact(s, jump)
	facts.retract(&s.fs, f.id)
	settle(t, s)
	expect_same(t, all_text(t, s), known, "taken back")

	// The user knows better, even if the list is not complete. Nobody looks at the jump then.
	for complete in ([]bool{true, false}) {
		forms := s.tables.forms
		testing.expect_value(t, session.set_fact(s, targets_key(jump), facts.Targets{addrs = {a.labels["b"]}, complete = complete}), facts.Error.None)
		settle(t, s)
		_, ours := found_fact(s, jump)
		testing.expect(t, !ours && has_code(s, 0, a.labels["b"]) && !has_code(s, 0, a.labels["a"]))
		testing.expect_value(t, is_closed(s, 0), complete)
		testing.expect_value(t, s.tables.forms, forms)
		// As long as that counts.
		testing.expect_value(t, session.set_fact_enabled(s, targets_key(jump), .User, false), facts.Error.None)
		settle(t, s)
		expect_table(t, s, &a, "t", 3)
	}
	testing.expect_value(t, session.remove_fact(s, targets_key(jump)), facts.Error.None)
	settle(t, s)
	expect_same(t, all_text(t, s), known, "without the user's fact")
}

// Without a computed jump that nobody has given targets there is no more to do than without package tables.
@(test)
tables_session_costs_nothing_without_a_jump :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	s := open_data(t, {binary = transmute([]u8)string(MEDIA_UNIT_FW)})
	if s == nil do return
	defer session.close(s)
	settle(t, s)
	testing.expect_value(t, s.tables.forms, 0)
	testing.expect_value(t, s.tables.runs, 1)
	testing.expect_value(t, session.update(s), functions.Update_Error{})
	testing.expect_value(t, s.tables.runs, 1)
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Function_Entry, facts.code(0x3270)), facts.Entry_Info{is_entry = true}), facts.Error.None)
	settle(t, s)
	testing.expect_value(t, s.tables.forms, 0)
	testing.expect_value(t, s.tables.runs, 2)
}

@(private = "file")
chain :: proc(n: int) -> (a: Asm) {
	a = asm_make()
	for i in 0 ..< n {
		mark(&a, fmt.tprintf("s%d", i))
		fetch(&a)
		// A case of the one before leads here.
		switch_on(&a, fmt.tprintf("t%d", i), "end", "end", i + 1 < n ? fmt.tprintf("s%d", i + 1) : "end")
	}
	mark(&a, "end")
	put(&a, RET)
	return
}

@(test)
tables_session_several_switches :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	{
		// One after the other. While the second is unknown, the answer about the first one assumes something.
		a := asm_make()
		switch_on(&a, "t", "next", "a", "next")
		mark(&a, "a")
		put(&a, INC)
		mark(&a, "next")
		fetch(&a)
		switch_on(&a, "u", "end", "end", "b")
		mark(&a, "b")
		put(&a, INC)
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		expect_table(t, s, &a, "t", 2)
		expect_table(t, s, &a, "u", 2)
		testing.expect(t, is_closed(s, 0) && has_code(s, 0, a.labels["b"]))
		known := all_text(t, s)

		// One is switched off: now the answer about the other one keeps its assumption.
		testing.expect_value(t, session.set_fact_enabled(s, targets_key(a.labels["u.j"]), .Calling_Convention, false), facts.Error.None)
		settle(t, s)
		expect_table(t, s, &a, "t", 2, NOTE + ", no way back from unknown code")
		expect_table(t, s, &a, "u", 2)
		expect_reported(t, s, a.labels["u.j"])
		testing.expect_value(t, session.set_fact_enabled(s, targets_key(a.labels["u.j"]), .Calling_Convention, true), facts.Error.None)
		settle(t, s)
		expect_same(t, all_text(t, s), known, "switched on again")

		// -no-proven leaves jump tables alone. The source that they have switches all of them off.
		for source in ([]facts.Source{.Proven, .Calling_Convention}) {
			off := source == .Calling_Convention
			session.set_source_enabled(s, source, false)
			settle(t, s)
			for table in ([]string{"t", "u"}) {
				expect_table(t, s, &a, table, 2, off ? NOTE + ", no way back from unknown code" : NOTE)
				if off do expect_reported(t, s, a.labels[fmt.tprintf("%s.j", table)])
			}
			testing.expect_value(t, is_closed(s, 0), !off)
			testing.expect_value(t, has_code(s, 0, a.labels["b"]), !off)
			expect_like_fresh(t, s, hex_of(asm_words(&a)), "without a source")
			session.set_source_enabled(s, source, true)
			settle(t, s)
			expect_same(t, all_text(t, s), known, "with the source again")
		}
	}
	{
		// In a case, and so on.
		LENGTH :: 6
		a := chain(LENGTH)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		for i in 0 ..< LENGTH do expect_table(t, s, &a, fmt.tprintf("t%d", i), 2)
		testing.expect(t, is_closed(s, 0))
	}
}

@(test)
tables_session_gives_up :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := chain(6)
	binary := hex_of(asm_words(&a))
	s := open_data(t, {binary = binary})
	if s == nil do return
	defer session.close(s)
	s.tables.max_rounds = 3
	want := functions.Update_Error{kind = .Tables_Not_Converged}
	testing.expect_value(t, session.update(s), want)
	testing.expect_value(t, s.analysis.outcome, want)
	for i in 0 ..< 6 {
		_, ok := found_fact(s, a.labels[fmt.tprintf("t%d.j", i)])
		testing.expectf(t, !ok, "table %d", i)
	}
	expect_unknown(t, s, &a, "t0")

	// The results are those of functions.update alone.
	x: Fixture
	defer fixture_destroy(&x)
	testing.expect(t, fixture_init_hex(&x, string(binary)))
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	testing.expect_value(t, session.add_seeds(&fs, &x.bin, &x.cfg), facts.Error.None)
	alone: functions.Analysis
	functions.analysis_init(&alone, &fs)
	defer functions.analysis_destroy(&alone)
	testing.expect_value(t, functions.update(&alone, &x.store, &fs), functions.Update_Error{})
	got, all := strings.builder_make(context.temp_allocator), strings.builder_make(context.temp_allocator)
	functions.write_functions(&got, &s.analysis, &s.code, &s.fs, s.names)
	functions.write_functions(&all, &alone, &x.store, &fs, nil)
	testing.expect_value(t, strings.to_string(got), strings.to_string(all))

	// The same again, without a new search.
	runs := s.tables.runs
	testing.expect_value(t, session.update(s), want)
	testing.expect_value(t, s.tables.runs, runs)
	expect_like_fresh(t, s, binary, "given up")

	json, err := export.to_json(s, {}, context.temp_allocator)
	testing.expect(t, err == nil && strings.contains(string(json), "the targets of the computed jumps kept changing"), "no warning in the JSON")
	text := strings.builder_make(context.temp_allocator)
	functions.write_update_error(&text, want)
	testing.expect_value(t, strings.to_string(text), "warning: the targets of the computed jumps kept changing; continuing without any jump table")

	s.tables.max_rounds = tables.MAX_ROUNDS
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Stack_Delta, facts.function(0)), facts.Stack_Delta_Info{}), facts.Error.None)
	settle(t, s)
	for i in 0 ..< 6 do expect_table(t, s, &a, fmt.tprintf("t%d", i), 2)
}

// A case that leads back to before the jump. An answer that did not know that way must not stay.
@(test)
tables_session_ways_back :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	Case :: struct {
		name: string,
		n:    int, // entries, 0: unknown
		make: proc(a: ^Asm),
	}
	cases := []Case{
		{"to the check", 2, proc(a: ^Asm) {
			mark(a, "back")
			switch_on(a, "t", "end", "a", "end")
			mark(a, "a")
			put(a, INC)
			go(a, "back")
		}},
		{"behind the check, with the same index", 2, proc(a: ^Asm) {
			check(a, 2, "end")
			mark(a, "back")
			dispatch(a, "t")
			entries(a, "t", "a", "end")
			mark(a, "a")
			put(a, enc_ri(LDI, 25, 0))
			go(a, "back")
		}},
		{"behind the check, with another index", 0, proc(a: ^Asm) {
			check(a, 2, "end")
			mark(a, "back")
			put(a, 0xF001) // breq .+0
			dispatch(a, "t")
			entries(a, "t", "a", "end")
			mark(a, "a")
			put(a, INC)
			go(a, "back")
		}},
		// The way back has its own copy of the jump. The index is always 1 there.
		{"behind the check, but straight to the jump", 2, proc(a: ^Asm) {
			check(a, 2, "end")
			mark(a, "back")
			dispatch(a, "t")
			entries(a, "t", "a", "end")
			mark(a, "a")
			put(a, INC)
			mark(a, "own")
			go(a, "back")
		}},
		{"behind the first of two checks", 4, proc(a: ^Asm) {
			// Two entries at first. The first one leads back to where only the second check counts.
			check(a, 2, "end")
			mark(a, "back")
			switch_on(a, "t", "end", "a", "end", "end", "end")
			mark(a, "a")
			put(a, INC)
			go(a, "back")
		}},
		{"around the check, through a second switch", 0, proc(a: ^Asm) {
			check(a, 2, "end")
			mark(a, "back")
			put(a, 0xF001) // breq .+0
			dispatch(a, "t")
			entries(a, "t", "a", "end")
			mark(a, "a")
			fetch(a)
			switch_on(a, "u", "end", "back", "end")
		}},
		// The way back has its own copy of the jump. There the check of the second switch limits the index.
		{"around the check, but straight to the jump", 2, proc(a: ^Asm) {
			check(a, 2, "end")
			mark(a, "back")
			dispatch(a, "t")
			entries(a, "t", "a", "end")
			mark(a, "a")
			fetch(a)
			switch_on(a, "u", "end", "back", "end")
		}},
	}
	for c in cases {
		a := asm_make()
		c.make(&a)
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		if c.n > 0 {
			expect_table(t, s, &a, "t", c.n)
			testing.expectf(t, is_closed(s, 0), "%s: it is not closed", c.name)
		} else {
			expect_unknown(t, s, &a, "t")
			testing.expectf(t, s.tables.runs > 2, "%s: there was no answer at first, so this tests nothing", c.name)
			testing.expectf(t, !has_code(s, 0, a.labels["a"]), "%s: a case is left", c.name)
		}
		if own, has_own := a.labels["own"]; has_own {
			f, ok := found_fact(s, own)
			testing.expectf(t, ok && slice.equal(f.value.(facts.Targets).addrs, []u64{a.labels["t"] + 2}), "%s: %v", c.name, f)
		}
		expect_like_fresh(t, s, hex_of(asm_words(&a)), c.name)
	}
}

// Two or three functions that go to one jump.
@(private = "file")
shared_jump :: proc(third: bool) -> (a: Asm) {
	a = asm_make()
	call(&a, "f")
	call(&a, "g")
	if third do call(&a, "h")
	put(&a, RET)
	mark(&a, "f")
	check(&a, 2, "end")
	point(&a, "t")
	go(&a, "jump")
	entries(&a, "t", "end", "a")
	mark(&a, "g")
	check(&a, 3, "end")
	point(&a, "u", zero = true)
	go(&a, "jump")
	entries(&a, "u", "b", "end", "b")
	mark(&a, "h") // nothing says how long the table is
	point(&a, "t")
	split_jump(&a, "jump")
	mark(&a, "a")
	put(&a, INC)
	mark(&a, "end")
	put(&a, RET)
	mark(&a, "b")
	put(&a, RET)
	return
}

@(test)
tables_session_shared_jump :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := shared_jump(false)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	jump := a.labels["jump.j"]
	testing.expect_value(t, len(functions.owners(&s.analysis.fns, jump)), 2)
	f, ok := found_fact(s, jump)
	if !testing.expect(t, ok, "no fact") do return
	expect_entries(t, f, &a, {{"t", 2}, {"u", 3}})
	// Only one of them needs r1, but the fact names it.
	testing.expect_value(t, f.source, facts.Source.Calling_Convention)
	testing.expect_value(t, f.note, NOTE + ", r1 = 0")
	testing.expect(t, is_closed(s, a.labels["f"]) && is_closed(s, a.labels["g"]))

	// A third function goes there without a check.
	entry := facts.make_key(.Function_Entry, facts.code(a.labels["h"]))
	known := all_text(t, s)
	testing.expect_value(t, session.set_fact(s, entry, facts.Entry_Info{is_entry = true}), facts.Error.None)
	settle(t, s)
	testing.expect_value(t, len(functions.owners(&s.analysis.fns, jump)), 3)
	_, ok = found_fact(s, jump)
	testing.expect(t, !ok, "a list without the entries of the third function")
	expect_reported(t, s, jump)
	testing.expect_value(t, session.remove_fact(s, entry), facts.Error.None)
	settle(t, s)
	expect_same(t, all_text(t, s), known, "without the third function")

	// r1 has another value in one of them. The answer is about another table then, or there is none.
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Location_Value, facts.function(a.labels["g"], facts.register_loc(R1))), facts.Const_Value{1}), facts.Error.None)
	settle(t, s)
	_, ok = found_fact(s, jump)
	testing.expect(t, !ok, "r1 = 1 leads out of the file")

	b := shared_jump(true)
	with_all := start(t, &b)
	if with_all == nil do return
	defer session.close(with_all)
	_, ok = found_fact(with_all, b.labels["jump.j"])
	testing.expect(t, !ok, "a list without the entries of the third function")
	expect_reported(t, with_all, b.labels["jump.j"])
}

// Functions that share a jump and need r1 in different places. The note has every number once, in one order.
@(test)
tables_session_shared_jump_after_calls :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	r1_of :: proc(entry: u64) -> facts.Key { return facts.make_key(.Location_Value, facts.function(entry, facts.register_loc(R1))) }
	// The first function calls something before its switch, the other one does not. In both orders.
	for calls_first in ([]bool{true, false}) {
		a := asm_make()
		call(&a, "f")
		call(&a, "g")
		put(&a, RET)
		for name, i in ([]string{"f", "g"}) {
			mark(&a, name)
			if (i == 0) == calls_first do call(&a, "end")
			fetch(&a)
			check(&a, 2, "end")
			point(&a, "t", zero = true)
			go(&a, "jump")
		}
		split_jump(&a, "jump")
		entries(&a, "t", "end", "a")
		mark(&a, "a")
		put(&a, INC)
		mark(&a, "end")
		put(&a, RET)
		for len(a.words) < int(a.labels["t"] / 2) + 0x100 do put(&a, RET)
		entries(&a, "with_1", "a", "end", "end") // what t is with r1 = 1
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		jump := a.labels["jump.j"]
		look :: proc(t: ^testing.T, s: ^session.Session, a: ^Asm, jump: u64, note: string, list: []Entries, source := facts.Source.Calling_Convention, loc := #caller_location) {
			f, ok := found_fact(s, jump)
			if !testing.expect(t, ok, "no fact", loc = loc) do return
			expect_entries(t, f, a, list, loc)
			testing.expect_value(t, f.note, note, loc = loc)
			testing.expect_value(t, f.source, source, loc = loc)
		}
		testing.expect_value(t, len(functions.owners(&s.analysis.fns, jump)), 2)
		look(t, s, &a, jump, NOTE + ", r1 = 0 also after calls", {{"t", 2}})
		known := all_text(t, s)

		after, before := a.labels[calls_first ? "f" : "g"], a.labels[calls_first ? "g" : "f"]
		// The one that needs its entry value has another: both numbers are named, the one for the entry first.
		testing.expect_value(t, session.set_fact(s, r1_of(before), facts.Const_Value{1}, "test"), facts.Error.None)
		settle(t, s)
		look(t, s, &a, jump, NOTE + ", r1 = 1, r1 = 0 after calls", {{"t", 2}, {"with_1", 2}})
		expect_like_fresh(t, s, hex_of(asm_words(&a)), "two numbers")
		testing.expect_value(t, session.remove_fact(s, r1_of(before)), facts.Error.None)
		// The one that calls has another at its entry: it does not follow the convention, and one refusal is enough.
		testing.expect_value(t, session.set_fact(s, r1_of(after), facts.Const_Value{1}), facts.Error.None)
		settle(t, s)
		_, ok := found_fact(s, jump)
		testing.expect(t, !ok, "nobody knows what a call leaves there")
		expect_reported(t, s, jump)
		testing.expect_value(t, session.remove_fact(s, r1_of(after)), facts.Error.None)
		// 0 at its entry, by a weak fact, says nothing about calls. The other one gets the weak source.
		for entry in ([]u64{after, before}) {
			id, err := facts.add(&s.fs, r1_of(entry), facts.Const_Value{0}, .Heuristic)
			testing.expect_value(t, err, facts.Error.None)
			settle(t, s)
			look(t, s, &a, jump, NOTE + ", r1 = 0 also after calls", {{"t", 2}}, entry == after ? .Calling_Convention : .Heuristic)
			facts.retract(&s.fs, id)
		}
		// A global one is about both.
		all_r1 := facts.make_key(.Location_Value, facts.global(facts.register_loc(R1)))
		testing.expect_value(t, session.set_fact(s, all_r1, facts.Const_Value{1}), facts.Error.None)
		settle(t, s)
		look(t, s, &a, jump, NOTE + ", r1 = 1 also after calls", {{"with_1", 2}})
		testing.expect_value(t, session.remove_fact(s, all_r1), facts.Error.None)
		settle(t, s)
		expect_same(t, all_text(t, s), known, "without facts about r1")
	}
}

// A case that leads back to before the switch, over a call or over a change of r1. The first form does not know that way.
@(test)
tables_session_zeros_on_the_way_back :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	mul, clear := enc_rr(MUL, 22, 23), enc_rr(EOR, 1, 1)
	for way in 0 ..< 4 {
		a := asm_make()
		put(&a, INC) // else the way back would be a tail call
		mark(&a, "back")
		fetch(&a)
		check(&a, 2, "end")
		dispatch(&a, "t", zero = true)
		entries(&a, "t", "end", "a")
		mark(&a, "a")
		switch way {
		case 0: call(&a, "end")
		case 1: put(&a, mul, clear)
		case 2: put(&a, mul)
		case 3:
			put(&a, mul)
			call(&a, "end")
		}
		go(&a, "back")
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		testing.expect(t, s.tables.runs > (way == 2 ? 2 : 1), "there was no answer at first")
		if way == 2 do expect_unknown(t, s, &a, "t")
		else do expect_table(t, s, &a, "t", 2, way == 1 ? NOTE + ", r1 = 0" : NOTE + ", r1 = 0 also after calls")
		expect_like_fresh(t, s, hex_of(asm_words(&a)), "way back")
	}
}

// The only way for a source to change: g needs r1 = 0, which here only a weak fact says, and what that gives is switched
// off for this jump. g is found through a case of the jump. So with the fact g is there and the fact does not count, and
// without g it does. The loop gives up on it, and not on everything.
@(test)
tables_session_source_that_takes_turns :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	call(&a, "own")
	put(&a, RET)
	mark(&a, "f")
	check(&a, 2, "end")
	point(&a, "t")
	go(&a, "jump")
	entries(&a, "t", "end", "more")
	mark(&a, "more")
	call(&a, "g")
	put(&a, RET)
	mark(&a, "g")
	fetch(&a)
	check(&a, 2, "end")
	point(&a, "t", zero = true)
	split_jump(&a, "jump")
	mark(&a, "own")
	switch_on(&a, "u", "end", "end", "end")
	mark(&a, "end")
	put(&a, RET)
	s := open_data(t, {binary = hex_of(asm_words(&a))})
	if s == nil do return
	defer session.close(s)
	jump := a.labels["jump.j"]
	_, err := facts.add(&s.fs, facts.make_key(.Location_Value, facts.global(facts.register_loc(R1))), facts.Const_Value{0}, .Heuristic)
	testing.expect_value(t, err, facts.Error.None)
	for off in ([]bool{false, true}) {
		if off do testing.expect_value(t, session.set_fact_enabled(s, targets_key(jump), .Heuristic, false), facts.Error.None)
		settle(t, s)
		f, ok := found_fact(s, jump)
		testing.expect_value(t, ok, !off)
		if off do expect_reported(t, s, jump)
		else do testing.expect_value(t, f.source, facts.Source.Heuristic)
		expect_table(t, s, &a, "u", 2)
	}
}

// if (x < y) in front of a switch over x. Without heuristics there is no list, but it is there to be seen.
@(test)
tables_session_check_left_out :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	check_r22(&a, "check", "end")
	switch_on(&a, "t", "end", "a", "b", "a")
	mark(&a, "a")
	put(&a, INC)
	go(&a, "end")
	mark(&a, "b")
	fetch(&a)
	switch_on(&a, "u", "end", "end", "a")
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	binary := hex_of(asm_words(&a))
	jump := a.labels["t.j"]
	note := fmt.tprintf("%s, leaves out the check at 0x%04x", NOTE, a.labels["check"])
	expect_table(t, s, &a, "t", 3, note, .Heuristic)
	expect_table(t, s, &a, "u", 2)
	testing.expect(t, is_closed(s, 0))
	known := all_text(t, s)
	expect_like_fresh(t, s, binary, "left out")
	for by_key in ([]bool{true, false}) {
		if by_key do testing.expect_value(t, session.set_fact_enabled(s, targets_key(jump), .Heuristic, false), facts.Error.None)
		else do session.set_source_enabled(s, .Heuristic, false)
		settle(t, s)
		expect_table(t, s, &a, "t", 3, note, .Heuristic)
		expect_reported(t, s, jump)
		testing.expect(t, !has_code(s, 0, a.labels["b"]) && !is_closed(s, 0), "the cases are still there")
		expect_like_fresh(t, s, binary, "switched off")
		if by_key do testing.expect_value(t, session.set_fact_enabled(s, targets_key(jump), .Heuristic, true), facts.Error.None)
		else do session.set_source_enabled(s, .Heuristic, true)
		settle(t, s)
		expect_same(t, all_text(t, s), known, "switched on again")
	}
	// Whoever takes the convention away keeps this one.
	session.set_source_enabled(s, .Calling_Convention, false)
	settle(t, s)
	expect_table(t, s, &a, "t", 3, fmt.tprintf("%s, no way back from unknown code", note), .Heuristic) // that of the other switch
	testing.expect(t, has_code(s, 0, a.labels["b"]) && !is_closed(s, 0))
}

// Functions that share a jump. The fact is as weak as the weakest list, and names the checks of all.
@(test)
tables_session_shared_jump_with_checks_left_out :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for weaker in 1 ..= 3 { // f, g or both
		a := asm_make()
		call(&a, "g")
		call(&a, "f")
		put(&a, RET)
		for name, i in ([]string{"f", "g"}) {
			mark(&a, name)
			if weaker & (1 << uint(i)) != 0 do check_r22(&a, fmt.tprintf("check %s", name), "end")
			check(&a, 2, "end")
			table := fmt.tprintf("t%s", name)
			point(&a, table, zero = i == 1)
			go(&a, "jump")
			entries(&a, table, "end", fmt.tprintf("c%s", name))
			mark(&a, fmt.tprintf("c%s", name))
			put(&a, INC, RET)
		}
		split_jump(&a, "jump")
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		jump := a.labels["jump.j"]
		notes := []string{
			fmt.tprintf("the check at 0x%04x", a.labels["check f"]), fmt.tprintf("the check at 0x%04x", a.labels["check g"]),
			fmt.tprintf("the checks at 0x%04x, 0x%04x", a.labels["check f"], a.labels["check g"]),
		}
		f, ok := found_fact(s, jump)
		if !testing.expect(t, ok, "no fact") do return
		expect_entries(t, f, &a, {{"tf", 2}, {"tg", 2}})
		testing.expect_value(t, f.source, facts.Source.Heuristic)
		testing.expect_value(t, f.note, fmt.tprintf("%s, r1 = 0, leaves out %s", NOTE, notes[weaker - 1]))
		testing.expect(t, is_closed(s, a.labels["f"]) && is_closed(s, a.labels["g"]))
		known := all_text(t, s)
		// Without heuristics neither has a case, also the one with only a check that is known: the jump has one fact.
		session.set_source_enabled(s, .Heuristic, false)
		settle(t, s)
		expect_reported(t, s, jump)
		testing.expect(t, !is_closed(s, a.labels["f"]) && !is_closed(s, a.labels["g"]))
		expect_like_fresh(t, s, hex_of(asm_words(&a)), "shared, switched off")
		// Such a list adds no code, so it does not count for the limit. It goes only if others are too much.
		s.tables.max_shared = 0
		testing.expect_value(t, session.set_fact(s, facts.make_key(.Stack_Delta, facts.function(0)), facts.Stack_Delta_Info{}, "test"), facts.Error.None)
		settle(t, s)
		_, ok = found_fact(s, jump)
		testing.expect(t, ok && !s.tables.too_much_shared, "a list that is switched off counts for the limit")
		s.tables.max_shared = tables.MAX_SHARED
		testing.expect_value(t, session.remove_fact(s, facts.make_key(.Stack_Delta, facts.function(0))), facts.Error.None)
		session.set_source_enabled(s, .Heuristic, true)
		settle(t, s)
		expect_same(t, all_text(t, s), known, "switched on again")
	}
}

// The same with a list that ends where the type of its index does. Another function can leave out a check, and both are in the note.
@(test)
tables_session_shared_jump_with_an_end_of_the_type :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for by_type in 1 ..= 3 do for with_r22 in ([]bool{false, true}) { // f, g or both end by type
		a := asm_make()
		call(&a, "g")
		call(&a, "f")
		put(&a, RET)
		leaves_out := with_r22 && by_type != 3
		for name, i in ([]string{"f", "g"}) {
			mark(&a, name)
			table, other := fmt.tprintf("t%s", name), fmt.tprintf("c%s", name)
			cases := make([dynamic]string, context.temp_allocator)
			append(&cases, "end", other)
			if by_type & (1 << uint(i)) != 0 {
				put(&a, enc_ri(CPI, 24, 1), 0xF40C) // brge over the next one: 1 to 127
				go(&a, "end")
				for len(cases) < 128 do append(&cases, len(cases) % 2 == 0 ? "end" : other)
			} else {
				if leaves_out do check_r22(&a, "check", "end")
				check(&a, 2, "end")
			}
			point(&a, table)
			go(&a, "jump")
			entries(&a, table, ..cases[:])
			mark(&a, other)
			put(&a, INC, RET)
		}
		split_jump(&a, "jump")
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		jump := a.labels["jump.j"]
		f, ok := found_fact(s, jump)
		if !testing.expect(t, ok, "no fact") do return
		testing.expect_value(t, f.source, facts.Source.Heuristic)
		check := leaves_out ? fmt.tprintf(", leaves out the check at 0x%04x", a.labels["check"]) : ""
		testing.expect_value(t, f.note, fmt.tprintf("%s%s, nothing but the type of its index may limit it", NOTE, check))
		testing.expect_value(t, len(f.value.(facts.Targets).addrs), by_type == 3 ? 254 : 129)
		testing.expect(t, is_closed(s, a.labels["f"]) && is_closed(s, a.labels["g"]))
		known := all_text(t, s)
		session.set_source_enabled(s, .Heuristic, false)
		settle(t, s)
		expect_reported(t, s, jump)
		testing.expect(t, !is_closed(s, a.labels["f"]) && !is_closed(s, a.labels["g"]))
		expect_like_fresh(t, s, hex_of(asm_words(&a)), "end of the type, switched off")
		session.set_source_enabled(s, .Heuristic, true)
		settle(t, s)
		expect_same(t, all_text(t, s), known, "switched on again")
	}
}

// The checks are in the note once and by address: one is in the code that both functions share, and that of the first function comes last.
@(test)
tables_session_order_of_checks_left_out :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	call(&a, "g")
	put(&a, RET)
	mark(&a, "f")
	go(&a, "in f")
	mark(&a, "g")
	check_r22(&a, "check g", "end")
	check(&a, 2, "end")
	point(&a, "t")
	mark(&a, "jump")
	check_r22(&a, "check of both", "end")
	mark(&a, "t.j")
	put(&a, IJMP)
	mark(&a, "in f")
	check_r22(&a, "check f", "end")
	check(&a, 2, "end")
	point(&a, "t")
	go(&a, "jump")
	entries(&a, "t", "end", "a")
	mark(&a, "a")
	put(&a, INC)
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, len(functions.owners(&s.analysis.fns, a.labels["t.j"])), 2)
	note := fmt.tprintf("%s, leaves out the checks at 0x%04x, 0x%04x, 0x%04x", NOTE, a.labels["check g"], a.labels["check of both"], a.labels["check f"])
	expect_table(t, s, &a, "t", 2, note, .Heuristic)
}

// A check is left out only as long as the cases of the jump are not known, or only since they are. In the first program one of them goes back
// behind the check with a new index, which that check says nothing about. In the second one r22 is 2 until a case
// loads another number and goes back. So with heuristics switched off, there is no answer that agrees with the functions: with
// two cases it is the weaker one, which does not count, and without them it is the one that does. The loop gives up on this jump alone.
@(test)
tables_session_check_left_out_for_a_while :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for later in ([]bool{false, true}) {
		a := asm_make()
		if later {
			put(&a, enc_ri(LDI, 22, 2), enc_ri(0x7000, 24, 3)) // andi
			mark(&a, "back")
			check_r22(&a, "check", "end")
		} else {
			check_r22(&a, "check", "end")
			mark(&a, "back")
			check(&a, 4, "end")
		}
		dispatch(&a, "t")
		entries(&a, "t", "end", "a", "next", "end")
		mark(&a, "a")
		if later do put(&a, 0x9160, 0x0100) // lds r22
		else do fetch(&a)
		go(&a, "back")
		mark(&a, "next")
		put(&a, INC)
		mark(&a, "end")
		fetch(&a)
		switch_on(&a, "u", "last", "last", "last")
		mark(&a, "last")
		put(&a, RET)
		binary := hex_of(asm_words(&a))
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		weaker := fmt.tprintf("%s, leaves out the check at 0x%04x", NOTE, a.labels["check"])
		testing.expect(t, s.tables.runs > 2, "the first answer was right, so this tests nothing")
		if later do expect_table(t, s, &a, "t", 4, weaker, .Heuristic)
		else do expect_table(t, s, &a, "t", 4)
		expect_like_fresh(t, s, binary, "for a while")
		known := all_text(t, s)

		for by_key in ([]bool{false, true}) {
			if by_key do session.set_fact_enabled(s, targets_key(a.labels["t.j"]), .Heuristic, false)
			else do session.set_source_enabled(s, .Heuristic, false)
			settle(t, s)
			// In the first program the cases never count, so nothing changes the answer.
			if later do expect_unknown(t, s, &a, "t")
			else {
				expect_table(t, s, &a, "t", 4, weaker, .Heuristic)
				expect_reported(t, s, a.labels["t.j"])
			}
			expect_like_fresh(t, s, binary, "for a while, switched off")
			if by_key do session.set_fact_enabled(s, targets_key(a.labels["t.j"]), .Heuristic, true)
			else do session.set_source_enabled(s, .Heuristic, true)
			settle(t, s)
			expect_same(t, all_text(t, s), known, "switched on again")
		}
	}
}

// `count` functions with a switch of 8 cases each. They go through the `jumps`, one after the other.
@(private = "file")
many_switches :: proc(count: int, jumps: ..string, split := true) -> (a: Asm) {
	// Too far for rjmp and rcall.
	Far :: struct {
		at:    int,
		label: string,
	}
	far := make([dynamic]Far, context.temp_allocator)
	put_far :: proc(a: ^Asm, far: ^[dynamic]Far, op: u16, label: string) {
		append(far, Far{len(a.words) + 1, label})
		put(a, op, 0)
	}
	a = asm_make()
	for i in 0 ..< count do put_far(&a, &far, 0x940E, fmt.tprintf("f%d", i))
	put(&a, RET)
	for jump in jumps {
		if split {
			split_jump(&a, jump)
		} else {
			mark(&a, jump)
			put(&a, IJMP)
		}
	}
	for i in 0 ..< count {
		table, end := fmt.tprintf("t%d", i), fmt.tprintf("e%d", i)
		mark(&a, fmt.tprintf("f%d", i))
		check(&a, 8, end)
		point(&a, table)
		put_far(&a, &far, 0x940C, jumps[i % len(jumps)])
		cases: [8]string
		for &c, k in cases do c = fmt.tprintf("c%d_%d", i, k)
		entries(&a, table, ..cases[:])
		for c in cases {
			mark(&a, c)
			for _ in 0 ..< 6 do put(&a, INC)
			go(&a, end)
		}
		mark(&a, end)
		put(&a, RET)
	}
	asm_words(&a)
	for f in far do a.words[f.at] = u16(a.labels[f.label] / 2)
	return
}

// Every function gets the cases of all. The work is counted, as a clock would say little about another computer.
@(test)
tables_session_too_much_shared :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	instrs_of :: proc(s: ^session.Session) -> (n: int) {
		for f in s.analysis.fns.list do n += len(f.instrs)
		return
	}
	COUNT :: 100
	a := many_switches(COUNT, "jump")
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	testing.expect(t, s.tables.too_much_shared)
	_, ok := found_fact(s, a.labels["jump.j"])
	testing.expect(t, !ok, "a fact for a jump of 100 functions")
	expect_reported(t, s, a.labels["jump.j"])
	// Decided before a fact was added: one form for each function, and no second run.
	testing.expect_value(t, s.tables.forms, COUNT)
	testing.expect_value(t, s.tables.runs, 1)
	testing.expect(t, instrs_of(s) < 2 * len(a.words))
	// The jump of the fewest functions comes first. If its list alone is too much, no other one is asked.
	c := many_switches(COUNT, "y", "y", "y", "y", "y", "y", "y", "y", "y", "x")
	few := open_data(t, {binary = hex_of(c.words[:])})
	if few == nil do return
	defer session.close(few)
	few.tables.max_shared = 100
	settle(t, few)
	testing.expect(t, few.tables.too_much_shared)
	testing.expect_value(t, few.tables.forms, COUNT / 10)
	// It ends as soon as those that have been asked are too much together.
	c = many_switches(COUNT, "v", "v", "v", "v", "z", "z", "z", "y", "y", "x")
	some := open_data(t, {binary = hex_of(c.words[:])})
	if some == nil do return
	defer session.close(some)
	some.tables.max_shared = 40_000
	settle(t, some)
	testing.expect(t, some.tables.too_much_shared)
	testing.expect_value(t, some.tables.forms, COUNT / 10 * (1 + 2 + 3))
	sb := strings.builder_make(context.temp_allocator)
	session.write_listing(&sb, s)
	testing.expect(t, strings.contains(strings.to_string(sb), "\n; computed jumps that several functions share, or would share"))
	expect_warned :: proc(t: ^testing.T, s: ^session.Session, n: int, loc := #caller_location) {
		data, err := export.to_json(s, {}, context.temp_allocator)
		testing.expect(t, err == nil, loc = loc)
		text := string(data)
		testing.expect_value(t, strings.count(text, `{"kind":"Shared_Jumps","addr":null,"text":"` + tables.SHARED_WARNING + `"}`), n, loc = loc)
		testing.expect(t, strings.contains(text, `"converged":true`), loc = loc)
	}
	expect_warned(t, s, 1)

	// Two jumps, and together they are too much. Neither gets a fact, whichever has more functions.
	for &names in ([][3]string{{"x", "x", "y"}, {"y", "x", "x"}, {"x", "y", "y"}}) {
		b := many_switches(12, ..names[:])
		x, y := b.labels["x.j"], b.labels["y.j"]
		two := start(t, &b)
		if two == nil do return
		defer session.close(two)
		_, x_ok := found_fact(two, x)
		_, y_ok := found_fact(two, y)
		testing.expect(t, x_ok && y_ok && !two.tables.too_much_shared, "below the limit there is a fact for both")
		// Most of the code came through the jumps. The limit counts a target twice, in the list and as code.
		all := 2 * instrs_of(two)
		again := facts.make_key(.Stack_Delta, facts.function(0))
		for limit in ([]int{all, all / 4, all}) {
			two.tables.max_shared = limit
			session.set_fact(two, again, facts.Stack_Delta_Info{}, fmt.tprintf("%d", limit))
			settle(t, two)
			_, x_ok = found_fact(two, x)
			_, y_ok = found_fact(two, y)
			testing.expect_value(t, x_ok, limit == all)
			testing.expect_value(t, y_ok, limit == all)
			testing.expect_value(t, two.tables.too_much_shared, limit != all)
			expect_warned(t, two, limit == all ? 0 : 1)
		}
	}
}

// The order of a map must not show, as in the number of instructions that were lifted before the limit was reached.
@(test)
tables_session_too_much_shared_is_repeatable :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := many_switches(9, "x", "y", "z", "x") // none of the cases is known before
	first := 0
	for i in 0 ..< 12 {
		s := open_data(t, {binary = hex_of(a.words[:])})
		if s == nil do return
		defer session.close(s)
		s.tables.max_shared = 200 // one jump is enough for that
		settle(t, s)
		testing.expect(t, s.tables.too_much_shared)
		if i == 0 do first = len(s.code.instrs)
		testing.expect_value(t, len(s.code.instrs), first)
	}
}

// What counts for the limit: only jumps of several functions, with all that is behind them, and only lists in use.
@(test)
tables_session_what_is_shared :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	own := one_switch()
	s := open_data(t, {binary = hex_of(asm_words(&own))})
	if s == nil do return
	defer session.close(s)
	s.tables.max_shared = 0
	settle(t, s)
	expect_table(t, s, &own, "t", 3)
	testing.expect(t, !s.tables.too_much_shared, "nothing is shared")

	// f and g share x. A case of f leads into h, behind its entry, and there through the jump of h to long cases.
	a := asm_make()
	call(&a, "f")
	call(&a, "g")
	call(&a, "h")
	put(&a, RET)
	for name in ([]string{"f", "g"}) {
		mark(&a, name)
		table := fmt.tprintf("t%s", name)
		check(&a, 2, "end")
		point(&a, table)
		go(&a, "x")
		entries(&a, table, "end", name == "f" ? "in h" : "end")
	}
	split_jump(&a, "x")
	mark(&a, "h")
	put(&a, INC)
	mark(&a, "in h")
	fetch(&a)
	switch_on(&a, "u", "end", "long", "end")
	mark(&a, "long")
	for _ in 0 ..< 60 do put(&a, INC)
	mark(&a, "end")
	put(&a, RET)
	b := open_data(t, {binary = hex_of(asm_words(&a))})
	if b == nil do return
	defer session.close(b)
	b.tables.max_shared = 100
	settle(t, b)
	testing.expect(t, b.tables.too_much_shared)
	_, ok := found_fact(b, a.labels["x.j"])
	testing.expect(t, !ok)
	expect_table(t, b, &a, "u", 2)
	testing.expect_value(t, b.tables.runs, 2) // it was known before x had a fact

	// Two shared jumps, and the limit is enough for one. If the other is switched off, it adds nothing.
	c := many_switches(8, "x", "y")
	two := start(t, &c)
	if two == nil do return
	defer session.close(two)
	x, y := c.labels["x.j"], c.labels["y.j"]
	fact, _ := found_fact(two, x)
	two.tables.max_shared = 4 * 32 * 12 // 4 functions, 32 cases of 8 instructions, and the ends
	for off in ([]bool{true, false}) {
		session.set_fact_enabled(two, targets_key(x), fact.source, !off)
		settle(t, two)
		testing.expect_value(t, two.tables.too_much_shared, !off)
		_, ok = found_fact(two, y)
		testing.expect_value(t, ok, off)
		_, ok = found_fact(two, x) // to be seen, and switched on again
		testing.expect_value(t, ok, off)
	}
}

// A function with a switch of two entries, which goes through `jump`.
@(private = "file")
switch_through :: proc(a: ^Asm, name, jump, case_0, case_1: string, checked := true) {
	table := fmt.tprintf("t%s", name)
	mark(a, name)
	if checked do check(a, 2, "end")
	point(a, table)
	go(a, jump)
	entries(a, table, case_0, case_1)
}

@(private = "file")
long_case :: proc(a: ^Asm, name: string, size: int) {
	mark(a, name)
	for _ in 0 ..< size do put(a, INC)
	put(a, RET)
}

// The limit in a later round, with facts from an earlier one.
@(test)
tables_session_what_is_shared_later :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	// x is known from the first round and switched off. y is only found through a case of z, and there is room for it.
	a := asm_make()
	for name in ([]string{"f", "g", "own"}) do call(&a, name)
	put(&a, RET)
	switch_through(&a, "f", "x", "end", "long")
	switch_through(&a, "g", "x", "end", "long")
	long_case(&a, "long", 60)
	mark(&a, "own")
	switch_on(&a, "z", "end", "end", "more")
	mark(&a, "more")
	call(&a, "h")
	call(&a, "i")
	put(&a, RET)
	switch_through(&a, "h", "y", "end", "end")
	switch_through(&a, "i", "y", "end", "end")
	split_jump(&a, "x")
	split_jump(&a, "y")
	mark(&a, "end")
	put(&a, RET)
	s := open_data(t, {binary = hex_of(asm_words(&a))})
	if s == nil do return
	defer session.close(s)
	s.tables.max_shared = 100
	x := a.labels["x.j"]
	session.set_fact_enabled(s, targets_key(x), .Calling_Convention, false)
	settle(t, s)
	testing.expect(t, !s.tables.too_much_shared, "a list that is switched off counts")
	_, ok := found_fact(s, a.labels["y.j"])
	testing.expect(t, ok, "no fact for y")
	_, ok = found_fact(s, x)
	testing.expect(t, ok, "no fact for x, which is only switched off")
	testing.expect(t, s.tables.runs > 2, "all were found at once")

	// x and y are known from the first round. A case of z calls a function that goes to x without a check, so x loses
	// its answer, and more functions for y. There is room for y without the old list of x.
	b := asm_make()
	for name in ([]string{"f", "g", "h", "i", "own"}) do call(&b, name)
	put(&b, RET)
	switch_through(&b, "f", "x", "end", "long")
	switch_through(&b, "g", "x", "end", "long")
	long_case(&b, "long", 60)
	for name in ([]string{"h", "i", "j", "k", "l"}) do switch_through(&b, name, "y", "end", "end")
	switch_through(&b, "bad", "x", "end", "end", checked = false)
	mark(&b, "own")
	switch_on(&b, "z", "end", "end", "more")
	mark(&b, "more")
	for name in ([]string{"j", "k", "l", "bad"}) do call(&b, name)
	put(&b, RET)
	split_jump(&b, "x")
	split_jump(&b, "y")
	mark(&b, "end")
	put(&b, RET)
	two := open_data(t, {binary = hex_of(asm_words(&b))})
	if two == nil do return
	defer session.close(two)
	two.tables.max_shared = 230
	settle(t, two)
	testing.expect(t, !two.tables.too_much_shared, "a list without an answer counts")
	_, ok = found_fact(two, b.labels["x.j"])
	testing.expect(t, !ok)
	_, ok = found_fact(two, b.labels["y.j"])
	testing.expect(t, ok, "no fact for y")
}

// There is too much sharing, and then the store refuses the first claim, on a function that only a case has led to.
@(test)
tables_session_too_much_shared_and_an_error :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	for name in ([]string{"f", "g", "own"}) do call(&a, name)
	put(&a, RET)
	switch_through(&a, "f", "x", "end", "end")
	switch_through(&a, "g", "x", "end", "end")
	split_jump(&a, "x")
	mark(&a, "own")
	switch_on(&a, "z", "end", "end", "more")
	mark(&a, "more")
	call(&a, "endless")
	mark(&a, "end")
	put(&a, RET)
	mark(&a, "endless")
	go(&a, "endless")
	s := open_data(t, {binary = hex_of(asm_words(&a))})
	if s == nil do return
	defer session.close(s)
	s.tables.max_shared = 5
	claims := s.analysis.producer
	s.analysis.producer = 9999
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.Fact)
	testing.expect_value(t, s.tables.runs, 2)
	testing.expect(t, !s.tables.too_much_shared, "there are no results that it could be about")
	s.analysis.producer = claims
	settle(t, s)
	testing.expect(t, s.tables.too_much_shared)
}

// A jump that the search for guesses has come to is decided before one that it has not. Else each case would cost
// a walk of the whole function, and that in each function. Counted, not timed.
@(test)
tables_session_guesses_with_a_shared_jump :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := many_switches(20, "jump")
	before := functions.tail_call_steps
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	_, ok := found_fact(s, a.labels["jump.j"])
	testing.expect(t, ok)
	size := 0
	for f in s.analysis.fns.list do size += len(f.instrs)
	steps := functions.tail_call_steps - before
	testing.expectf(t, steps > 0 && steps < 3 * size, "%d steps for functions of %d instructions together", steps, size)
}

// The list gets too much only after there was a fact for it: the first functions are few, their cases call more.
@(test)
tables_session_too_much_shared_later :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f0")
	call(&a, "own")
	put(&a, RET)
	for i in 0 ..< 6 {
		mark(&a, fmt.tprintf("f%d", i))
		table, this := fmt.tprintf("t%d", i), fmt.tprintf("c%d", i)
		check(&a, 2, "end")
		point(&a, table)
		go(&a, "jump")
		entries(&a, table, "end", this)
		mark(&a, this)
		if i < 5 do call(&a, fmt.tprintf("f%d", i + 1))
		put(&a, RET)
	}
	split_jump(&a, "jump")
	mark(&a, "own")
	switch_on(&a, "u", "end", "end", "f5")
	mark(&a, "end")
	put(&a, RET)
	s := open_data(t, {binary = hex_of(asm_words(&a))})
	if s == nil do return
	defer session.close(s)
	s.tables.max_shared = 60
	settle(t, s)
	testing.expect(t, s.tables.too_much_shared)
	testing.expect(t, s.tables.runs > 3, "no round had a fact for the jump")
	_, ok := found_fact(s, a.labels["jump.j"])
	testing.expect(t, !ok, "too much, but there is a fact")
	expect_reported(t, s, a.labels["jump.j"])
	_, ok = found_fact(s, a.labels["u.j"]) // only one function has it
	testing.expect(t, ok, "a jump of one function has lost its targets")
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "too much")
}

// Functions that go to one jump, each found through a case of the one before: the list gets longer in every round.
@(test)
tables_session_list_gets_longer :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	COUNT :: tables.MAX_REVISIONS + 4
	a := asm_make()
	call(&a, "f0")
	put(&a, RET)
	want: [COUNT]Entries
	for i in 0 ..< COUNT {
		mark(&a, fmt.tprintf("f%d", i))
		table := fmt.tprintf("t%d", i)
		want[i] = {table, 2}
		check(&a, 2, "end")
		point(&a, table)
		go(&a, "jump")
		entries(&a, table, "end", fmt.tprintf("c%d", i))
		mark(&a, fmt.tprintf("c%d", i))
		if i + 1 < COUNT do call(&a, fmt.tprintf("f%d", i + 1))
		put(&a, RET)
	}
	split_jump(&a, "jump")
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	f, ok := found_fact(s, a.labels["jump.j"])
	if testing.expect(t, ok, "no fact") do expect_entries(t, f, &a, want[:])
	testing.expect_value(t, len(functions.owners(&s.analysis.fns, a.labels["jump.j"])), COUNT)
	testing.expect(t, s.tables.runs > COUNT, "all were found at once, so this tests nothing")
}

// The first list has the entries of functions that are only reached if a call returns, and once the switches in the
// callee are known, it does not. One callee needs a round more than the other.
@(test)
tables_session_list_gets_shorter :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	call(&a, "first")
	call(&a, "second")
	put(&a, RET)
	mark(&a, "first")
	call(&a, "never")
	call(&a, "g")
	put(&a, RET)
	mark(&a, "second")
	call(&a, "later")
	call(&a, "h")
	put(&a, RET)
	for name in ([]string{"f", "g", "h"}) {
		mark(&a, name)
		table := fmt.tprintf("t%s", name)
		check(&a, 2, "end")
		point(&a, table)
		go(&a, "jump")
		entries(&a, table, "end", "end")
	}
	mark(&a, "never")
	fetch(&a)
	switch_on(&a, "v", "never", "never", "never")
	mark(&a, "later")
	fetch(&a)
	switch_on(&a, "w", "later", "later", "inner")
	mark(&a, "inner")
	fetch(&a)
	switch_on(&a, "x", "inner", "inner", "inner")
	split_jump(&a, "jump")
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	entry := facts.make_key(.Function_Entry, facts.code(a.labels["second"])) // `first` does not return either
	testing.expect_value(t, session.set_fact(s, entry, facts.Entry_Info{is_entry = true}, "test"), facts.Error.None)
	settle(t, s)
	for table in ([]string{"v", "w", "x"}) do expect_table(t, s, &a, table, 2)
	for name in ([]string{"g", "h"}) do testing.expectf(t, a.labels[name] not_in s.analysis.fns.index, "the call before %s returns, so this tests nothing", name)
	f, ok := found_fact(s, a.labels["jump.j"])
	if testing.expect(t, ok, "no fact") do expect_entries(t, f, &a, {{"tf", 2}})
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "shorter")
}

// Two loops with a switch each that go to one jump. Every function has the cases of both then, and the way from those
// of the other one back to its loop has an index that nothing is known about. A known limit.
@(test)
tables_session_shared_jump_in_loops :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for two in ([]bool{false, true}) {
		a := asm_make()
		call(&a, "f")
		call(&a, two ? "g" : "end")
		put(&a, RET)
		for name in ([]string{"f", "g"}) {
			table, body, head := fmt.tprintf("t%s", name), fmt.tprintf("c%s", name), fmt.tprintf("h%s", name)
			mark(&a, name)
			put(&a, INC) // else the way back would be a tail call for the other function
			mark(&a, head)
			fetch(&a)
			check(&a, 2, "end")
			point(&a, table)
			go(&a, "jump")
			entries(&a, table, "end", body)
			mark(&a, body)
			go(&a, head)
		}
		split_jump(&a, "jump")
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		f, ok := found_fact(s, a.labels["jump.j"])
		testing.expect_value(t, ok, !two)
		if ok do expect_entries(t, f, &a, {{"tf", 2}})
		else do expect_reported(t, s, a.labels["jump.j"])
	}
}

// Facts that contradict each other cost the claims and guesses, but no tables.
@(test)
tables_session_with_a_contradiction :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	switch_on(&a, "t", "next", "a", "next")
	mark(&a, "a")
	put(&a, INC)
	mark(&a, "next") // as in session_long_contradiction_stays_small
	call(&a, "x")
	call(&a, "z")
	put(&a, RET)
	mark(&a, "x")
	go(&a, "y")
	mark(&a, "y")
	go(&a, "z")
	mark(&a, "z")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	z, y := a.labels["z"], a.labels["y"]
	session.set_fact(s, facts.make_key(.No_Return, facts.function(z)), facts.No_Return_Info{no_return = true}, "test")
	session.set_fact(s, facts.make_key(.Function_Entry, facts.code(z)), facts.Entry_Info{is_entry = false}, "test")
	session.set_fact(s, facts.make_key(.Function_Entry, facts.code(y)), facts.Entry_Info{is_entry = true}, "test")
	testing.expect_value(t, session.update(s), functions.Update_Error{kind = .Not_Converged})
	expect_table(t, s, &a, "t", 2)
	expect_facts_agree(t, s)
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "contradiction")
	// The warning about the facts is the one that is kept.
	s.tables.max_rounds = 0
	session.set_fact(s, facts.make_key(.Stack_Delta, facts.function(0)), facts.Stack_Delta_Info{}, "test")
	testing.expect_value(t, session.update(s), functions.Update_Error{kind = .Not_Converged})
	expect_unknown(t, s, &a, "t")
}

@(test)
tables_session_save_and_reopen :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	PATH :: "build/tables_session.holodec"
	os.remove(PATH)
	defer os.remove(PATH)
	a := one_switch()
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	for off in ([]bool{false, true}) {
		if off {
			testing.expect_value(t, session.set_fact_enabled(s, targets_key(a.labels["t.j"]), .Calling_Convention, false), facts.Error.None)
			settle(t, s)
		}
		decisions, json_err := session.decisions_to_json(s, context.temp_allocator)
		testing.expect_value(t, json_err.kind, session.Error_Kind.None)
		testing.expect_value(t, strings.contains(string(decisions), "Jump_Targets"), off) // only the suppression
		testing.expect(t, !strings.contains(string(decisions), "targets\""), "a derived fact is saved")

		os.remove(PATH)
		named := open_data(t, {binary = hex_of(asm_words(&a)), state_path = PATH})
		if named == nil do return
		defer session.close(named)
		if off do session.set_fact_enabled(named, targets_key(a.labels["t.j"]), .Calling_Convention, false)
		settle(t, named)
		save_err := session.save(named)
		defer session.error_destroy(&save_err)
		testing.expectf(t, save_err.kind == .None, "%s", save_err.text)
		again := open_data(t, {state_path = PATH})
		if again == nil do return
		defer session.close(again)
		settle(t, again)
		expect_same(t, all_text(t, again), all_text(t, s), off ? "reopened, switched off" : "reopened")
	}
}

// --- jumps into shared code ---------------------------------------------------------------------

// f has two switches and g one, and all go through the code at "jump".
@(private = "file")
three_by_one :: proc(shared: proc(a: ^Asm)) -> (a: Asm) {
	a = asm_make()
	call(&a, "f")
	call(&a, "g")
	put(&a, RET)
	mark(&a, "f")
	switch_by(&a, "t", "jump", "next", "next", "a", "next")
	mark(&a, "a")
	put(&a, INC)
	mark(&a, "next")
	fetch(&a)
	switch_by(&a, "u", "jump", "end", "b", "end")
	mark(&a, "b")
	put(&a, INC)
	mark(&a, "end")
	put(&a, RET)
	mark(&a, "g")
	switch_by(&a, "v", "jump", "end g", "c", "end g", "c", "c")
	mark(&a, "c")
	put(&a, INC)
	mark(&a, "end g")
	put(&a, RET)
	shared(&a)
	return
}

@(private = "file")
expect_three :: proc(t: ^testing.T, s: ^session.Session, a: ^Asm, name: string, loc := #caller_location) {
	expect_table(t, s, a, "t", 3, loc = loc)
	expect_table(t, s, a, "u", 2, loc = loc)
	expect_table(t, s, a, "v", 4, loc = loc)
	f, g := a.labels["f"], a.labels["g"]
	testing.expectf(t, is_closed(s, f) && is_closed(s, g), "%s: not closed", name, loc = loc)
	for label in ([]string{"a", "b"}) do testing.expectf(t, has_code(s, f, a.labels[label]) && !has_code(s, g, a.labels[label]), "%s: %s", name, label, loc = loc)
	testing.expectf(t, has_code(s, g, a.labels["c"]) && !has_code(s, f, a.labels["c"]), "%s: c", name, loc = loc)
}

// The block of the function that the jump of `table` ends.
@(private = "file")
block_of :: proc(s: ^session.Session, jump: u64) -> (block: ^blocks.Block, ok: bool) {
	for m in functions.owners(&s.analysis.fns, jump) do for &b in s.analysis.fns.list[m.fn].blocks {
		if blocks.instr(&s.code, b.instrs[len(b.instrs) - 1]).addr == jump do return &b, true
	}
	return
}

@(test)
tables_session_shared_code :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	Case :: struct {
		name:   string,
		shared: proc(a: ^Asm),
		called: bool, // the shared code is a function
	}
	cases := []Case{
		{"one jump", proc(a: ^Asm) { mark(a, "jump"); mark(a, "j"); put(a, IJMP) }, false},
		{"straight code", proc(a: ^Asm) { mark(a, "jump"); put(a, 0x0000, 0x0000); mark(a, "j"); put(a, IJMP) }, false},
		{"through a stub", proc(a: ^Asm) {
			mark(a, "far")
			put(a, 0x0000)
			mark(a, "j")
			put(a, IJMP)
			mark(a, "jump")
			go(a, "far")
		}, false},
		{"through two stubs", proc(a: ^Asm) {
			mark(a, "far")
			mark(a, "j")
			put(a, IJMP)
			mark(a, "middle")
			go(a, "far")
			mark(a, "jump")
			go(a, "middle")
		}, false},
		{"a known function", proc(a: ^Asm) { mark(a, "jump"); mark(a, "j"); put(a, IJMP) }, true},
	}
	for c in cases {
		a := three_by_one(c.shared)
		binary := hex_of(asm_words(&a))
		s := open_data(t, {binary = binary})
		if s == nil do return
		defer session.close(s)
		entry := facts.make_key(.Function_Entry, facts.code(a.labels["jump"]))
		if c.called do session.set_fact(s, entry, facts.Entry_Info{is_entry = true}, "test")
		settle(t, s)
		expect_three(t, s, &a, c.name)
		_, ok := found_fact(s, a.labels["j"])
		testing.expectf(t, !ok, "%s: a list at the shared jump", c.name)
		testing.expect_value(t, len(functions.owners(&s.analysis.fns, a.labels["j"])), c.called ? 1 : 0)
		// The code itself stays to be seen.
		_, lifted := blocks.get(&s.code, a.labels["j"])
		sb := strings.builder_make(context.temp_allocator)
		session.write_listing(&sb, s)
		testing.expect(t, lifted && strings.contains(strings.to_string(sb), "ijmp"), "the shared code is gone")
		b, found := block_of(s, a.labels["t.j"])
		testing.expectf(t, found && len(b.through) > 0 && blocks.instr(&s.code, b.through[0]).addr == a.labels["jump"], "%s: %v", c.name, b)
		expect_like_fresh(t, s, binary, c.name)
	}
}

// What the user says about the shared jump goes for all that come there, as in a project from before there were lists
// for the jumps into shared code. What is said about one of these goes for that one.
@(test)
tables_session_shared_code_and_the_user :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := three_by_one(proc(a: ^Asm) {
		mark(a, "jump")
		put(a, 0x0000)
		mark(a, "j")
		put(a, IJMP)
	})
	binary := hex_of(asm_words(&a))
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	f, g, j := a.labels["f"], a.labels["g"], a.labels["j"]
	sites := []u64{a.labels["t.j"], a.labels["u.j"], a.labels["v.j"]}
	known := all_text(t, s)

	// A list at the shared jump.
	testing.expect_value(t, session.set_fact(s, targets_key(j), facts.Targets{addrs = {a.labels["b"], a.labels["c"]}, complete = true}, "test"), facts.Error.None)
	settle(t, s)
	for site in sites {
		_, ok := found_fact(s, site)
		testing.expect(t, !ok, "a list for a jump although the user has given one for where it leads")
	}
	for entry in ([]u64{f, g}) do testing.expect(t, has_code(s, entry, j) && has_code(s, entry, a.labels["b"]) && has_code(s, entry, a.labels["c"]) && is_closed(s, entry))
	expect_like_fresh(t, s, binary, "a list at the shared jump")
	// Switched off.
	session.set_fact_enabled(s, targets_key(j), .User, false)
	settle(t, s)
	expect_three(t, s, &a, "the user's list is switched off")
	session.remove_fact(s, targets_key(j))
	settle(t, s)
	expect_same(t, all_text(t, s), known, "the user's list is taken back")

	// The user wants none of our lists there.
	for source in ([]facts.Source{.Calling_Convention, .Heuristic}) {
		session.set_fact_enabled(s, targets_key(j), source, false)
		settle(t, s)
		for site in sites {
			_, ok := found_fact(s, site)
			testing.expect(t, !ok, "a list although it is switched off at the shared jump")
		}
		expect_reported(t, s, j)
		expect_like_fresh(t, s, binary, "switched off at the shared jump")
		session.set_fact_enabled(s, targets_key(j), source, true)
		settle(t, s)
		expect_same(t, all_text(t, s), known, "switched on again at the shared jump")
	}

	// One of the jumps into it.
	testing.expect_value(t, session.set_fact(s, targets_key(sites[0]), facts.Targets{addrs = {a.labels["b"]}, complete = true}, "test"), facts.Error.None)
	settle(t, s)
	_, ours := found_fact(s, sites[0])
	testing.expect(t, !ours && !has_code(s, f, a.labels["a"]) && has_code(s, f, a.labels["b"]))
	expect_table(t, s, &a, "v", 4)
	expect_like_fresh(t, s, binary, "a list for one jump")
	session.remove_fact(s, targets_key(sites[0]))
	settle(t, s)
	expect_same(t, all_text(t, s), known, "without that")

	// Our list for one of them, and all by their source. The shared jump does not get the cases in its place.
	session.set_fact_enabled(s, targets_key(sites[1]), .Calling_Convention, false)
	settle(t, s)
	expect_table(t, s, &a, "u", 2)
	expect_table(t, s, &a, "v", 4)
	_, at_jump := found_fact(s, j)
	testing.expect(t, !at_jump && !is_closed(s, f) && is_closed(s, g))
	expect_reported(t, s, j)
	expect_like_fresh(t, s, binary, "one is switched off")
	session.set_fact_enabled(s, targets_key(sites[1]), .Calling_Convention, true)
	settle(t, s)
	expect_same(t, all_text(t, s), known, "that one is switched on again")
	session.set_source_enabled(s, .Calling_Convention, false)
	settle(t, s)
	_, at_jump = found_fact(s, j)
	testing.expect(t, !at_jump && !is_closed(s, f) && !is_closed(s, g))
	expect_like_fresh(t, s, binary, "without conventions")
	session.set_source_enabled(s, .Calling_Convention, true)
	settle(t, s)
	expect_same(t, all_text(t, s), known, "with conventions again")
	// The lists are no guesses about functions.
	s.analysis.no_guesses = true
	settle(t, s)
	expect_three(t, s, &a, "without guesses")
}

// One of the switches cannot be read. The others keep their lists, and the shared jump stays unknown for that one.
@(test)
tables_session_shared_code_with_an_unknown_jump :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for before in ([]bool{false, true}) {
		a := asm_make()
		if before do call(&a, "bad")
		call(&a, "f")
		call(&a, "g")
		if !before do call(&a, "bad")
		put(&a, RET)
		for name in ([]string{"f", "g"}) {
			mark(&a, name)
			switch_by(&a, fmt.tprintf("t%s", name), "jump", "end", "end", fmt.tprintf("c%s", name))
			long_case(&a, fmt.tprintf("c%s", name), 2)
		}
		mark(&a, "bad") // no check
		point(&a, "tf")
		go(&a, "jump")
		mark(&a, "jump")
		mark(&a, "j")
		put(&a, IJMP)
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		expect_table(t, s, &a, "tf", 2)
		expect_table(t, s, &a, "tg", 2)
		testing.expect(t, is_closed(s, a.labels["f"]) && is_closed(s, a.labels["g"]) && !is_closed(s, a.labels["bad"]))
		_, ok := found_fact(s, a.labels["j"])
		testing.expect(t, !ok)
		expect_reported(t, s, a.labels["j"])
	}
}

// The end of a function is what another one jumps into. Each has its own list, also the function that runs into the
// jump.
@(test)
tables_session_shared_code_in_a_function :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for by_branch in ([]bool{false, true}) {
		a := asm_make()
		call(&a, "f")
		call(&a, "g")
		put(&a, RET)
		mark(&a, "f")
		switch_by(&a, "t", "jump", "end", "end", "a", "end")
		long_case(&a, "a", 1)
		mark(&a, "g")
		check(&a, 2, "end")
		point(&a, "u")
		if by_branch { // both ways of the branch lead there, and one is no jump
			branch(&a, 0xF001, "jump")
			mark(&a, "u.s")
			go(&a, "jump")
		}
		mark(&a, "jump")
		put(&a, 0x0000)
		mark(&a, "u.j")
		put(&a, IJMP)
		entries(&a, "u", "b", "end")
		long_case(&a, "b", 1)
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		expect_table(t, s, &a, "t", 3)
		expect_table(t, s, &a, "u", 2)
		f, g := a.labels["f"], a.labels["g"]
		testing.expect(t, is_closed(s, f) && is_closed(s, g))
		testing.expect(t, has_code(s, f, a.labels["a"]) && !has_code(s, f, a.labels["b"]) && !has_code(s, f, a.labels["u.j"]))
		testing.expect(t, has_code(s, g, a.labels["b"]) && !has_code(s, g, a.labels["a"]) && has_code(s, g, a.labels["u.j"]))
		if by_branch {
			// The shared code is a switch of g without this jump, so the jump is an ordinary one.
			_, ok := found_fact(s, a.labels["u.s"])
			testing.expect(t, !ok)
		}
		expect_like_fresh(t, s, hex_of(asm_words(&a)), "in a function")
	}
}

// Functions that jump to one with a whole switch, or to one that jumps to where a pointer says. These are tail calls.
@(test)
tables_session_tail_calls_stay :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for whole in ([]bool{true, false}) {
		a := asm_make()
		for name in ([]string{"f", "g", "common"}) do call(&a, name)
		put(&a, RET)
		for name in ([]string{"f", "g"}) {
			mark(&a, name)
			fetch(&a)
			if whole {
				put(&a, 0xFD83) // sbrc r24, 3
				mark(&a, fmt.tprintf("%s.i", name))
				go(&a, "inside") // no tail call, and it does not change what the other jump is
			}
			mark(&a, fmt.tprintf("%s.s", name))
			go(&a, "common")
		}
		mark(&a, "common")
		put(&a, 0x0000)
		mark(&a, "inside")
		if whole {
			put(&a, enc_ri(0x7000, 24, 1)) // straight code
			dispatch(&a, "t")
			entries(&a, "t", "end", "a")
		} else {
			put(&a, 0x91E0, 0x0100, 0x91F0, 0x0101) // lds
			mark(&a, "t.j")
			put(&a, IJMP)
		}
		long_case(&a, "a", 1)
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		for name in ([]string{"f", "g"}) {
			site := a.labels[fmt.tprintf("%s.s", name)]
			_, ok := found_fact(s, site)
			testing.expectf(t, !ok, "%s has a list for its tail call", name)
			at := s.analysis.fns.index[a.labels[name]]
			fn := &s.analysis.fns.list[at]
			calls := functions.calls_at(fn, site)
			testing.expectf(t, len(calls) == 1 && calls[0].tail && calls[0].target == a.labels["common"], "%s: %v", name, calls)
			testing.expect(t, !fn.unknown_exit && !has_code(s, a.labels[name], a.labels["t.j"]))
		}
		if whole {
			expect_table(t, s, &a, "t", 2)
			for name in ([]string{"f.i", "g.i"}) {
				fact, ok := found_fact(s, a.labels[name])
				if testing.expectf(t, ok, "%s has no list", name) do expect_entries(t, fact, &a, {{"t", 2}})
			}
		} else do expect_unknown(t, s, &a, "t")
	}
}

// Two functions with the same table go through a stub, and a third one goes behind it. The jump in the stub leads on,
// it is no second way to the shared jump: then the first two would seem to have the whole switch there.
@(test)
tables_session_shared_code_with_one_table_for_two :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	for name in ([]string{"f", "g", "h"}) do call(&a, name)
	put(&a, RET)
	for name in ([]string{"f", "g"}) {
		mark(&a, name)
		check(&a, 2, "end")
		point(&a, "t")
		mark(&a, fmt.tprintf("%s.s", name))
		go(&a, "stub")
	}
	entries(&a, "t", "end", "a")
	long_case(&a, "a", 1)
	mark(&a, "h")
	switch_by(&a, "u", "jump", "end", "end", "b")
	long_case(&a, "b", 1)
	mark(&a, "stub")
	go(&a, "jump")
	mark(&a, "jump")
	mark(&a, "j")
	put(&a, IJMP)
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	for name in ([]string{"f.s", "g.s"}) {
		fact, ok := found_fact(s, a.labels[name])
		if testing.expectf(t, ok, "%s has no list", name) do expect_entries(t, fact, &a, {{"t", 2}})
	}
	expect_table(t, s, &a, "u", 2)
	_, ok := found_fact(s, a.labels["j"])
	testing.expect(t, !ok, "a list at the shared jump")
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "one table for two")
}

// Ways back. The end of each case can lead to the one switch, or have its own copy of the jump, as in an interpreter.
@(test)
tables_session_shared_code_in_loops :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for at_entry in ([]bool{false, true}) {
		// for (;;) switch (x & 1): the code from the top to the jump is straight, but it is one switch. So it is if the
		// function starts there and only one case leads back.
		a := asm_make()
		if !at_entry do put(&a, INC)
		mark(&a, "top")
		fetch(&a)
		put(&a, enc_ri(0x7000, 24, 1))
		dispatch(&a, "t")
		entries(&a, "t", "a", "b")
		for name in ([]string{"a", "b"}) {
			mark(&a, name)
			put(&a, INC)
			if at_entry && name == "b" do put(&a, RET)
			else do go(&a, "top")
		}
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		expect_table(t, s, &a, "t", 2)
		n := 0
		for f in s.fs.facts do if f.producer == s.tables.producer && f.state != .Retracted do n += 1
		testing.expect_value(t, n, 1)
		testing.expect(t, is_closed(s, 0))
	}
	{
		// Each case looks at the next number itself.
		a := asm_make()
		put(&a, INC)
		fetch(&a)
		switch_by(&a, "t", "jump", "end", "a", "b", "end")
		for name in ([]string{"a", "b"}) {
			mark(&a, name)
			fetch(&a)
			switch_by(&a, fmt.tprintf("t%s", name), "jump", "end", "a", "b")
		}
		mark(&a, "end")
		put(&a, RET)
		mark(&a, "jump")
		mark(&a, "j")
		put(&a, IJMP)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		expect_table(t, s, &a, "t", 3)
		expect_table(t, s, &a, "ta", 2)
		expect_table(t, s, &a, "tb", 2)
		testing.expect(t, is_closed(s, 0) && !has_code(s, 0, a.labels["j"]))
		expect_like_fresh(t, s, hex_of(asm_words(&a)), "loops")
	}
	{
		// A case leads back to the jump into the shared code, with an index that nobody has checked.
		for safe in ([]bool{true, false}) {
			a := asm_make()
			call(&a, "g")
			check(&a, 2, "end")
			mark(&a, "back")
			put(&a, 0xF001) // breq .+0
			point(&a, "t")
			mark(&a, "t.j")
			go(&a, "jump")
			entries(&a, "t", "a", "end")
			mark(&a, "a")
			put(&a, safe ? 0x0000 : INC)
			go(&a, "back")
			mark(&a, "end")
			put(&a, RET)
			mark(&a, "g")
			switch_by(&a, "u", "jump", "end", "end", "end")
			mark(&a, "jump")
			mark(&a, "j")
			put(&a, IJMP)
			s := start(t, &a)
			if s == nil do return
			defer session.close(s)
			expect_table(t, s, &a, "u", 2)
			if safe {
				expect_table(t, s, &a, "t", 2)
			} else {
				_, ok := found_fact(s, a.labels["t.j"])
				testing.expect(t, !ok, "an answer that did not know the way back")
				testing.expect(t, !is_closed(s, 0) && s.tables.runs > 2)
			}
			expect_like_fresh(t, s, hex_of(asm_words(&a)), "a way back")
		}
	}
}

// Two functions have the same jump into the shared code: its list has what either needs, and nothing of a third one's.
// And the jump may be what is skipped.
@(test)
tables_session_shared_code_by_one_jump_of_two_functions :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	for name in ([]string{"f", "g", "h", "skips", "skips too"}) do call(&a, name)
	put(&a, RET)
	for name, i in ([]string{"f", "g"}) {
		mark(&a, name)
		check(&a, i == 0 ? 2 : 4, "end")
		go(&a, "both")
	}
	mark(&a, "both")
	put(&a, 0xF001) // breq .+0
	point(&a, "t")
	mark(&a, "t.j")
	go(&a, "jump")
	entries(&a, "t", "end", "a", "end", "a")
	long_case(&a, "a", 1)
	mark(&a, "h")
	switch_by(&a, "u", "jump", "end", "end", "b")
	long_case(&a, "b", 1)
	// Two jumps after a skip, one of them through a stub. In one function alone they would be one switch. But another
	// one does the same with its own table, and the shared jump would have both.
	for name in ([]string{"skips", "skips too"}) {
		table, other := fmt.tprintf("t %s", name), fmt.tprintf("c %s", name)
		mark(&a, name)
		check(&a, 2, "end")
		point(&a, table)
		put(&a, 0xFD60) // sbrc r22, 0
		if name == "skips" do go(&a, "stub")
		else do go(&a, "jump")
		mark(&a, fmt.tprintf("%s.j", table))
		go(&a, "jump")
		entries(&a, table, "end", other)
		long_case(&a, other, 1)
	}
	mark(&a, "stub") // only one jump leads to it, so it is a part of the function, and its jump is the one with the list
	mark(&a, "stub.j")
	go(&a, "jump")
	mark(&a, "jump")
	mark(&a, "j")
	put(&a, IJMP)
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, len(functions.owners(&s.analysis.fns, a.labels["t.j"])), 2)
	expect_table(t, s, &a, "t", 4)
	expect_table(t, s, &a, "u", 2)
	expect_table(t, s, &a, "t skips", 2)
	expect_table(t, s, &a, "t skips too", 2)
	stub, ok := found_fact(s, a.labels["stub.j"])
	if testing.expect(t, ok, "no fact behind the stub") do expect_entries(t, stub, &a, {{"t skips", 2}})
	_, ok = found_fact(s, a.labels["j"])
	testing.expect(t, !ok, "the lists of two functions at the shared jump")
	for name in ([]string{"f", "g", "h", "skips", "skips too"}) do testing.expect(t, is_closed(s, a.labels[name]), name)
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "one jump of two functions")
}

// The shared jump has a list as long as only one function goes there, with two jumps. Then another one comes to light,
// the jumps get their own lists, and the shared one has none for a while. A third function, found later, can still get
// one there. It must not have the old list until then: with that, it would come from the case of the first function to
// its own jump with an index that nobody has checked.
@(test)
tables_session_shared_code_found_later :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	switch_on(&a, "z", "end", "end", "more")
	mark(&a, "more")
	call(&a, "g")
	put(&a, RET)
	for name in ([]string{"f", "g", "h"}) {
		table, other := fmt.tprintf("t%s", name), fmt.tprintf("c%s", name)
		mark(&a, name)
		if name == "f" {
			put(&a, 0x9170, 0x0101, enc_ri(CPI, 23, 2), 0xF008) // lds r23; brcs over the next one
			go(&a, "end")
		}
		check(&a, 2, "end")
		mark(&a, fmt.tprintf("%s checked", name))
		point(&a, table)
		if name == "h" { // a branch is no jump that can have a list
			branch(&a, 0xF001, "jump")
		} else {
			put(&a, 0xFD60) // sbrc r22, 0
			go(&a, "jump")
		}
		mark(&a, fmt.tprintf("%s.j", table))
		go(&a, "jump")
		entries(&a, table, "end", other)
		mark(&a, other)
		if name == "g" do call(&a, "h")
		if name == "f" {
			put(&a, enc_rr(0x2C00, 24, 23)) // mov r24, r23, which only this function has checked
			go(&a, "h checked")
		} else do put(&a, RET)
	}
	mark(&a, "jump")
	mark(&a, "j")
	put(&a, IJMP)
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	expect_table(t, s, &a, "tf", 2)
	expect_table(t, s, &a, "tg", 2)
	f, ok := found_fact(s, a.labels["j"])
	if testing.expect(t, ok, "no fact for the third function") do expect_entries(t, f, &a, {{"th", 2}})
	for name in ([]string{"f", "g", "h"}) do testing.expect(t, is_closed(s, a.labels[name]), name)
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "found later")
}

// A function that goes to `to` with an entry of `table` for x < n, once more in a way that never runs: x == n cannot be
// then. The label of the first jump is "<name>.s".
@(private = "file")
with_dead_way :: proc(a: ^Asm, name, table: string, n: u16, to: string) {
	dead := fmt.tprintf("%s.dead", name)
	mark(a, name)
	fetch(a)
	check(a, n, "end")
	point(a, table)
	put(a, enc_ri(CPI, 24, n))
	branch(a, 0xF001, dead) // breq
	mark(a, fmt.tprintf("%s.s", name))
	go(a, to)
	mark(a, dead)
	go(a, to)
}

// A jump into shared code that never runs has no answer, so its function still has the jump at the end, and stays open.
// The other sites have their lists all the same, each its own one, and the jump at the end gets none: not the one of f,
// also if it is the only one there.
@(test)
tables_session_shared_code_with_a_dead_way :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	Ways :: enum {
		One, // only f has a way that never runs
		Two, // g has one, too, and another table
		Same, // both have one and the same table
	}
	for ways in Ways {
		a := asm_make()
		for name in ([]string{"f", "g", "k"}) do call(&a, name)
		put(&a, RET)
		with_dead_way(&a, "f", "tf", 2, "jump")
		entries(&a, "tf", "end", "a")
		g := ways == .Same ? Entries{"tf", 2} : Entries{"tg", 3}
		if ways == .One {
			mark(&a, "g")
			fetch(&a)
			check(&a, 3, "end")
			point(&a, "tg")
			mark(&a, "g.s")
			go(&a, "jump")
		} else do with_dead_way(&a, "g", g.table, u16(g.n), "jump")
		entries(&a, "tg", "b", "end", "end")
		mark(&a, "jump")
		put(&a, 0x0000)
		mark(&a, "j")
		put(&a, IJMP)
		// The other way of k runs, but nobody knows its index.
		mark(&a, "k")
		fetch(&a)
		put(&a, 0x91E0, 0x0100, 0xFD60) // lds r30, sbrc r22, 0
		go(&a, "other")
		switch_by(&a, "tk", "other", "end", "end", "b")
		mark(&a, "other")
		put(&a, 0x0000)
		mark(&a, "k.j")
		put(&a, IJMP)
		long_case(&a, "a", 1)
		long_case(&a, "b", 1)
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		name := fmt.tprint(ways)
		sites := [?]string{"f.s", "g.s", "tk.j"}
		for list, i in ([]Entries{{"tf", 2}, g, {"tk", 2}}) {
			fact, ok := found_fact(s, a.labels[sites[i]])
			if testing.expectf(t, ok, "%s: no list for %s", name, sites[i]) do expect_entries(t, fact, &a, {list})
		}
		for jump in ([]string{"j", "k.j"}) {
			_, ok := found_fact(s, a.labels[jump])
			testing.expectf(t, !ok, "%s: a list for %s", name, jump)
			expect_reported(t, s, a.labels[jump])
		}
		testing.expect(t, !is_closed(s, a.labels["f"]) && is_closed(s, a.labels["g"]) == (ways == .One) && !is_closed(s, a.labels["k"]), name)
		if ways != .Same do testing.expect(t, !has_code(s, a.labels["f"], a.labels["tg"]) && !has_code(s, a.labels["g"], a.labels["tf"]), name)
		testing.expect_value(t, s.tables.runs, 2)
		expect_like_fresh(t, s, hex_of(asm_words(&a)), name)
	}
}

// Known limit: if two ways that never run meet at the shared jump, only the check for x < 100 holds for both, as each has
// its own one for x < 10. So the jump has a list, which is longer than the one of the site, and f is closed. A single such
// way has no answer, and f stays open.
@(test)
tables_session_shared_code_where_dead_ways_meet :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for ways in 1 ..= 2 {
		a := asm_make()
		call(&a, "f")
		put(&a, RET)
		mark(&a, "f")
		fetch(&a)
		check(&a, 100, "end")
		point(&a, "t")
		for i in 0 ..< ways {
			put(&a, 0xFD60 | u16(i)) // sbrc r22, i
			go(&a, fmt.tprintf("dead %d", i))
		}
		check(&a, 10, "end")
		mark(&a, "s")
		go(&a, "jump")
		for i in 0 ..< ways { // 20 <= x < 10
			mark(&a, fmt.tprintf("dead %d", i))
			check(&a, 10, "end")
			put(&a, enc_ri(CPI, 24, 20), 0xF408) // brcc over the next one
			go(&a, "end")
			go(&a, "jump")
		}
		mark(&a, "jump")
		put(&a, 0x0000)
		mark(&a, "j")
		put(&a, IJMP)
		mark(&a, "t")
		for i in 0 ..< 105 do go(&a, i < 10 ? "case" : "other")
		long_case(&a, "case", 1)
		long_case(&a, "other", 1) // never runs
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		name := fmt.tprintf("%d ways", ways)
		fact, ok := found_fact(s, a.labels["s"])
		if testing.expectf(t, ok, "%s: no list for the site", name) do expect_entries(t, fact, &a, {{"t", 10}})
		fact, ok = found_fact(s, a.labels["j"])
		testing.expectf(t, ok == (ways == 2), "%s: the shared jump", name)
		if ok do expect_entries(t, fact, &a, {{"t", 100}})
		else do expect_reported(t, s, a.labels["j"])
		testing.expect(t, is_closed(s, a.labels["f"]) == (ways == 2), name)
	}
}

// Both functions have the site "s.j", with the list of g, which has all targets of f. That f has a way that never runs
// changes nothing about it, but f stays open.
@(test)
tables_session_shared_site_and_a_dead_way :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	call(&a, "g")
	put(&a, RET)
	mark(&a, "f")
	fetch(&a)
	check(&a, 2, "end")
	point(&a, "t")
	put(&a, enc_ri(CPI, 24, 9))
	branch(&a, 0xF001, "never")
	go(&a, "s")
	mark(&a, "never")
	go(&a, "jump")
	mark(&a, "g")
	fetch(&a)
	check(&a, 3, "end")
	point(&a, "t")
	put(&a, 0xFD60) // sbrc r22, 0
	go(&a, "s")
	mark(&a, "other.j")
	go(&a, "jump")
	mark(&a, "s")
	put(&a, 0xF001) // breq .+0, so "s.j" is not the end of a longer way
	mark(&a, "s.j")
	go(&a, "jump")
	entries(&a, "t", "end", "a", "b")
	long_case(&a, "a", 1)
	long_case(&a, "b", 1)
	mark(&a, "jump")
	put(&a, 0x0000)
	mark(&a, "t.j")
	put(&a, IJMP)
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	for site in ([]string{"s.j", "other.j"}) {
		fact, ok := found_fact(s, a.labels[site])
		if testing.expect(t, ok, site) do expect_entries(t, fact, &a, {{"t", 3}})
	}
	_, ok := found_fact(s, a.labels["t.j"])
	testing.expect(t, !ok, "a list for the shared jump")
	testing.expect(t, !is_closed(s, a.labels["f"]) && is_closed(s, a.labels["g"]))
}

// The branches into the shared code are no sites, so each function keeps the jump there. If the two jumps never run, no
// site has a list, and the shared jump has the one of all ways. If they do, it can only have a list that is the same for
// both functions. With different tables the sites have theirs, and the functions stay open.
@(test)
tables_session_shared_code_by_branches :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	Kind :: enum {
		Never_Runs,
		Same_Table,
		Runs,
	}
	for kind in Kind {
		a := asm_make()
		call(&a, "f")
		call(&a, "g")
		put(&a, RET)
		for name, i in ([]string{"f", "g"}) {
			table, other := fmt.tprintf("t%s", name), fmt.tprintf("c%s", name)
			mark(&a, name)
			fetch(&a)
			check(&a, kind == .Same_Table ? 2 : u16(2 + i), "end")
			point(&a, kind == .Same_Table ? "tf" : table)
			put(&a, kind == .Never_Runs ? enc_ri(CPI, 24, 9) : enc_rr(0x1400, 24, 22)) // or cp r24, r22
			branch(&a, 0xF401, "jump") // brne
			mark(&a, fmt.tprintf("%s.s", name))
			go(&a, "jump")
			if i == 0 do entries(&a, table, "end", other)
			else do entries(&a, table, "end", other, "end")
			long_case(&a, other, 1)
		}
		mark(&a, "jump")
		put(&a, 0x0000)
		mark(&a, "j")
		put(&a, IJMP)
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		fact, ok := found_fact(s, a.labels["j"])
		testing.expect(t, ok == (kind != .Runs), "the shared jump")
		if ok do expect_entries(t, fact, &a, kind == .Same_Table ? {{"tf", 2}} : {{"tf", 2}, {"tg", 3}})
		for name, i in ([]string{"f", "g"}) {
			fact, ok = found_fact(s, a.labels[fmt.tprintf("%s.s", name)])
			testing.expect(t, ok == (kind == .Runs) && is_closed(s, a.labels[name]) != ok, name)
			if ok do expect_entries(t, fact, &a, {{fmt.tprintf("t%s", name), 2 + i}})
			if ok do testing.expect(t, !has_code(s, a.labels[name], a.labels[i == 0 ? "tg" : "tf"]), "the cases of the other one")
		}
		if kind != .Same_Table do continue
		// If the list of the shared jump is too much code, it does not stand for the sites. They get their own in the same update.
		s.tables.max_shared = 0
		s.tables.updated_at = nil
		settle(t, s)
		testing.expect(t, s.tables.too_much_shared)
		_, ok = found_fact(s, a.labels["j"])
		testing.expect(t, !ok, "the shared jump is too much")
		for name in ([]string{"f.s", "g.s"}) {
			fact, ok = found_fact(s, a.labels[name])
			if testing.expect(t, ok, name) do expect_entries(t, fact, &a, {{"tf", 2}})
		}
	}
}

// The shared jump stands for the switch of f, which keeps it, and the jump of g has its own list. While that one is
// switched off the shared jump gets none, or g would have cases again. It stands for nothing then, so the jump of f has
// its own list, too, if it has one: it also gets there by a branch.
@(test)
tables_session_shared_code_switched_off_elsewhere :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for with_site in ([]bool{true, false}) {
		a := asm_make()
		call(&a, "f")
		call(&a, "g")
		put(&a, RET)
		for name, i in ([]string{"f", "g"}) {
			table, other := fmt.tprintf("t%s", name), fmt.tprintf("c%s", name)
			mark(&a, name)
			fetch(&a)
			check(&a, u16(2 + i), "end")
			point(&a, table)
			if name == "f" {
				put(&a, enc_rr(0x1400, 24, 22)) // cp r24, r22
				branch(&a, 0xF401, "jump") // brne
			}
			mark(&a, fmt.tprintf("%s.s", name))
			go(&a, name == "g" || with_site ? "jump" : "end")
			if name == "f" do entries(&a, table, "end", other)
			else do entries(&a, table, "end", other, "end")
			long_case(&a, other, 1)
		}
		mark(&a, "jump")
		put(&a, 0x0000)
		mark(&a, "j")
		put(&a, IJMP)
		mark(&a, "end")
		put(&a, RET)
		s := open_data(t, {binary = hex_of(asm_words(&a))})
		if s == nil do return
		defer session.close(s)
		s.tables.max_shared = 0 // while it gets no list, it does not count
		settle(t, s)
		key := targets_key(a.labels["g.s"])
		for off in ([]bool{false, true, false}) {
			fact, ok := found_fact(s, a.labels["g.s"])
			if !testing.expect(t, ok, "g has no list") do return
			if off != facts.is_suppressed(&s.fs, key, fact.source) {
				session.set_fact_enabled(s, key, fact.source, !off)
				settle(t, s)
				fact, ok = found_fact(s, a.labels["g.s"])
			}
			if testing.expect(t, ok, "g has no list") do expect_entries(t, fact, &a, {{"tg", 3}})
			testing.expect(t, !s.tables.too_much_shared)
			testing.expect_value(t, is_closed(s, a.labels["g"]), !off)
			testing.expect_value(t, is_closed(s, a.labels["f"]), !off) // the branch goes to the jump without a list
			for label in ([]string{"j", "f.s"}) {
				fact, ok = found_fact(s, a.labels[label])
				testing.expect_value(t, ok, label == "j" ? !off : off && with_site)
				if ok do expect_entries(t, fact, &a, {{"tf", 2}})
			}
			expect_like_fresh(t, s, hex_of(asm_words(&a)), "switched off elsewhere")
		}
	}
}

// The shared jump has the list for f, which goes there in two ways, until a case of another switch leads there, too,
// and nobody knows with what. Then it has none for the rest of the update, but f gets its own.
@(test)
tables_session_shared_code_lost_later :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	call(&a, "g")
	put(&a, RET)
	mark(&a, "f")
	fetch(&a)
	check(&a, 2, "end")
	point(&a, "t")
	put(&a, enc_ri(CPI, 24, 2))
	branch(&a, 0xF001, "never")
	mark(&a, "t.j")
	go(&a, "jump")
	entries(&a, "t", "end", "a")
	mark(&a, "never")
	go(&a, "jump")
	long_case(&a, "a", 1)
	mark(&a, "g")
	fetch(&a)
	switch_on(&a, "z", "end", "end", "more")
	mark(&a, "more")
	put(&a, 0x91E0, 0x0100) // lds r30: nobody knows the target
	go(&a, "jump")
	mark(&a, "jump")
	put(&a, 0x0000)
	mark(&a, "j")
	put(&a, IJMP)
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	expect_table(t, s, &a, "t", 2, NOTE + ", no way back from unknown code")
	expect_table(t, s, &a, "z", 2, NOTE + ", no way back from unknown code")
	_, ok := found_fact(s, a.labels["j"])
	testing.expect(t, !ok && !is_closed(s, a.labels["f"]) && !is_closed(s, a.labels["g"]))
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "lost later")
}

// A case that leads into other shared code is no jump there that could have a list. So it is seen at once that the
// switch in there is not the same for both functions.
@(test)
tables_session_case_in_shared_code :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	call(&a, "g")
	put(&a, RET)
	mark(&a, "f")
	fetch(&a)
	check(&a, 2, "end")
	point(&a, "t")
	mark(&a, "t.j")
	go(&a, "jump")
	mark(&a, "t") // a table of nop and rjmp: its second entry is the shared code itself
	go(&a, "end")
	mark(&a, "top")
	point(&a, "u")
	mark(&a, "u.j")
	put(&a, IJMP)
	entries(&a, "u", "end", "a", "end")
	long_case(&a, "a", 1)
	mark(&a, "g")
	fetch(&a)
	check(&a, 3, "end")
	put(&a, 0xFD60) // sbrc r22, 0
	go(&a, "top")
	mark(&a, "g.s")
	go(&a, "top")
	mark(&a, "jump")
	put(&a, 0x0000, IJMP)
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	fact, ok := found_fact(s, a.labels["t.j"])
	testing.expect(t, ok && slice.equal(fact.value.(facts.Targets).addrs, []u64{a.labels["t"], a.labels["top"]}))
	// So each has the targets for its index only.
	for name in ([]string{"f", "g"}) do testing.expect(t, is_closed(s, a.labels[name]), name)
	fact, ok = found_fact(s, a.labels["u.j"])
	testing.expect(t, ok && slice.equal(fact.value.(facts.Targets).addrs, []u64{a.labels["u"] + 2}))
	fact, ok = found_fact(s, a.labels["g.s"])
	if testing.expect(t, ok, "g has no list") do expect_entries(t, fact, &a, {{"u", 3}})
}

// The code that a jump runs through does not count for the limit, also before that jump has been asked.
@(test)
tables_session_what_is_shared_behind_a_copy :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for to in ([]string{"jump", "stub"}) { // with the stub, "t.j" is asked later than all that go to "jump"
		a := asm_make()
		call(&a, "f")
		call(&a, "g")
		put(&a, RET)
		for name in ([]string{"f", "g"}) {
			mark(&a, name)
			put(&a, 0xFD60) // sbrc r22, 0: both switches are known from the start
			go(&a, "more")
			fetch(&a)
			check(&a, 2, "end")
			go(&a, "both")
		}
		mark(&a, "both")
		put(&a, 0xF001) // breq .+0
		point(&a, "u")
		mark(&a, "u.j")
		go(&a, "jump")
		entries(&a, "u", "end", "more")
		mark(&a, "more")
		fetch(&a)
		switch_by(&a, "t", to, "end", "end", "a")
		long_case(&a, "a", 1)
		mark(&a, "stub")
		for _ in 0 ..< 14 do put(&a, 0x0000) // more than all that is behind the list
		go(&a, "jump")
		mark(&a, "jump")
		for _ in 0 ..< 14 do put(&a, 0x0000)
		put(&a, IJMP)
		mark(&a, "end")
		put(&a, RET)
		// Each for two functions. Behind "u.j": two entries, their two rjmp, the ret at the end, the eight up to "t.j" and
		// what is behind that. Behind "t.j": two entries, their two rjmp, inc and ret, and the ret at the end.
		need := 2 * (2 + 3 + 9 + 4) + 2 * (2 + 5)
		for limit in ([]int{need, need - 1}) {
			s := open_data(t, {binary = hex_of(asm_words(&a))})
			if s == nil do return
			defer session.close(s)
			s.tables.max_shared = limit
			settle(t, s)
			testing.expect_value(t, s.tables.too_much_shared, limit < need)
			for site in ([]string{"u.j", "t.j"}) {
				_, ok := found_fact(s, a.labels[site])
				testing.expectf(t, ok == (limit == need), "%s with %d", site, limit)
			}
		}
	}
}

// Two functions go through one stub to the shared code. The jump in there would be shared, but each has a list of its own before
// that, with one table or with two.
@(test)
tables_session_stub_is_not_shared :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for g in ([]Entries{{"tf", 2}, {"tg", 3}}) {
		a := asm_make()
		call(&a, "f")
		call(&a, "g")
		put(&a, RET)
		for name, i in ([]string{"f", "g"}) {
			list := i == 0 ? Entries{"tf", 2} : g
			mark(&a, name)
			fetch(&a)
			check(&a, u16(list.n), "end")
			point(&a, list.table)
			mark(&a, fmt.tprintf("%s.s", name))
			go(&a, "stub")
		}
		entries(&a, "tf", "end", "a")
		entries(&a, "tg", "end", "a", "end")
		long_case(&a, "a", 1)
		mark(&a, "stub")
		put(&a, 0x0000)
		go(&a, "jump")
		mark(&a, "jump")
		put(&a, 0x0000, IJMP)
		mark(&a, "end")
		put(&a, RET)
		s := open_data(t, {binary = hex_of(asm_words(&a))})
		if s == nil do return
		defer session.close(s)
		s.tables.max_shared = 0
		settle(t, s)
		testing.expect(t, !s.tables.too_much_shared, g.table)
		for name, i in ([]string{"f.s", "g.s"}) {
			fact, ok := found_fact(s, a.labels[name])
			if testing.expect(t, ok, name) do expect_entries(t, fact, &a, {i == 0 ? {"tf", 2} : g})
		}
	}
}

// Each form is asked about many jumps at once, although the shared ones are asked one after the other to see when it is
// too much.
@(test)
tables_session_forms_for_many_shared_jumps :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	call(&a, "g")
	put(&a, RET)
	JUMPS :: 8
	for name in ([]string{"f", "g"}) {
		mark(&a, name)
		fetch(&a)
		for i in 0 ..< JUMPS {
			put(&a, 0xFD60) // sbrc r22, 0
			go(&a, fmt.tprintf("s%d", i))
		}
		put(&a, RET)
	}
	for i in 0 ..< JUMPS {
		mark(&a, fmt.tprintf("s%d", i))
		switch_on(&a, fmt.tprintf("t%d", i), "end", "end", "end")
	}
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	for i in 0 ..< JUMPS do expect_table(t, s, &a, fmt.tprintf("t%d", i), 2)
	// Two functions in three rounds, as the notes change once all lists are known, for 1, 2, 4 and the last one of the jumps.
	testing.expect_value(t, s.tables.forms, 2 * 3 * 4)
}

// The switch of h stands for the tail call of g, too, as long as it has an answer. A case of it goes to its jump with
// something else, so it has none for the rest of the update. Then g gets the list for its own way.
@(test)
tables_session_tail_call_to_a_lost_switch :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "g")
	call(&a, "h")
	put(&a, RET)
	mark(&a, "g")
	fetch(&a)
	mark(&a, "g.s")
	go(&a, "h")
	mark(&a, "h")
	put(&a, enc_ri(0x7000, 24, 3)) // andi r24, 3
	point(&a, "t")
	mark(&a, "inside")
	put(&a, 0x0000)
	mark(&a, "t.j")
	put(&a, IJMP)
	entries(&a, "t", "end", "a", "end", "a")
	mark(&a, "a")
	put(&a, 0x91E0, 0x0100) // lds r30: nobody knows the target
	go(&a, "inside")
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	expect_unknown(t, s, &a, "t")
	fact, ok := found_fact(s, a.labels["g.s"])
	if testing.expect(t, ok, "g has no list") do expect_entries(t, fact, &a, {{"t", 4}})
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "a lost switch")
}

// There are too many shared jumps. The sites of f and g have lists of their own, so they keep them, although f and g also
// share the jump at the end, by a way that never runs.
@(test)
tables_session_too_much_shared_beside_sites :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	for name in ([]string{"f", "g", "p", "q"}) do call(&a, name)
	put(&a, RET)
	for name in ([]string{"f", "g"}) do with_dead_way(&a, name, "t", 2, "jump")
	entries(&a, "t", "end", "end")
	mark(&a, "jump")
	put(&a, 0x0000)
	mark(&a, "t.j")
	put(&a, IJMP)
	switch_through(&a, "p", "x", "end", "end")
	switch_through(&a, "q", "x", "end", "end")
	split_jump(&a, "x")
	mark(&a, "end")
	put(&a, RET)
	s := open_data(t, {binary = hex_of(asm_words(&a))})
	if s == nil do return
	defer session.close(s)
	s.tables.max_shared = 0
	settle(t, s)
	testing.expect(t, s.tables.too_much_shared)
	for site in ([]string{"f.s", "g.s"}) {
		fact, ok := found_fact(s, a.labels[site])
		if testing.expect(t, ok, site) do expect_entries(t, fact, &a, {{"t", 2}})
	}
	_, ok := found_fact(s, a.labels["t.j"])
	testing.expect(t, !ok)
	testing.expect_value(t, s.tables.runs, 2)
}

// The search for too much shared code ends early only if more answers could not change the result. The jump of s has a
// list that counts, although Calling_Convention is switched off for it, as a check is left out. So the long case behind
// the lead of s is not behind the jump of x, also as long as s has not been asked.
@(test)
tables_session_what_is_certain_is_no_more :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	functions_of := [?][2]string{{"a1", "lead x"}, {"a2", "lead x"}, {"b1", "lead s"}, {"b2", "lead s"}, {"b3", "lead s"}}
	for f in functions_of do call(&a, f[0])
	put(&a, RET)
	for f in functions_of {
		mark(&a, f[0])
		put(&a, INC)
		go(&a, f[1])
	}
	mark(&a, "lead x")
	switch_by(&a, "x", "short", "end", "end", "lead s")
	mark(&a, "lead s")
	fetch(&a)
	check_r22(&a, "s check", "end")
	switch_by(&a, "s", "long", "end", "end", "end")
	mark(&a, "end")
	put(&a, RET)
	mark(&a, "short")
	put(&a, IJMP)
	mark(&a, "long")
	for _ in 0 ..< 28 do put(&a, 0x0000)
	put(&a, IJMP)
	binary := hex_of(asm_words(&a))
	enough := 0
	for limit := 200; limit > 0; limit -= 1 {
		s := open_data(t, {binary = binary})
		if s == nil do return
		defer session.close(s)
		s.tables.max_shared = limit
		session.set_fact_enabled(s, targets_key(a.labels["s.j"]), .Calling_Convention, false)
		settle(t, s)
		if s.tables.too_much_shared do break
		enough = limit
		for table in ([]string{"x.j", "s.j"}) {
			_, ok := found_fact(s, a.labels[table])
			testing.expectf(t, ok, "%s with the limit %d", table, limit)
		}
	}
	testing.expect_value(t, enough, 63)
}

// A list that is switched off does not count, so its function is not built again. The last look has to ask it anew all
// the same: when t was asked, the longer way of u was still a plain jump, and now it leads to unknown code.
@(test)
tables_session_switched_off_is_asked_again :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	call(&a, "h")
	put(&a, RET)
	mark(&a, "f")
	switch_by(&a, "t", "jump", "next", "next", "c")
	mark(&a, "c")
	put(&a, INC)
	mark(&a, "next")
	fetch(&a)
	switch_by(&a, "u", "h", "end", "end", "d")
	mark(&a, "d")
	put(&a, INC)
	mark(&a, "end")
	put(&a, RET)
	mark(&a, "h")
	put(&a, 0x0000)
	go(&a, "jump")
	mark(&a, "jump")
	put(&a, 0x0000, IJMP)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	for table in ([]string{"t", "u"}) do expect_table(t, s, &a, table, 2)
	for table in ([]string{"t.j", "u.j"}) do session.set_fact_enabled(s, targets_key(a.labels[table]), .Calling_Convention, false)
	settle(t, s)
	fact, ok := found_fact(s, a.labels["t.j"])
	if testing.expect(t, ok) do testing.expect(t, strings.contains(fact.note, "no way back"), fact.note)
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "switched off")
}

// f and g have own tables, but the jump s that both come through is behind a branch in shared code, so one list would be
// for both. Neither has the targets of all, so there is none, and none for the jump at the end, which the branch leads to.
// If g is only found by a case of f, s has the list of f until then and loses it. There e has the jump at the end, too, but
// not s. Otherwise that jump would have the list of f from the start, in the place of s.
@(test)
tables_session_shared_site_of_two_switches :: proc(t: ^testing.T) {
	for later in ([]bool{false, true}) {
		defer free_all(context.temp_allocator)
		a := asm_make()
		call(&a, "f")
		call(&a, later ? "e" : "g")
		put(&a, RET)
		if later {
			mark(&a, "e")
			check(&a, 2, "end")
			point(&a, "te")
			put(&a, enc_rr(0x1400, 24, 22)) // cp r24, r22
			branch(&a, 0xF001, "jump") // breq
			put(&a, RET)
			entries(&a, "te", "end", "end")
		}
		mark(&a, "f")
		switch_by(&a, "tf", "shared", "end", "end", "cf")
		mark(&a, "cf")
		if later do call(&a, "g")
		put(&a, INC, RET)
		mark(&a, "g")
		switch_by(&a, "tg", "shared", "end", "end", "cg", "cg")
		long_case(&a, "cg", 3)
		shared_with_branch(&a)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		binary := hex_of(asm_words(&a))
		expect_two_switches(t, s, &a)
		testing.expect(t, !is_closed(s, a.labels["f"]) && !is_closed(s, a.labels["g"]))
		expect_like_fresh(t, s, binary, "at the start")
		if later do continue

		// If f never returns, nobody calls g. Then it is the switch of f alone, and as the branch keeps the jump at the end in
		// f, that has the list. With g again there is none. If it was switched off, the store still has one for all, which
		// does not count.
		no_return := facts.make_key(.No_Return, facts.function(a.labels["f"]))
		for off in ([]bool{false, true}) {
			session.set_fact(s, no_return, facts.No_Return_Info{no_return = true}, "project file")
			settle(t, s)
			fact, ok := found_fact(s, a.labels["j"])
			if testing.expect(t, ok, "no list for f") do expect_entries(t, fact, &a, {{"tf", 2}})
			expect_like_fresh(t, s, binary, "f alone")
			if off {
				session.set_fact_enabled(s, targets_key(a.labels["j"]), .Calling_Convention, false)
				settle(t, s)
				expect_like_fresh(t, s, binary, "f alone, switched off")
			}
			session.remove_fact(s, no_return)
			settle(t, s)
			expect_two_switches(t, s, &a, off)
			expect_like_fresh(t, s, binary, "both again")
		}
	}
}

@(private = "file")
expect_two_switches :: proc(t: ^testing.T, s: ^session.Session, a: ^Asm, off := false, loc := #caller_location) {
	for name in ([]string{"s", "j"}) {
		_, ok := found_fact(s, a.labels[name])
		testing.expect(t, ok == (off && name == "j") && facts.winner(&s.fs, targets_key(a.labels[name])) == 0, name, loc = loc)
	}
	testing.expect(t, !has_code(s, a.labels["f"], a.labels["tg"]) && !has_code(s, a.labels["g"], a.labels["tf"]), "the cases of the other one", loc = loc)
}

// "shared", not straight: a branch to "jump", and behind it the constant jump s that leads there. j is the computed one.
@(private = "file")
shared_with_branch :: proc(a: ^Asm) {
	mark(a, "shared")
	put(a, enc_rr(0x1400, 24, 22)) // cp r24, r22
	branch(a, 0xF001, "jump") // breq
	put(a, 0x0000)
	mark(a, "s")
	go(a, "jump")
	mark(a, "jump")
	put(a, 0x0000)
	mark(a, "j")
	put(a, IJMP)
	mark(a, "end")
	put(a, RET)
}

// g and h come to the switch of f in its middle and know more about the index. So they have only a part of the targets, but it is one
// switch, and s has the list of f for all. That is so for the cases of a switch if the trampolines of the linker are
// taken for vectors. Without f, g and h look like two switches.
@(test)
tables_session_shared_site_of_one_switch :: proc(t: ^testing.T) {
	for with_f in ([]bool{true, false}) {
		defer free_all(context.temp_allocator)
		a := asm_make()
		if with_f do call(&a, "f")
		call(&a, "g")
		call(&a, "h")
		put(&a, RET)
		mark(&a, "g")
		fetch(&a)
		put(&a, enc_ri(0x7000, 24, 1)) // andi r24, 1
		go(&a, "middle")
		mark(&a, "h")
		fetch(&a)
		put(&a, enc_ri(0x7000, 24, 2))
		go(&a, "middle")
		mark(&a, "f")
		check(&a, 3, "end")
		mark(&a, "middle")
		put(&a, 0xF001) // breq .+0, or g and h would have a copy each
		point(&a, "t")
		mark(&a, "s")
		go(&a, "jump")
		entries(&a, "t", "end", "c", "end")
		long_case(&a, "c", 2)
		mark(&a, "jump")
		put(&a, 0x0000)
		mark(&a, "j")
		put(&a, IJMP)
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		fact, ok := found_fact(s, a.labels["s"])
		testing.expect(t, ok == with_f, "the list")
		if ok do expect_entries(t, fact, &a, {{"t", 3}})
		_, ok = found_fact(s, a.labels["j"])
		testing.expect(t, !ok, "a list for the jump at the end")
		for name in ([]string{"g", "h"}) do testing.expect(t, is_closed(s, a.labels[name]) == with_f, name)
		expect_like_fresh(t, s, hex_of(asm_words(&a)), "one switch")
	}
}

// Two ways to the shared jump: s checks the index once more, and the other one never runs, as it has checked the same and
// then wants more. For both together only the first check would say something. So s has its own list, and the jump none.
@(test)
tables_session_shared_code_keeps_the_checks :: proc(t: ^testing.T) {
	Kind :: enum {
		Longer, // the first check is x < 100, and that of s x < 10
		Mask, // the first one is a mask
		Type, // x > 0, so only the type would give the end
		Other_Function, // g has the list with 100
		In_A_Case, // the other way is in a case, and the first check is a mask in the shared code
	}
	for kind in Kind {
		defer free_all(context.temp_allocator)
		a := asm_make()
		call(&a, "f")
		if kind == .Other_Function do call(&a, "g")
		put(&a, RET)
		mark(&a, "f")
		fetch(&a)
		switch kind {
		case .Longer, .Other_Function: check(&a, 100, "end")
		case .Mask:                    put(&a, enc_ri(0x7000, 24, 63)) // andi r24, 63
		case .Type:                    at_least(&a, 1)
		case .In_A_Case:
		}
		if kind != .In_A_Case {
			point(&a, "t")
			put(&a, 0xFD60) // sbrc r22, 0
			go(&a, "other")
		}
		check(&a, 10, "end")
		mark(&a, "s")
		go(&a, "jump")
		mark(&a, "other")
		if kind == .In_A_Case do fetch(&a)
		never_with_ten(&a)
		if kind == .Other_Function {
			mark(&a, "g")
			fetch(&a)
			check(&a, 100, "end")
			point(&a, "t")
			put(&a, enc_ri(CPI, 24, 100))
			branch(&a, 0xF001, "never") // breq
			mark(&a, "sg")
			go(&a, "jump")
			mark(&a, "never")
			go(&a, "jump")
		}
		mark(&a, "jump")
		if kind == .In_A_Case {
			put(&a, enc_ri(0x7000, 24, 63)) // andi r24, 63
			point(&a, "t")
		} else do put(&a, 0x0000)
		mark(&a, "j")
		put(&a, IJMP)
		mark(&a, "t")
		for i in 0 ..< 130 do go(&a, i < 10 ? "case" : "behind")
		mark(&a, "case")
		put(&a, INC)
		go(&a, kind == .In_A_Case ? "other" : "end")
		mark(&a, "behind")
		put(&a, 0x958A) // dec r24
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		name := fmt.tprint(kind)
		expect_from(t, s, &a, "s", kind == .Type ? 1 : 0, 10, name)
		if kind == .Other_Function do expect_from(t, s, &a, "sg", 0, 100, name)
		_, ok := found_fact(s, a.labels["j"])
		testing.expect(t, !ok, name)
		testing.expect(t, !is_closed(s, a.labels["f"]) && !has_code(s, a.labels["f"], a.labels["behind"]), name)
		expect_like_fresh(t, s, hex_of(asm_words(&a)), name)
	}
}

// Here the list would be the same for both ways, 2 to 127, but only s has a check that names its end. So its list is no
// guess, and does not depend on them.
@(test)
tables_session_shared_code_keeps_what_counts :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	put(&a, RET)
	mark(&a, "f")
	fetch(&a)
	at_least(&a, 2)
	point(&a, "t")
	put(&a, 0xFD60) // sbrc r22, 0
	go(&a, "other")
	check(&a, 129, "end")
	put(&a, enc_ri(CPI, 24, 2), 0xF408) // brcc over the next one: 2 <= x < 129 without a sign
	go(&a, "end")
	mark(&a, "s")
	go(&a, "jump")
	mark(&a, "other")
	never_with_ten(&a)
	mark(&a, "jump")
	put(&a, 0x0000)
	mark(&a, "j")
	put(&a, IJMP)
	mark(&a, "t")
	for _ in 0 ..< 130 do go(&a, "end")
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	for guesses in ([]bool{true, false}) {
		session.set_source_enabled(s, .Heuristic, guesses)
		settle(t, s)
		name := guesses ? "with guesses" : "without guesses"
		f, _ := expect_from(t, s, &a, "s", 2, 128, name)
		testing.expect_value(t, f.source, facts.Source.Calling_Convention)
		_, ok := found_fact(s, a.labels["j"])
		testing.expect(t, !ok && !is_closed(s, a.labels["f"]), name)
	}
}

// f has a way that never runs, and a case of its switch can have another switch. Each has its own list. g has the table of
// f and only a branch that leads to the shared jump. That one gets no list, as it has no answer in f, so both stay open.
@(test)
tables_session_shared_code_with_a_switch_in_a_case :: proc(t: ^testing.T) {
	for two in ([]bool{true, false}) {
		defer free_all(context.temp_allocator)
		a := asm_make()
		call(&a, "f")
		if !two do call(&a, "g")
		put(&a, RET)
		with_dead_way(&a, "f", "t", 2, "jump")
		entries(&a, "t", "end", "case")
		mark(&a, "case")
		put(&a, INC)
		if two {
			fetch(&a)
			switch_by(&a, "u", "jump", "end", "end", "end", "end")
		} else do put(&a, RET)
		mark(&a, "g")
		fetch(&a)
		check(&a, 2, "end")
		point(&a, "t")
		put(&a, enc_rr(0x1400, 24, 22)) // cp r24, r22
		branch(&a, 0xF001, "jump") // breq
		put(&a, RET)
		mark(&a, "jump")
		put(&a, 0x0000)
		mark(&a, "j")
		put(&a, IJMP)
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		fact, ok := found_fact(s, a.labels["f.s"])
		if testing.expect(t, ok, "no first list") do expect_entries(t, fact, &a, {{"t", 2}})
		_, ok = found_fact(s, a.labels["j"])
		testing.expect(t, !ok, "a list too many")
		if two do expect_table(t, s, &a, "u", 3, NOTE + ", no way back from unknown code")
		testing.expect(t, !is_closed(s, a.labels["f"]) && !is_closed(s, a.labels["g"]))
		expect_like_fresh(t, s, hex_of(asm_words(&a)), "a switch in a case")
	}
}

// Goes to "end" if the signed byte in r24 is less than n.
@(private = "file")
at_least :: proc(a: ^Asm, n: u16) {
	put(a, enc_ri(CPI, 24, n), 0xF40C) // brge over the next one
	go(a, "end")
}

// Goes to "jump" for 20 <= x < 10.
@(private = "file")
never_with_ten :: proc(a: ^Asm) {
	check(a, 10, "end")
	put(a, enc_ri(CPI, 24, 20))
	branch(a, 0xF000, "out") // brcs
	go(a, "jump")
	mark(a, "out")
	put(a, RET)
}

// The fact of the jump at the label has the entries of "t" from `from` on, up to `to`.
@(private = "file")
expect_from :: proc(t: ^testing.T, s: ^session.Session, a: ^Asm, jump: string, from, to: int, name: string, loc := #caller_location) -> (f: facts.Fact, ok: bool) {
	f, ok = found_fact(s, a.labels[jump])
	if !testing.expectf(t, ok, "%s: no list for %s", name, jump, loc = loc) do return
	got := f.value.(facts.Targets).addrs
	good := len(got) == to - from
	for v, i in got do good &&= v == a.labels["t"] + 2 * u64(from + i)
	testing.expectf(t, good, "%s: %s has %x", name, jump, got, loc = loc)
	return
}

// The second entry of the table is itself a jump to the shared code, "again". It has all four entries as its list, as g
// branches there with any index. "f.s" has only its own three, and the shared jump none.
@(test)
tables_session_shared_code_with_a_shorter_list :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	call(&a, "g")
	put(&a, RET)
	with_dead_way(&a, "f", "t", 3, "jump")
	mark(&a, "g")
	fetch(&a)
	put(&a, enc_rr(0x1400, 25, 22)) // cp r25, r22
	branch(&a, 0xF001, "again") // breq
	put(&a, RET)
	mark(&a, "jump")
	put(&a, enc_ri(0x7000, 24, 3)) // andi r24, 3
	point(&a, "t")
	mark(&a, "j")
	put(&a, IJMP)
	mark(&a, "t")
	go(&a, "end")
	mark(&a, "again")
	for to in ([]string{"jump", "end", "end"}) do go(&a, to)
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	expect_from(t, s, &a, "f.s", 0, 3, "shorter")
	expect_from(t, s, &a, "again", 0, 4, "shorter")
	_, ok := found_fact(s, a.labels["j"])
	testing.expect(t, !ok && !is_closed(s, a.labels["f"]))
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "shorter")
}

// A random program that has lost both lists once. f has a way to the shared code that never runs and two sites, and the
// function at 0 has the second one, too. The mask in the shared code gives that one more entries than the first.
@(test)
tables_session_shared_site_in_a_caller :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	mark(&a, "t") // the table is this code, four words
	put(&a, 0x0000)
	call(&a, "f")
	put(&a, 0x0000, 0x0000)
	go(&a, "both")
	mark(&a, "f")
	put(&a, enc_ri(CPI, 24, 2), 0xF008, RET) // brcs over the ret
	put(&a, enc_rr(0x1400, 24, 22)) // cp r24, r22
	branch(&a, 0xF001, "sites") // breq
	put(&a, enc_ri(LDI, 22, 5), enc_ri(LDI, 21, 5), enc_rr(0x1400, 22, 21)) // cp r22, r21
	put(&a, 0xF009) // breq over the next one, always
	go(&a, "shared")
	put(&a, RET)
	mark(&a, "sites")
	put(&a, 0xFD61) // sbrc r22, 1
	go(&a, "more")
	mark(&a, "s1")
	go(&a, "shared")
	mark(&a, "more")
	put(&a, enc_ri(CPI, 24, 5), 0xF408, RET) // brcc over the ret
	mark(&a, "both")
	put(&a, 0xF401) // brne .+0
	mark(&a, "s2")
	go(&a, "shared")
	mark(&a, "shared")
	put(&a, enc_ri(0x7000, 24, 3), enc_rr(0x2C00, 30, 24), enc_ri(LDI, 31, 0)) // andi r24, 3; mov r30, r24
	mark(&a, "j")
	put(&a, IJMP)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	expect_from(t, s, &a, "s1", 0, 2, "in a caller")
	expect_from(t, s, &a, "s2", 0, 4, "in a caller")
	_, ok := found_fact(s, a.labels["j"])
	testing.expect(t, !ok && !is_closed(s, a.labels["f"]) && is_closed(s, 0))
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "in a caller")
}

// f and g have own tables and come to the jump s behind a branch in shared code, so s would have none, and neither the
// jump at the end, see the test of two switches. But h has s, too, and never gets there. It has no answer for s, and that
// is enough: nothing says that s has several switches, and the jump at the end has the targets of all.
@(test)
tables_session_shared_site_that_one_never_runs :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	NAMES := []string{"f", "g", "h"}
	a := asm_make()
	for name in NAMES do call(&a, name)
	put(&a, RET)
	for name, i in NAMES {
		table, other := fmt.tprintf("t%s", name), fmt.tprintf("c%s", name)
		mark(&a, name)
		fetch(&a)
		check(&a, u16(2 + i), "end")
		point(&a, table)
		if name == "h" {
			put(&a, enc_ri(LDI, 22, 5), enc_ri(LDI, 21, 5), enc_rr(0x1400, 22, 21)) // cp r22, r21
			branch(&a, 0xF001, "jump") // breq
			put(&a, enc_rr(0x2C00, 24, 21)) // mov r24, r21, so that r24 and r22 are the same in "shared"
		}
		go(&a, "shared")
		mark(&a, table)
		for _ in 0 ..< 2 + i do go(&a, other)
		long_case(&a, other, 1)
	}
	shared_with_branch(&a)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	_, ok := found_fact(s, a.labels["s"])
	testing.expect(t, !ok, "a list for s")
	fact: facts.Fact
	fact, ok = found_fact(s, a.labels["j"])
	if testing.expect(t, ok, "no list for the jump at the end") do expect_entries(t, fact, &a, {{"tf", 2}, {"tg", 3}, {"th", 4}})
	for name in NAMES do testing.expect(t, is_closed(s, a.labels[name]), name)
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "one never runs")
}

// f and g keep the shared jump, as a branch leads there, with different tables. The jump of f that leads there has a
// list, so it is not what makes f keep it: without the branch it would not have the jump any more. So the one of g gets
// its own list, too.
@(test)
tables_session_known_jump_leads_nowhere_else :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	put(&a, RET)
	mark(&a, "f")
	switch_by(&a, "tf", "jump", "next", "next", "cf")
	mark(&a, "cf")
	call(&a, "g")
	mark(&a, "next")
	fetch(&a)
	check(&a, 2, "end")
	point(&a, "tn")
	put(&a, enc_rr(0x1400, 24, 22)) // cp r24, r22
	branch(&a, 0xF001, "jump") // breq
	put(&a, RET)
	entries(&a, "tn", "end", "end")
	mark(&a, "g")
	check(&a, 3, "end")
	point(&a, "tg")
	put(&a, enc_rr(0x1400, 24, 22))
	branch(&a, 0xF001, "jump")
	mark(&a, "tg.j")
	go(&a, "jump")
	entries(&a, "tg", "end", "cg", "end")
	long_case(&a, "cg", 2)
	mark(&a, "jump")
	put(&a, 0x0000)
	mark(&a, "j")
	put(&a, IJMP)
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	for list in ([]Entries{{"tf", 2}, {"tg", 3}}) {
		fact, ok := found_fact(s, a.labels[fmt.tprintf("%s.j", list.table)])
		if testing.expect(t, ok, list.table) do expect_entries(t, fact, &a, {list})
	}
	_, ok := found_fact(s, a.labels["j"])
	testing.expect(t, !ok, "a list for the shared jump")
}

// f and g have the shared jump with different entries of one table, so it gets those of both. The jump s never runs until
// the last case is known. Then it gets a list of its own, and the shared jump starts from nothing: without its cases s has
// no answer any more, and the shared jump has that of both again. If it kept its fact, both jumps would lose theirs.
@(test)
tables_session_shared_jump_starts_again :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	call(&a, "g")
	put(&a, RET)
	for name, i in ([]string{"f", "g"}) {
		mark(&a, name)
		put(&a, enc_ri(LDI, 25, u16(2 * i)), enc_ri(LDI, 23, 0))
		go(&a, "both")
	}
	mark(&a, "both")
	fetch(&a)
	put(&a, enc_ri(0x7000, 24, 1), enc_ri(0x7000, 25, 2), enc_rr(0x2800, 24, 25)) // andi r24, 1; andi r25, 2; or r24, r25
	point(&a, "t")
	put(&a, enc_ri(CPI, 23, 1))
	branch(&a, 0xF001, "to s") // breq
	put(&a, enc_rr(0x1400, 24, 22)) // cp r24, r22
	branch(&a, 0xF001, "jump") // breq
	put(&a, RET)
	mark(&a, "to s")
	check(&a, 2, "end") // so the last case is not one of s
	mark(&a, "s")
	go(&a, "jump")
	entries(&a, "t", "end", "end", "end", "last")
	mark(&a, "last")
	put(&a, enc_ri(LDI, 25, 0), enc_ri(LDI, 23, 1))
	go(&a, "both")
	mark(&a, "jump")
	put(&a, 0x0000)
	mark(&a, "j")
	put(&a, IJMP)
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	fact, ok := found_fact(s, a.labels["j"])
	if testing.expect(t, ok, "the shared jump has no list") do expect_entries(t, fact, &a, {{"t", 4}})
	_, ok = found_fact(s, a.labels["s"])
	testing.expect(t, !ok, "s has a list, too")
	testing.expect(t, is_closed(s, a.labels["f"]) && is_closed(s, a.labels["g"]))
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "starts again")
}

// The same with two jumps behind s, the inner site i and the shared jump j. When s gets its list, those of both are taken
// back. f and g branch to i or to j with entries of one table, and g has only some of those that f has. That jump would
// lose its list for good if it kept it while s has one. In the first program h has the other jump, with a table of its own.
@(test)
tables_session_all_jumps_behind_a_site_start_again :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for to in ([]string{"inner", "jump"}) {
		a := asm_make()
		for name in ([]string{"f", "g", "h"}) do call(&a, name)
		put(&a, RET)
		for name, i in ([]string{"f", "g"}) {
			mark(&a, name)
			put(&a, enc_ri(LDI, 25, i == 0 ? 3 : 1), enc_ri(LDI, 23, 0))
			go(&a, "both")
		}
		mark(&a, "both")
		fetch(&a)
		switch_on(&a, "z", "end", "end", "more") // so the rest is known a round later than the jump of h
		mark(&a, "more")
		fetch(&a)
		put(&a, enc_rr(0x2000, 24, 25)) // and r24, r25
		point(&a, "t")
		put(&a, enc_ri(CPI, 23, 1))
		branch(&a, 0xF001, "to s") // breq
		put(&a, enc_rr(0x1400, 24, 22)) // cp r24, r22
		branch(&a, 0xF001, to) // breq
		put(&a, RET)
		mark(&a, "to s")
		check(&a, 2, "end") // so the last case is not one of s
		mark(&a, "s")
		go(&a, "inner")
		entries(&a, "t", "end", "end", "end", "last")
		mark(&a, "last")
		put(&a, enc_ri(LDI, 23, 1)) // only now s can run
		go(&a, "more")
		mark(&a, "h")
		if to == "inner" {
			fetch(&a)
			check(&a, 2, "end")
			point(&a, "th")
			put(&a, enc_rr(0x1400, 24, 22)) // cp r24, r22
			branch(&a, 0xF001, "jump") // breq
		}
		put(&a, RET)
		entries(&a, "th", "end", "end")
		mark(&a, "inner")
		put(&a, 0x0000)
		mark(&a, "i")
		go(&a, "jump")
		mark(&a, "jump")
		put(&a, 0x0000)
		mark(&a, "j")
		put(&a, IJMP)
		mark(&a, "end")
		put(&a, RET)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		lists := [?]Entries{{"t", 4}, {"th", 2}}
		jumps := to == "inner" ? []string{"i", "j"} : []string{"j"}
		for jump, i in jumps {
			fact, ok := found_fact(s, a.labels[jump])
			if testing.expectf(t, ok, "to %s: no list for %s", to, jump) do expect_entries(t, fact, &a, {lists[i]})
			taken_back := 0
			for f in s.fs.facts do if f.key == targets_key(a.labels[jump]) && f.state == .Retracted do taken_back += 1
			testing.expectf(t, taken_back > 0, "to %s: %s has kept its first list", to, jump)
		}
		_, ok := found_fact(s, a.labels["s"])
		testing.expectf(t, !ok, "to %s: s has a list, too", to)
		for name in ([]string{"f", "g", "h"}) do testing.expectf(t, is_closed(s, a.labels[name]), "to %s: %s is open", to, name)
		expect_like_fresh(t, s, hex_of(asm_words(&a)), to)
	}
}

// The user has said where the jump u goes, as nothing limits its index. The other one of f has its own list, and a third
// one never runs.
@(test)
tables_session_shared_code_with_a_dead_way_and_the_user :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	put(&a, RET)
	mark(&a, "f")
	fetch(&a)
	put(&a, 0xFD60) // sbrc r22, 0
	go(&a, "other")
	with_dead_way(&a, "f.1", "t", 2, "jump")
	entries(&a, "t", "end", "end")
	mark(&a, "other")
	put(&a, 0x91E0, 0x0100) // lds r30: nobody knows the target
	mark(&a, "u")
	go(&a, "jump")
	mark(&a, "jump")
	put(&a, 0x0000)
	mark(&a, "j")
	put(&a, IJMP)
	mark(&a, "end")
	put(&a, RET)
	s := open_data(t, {binary = hex_of(asm_words(&a))})
	if s == nil do return
	defer session.close(s)
	session.set_fact(s, targets_key(a.labels["u"]), facts.Targets{addrs = {a.labels["end"]}, complete = true})
	settle(t, s)
	fact, ok := found_fact(s, a.labels["f.1.s"])
	if testing.expect(t, ok, "no list") do expect_entries(t, fact, &a, {{"t", 2}})
	for jump in ([]string{"u", "j"}) {
		_, ok = found_fact(s, a.labels[jump])
		testing.expect(t, !ok, jump)
	}
	testing.expect(t, !is_closed(s, a.labels["f"]))
}

// Two functions branch to the shared jump, so it has one list for both. That a third one leads there by a jump with
// targets of its own does not matter: it does not have the shared jump any more.
@(test)
tables_session_shared_jump_beside_a_site :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	for name in ([]string{"f", "g", "h"}) do call(&a, name)
	put(&a, RET)
	for name, i in ([]string{"f", "g"}) {
		table := fmt.tprintf("t%s", name)
		mark(&a, name)
		fetch(&a)
		check(&a, u16(2 + i), "end")
		point(&a, table)
		put(&a, enc_rr(0x1400, 24, 22)) // cp r24, r22
		branch(&a, 0xF001, "jump") // breq
		put(&a, RET)
		if i == 0 do entries(&a, table, "end", "end")
		else do entries(&a, table, "end", "end", "end")
	}
	mark(&a, "h")
	fetch(&a)
	switch_by(&a, "th", "jump", "end", "end", "end", "end", "end")
	mark(&a, "jump")
	put(&a, 0x0000)
	mark(&a, "j")
	put(&a, IJMP)
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	expect_table(t, s, &a, "th", 4)
	fact, ok := found_fact(s, a.labels["j"])
	if testing.expect(t, ok, "no list for f and g") do expect_entries(t, fact, &a, {{"tf", 2}, {"tg", 3}})
	for name in ([]string{"f", "g", "h"}) do testing.expect(t, is_closed(s, a.labels[name]), name)
}

// Only a case of the first switch leads to the second one, in a function of its own. Another case makes the index of the
// first one unknown. With its list the function goes, and then nobody has the second jump: no fact may stay there.
@(test)
tables_session_fact_without_a_function :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	fetch(&a)
	check(&a, 2, "end")
	mark(&a, "inside")
	dispatch(&a, "t")
	entries(&a, "t", "more", "back")
	mark(&a, "more")
	call(&a, "g")
	put(&a, RET)
	mark(&a, "g")
	fetch(&a)
	switch_on(&a, "u", "end", "end", "back too")
	mark(&a, "back too")
	put(&a, RET)
	mark(&a, "back")
	fetch(&a)
	branch(&a, 0xF001, "inside") // breq
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	expect_unknown(t, s, &a, "t")
	testing.expect(t, len(functions.owners(&s.analysis.fns, a.labels["u.j"])) == 0, "g is still there")
	_, ok := found_fact(s, a.labels["u.j"])
	testing.expect(t, !ok, "a fact for code that nobody has")
}

// The switch at `whole` stands for the jump w, too, so w is a plain jump, also in the form in which the other jump is
// asked. If it was cut there, that form would have unknown code. That one is switched off, so the note stays.
@(test)
tables_session_plain_jump_is_not_cut :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	put(&a, RET)
	mark(&a, "f")
	fetch(&a)
	put(&a, enc_rr(0x1400, 24, 22)) // cp r24, r22
	branch(&a, 0xF001, "far") // breq
	mark(&a, "whole")
	put(&a, enc_ri(0x7000, 24, 3)) // andi r24, 3
	dispatch(&a, "t")
	entries(&a, "t", "next", "next", "next", "next")
	mark(&a, "far")
	put(&a, INC)
	mark(&a, "w")
	go(&a, "whole")
	mark(&a, "next")
	fetch(&a)
	switch_by(&a, "u", "jump", "end", "end", "end")
	mark(&a, "jump")
	put(&a, 0x0000, IJMP)
	mark(&a, "end")
	put(&a, RET)
	s := open_data(t, {binary = hex_of(asm_words(&a))})
	if s == nil do return
	defer session.close(s)
	session.set_fact_enabled(s, targets_key(a.labels["u.j"]), .Calling_Convention, false)
	settle(t, s)
	expect_table(t, s, &a, "t", 4, NOTE + ", no way back from unknown code")
	expect_table(t, s, &a, "u", 2)
	_, ok := found_fact(s, a.labels["w"])
	testing.expect(t, !ok, "w has a list of its own")
}

// f runs into the shared code with x < 4, and gets there from w with x < 2. The switch in there stands for both, until
// its last case leads to w with an x that nobody knows. Neither has an answer then, so the switch gets no list any more in
// this update, although it has an answer again without its cases. So it does not stand for w either: that one has a list
// of its own, without the last case.
@(test)
tables_session_lost_switch_stands_for_nothing :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a := asm_make()
	call(&a, "f")
	put(&a, RET)
	mark(&a, "f")
	fetch(&a)
	check(&a, 4, "end")
	put(&a, enc_rr(0x1400, 24, 22)) // cp r24, r22
	branch(&a, 0xF001, "less") // breq
	mark(&a, "shared")
	dispatch(&a, "t")
	entries(&a, "t", "end", "end", "end", "last")
	mark(&a, "less")
	check(&a, 2, "end")
	mark(&a, "w")
	go(&a, "shared")
	mark(&a, "last")
	fetch(&a)
	put(&a, enc_rr(0x1400, 24, 22))
	branch(&a, 0xF001, "w")
	mark(&a, "end")
	put(&a, RET)
	s := start(t, &a)
	if s == nil do return
	defer session.close(s)
	expect_unknown(t, s, &a, "t")
	fact, ok := found_fact(s, a.labels["w"])
	if testing.expect(t, ok, "w has no list") do expect_entries(t, fact, &a, {{"t", 2}})
	// Without any list, with the one of the switch, without it, and with the one of w.
	testing.expect_value(t, s.tables.runs, 4)
	expect_like_fresh(t, s, hex_of(asm_words(&a)), "a lost switch")
}

// Any number of functions can go through one jump, and none gets the cases of another one. The work grows with the
// program.
@(test)
tables_session_shared_code_of_many :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for count in ([]int{50, 100, 200}) {
		a := many_switches(count, "jump", split = false)
		s := start(t, &a)
		if s == nil do return
		defer session.close(s)
		testing.expect(t, !s.tables.too_much_shared)
		// Each function is looked at once without the cases and once with them.
		testing.expect_value(t, s.tables.runs, 2)
		testing.expect_value(t, s.tables.forms, 2 * count)
		size := 0
		for f in s.analysis.fns.list do size += len(f.instrs)
		testing.expectf(t, size < len(a.words), "%d functions with %d instructions", count, size)
		n := 0
		for f in s.fs.facts do if f.producer == s.tables.producer && f.state != .Retracted {
			n += 1
			testing.expect_value(t, len(f.value.(facts.Targets).addrs), 8)
		}
		testing.expect_value(t, n, count)
	}
}

// Two switches in one function, as avr-gcc 7.3 makes them with -Os.
TWO_SWITCHES_328 :: "" +
	"0c9434000c943e000c943e000c943e000c943e000c943e000c943e000c943e000c943e000c943e000c943e000c943e00" +
	"0c943e000c943e000c943e000c943e000c943e000c943e000c943e000c943e000c943e000c943e000c943e000c943e00" +
	"0c943e000c943e0011241fbecfefd8e0debfcdbf0e94c9000c94d5000c94000085b9089588b9089591e0980f95b988b9" +
	"08950f931f93cf938c018a30910590f4fc01eb5aff4f0c94cf005f006a006e00720077007c008100830088008d0083e0" +
	"0e944000c0e0c017110660f1cf911f910f91089589e00e944200f4cf87e00e944400f0cf88e00e94400081e0f4cf8de4" +
	"0e94420082e0f3cf83e60e94440089e0dfcf87e3ddcf88e30e94400084e0d8cf89e30e94400084e0decf8ae30e944400" +
	"85e0d9cf8c2f0e944000ec2fe770e150e73060f4f0e0e156ff4f0c94cf00aa00af00b300b800bd00c200c4008de00e94" +
	"400003c083e10e944200cf5fb4cf81e10e944400facf82e10e9440008be0f3cf81eb0e9442008ce0f3cf87ec0e944400" +
	"83e1e5cf8be9e3cf8ce90e9440008ee0decf83b183b196b10e944900ffcfee0fff1f0590f491e02d0994f894ffcf"

// The same for more than 128 KiB, where the shared code reads RAMPZ and the jump is eijmp.
TWO_SWITCHES_2560 :: "" +
	"0c9494000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a000" +
	"0c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a000" +
	"0c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a000" +
	"0c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a000" +
	"0c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94a0000c94ec000c94e0000c94e500" +
	"0c9415010c94db000c9423010c94c3000c94f1000c941e010c94d2000c94e7000c9419010c94d6000c94ce000c942801" +
	"0c9410010c942a0111241fbecfefd1e2debfcdbf00e00cbf0e942f010c943d010c94000085b9089588b9089591e0980f" +
	"95b988b908950f931f93cf938c018a309105a0f4fc018827e754ff4f8f4f0c943501c300ce00d200d600db00e000e500" +
	"e700ec00f10083e00e94a200c0e0c017110660f1cf911f910f91089589e00e94a400f4cf87e00e94a600f0cf88e00e94" +
	"a20081e0f4cf8de40e94a40082e0f3cf83e60e94a60089e0dfcf87e3ddcf88e30e94a20084e0d8cf89e30e94a20084e0" +
	"decf8ae30e94a60085e0d9cf8c2f0e94a200ec2fe770e150e73070f4f0e08827eb5ffe4f8f4f0c943501100115011901" +
	"1e01230128012a018de00e94a20003c083e10e94a400cf5fb2cf81e10e94a600facf82e10e94a2008be0f3cf81eb0e94" +
	"a4008ce0f3cf87ec0e94a60083e1e5cf8be9e3cf8ce90e94a2008ee0decf83b183b196b10e94ab00ffcfee0fff1f881f" +
	"8bbf0790f691e02d1994f894ffcf"

// With -Og: f and g each go to their switch in two ways, `if (n > 9) o(10); else if (n == 3) o2(11); switch (x & 7) ...`.
// So a way that is not the one of the switch leads to the same jump.
TWO_FUNCTIONS_328 :: "" +
	"0c9434000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c944600" +
	"0c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c944600" +
	"0c9446000c94460011241fbecfefd8e0debfcdbf21e0a0e0b1e001c01d92a130b207e1f70e9415010c9428010c940000" +
	"85b9089588b985b90895cf93c82f6a3088f4633099f0c770ec2ff0e0e65aff4f0c9422016a006f0076007a0081008500" +
	"8c0090008ae00e944800edcf8be00e944a00e9cf8ae00e944800cf9108958de00e9448008be00e944a00f7cf80e10e94" +
	"4800f3cf83e10e9448008de00e944a00eccf86e10e944800e8cf89e10e9448008fe00e944a00e1cf8ce10e944800ddcf" +
	"8fe10e94480081e10e944a00d6cfcf93c82f6a30c8f46330d9f0cf70ec2ff0e0ec55ff4f0c942201bc00c100c800cc00" +
	"d300d700de00e200e900ed00f400f800ff0003010a010e0184e60e944800e5cf85e60e944a00e1cf84e60e944800cf91" +
	"089587e60e94480085e60e944a00f7cf8ae60e944800f3cf8de60e94480087e60e944a00eccf80e70e944800e8cf83e7" +
	"0e94480089e60e944a00e1cf86e70e944800ddcf89e70e9448008be60e944a00d6cf8ce70e944800d2cf8fe70e944800" +
	"8de60e944a00cbcf82e80e944800c7cf85e80e9448008fe60e944a00c0cf88e80e944800bccf8be80e94480081e70e94" +
	"4a00b5cf8ee80e944800b1cf81e90e94480083e70e944a00aacf60910001809100010e944d0060910001809100010e94" +
	"9700ffcfee0fff1f0590f491e02d0994f894ffcf"

// The same with -O1 and a loop around each switch.
LOOP_328 :: "" +
	"0c9434000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c944600" +
	"0c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c944600" +
	"0c9446000c94460011241fbecfefd8e0debfcdbf21e0a0e0b1e001c01d92a130b207e1f70e9435010c9448010c940000" +
	"85b9089588b985b90895cf93df93d82fc62f6a3030f4633091f48be00e944a000ec08ae00e9448000ac08ae00e944800" +
	"c15009f441c0dc1709f438c0df5fed2fe770f0e0e259ff4f0c9442015d0076007d00810088008c00930097008de00e94" +
	"48008be00e944a00e3cf80e10e944800dfcf83e10e9448008de00e944a00d8cf86e10e944800d4cf89e10e9448008fe0" +
	"0e944a00cdcf8ce10e944800c9cf8fe10e94480081e10e944a00c2cf8ce00e944800d0910001c3cfdf91cf910895cf93" +
	"df93d82fc62f6a3030f4633091f485e60e944a000ec084e60e9448000ac084e60e944800c15009f475c0dc1709f46cc0" +
	"df5fed2fef70f0e0e853ff4f0c944201b700d800df00e300ea00ee00f500f900000104010b010f0116011a0121012501" +
	"87e60e94480085e60e944a00dbcf8ae60e944800d7cf8de60e94480087e60e944a00d0cf80e70e944800cccf83e70e94" +
	"480089e60e944a00c5cf86e70e944800c1cf89e70e9448008be60e944a00bacf8ce70e944800b6cf8fe70e9448008de6" +
	"0e944a00afcf82e80e944800abcf85e80e9448008fe60e944a00a4cf88e80e944800a0cf8be80e94480081e70e944a00" +
	"99cf8ee80e94480095cf81e90e94480083e70e944a008ecf86e60e944800d09100018fcfdf91cf910895609100018091" +
	"00010e944d0060910001809100010e94a700ffcfee0fff1f0590f491e02d0994f894ffcf"

// With -O2 and random code: g0 is f0 with other numbers, and each has three switches.
CLONED_328 :: "" +
	"0c9434000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c944600" +
	"0c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c944600" +
	"0c9446000c94460011241fbecfefd8e0debfcdbf21e0a0e0b1e001c01d92a130b207e1f70e9421020c943d020c940000" +
	"85b9089588b985b908950f931f93cf938c01c62f069749f089ec0e9448008c2f800fcf911f910f91089588ed0e944800" +
	"88edcf911f910f910895cf93df93c62fd82f683080f0edefe80feb30a0f06f3008f46cc0e62fef70e73008f49bc089e7" +
	"0e944800dce088ec0e9448008c2f8d0fdf91cf910895f0e0e857ff4f0c943702d300ba00b500b000ab009300a3009d00" +
	"98006f00d900c150ca30e8f7d8e0e3cf8fe60e944800dbe0decfd09100018ee60e944a00d8cf69e08c2f90e00e946500" +
	"c82fd9e0d0cf85e10e944800d7e0cbcf84e10e944800d6e0c6cf83e10e944a00d5e0c1cf099724f1d0910001e62fef70" +
	"eb3008f0accff0e0e853ff4f0c9437020a010601ef00f200fe000201e800eb00fa00f6000e01d091000182e00e944a00" +
	"a2cf8ae70e944800dde09dcfdce09bcf64e08c2f90e00e944d00c82fd4e093cf8ce00e944a008de00e944a008ccf88e0" +
	"0e94480089e00e944a0085cf8fe00e94480081cf8ee00e944a007dcf8ae00e944a0079cf8be00e94480075cf87e00e94" +
	"4a0071cf86e00e9448006dcf80e10e944a0069cff0e0e95efe4f0c94370234012b0126011e0121013e01390185e70e94" +
	"480086e70e94480086e75acf84e70e94480084e755cfd09100016d2f8c2f90e00e946500c82f47cf81e70e944800dce0" +
	"42cf88e70e944800dce03dcf87e70e944800dce038cfcf93df93c62fd82f683080f0edefe80feb30a0f06f3008f46cc0" +
	"e62fef70e73008f49bc084e60e944800dce089e90e9448008c2f8d0fdf91cf910895f0e0ea59fe4f0c943702b1019801" +
	"93018e018901710181017b0176014d01b701c150ca30e8f7d8e0e3cf8ee10e944800dbe0decfd091000187e10e944a00" +
	"d8cf69e08c2f90e00e944301c82fd9e0d0cf86e90e944800d7e0cbcf8fe80e944800d6e0c6cf88e80e944a00d5e0c1cf" +
	"099724f1d0910001e62fef70eb3008f0accff0e0ea55fe4f0c943702e801e401cd01d001dc01e001c601c901d801d401" +
	"ec01d091000181e10e944a00a2cf8be60e944800dde09dcfdce09bcf64e08c2f90e00e944d00c82fd4e093cf87e50e94" +
	"4a008ee50e944a008ccf8be30e94480082e40e944a0085cf8ce60e94480081cf85e60e944a007dcf89e40e944a0079cf" +
	"80e50e94480075cf84e30e944a0071cf8de20e9448006dcf83e70e944a0069cff0e0eb50fe4f0c943702120209020402" +
	"fc01ff011c02170288e40e9448008fe40e94480086e75acf81e40e94480084e755cfd09100016d2f8c2f90e00e944301" +
	"c82f47cf8ce20e944800dce042cf8de50e944800dce03dcf86e50e944800dce038cf609100018091000190e00e946500" +
	"609100018091000190e00e944301609100018091000190e00e944d00ffcfee0fff1f0590f491e02d0994f894ffcf"

// With -O1: `for (;;) switch (v & 7)` in f and g, and in one case of it another switch, without the loop.
NESTED_328 :: "" +
	"0c9434000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c944600" +
	"0c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c944600" +
	"0c9446000c94460011241fbecfefd8e0debfcdbf21e0a0e0b1e001c01d92a130b207e1f70e943a010c9444010c940000" +
	"85b9089588b985b9089503c08ae00e944800e0910001e770f0e0e75aff4f0c943e014e00610068006c00a700ab00b200" +
	"b6008de00e9448008be00e944a00e9cf80e10e944800e5cf83e10e9448008de00e944a00e0910001e730d8f6f0e0e558" +
	"ff4f0c943e01820086008d00910098009c00a30082e30e944800cbcf85e30e94480083e30e944a00c4cf88e30e944800" +
	"c0cf8be30e94480085e30e944a00b9cf8ee30e944800b5cf81e40e94480087e30e944a00aecf84e40e944800aacf86e1" +
	"0e944800a6cf89e10e9448008fe00e944a009fcf8ce10e9448009bcf8fe10e94480081e10e944a0094cf03c084e60e94" +
	"4800e0910001e770f0e0e753ff4f0c943e01be00d100d800dc00240128012f01330187e60e94480085e60e944a00e9cf" +
	"8ae60e944800e5cf8de60e94480087e60e944a00e0910001e930d8f6f0e0e551ff4f0c943e01f400f800ff0003010a01" +
	"0e011501190120018ce80e944800c9cf8fe80e9448008de80e944a00c2cf82e90e944800becf85e90e9448008fe80e94" +
	"4a00b7cf88e90e944800b3cf8be90e94480081e90e944a00accf8ee90e944800a8cf81ea0e94480083e90e944a00a1cf" +
	"84ea0e9448009dcf80e70e94480099cf83e70e94480089e60e944a0092cf86e70e9448008ecf89e70e9448008be60e94" +
	"4a0087cf809100010e944d00ee0fff1f0590f491e02d0994f894ffcf"

// With -Og: the same, and each function goes to its first switch in two ways.
NESTED_TWICE_328 :: "" +
	"0c9434000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c944600" +
	"0c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c9446000c944600" +
	"0c9446000c94460011241fbecfefd8e0debfcdbf21e0a0e0b1e001c01d92a130b207e1f70e9448010c9457010c940000" +
	"85b9089588b985b90895cf93c82f06c08ae00e944800c15009f46cc0e0910001e770f0e0e25aff4f0c94510150006600" +
	"6d007100ac00b000b700bb008de00e9448008be00e944a00e6cf80e10e944800e2cf83e10e9448008de00e944a00e091" +
	"0001e730c0f6f0e0e058ff4f0c94510187008b00920096009d00a100a80082e30e944800c8cf85e30e94480083e30e94" +
	"4a00c1cf88e30e944800bdcf8be30e94480085e30e944a00b6cf8ee30e944800b2cf81e40e94480087e30e944a00abcf" +
	"84e40e944800a7cf86e10e944800a3cf89e10e9448008fe00e944a009ccf8ce10e94480098cf8fe10e94480081e10e94" +
	"4a0091cfcf910895cf93c82f06c084e60e944800c15009f479c0e0910001e770f0e0eb52ff4f0c945101c700dd00e400" +
	"e800300134013b013f0187e60e94480085e60e944a00e6cf8ae60e944800e2cf8de60e94480087e60e944a00e0910001" +
	"e930c0f6f0e0e950ff4f0c945101000104010b010f0116011a01210125012c018ce80e944800c6cf8fe80e9448008de8" +
	"0e944a00bfcf82e90e944800bbcf85e90e9448008fe80e944a00b4cf88e90e944800b0cf8be90e94480081e90e944a00" +
	"a9cf8ee90e944800a5cf81ea0e94480083e90e944a009ecf84ea0e9448009acf80e70e94480096cf83e70e94480089e6" +
	"0e944a008fcf86e70e9448008bcf89e70e9448008be60e944a0084cfcf910895809100010e944d00809100010e94c400" +
	"ffcfee0fff1f0590f491e02d0994f894ffcf"

// One of them as a HEX file.
two_switches :: proc(t: ^testing.T, code: string) -> []u8 {
	data, err := hex.decode(transmute([]u8)code, context.temp_allocator)
	testing.expect(t, err == nil)
	words := make([]u16, len(data) / 2, context.temp_allocator)
	for &w, i in words do w = u16(data[2 * i]) | u16(data[2 * i + 1]) << 8
	return hex_of(words)
}

@(test)
tables_session_shared_code_of_a_compiler :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	Case :: struct {
		device, code: string,
		tables:       [][2]u64, // address of the table behind the jump, and its entries
		jump:         u64,      // the shared computed one
		entry:        u64,      // a function that nothing leads to, as the one called before it never returns
	}
	cases := []Case{
		{"atmega328p", TWO_SWITCHES_328, {{0xaa, 10}, {0x13e, 7}}, 0x1a8, 0},
		{"atmega2560", TWO_SWITCHES_2560, {{0x172, 10}, {0x20a, 7}}, 0x278, 0},
		{"atmega328p", TWO_FUNCTIONS_328, {{0xb4, 8}, {0x148, 16}}, 0x24e, 0},
		{"atmega328p", LOOP_328, {{0xdc, 8}, {0x190, 16}}, 0x28e, 0},
		{"atmega328p", CLONED_328, {{0x110, 11}, {0x190, 11}, {0x22e, 7}, {0x2cc, 11}, {0x34c, 11}, {0x3ea, 7}}, 0x478, 0},
		{"atmega328p", NESTED_328, {{0xb2, 8}, {0xf6, 7}, {0x192, 8}, {0x1d6, 9}}, 0x286, 0x17a},
		{"atmega328p", NESTED_TWICE_328, {{0xbc, 8}, {0x100, 7}, {0x1aa, 8}, {0x1ee, 9}}, 0x2ac, 0},
	}
	for c in cases {
		binary := two_switches(t, c.code)
		s := open_data(t, {binary = binary, device = c.device})
		if s == nil do return
		defer session.close(s)
		settle(t, s)
		if c.entry != 0 {
			testing.expect(t, c.entry not_in s.analysis.fns.index, "the entry is not needed")
			entry := facts.make_key(.Function_Entry, facts.code(c.entry))
			testing.expect_value(t, session.set_fact(s, entry, facts.Entry_Info{is_entry = true}, "test"), facts.Error.None)
			settle(t, s)
		}
		for table in c.tables {
			jump := table[0] - 4
			f, ok := found_fact(s, jump)
			if !testing.expectf(t, ok, "%s: no fact for 0x%x", c.device, jump) do continue
			want := make([dynamic]u64, context.temp_allocator)
			for i in 0 ..< table[1] {
				low, _ := loader.memory_reader(&s.bin.memory, avr.PMEM, table[0] + 2 * i)
				high, _ := loader.memory_reader(&s.bin.memory, avr.PMEM, table[0] + 2 * i + 1)
				append(&want, 2 * (u64(low) | u64(high) << 8))
			}
			slice.sort(want[:])
			got := f.value.(facts.Targets).addrs
			testing.expectf(t, slice.equal(got, slice.unique(want[:])), "%s, 0x%x: %x, want %x", c.device, jump, got, want)
			// The function with the jump is also the only one with the cases.
			owners := functions.owners(&s.analysis.fns, jump)
			testing.expect_value(t, len(owners), 1)
			for to in want do for m in functions.owners(&s.analysis.fns, to) do testing.expect_value(t, m.fn, owners[0].fn)
		}
		_, ok := found_fact(s, c.jump)
		testing.expect(t, !ok, "a list at the shared jump")
		n := 0
		for f in s.fs.facts do if f.producer == s.tables.producer && f.state != .Retracted do n += 1
		testing.expect_value(t, n, len(c.tables)) // and none anywhere else
		for f in s.analysis.fns.list do testing.expectf(t, !f.unknown_exit, "%s: 0x%x", c.device, f.entry)
		expect_like_fresh(t, s, binary, c.device)
	}
}

// --- random changes -----------------------------------------------------------------------------

@(private = "file")
Random_Counts :: struct {
	updates, tables, own, weaker, unknown, switched_off, warnings: int,
	runs: Run_Counts,
}

// What the switches of a random program go to, at its end. The code at "jump" and "stub" is straight, so each jump into
// it can have its own targets. That at "split" is not.
@(private = "file")
shared_code :: proc(a: ^Asm) {
	if rand.int_max(3) > 0 do put(a, RET) // else the last piece can run into it
	mark(a, "stub")
	if rand.int_max(2) == 0 do put(a, 0x0000)
	go(a, "jump")
	split_jump(a, "split")
	mark(a, "jump")
	if rand.int_max(2) == 0 do put(a, 0x0000)
	put(a, IJMP, RET)
}

@(private = "file")
go_to_shared_code :: proc(a: ^Asm) {
	names := []string{"jump", "jump", "stub", "split"}
	if rand.int_max(6) == 0 {
		put(a, 0xF009) // breq over the next one
		go(a, rand.choice(names))
	}
	go(a, rand.choice(names))
}

// The program, its computed jumps and the jumps to its shared code.
@(private = "file")
random_binary :: proc(a: ^Asm) -> (binary: []u8, jumps: []u64) {
	all := make([dynamic]u64, context.temp_allocator)
	for f in a.fixes do if a.words[f.at] == 0xC000 && slice.contains([]string{"jump", "stub", "split"}, f.label) do append(&all, u64(2 * f.at))
	words := asm_words(a)
	for w, i in words do if w == IJMP do append(&all, u64(2 * i))
	return hex_of(words), all[:]
}

@(private = "file")
Run_Counts :: struct {
	own, shared, forms: int, // targets of jumps into shared code, of computed jumps, and runs of the forms
}

// Runs the program from its start, until it ends, comes to a jump without targets or takes too long. A jump must go to
// one of its targets: that into the shared code, if it has some, or else the computed one. What a load from data memory
// gives is chosen at random, and mostly small.
@(private = "file")
expect_runs_follow :: proc(t: ^testing.T, s: ^session.Session, runs: int, name: string, counts: ^Run_Counts) {
	STOP :: u64(0x7FFE)
	read :: proc(user: rawptr, space: arch.Space_Id, addr: u64) -> (u8, bool) {
		s := (^session.Session)(user)
		if space != avr.DMEM do return loader.memory_reader(&s.bin.memory, space, addr)
		return u8(rand.int_max(8) == 0 ? rand.int_max(256) : rand.int_max(5)), true
	}
	for run in 0 ..< runs {
		m: ir.Machine
		ir.machine_init(&m, s.fe.arch, context.temp_allocator)
		for &r in m.regs do r = u64(rand.int_max(6))
		m.regs[R1] = 0
		m.backing, m.backing_user = read, s
		ir.write_reg(&m, s.fe.arch.stack_pointer, 0x10FD)
		m.written[{avr.DMEM, 0x10FE}], m.written[{avr.DMEM, 0x10FF}] = u8(STOP >> 9), u8(STOP >> 1 & 0xFF)
		if run % 4 == 0 {
			lookup := Ssa_Functions{s = &s.code, fns = &s.analysis.fns}
			defer ssa_functions_destroy(&lookup)
			r := ssa.run(&s.code, &m, ssa_functions_lookup, &lookup, 0, {addr = STOP}, 2000)
			testing.expectf(t, r.end != .Unlisted_Target && r.end != .Bad_Form && lookup.failed == 0, "%s: %v", name, r)
			counts.forms += 1
			continue
		}
		pc := u64(0)
		list: []u64 // of the jump into shared code that the run is behind
		left := 0   // instructions until the end of that code
		for _ in 0 ..< 2000 {
			if pc == STOP do break
			idx := blocks.get(&s.code, pc) or_break
			i := blocks.instr(&s.code, idx)
			next, err := ir.execute(&m, blocks.instr_ops(&s.code, idx), pc + u64(i.size))
			if err != .None do break
			if left == 0 {
				way, computed := blocks.way_of(&s.code, idx), i.text == "ijmp"
				fact, known := facts.get(&s.fs, facts.winner(&s.fs, targets_key(pc)))
				if computed && !known do break
				if known {
					list = fact.value.(facts.Targets).addrs
					left = len(way)
					testing.expectf(t, computed || left > 0, "%s: a fact for 0x%x", name, pc)
				}
				if computed {
					testing.expectf(t, slice.contains(list, next), "%s: 0x%x has gone to 0x%x, not one of %x", name, pc, next, list)
					counts.shared += 1
				}
			} else {
				left -= 1
				if left == 0 {
					testing.expectf(t, i.text == "ijmp" && slice.contains(list, next), "%s: 0x%x has gone to 0x%x, not one of %x", name, pc, next, list)
					counts.own += 1
				}
			}
			pc = next
		}
	}
}

@(private = "file")
random_change :: proc(s: ^session.Session, jumps, places: []u64) {
	at := rand.choice(places)
	jump := rand.choice(jumps)
	switch rand.int_max(12) {
	case 0: session.set_fact(s, facts.make_key(.Function_Entry, facts.code(at)), facts.Entry_Info{is_entry = rand.int_max(3) > 0}, "test")
	case 1:
		// Both together contradict each other, see functions.update.
		if rand.int_max(3) == 0 do session.set_fact(s, facts.make_key(.Function_Entry, facts.code(at)), facts.Entry_Info{is_entry = false}, "test")
		session.set_fact(s, facts.make_key(.No_Return, facts.function(at)), facts.No_Return_Info{no_return = rand.int_max(2) == 0}, "test")
	case 2:
		addrs := slice.clone([]u64{at, rand.choice(places)}, context.temp_allocator)
		session.set_fact(s, targets_key(jump), facts.Targets{addrs = addrs, complete = rand.int_max(2) == 0}, "test")
	case 3, 4:
		source := rand.int_max(3) == 0 ? facts.Source.Heuristic : .Calling_Convention
		session.set_fact_enabled(s, targets_key(jump), source, facts.is_suppressed(&s.fs, targets_key(jump), source))
	case 5:
		source := rand.choice([]facts.Source{.Proven, .Calling_Convention, .Heuristic})
		session.set_source_enabled(s, source, !facts.source_enabled(&s.fs, source))
	case 6:
		loc := facts.register_loc(rand.choice([]arch.Reg_Id{R1, avr.EIND}))
		subject := rand.int_max(2) == 0 ? facts.global(loc) : facts.function(at, loc)
		session.set_fact(s, facts.make_key(.Location_Value, subject), facts.Const_Value{u64(rand.int_max(2))}, "test")
	case 7: s.analysis.no_guesses = !s.analysis.no_guesses
	case: // take something back
		user := facts.user_facts(&s.fs, context.temp_allocator)
		if len(user) == 0 do return
		f, _ := facts.get(&s.fs, rand.choice(user))
		if rand.int_max(3) > 0 do session.remove_fact(s, f.key)
		else do session.set_fact_enabled(s, f.key, .User, f.state != .Active)
	}
}

@(private = "file")
change_at_random :: proc(t: ^testing.T, binary: []u8, device: string, jumps, places: []u64, edits: int, name: string, counts: ^Random_Counts) -> bool {
	s := open_data(t, {binary = binary, device = device})
	if s == nil do return false
	defer session.close(s)
	s.growth_limit = 16 // the store is replaced now and then
	at_start := ssa.live_functions
	for edit in 0 ..= edits {
		if edit > 0 do for _ in 0 ..= rand.int_max(2) do random_change(s, jumps, places)
		err := session.update(s)
		testing.expect(t, err.kind != .Fact)
		if err.kind != .None do counts.warnings += 1
		// The forms that were kept are still right, and no others are left.
		testing.expect_value(t, ssa.live_functions - at_start, len(s.ssa_forms))
		what := fmt.tprintf("%s, edit %d", name, edit)
		counts.updates += 1
		counts.tables += expect_facts_agree(t, s, what)
		for fn in s.analysis.fns.list {
			if fn.unknown_exit do counts.unknown += 1
			for b in fn.blocks do if len(b.through) > 0 do counts.own += 1
		}
		if edit == 0 && device == "" do expect_runs_follow(t, s, 12, what, &counts.runs)
		for jump in jumps do if f, ok := found_fact(s, jump); ok && strings.contains(f.note, "leaves out") do counts.weaker += 1
		for jump in jumps do if f, ok := found_fact(s, jump); ok && facts.winner(&s.fs, f.key) != f.id do counts.switched_off += 1
		if !expect_like_fresh(t, s, binary, what) do return false
		if testing.failed(t) do return false
	}
	return true
}

@(test)
tables_session_random_programs :: proc(t: ^testing.T) {
	state := rand.create(11)
	context.random_generator = rand.default_random_generator(&state)
	at_start := ssa.live_functions
	counts: Random_Counts
	PIECES :: 9
	for program in 0 ..< 120 {
		names := [PIECES]string{"0", "1", "2", "3", "4", "5", "6", "7", "8"}
		some :: proc(names: []string) -> string { return rand.choice(names) }
		a := asm_make()
		for name, i in names {
			mark(&a, name)
			for _ in 0 ..< rand.int_max(3) do switch rand.int_max(4) {
			case 0:    put(&a, INC)
			case 1:    fetch(&a)
			case 2, 3: call(&a, some(names[:]))
			}
			table := fmt.tprintf("t%s", name)
			switch rand.int_max(9) {
			case 0, 1: put(&a, RET)
			case 2:    go(&a, some(names[:]))
			case 3, 4, 5: switch_on(&a, table, some(names[:]), some(names[:]), some(names[:]), some(names[:]))
			case 6: // a mask, and at times r1
				put(&a, enc_ri(0x7000, 24, 1))
				dispatch(&a, table, zero = rand.int_max(2) == 0)
				entries(&a, table, some(names[:]), some(names[:]))
			case 7: // with the jump that others use
				if rand.int_max(3) == 0 do check_r22(&a, "a check", some(names[:]))
				if rand.int_max(4) > 0 do check(&a, 2, some(names[:]))
				point(&a, table)
				go_to_shared_code(&a)
				entries(&a, table, some(names[:]), some(names[:]))
			case 8: // runs into the next one
				if i == PIECES - 1 do put(&a, RET)
			}
		}
		shared_code(&a)
		binary, jumps := random_binary(&a)
		places := make([dynamic]u64, context.temp_allocator)
		for name in names do append(&places, a.labels[name])
		if !change_at_random(t, slice.clone(binary, context.temp_allocator), "", jumps, places[:], 6, fmt.tprintf("program %d", program), &counts) do return
		free_all(context.temp_allocator)
	}
	log.infof("%v", counts)
	testing.expectf(t, counts.tables > 300 && counts.weaker > 30 && counts.unknown > 300 && counts.switched_off > 30 && counts.own > 100 && counts.runs.own > 100 && counts.runs.shared > 100, "this tests little: %v", counts)
	testing.expect_value(t, ssa.live_functions, at_start)
}

@(test)
tables_session_random_changes_on_the_corpus :: proc(t: ^testing.T) {
	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	state := rand.create(12)
	context.random_generator = rand.default_random_generator(&state)
	counts: Random_Counts
	for mcu, dev in corpus_device_names do for level in corpus_levels {
		path := corpus_output_path(dev, "switch_dense", level, "elf", context.temp_allocator)
		data, ok := corpus_read(t, path)
		if !ok do return
		defer delete(data)
		s := open_data(t, {binary = transmute([]u8)data, device = mcu})
		if s == nil do return
		jumps, places := make([dynamic]u64, context.temp_allocator), make([dynamic]u64, context.temp_allocator)
		settle(t, s)
		for f in s.fs.facts do if f.producer == s.tables.producer && f.state != .Retracted {
			append(&jumps, f.key.subject.addr)
			append(&places, f.value.(facts.Targets).addrs[3])
		}
		for f in s.analysis.discovery.functions do if len(places) < 8 do append(&places, f.addr)
		session.close(s)
		if len(jumps) == 0 do continue // attiny85 at -O0
		// The jump, and entries that take a part out of the function.
		append(&places, jumps[0], jumps[0] - 4)
		if !change_at_random(t, transmute([]u8)data, mcu, jumps[:], places[:], 8, path, &counts) do return
		free_all(context.temp_allocator)
	}
	log.infof("%v", counts)
	testing.expectf(t, counts.updates == 14 * 9 && counts.tables > 40, "this tests little: %v", counts)
}

// Everything at once: more kinds of code, and between the updates also imports, updates that fail, other bounds, facts
// taken back behind the back of the session, and forms that were asked for.
@(private = "file")
Wild_Counts :: struct {
	updates, tables, weaker, shared, too_much, warnings, failed, failed_later, imports: int,
}

@(private = "file")
wild_program :: proc(pieces: int) -> (a: Asm, names: []string) {
	names = make([]string, pieces, context.temp_allocator)
	for &n, i in names do n = fmt.tprintf("p%d", i)
	some :: proc(names: []string) -> string { return rand.choice(names) }
	a = asm_make()
	for name, i in names {
		mark(&a, name)
		for _ in 0 ..< rand.int_max(3) do switch rand.int_max(9) {
		case 0:    put(&a, INC)
		case 1:    fetch(&a)
		case 2, 3: call(&a, some(names))
		case 4:    put(&a, enc_rr(0x2400, 1, 1)) // clr r1
		case 5:    put(&a, 0x938F)               // push r24
		case 6:    put(&a, 0x918F)               // pop r24
		case 7:    put(&a, 0xF001)               // breq .+0
		case 8: // cpi r24, 0x80; breq .+2; rjmp
			put(&a, 0x3880, 0xF009)
			go(&a, some(names))
		}
		table := fmt.tprintf("t%s", name)
		cases := make([]string, 2 + rand.int_max(5), context.temp_allocator)
		if rand.int_max(4) == 0 do check_r22(&a, "a check", some(names))
		for &c in cases do c = some(names)
		switch rand.int_max(12) {
		case 0, 1: put(&a, RET)
		case 2:    go(&a, some(names))
		case 3, 4: switch_on(&a, table, some(names), ..cases)
		case 5:
			put(&a, enc_ri(0x7000, 24, 1))
			dispatch(&a, table, zero = rand.int_max(2) == 0)
			entries(&a, table, ..cases)
		case 6, 7, 8: // with one of the jumps that others use
			if rand.int_max(5) > 0 do check(&a, u16(len(cases)), some(names))
			point(&a, table, zero = rand.int_max(3) == 0)
			go_to_shared_code(&a)
			entries(&a, table, ..cases)
		case 9: // a change of the facts can enter behind the check
			check(&a, u16(len(cases)), some(names))
			put(&a, 0x0000)
			dispatch(&a, table)
			entries(&a, table, ..cases)
		case 10: go(&a, name)
		case 11: if i == pieces - 1 do put(&a, RET) // else it runs into the next one
		}
	}
	shared_code(&a)
	return
}

@(private = "file")
wild_edit :: proc(t: ^testing.T, s: ^session.Session, jumps, places: []u64, saved: [][]u8, counts: ^Wild_Counts) {
	// Changes nothing but the generation, so that the next update has to run.
	touch :: proc(s: ^session.Session) {
		key := facts.make_key(.Stack_Delta, facts.function(0))
		if session.set_fact(s, key, facts.Stack_Delta_Info{}, "test") == .None do session.remove_fact(s, key)
	}
	switch rand.int_max(8) {
	case 0:
		if len(saved) == 0 do return
		err := session.import_decisions(s, rand.choice(saved))
		defer session.error_destroy(&err)
		testing.expect(t, err.kind == .None, err.text)
		counts.imports += 1
	case 1: // the store refuses what the analysis wants to add, in the first run or a later one
		NOBODY :: facts.Producer_Id(9999)
		random_change(s, jumps, places)
		claims, guesses := s.analysis.producer, s.analysis.guesser
		if rand.int_max(2) == 0 do s.analysis.producer = NOBODY
		else do s.analysis.guesser = NOBODY
		runs := s.tables.runs
		if err := session.update(s); err.kind == .Fact {
			counts.failed += 1
			if s.tables.runs - runs > 1 do counts.failed_later += 1
			testing.expect_value(t, len(s.analysis.fns.list), 0)
			testing.expect_value(t, len(s.ssa_forms), 0)
			testing.expect(t, !s.tables.too_much_shared)
			for f in s.fs.facts do testing.expect(t, f.producer != s.tables.producer || f.state == .Retracted, "a jump table without results")
		}
		// The update can have started a new store, with other producers.
		if s.analysis.producer == NOBODY do s.analysis.producer = claims
		if s.analysis.guesser == NOBODY do s.analysis.guesser = guesses
		touch(s)
	case 2:
		s.tables.max_rounds = rand.choice([]int{0, 1, 2, 3, 64, 64, 64})
		s.tables.max_shared = rand.choice([]int{5, 20, 100, tables.MAX_SHARED})
		touch(s)
	case 3:
		for f in s.fs.facts do if f.producer == s.tables.producer && f.state != .Retracted && rand.int_max(2) == 0 do facts.retract(&s.fs, f.id)
	case:
		for _ in 0 ..= rand.int_max(6) do random_change(s, jumps, places)
	}
}

// The forms that the session has kept are those of its functions.
@(private = "file")
expect_forms_current :: proc(t: ^testing.T, s: ^session.Session, what: string) {
	for entry, kept in s.ssa_forms {
		at, ok := s.analysis.fns.index[entry]
		if !testing.expectf(t, ok, "%s: a form of 0x%x, which is no function", what, entry) do continue
		new, err := ssa.build(&s.code, &s.analysis.fns.list[at])
		defer ssa.destroy(new)
		if !testing.expect_value(t, err.kind, ssa.Build_Error_Kind.None) do continue
		x, y := strings.builder_make(context.temp_allocator), strings.builder_make(context.temp_allocator)
		ssa.write_function(&x, kept, .Complete)
		ssa.write_function(&y, new, .Complete)
		expect_same(t, strings.to_string(x), strings.to_string(y), what)
	}
}

// -define:HOLODEC_TABLES_PROGRAMS=N and -define:HOLODEC_TABLES_SEED=N try others.
WILD_PROGRAMS :: #config(HOLODEC_TABLES_PROGRAMS, 12)
WILD_SEED :: #config(HOLODEC_TABLES_SEED, 11) // it has something of everything, and takes about 10 s

@(test)
tables_session_random_everything :: proc(t: ^testing.T) {
	state := rand.create(WILD_SEED)
	context.random_generator = rand.default_random_generator(&state)
	at_start := ssa.live_functions
	counts: Wild_Counts
	for program in 0 ..< WILD_PROGRAMS {
		defer free_all(context.temp_allocator)
		a, names := wild_program(6 + rand.int_max(12))
		binary, jumps := random_binary(&a)
		places := make([dynamic]u64, context.temp_allocator)
		for name in names do append(&places, a.labels[name])
		append(&places, rand.choice(jumps), rand.choice(places[:]) + 2)
		s := open_data(t, {binary = binary})
		if s == nil do return
		defer session.close(s)
		s.growth_limit = rand.choice([]int{4, 30, 4096})
		saved := make([dynamic][]u8, context.temp_allocator)
		for edit in 0 ..= 8 {
			what := fmt.tprintf("program %d, edit %d", program, edit)
			for entry in places do if rand.int_max(2) == 0 {
				_, err := session.function_ssa(s, entry) // most are no function
				session.error_destroy(&err)
			}
			if edit > 0 do wild_edit(t, s, jumps, places[:], saved[:], &counts)
			err := session.update(s)
			testing.expect(t, err.kind != .Fact, what)
			testing.expect_value(t, session.update(s), err)
			counts.updates += 1
			if err.kind != .None do counts.warnings += 1
			if s.tables.too_much_shared do counts.too_much += 1
			counts.tables += expect_facts_agree(t, s, what)
			for jump in jumps do if f, ok := found_fact(s, jump); ok && strings.contains(f.note, "leaves out") do counts.weaker += 1
			for jump in jumps do if _, ok := found_fact(s, jump); ok && len(functions.owners(&s.analysis.fns, jump)) > 1 {
				counts.shared += 1
				testing.expect(t, !s.tables.too_much_shared, what)
			}
			expect_forms_current(t, s, what)
			if !expect_like_fresh(t, s, binary, what) || testing.failed(t) do return
			if rand.int_max(3) == 0 {
				decisions, json_err := session.decisions_to_json(s, context.temp_allocator)
				testing.expect_value(t, json_err.kind, session.Error_Kind.None)
				append(&saved, decisions)
			}
		}
	}
	log.infof("%v", counts)
	if WILD_PROGRAMS == 12 && WILD_SEED == 11 {
		enough := counts.tables > 50 && counts.weaker > 10 && counts.shared > 0 && counts.too_much > 0 && counts.warnings > 0 && counts.failed > 0 && counts.failed_later > 0 && counts.imports > 0
		testing.expectf(t, enough, "this tests little: %v", counts)
	}
	testing.expect_value(t, ssa.live_functions, at_start)
}
