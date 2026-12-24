// Tests for the session library. The files they write are under build/, one name per test.
package tests

import "base:runtime"
import "core:encoding/endian"
import "core:fmt"
import "core:mem"
import "core:odin/tokenizer"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"
import "../src/avr"
import "../src/blocks"
import "../src/facts"
import "../src/functions"
import "../src/loader"
import "../src/session"

@(private = "file")
INETSEC :: #load("../workingdir/inetsec-challenge.ino.hex")
@(private = "file")
FIBREC_ELF_PATH :: "workingdir/fibrec.elf"
@(private = "file")
I386_PATH :: "workingdir/fibrec"
@(private = "file")
UNKNOWN_FORMAT_PATH :: "workingdir/media"

@(private = "file")
ENTRY :: facts.Entry_Info{is_entry = true}
@(private = "file")
NOT_AN_ENTRY :: facts.Entry_Info{is_entry = false}
@(private = "file")
NO_RETURN :: facts.No_Return_Info{no_return = true}

@(private = "file")
entry_key :: proc(addr: u64) -> facts.Key {
	return facts.make_key(.Function_Entry, facts.code(addr))
}

@(private = "file")
no_return_key :: proc(entry: u64) -> facts.Key {
	return facts.make_key(.No_Return, facts.function(entry))
}

@(private = "file")
open_ok :: proc(t: ^testing.T, o: session.Open_Options, loc := #caller_location) -> ^session.Session {
	s, err := session.open(o)
	defer session.error_destroy(&err)
	testing.expectf(t, s != nil && err.kind == .None, "open failed: %v: %s", err.kind, err.text, loc = loc)
	return s
}

@(private = "file")
update_ok :: proc(t: ^testing.T, s: ^session.Session, loc := #caller_location) {
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None, loc = loc)
}

@(private = "file")
no_error :: proc(t: ^testing.T, err: session.Error, loc := #caller_location) {
	e := err
	defer session.error_destroy(&e)
	testing.expectf(t, e.kind == .None && e.text == "", "%v: %s", e.kind, e.text, loc = loc)
}

// Functions with their calls and No_Return answers, entries with the reasons for them, and blocks
// with their instructions. No ids, which differ between two sessions.
@(private = "file")
results_text :: proc(s: ^session.Session) -> string {
	context.allocator = context.temp_allocator
	sb := strings.builder_make()
	functions.write_summary(&sb, &s.analysis, &s.fs)
	strings.write_byte(&sb, '\n')
	functions.write_functions(&sb, &s.analysis, &s.code, &s.fs, s.names)
	d := &s.analysis.discovery
	for f in d.functions {
		fmt.sbprintf(&sb, "entry 0x%04x", f.addr)
		blocks.write_entry_reasons(&sb, &s.fs, f)
		strings.write_byte(&sb, '\n')
	}
	for b in d.blocks {
		fmt.sbprintf(&sb, "block 0x%04x: %v, %v, %v", b.start, b.edges, b.call, b.call_targets)
		fmt.sbprintfln(&sb, "; %v, %v, %v", b.unresolved, b.is_return, b.lift_failed)
		for idx in b.instrs {
			i := blocks.instr(&s.code, idx)
			fmt.sbprintfln(&sb, "  %04x  %s", i.addr, i.text)
		}
	}
	fmt.sbprintfln(&sb, "failed %v, overlaps %v", d.failed, d.overlaps)
	return strings.to_string(sb)
}

// What -facts shows: facts.explain of every key, the suppressions and the disabled sources.
@(private = "file")
facts_text :: proc(s: ^session.Session) -> string {
	context.allocator = context.temp_allocator
	sb := strings.builder_make()
	for k in facts.keys(&s.fs) {
		shown := false
		for id in facts.facts_of(&s.fs, k) {
			f, _ := facts.get(&s.fs, id)
			if !facts.is_discarded(f) do shown = true
		}
		if !shown do continue
		facts.explain(&s.fs, k, &sb, s.fe.arch)
		strings.write_byte(&sb, '\n')
	}
	for sup in facts.suppressions(&s.fs) {
		fmt.sbprintf(&sb, "suppressed %v ", sup.key.kind)
		facts.write_subject(&sb, sup.key.subject, s.fe.arch)
		fmt.sbprintfln(&sb, " from %v", sup.source)
	}
	fmt.sbprintfln(&sb, "disabled %v", s.fs.disabled_sources)
	return strings.to_string(sb)
}

// The winning fact of every key that has one, without the facts it beats or replaces.
@(private = "file")
winners_text :: proc(s: ^session.Session) -> string {
	context.allocator = context.temp_allocator
	sb := strings.builder_make()
	for k in facts.keys(&s.fs) {
		f := facts.peek(&s.fs, k) or_continue
		fmt.sbprintfln(&sb, "%v %v: %v %v %s", k.kind, k.subject, f.source, f.value, f.note)
	}
	return strings.to_string(sb)
}

@(private = "file")
expect_same_text :: proc(t: ^testing.T, got, want: string, what: string, loc := #caller_location) {
	if got == want do return
	// The whole texts are hundreds of lines: show the first one that differs.
	g, w := got, want
	for {
		gl, g_more := strings.split_lines_iterator(&g)
		wl, w_more := strings.split_lines_iterator(&w)
		if gl != wl || g_more != w_more || !g_more {
			testing.expectf(t, false, "%s differ, first here:\n  got  %s\n  want %s", what, gl, wl, loc = loc)
			return
		}
	}
}

@(private = "file")
is_function :: proc(s: ^session.Session, addr: u64) -> bool {
	return addr in s.analysis.fns.index
}

// Counts how often an allocator is used, in any way.
@(private = "file")
Guard :: struct {
	backing: mem.Allocator,
	uses:    int,
}

@(private = "file")
guard_allocator :: proc(g: ^Guard) -> mem.Allocator {
	return mem.Allocator{
		data = g,
		procedure = proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old_memory: rawptr, old_size: int, loc: runtime.Source_Code_Location) -> ([]byte, mem.Allocator_Error) {
			g := (^Guard)(data)
			g.uses += 1
			return g.backing.procedure(g.backing.data, mode, size, alignment, old_memory, old_size, loc)
		},
	}
}

@(test)
session_change_update_save_reopen :: proc(t: ^testing.T) {
	Case :: struct {
		path:   string,
		data:   []u8,
		change: proc(t: ^testing.T, s: ^session.Session),
		n_user: int, // user facts it leaves
	}
	cases := [?]Case{
		{"build/session_reopen.elf", FIBREC_ELF, proc(t: ^testing.T, s: ^session.Session) {
			// fibonacci does not return, so the code after its calls is gone.
			testing.expect_value(t, session.set_fact(s, no_return_key(0x28), NO_RETURN, "it loops"), facts.Error.None)
			testing.expect_value(t, session.set_fact(s, entry_key(0x20), facts.Entry_Info{is_entry = true, name = "helper", size = 2}, "by hand"), facts.Error.None)
			testing.expect_value(t, session.set_fact(s, entry_key(0x68), NOT_AN_ENTRY, "a mistake"), facts.Error.None)
			testing.expect_value(t, session.set_fact_enabled(s, entry_key(0x68), .User, false), facts.Error.None)
			testing.expect_value(t, session.set_fact(s, entry_key(0x4b6), NOT_AN_ENTRY), facts.Error.None)
			testing.expect_value(t, session.remove_fact(s, entry_key(0x4b6)), facts.Error.None)
			testing.expect_value(t, session.set_fact_enabled(s, entry_key(0x4ce), .Binary_Metadata, false), facts.Error.None)
			testing.expect(t, facts.winner(&s.fs, entry_key(0x4ce)) == 0, "fputc is still an entry")
		}, 3},
		// Without a device its vector table is a guess, and most functions do not return.
		{"build/session_reopen.hex", INETSEC, proc(t: ^testing.T, s: ^session.Session) {
			f, _ := facts.peek(&s.fs, entry_key(0x54))
			testing.expect_value(t, f.source, facts.Source.Heuristic)
			testing.expect_value(t, session.set_fact_enabled(s, entry_key(0x54), .Heuristic, false), facts.Error.None)
			testing.expect_value(t, session.set_fact_enabled(s, no_return_key(0x754), .Proven, false), facts.Error.None)
			testing.expect_value(t, session.set_fact(s, entry_key(0x58), NOT_AN_ENTRY, "unused vector"), facts.Error.None)
			session.set_source_enabled(s, .Calling_Convention, false)
		}, 1},
	}
	for c in cases {
		state := strings.concatenate({c.path, facts.PROJECT_SUFFIX}, context.temp_allocator)
		os.remove(state) // from a run that was killed
		testing.expect_value(t, os.write_entire_file(c.path, c.data), nil)
		defer os.remove(c.path)
		defer os.remove(state)

		s := open_ok(t, {binary_path = c.path})
		if s == nil do return
		testing.expect_value(t, s.state_path, state)
		testing.expect(t, !s.state_loaded, "there is no state file yet")
		testing.expect_value(t, len(s.analysis.fns.list), 0) // open does not analyse
		update_ok(t, s)
		before := results_text(s)
		c.change(t, s)
		update_ok(t, s)
		results, evidence := results_text(s), facts_text(s)
		testing.expectf(t, results != before, "%s: the changes change nothing", c.path)
		testing.expect(t, !os.exists(state), "only save may write the state file")
		no_error(t, session.save(s))
		session.close(s)

		s = open_ok(t, {binary_path = c.path, state_must_exist = true})
		if s == nil do return
		defer session.close(s)
		testing.expect(t, s.state_loaded, "the state file was not read")
		testing.expect_value(t, s.state_facts, c.n_user)
		update_ok(t, s)
		expect_same_text(t, results_text(s), results, "results")
		evidence_again := facts_text(s)
		// A retracted user fact is history, which is not saved.
		removed := "Function_Entry 0x04b6: Binary_Metadata says entry strnlen (24 bytes) (symbol)"
		with_history := strings.concatenate({removed, "; retracted User not an entry"}, context.temp_allocator)
		evidence, _ = strings.replace_all(evidence, with_history, removed, context.temp_allocator)
		expect_same_text(t, evidence_again, evidence, "facts")

		// Saving what was loaded gives the same file.
		first, _ := os.read_entire_file(state, context.temp_allocator)
		no_error(t, session.save(s))
		second, _ := os.read_entire_file(state, context.temp_allocator)
		testing.expect(t, len(first) > 0 && string(first) == string(second), "saving again changes the file")
	}
}

@(test)
session_remove_fact_restores_the_result :: proc(t: ^testing.T) {
	s := open_ok(t, {binary = FIBREC_ELF})
	if s == nil do return
	defer session.close(s)
	update_ok(t, s)
	results, winners := results_text(s), winners_text(s)

	key := no_return_key(0x28)
	testing.expect_value(t, session.set_fact(s, key, facts.No_Return_Info{no_return = false}), facts.Error.None)
	testing.expect_value(t, session.set_fact(s, key, NO_RETURN), facts.Error.None) // replaces the first
	update_ok(t, s)
	testing.expect(t, results_text(s) != results, "the user fact changes nothing")
	testing.expect_value(t, session.remove_fact(s, key), facts.Error.None)
	update_ok(t, s)
	expect_same_text(t, results_text(s), results, "results")
	expect_same_text(t, winners_text(s), winners, "winning facts")

	// A switched off fact can be taken back too.
	testing.expect_value(t, session.set_fact(s, key, NO_RETURN), facts.Error.None)
	testing.expect_value(t, session.set_fact_enabled(s, key, .User, false), facts.Error.None)
	testing.expect_value(t, session.remove_fact(s, key), facts.Error.None)
	testing.expect_value(t, session.set_fact_enabled(s, key, .User, true), facts.Error.Unknown_Fact)

	// Nothing to take back: removed already, no fact at all, only a fact of the file, no valid key.
	for k in ([?]facts.Key{key, entry_key(0x1234), entry_key(0x28), {}}) {
		testing.expect_value(t, session.remove_fact(s, k), facts.Error.Unknown_Fact)
	}
	update_ok(t, s)
	expect_same_text(t, results_text(s), results, "results")
}

@(test)
session_set_fact_enabled_covers_all_sources :: proc(t: ^testing.T) {
	Case :: struct {
		name:   string,
		binary: []u8,
		key:    facts.Key,
		source: facts.Source,
		gone:   u64, // no function while the fact is off
	}
	cases := [?]Case{
		{"user", FIBREC_ELF, entry_key(0x20), .User, 0x20},
		{"metadata", FIBREC_ELF, entry_key(0x4ce), .Binary_Metadata, 0x4ce},
		{"heuristic", INETSEC, entry_key(0x54), .Heuristic, 0x54},
		{"proven", INETSEC, no_return_key(0x754), .Proven, 0},
	}
	for c in cases {
		s := open_ok(t, {binary = c.binary})
		if s == nil do return
		defer session.close(s)
		if c.source == .User do testing.expect_value(t, session.set_fact(s, c.key, ENTRY, "by hand"), facts.Error.None)
		update_ok(t, s)
		results, winners := results_text(s), winners_text(s)
		f, _ := facts.peek(&s.fs, c.key)
		testing.expectf(t, f.source == c.source, "%s: the fact is from %v", c.name, f.source)

		testing.expect_value(t, session.set_fact_enabled(s, c.key, c.source, false), facts.Error.None)
		update_ok(t, s)
		testing.expectf(t, facts.winner(&s.fs, c.key) == 0, "%s: still there", c.name)
		testing.expectf(t, results_text(s) != results, "%s: switching it off changes nothing", c.name)
		if c.gone != 0 do testing.expectf(t, !is_function(s, c.gone), "%s: still a function", c.name)

		testing.expect_value(t, session.set_fact_enabled(s, c.key, c.source, true), facts.Error.None)
		update_ok(t, s)
		expect_same_text(t, results_text(s), results, c.name)
		expect_same_text(t, winners_text(s), winners, c.name)
	}
}

@(test)
session_changes_that_are_refused_change_nothing :: proc(t: ^testing.T) {
	s := open_ok(t, {binary = FIBREC_ELF})
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, session.set_fact(s, entry_key(0x20), ENTRY, "by hand"), facts.Error.None)
	before := facts_text(s)

	bad_key := facts.make_key(.No_Return, facts.code(0x28)) // is about a function, not an address
	testing.expect_value(t, session.set_fact(s, bad_key, NO_RETURN), facts.Error.Bad_Subject)
	testing.expect_value(t, session.set_fact(s, entry_key(0x20), NO_RETURN), facts.Error.Kind_Value_Mismatch)
	for on in ([?]bool{false, true}) {
		testing.expect_value(t, session.set_fact_enabled(s, bad_key, .Heuristic, on), facts.Error.Bad_Subject)
		testing.expect_value(t, session.set_fact_enabled(s, bad_key, .User, on), facts.Error.Unknown_Fact)
		testing.expect_value(t, session.set_fact_enabled(s, entry_key(0x28), .User, on), facts.Error.Unknown_Fact)
	}
	expect_same_text(t, facts_text(s), before, "facts")

	// For other sources no fact is needed: it is about the ones to come.
	testing.expect_value(t, session.set_fact_enabled(s, entry_key(0x30), .Heuristic, false), facts.Error.None)
	testing.expect(t, facts.is_suppressed(&s.fs, entry_key(0x30), .Heuristic), "not suppressed")
	testing.expect_value(t, session.set_fact_enabled(s, entry_key(0x30), .Heuristic, true), facts.Error.None)
	expect_same_text(t, facts_text(s), before, "facts")
}

// The project file, then the entries of file and device, then the flags. A flag replaces a saved
// user fact, and a saved disabled source applies to the entries.
@(test)
session_builds_the_facts_in_order :: proc(t: ^testing.T) {
	state := "build/session_builds_the_facts_in_order.json"
	doc := `{"holodec_project": 1, "facts": [
		{"kind": "Function_Entry", "subject": "code", "addr": "0x0058", "entry": false, "note": "saved"}
	], "disabled_sources": ["Heuristic"]}`
	testing.expect_value(t, os.write_entire_file(state, doc), nil)
	defer os.remove(state)
	s := open_ok(t, {binary = INETSEC, state_path = state, state_must_exist = true})
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, s.state_facts, 1)
	testing.expect_value(t, s.fs.facts[0].note, "saved")
	testing.expect_value(t, s.fs.facts[1].note, "reset vector")
	testing.expect_value(t, s.fs.facts[2].note, "vector table")
	testing.expect(t, facts.winner(&s.fs, entry_key(0x54)) == 0, "the saved disabled source does not apply")

	session.set_source_enabled(s, .Heuristic, true)
	testing.expect_value(t, s.fs.disabled_sources, bit_set[facts.Source]{})
	testing.expect(t, facts.winner(&s.fs, entry_key(0x54)) != 0, "the source is still off")
	for arg in ([?]string{"-entry=0x58", "-noreturn=0x54"}) {
		f, ferr := facts.fact_from_flag(arg)
		testing.expect_value(t, ferr, facts.Cli_Error.None)
		testing.expect_value(t, session.apply_flag(s, f), facts.Error.None)
		got, _ := facts.peek(&s.fs, f.key)
		testing.expect_value(t, got.source, facts.Source.User)
		testing.expect_value(t, got.note, facts.CLI_NOTE)
	}
	got, _ := facts.peek(&s.fs, entry_key(0x58))
	testing.expect_value(t, got.value.(facts.Entry_Info).is_entry, true)
	flag, _ := facts.fact_from_flag("-no-heuristic")
	testing.expect_value(t, session.apply_flag(s, flag), facts.Error.None)
	testing.expect_value(t, s.fs.disabled_sources, bit_set[facts.Source]{.Heuristic})
	testing.expect_value(t, s.state_facts, 1) // as it was in the file
}

@(test)
session_open_options :: proc(t: ^testing.T) {
	// Everything given is copied: afterwards the caller may change or free it.
	{
		data := slice.clone(FIBREC_ELF, context.temp_allocator)
		name := strings.clone("firmware.elf", context.temp_allocator)
		device := strings.clone("ATmega328P", context.temp_allocator)
		s := open_ok(t, {binary = data, binary_path = name, device = device, overrides = {pc3 = true}})
		if s == nil do return
		defer session.close(s)
		slice.fill(data, 0xFF)
		slice.fill(transmute([]u8)name, 'x')
		slice.fill(transmute([]u8)device, 'x')
		testing.expect_value(t, s.binary_path, "firmware.elf")
		testing.expect_value(t, s.state_path, "firmware.elf.holodec.json")
		testing.expect_value(t, s.device, "ATmega328P")
		testing.expect_value(t, s.overrides, avr.Overrides{pc3 = true})
		testing.expect_value(t, s.device_note, "-device atmega328p (avr5) overrides the ELF core avr2")
		testing.expect_value(t, s.cfg.profile.name, "atmega328p")
		testing.expect_value(t, s.cfg.profile.pc_bytes, 3)
		testing.expect(t, string(s.binary_data) == string(FIBREC_ELF), "the binary has changed")
		testing.expect_value(t, s.names[0x28], "fibonacci")
		update_ok(t, s)
		testing.expect(t, is_function(s, 0x28), "fibonacci is no function")
	}
	// By path it is the same as by bytes.
	{
		by_path := open_ok(t, {binary_path = FIBREC_ELF_PATH, state_path = "build/session_no_such_file.json"})
		if by_path == nil do return
		defer session.close(by_path)
		testing.expect_value(t, by_path.binary_path, FIBREC_ELF_PATH)
		testing.expect_value(t, by_path.state_path, "build/session_no_such_file.json")
		testing.expect(t, string(by_path.binary_data) == string(FIBREC_ELF), "not the bytes of the file")
		testing.expect_value(t, by_path.device_note, "")
		by_bytes := open_ok(t, {binary = FIBREC_ELF})
		if by_bytes == nil do return
		defer session.close(by_bytes)
		update_ok(t, by_path)
		update_ok(t, by_bytes)
		expect_same_text(t, results_text(by_path), results_text(by_bytes), "results")
		expect_same_text(t, facts_text(by_path), facts_text(by_bytes), "facts")

		// Without any name there is no state file to write.
		testing.expect_value(t, by_bytes.state_path, "")
		err := session.save(by_bytes)
		defer session.error_destroy(&err)
		testing.expect_value(t, err.kind, session.Error_Kind.No_State_File)
		testing.expect_value(t, err.text, "no state file: neither its name nor the name of the binary is given")
	}
	// Without the reset vector and the guessed vector table this file has no entries. That is
	// no error, and the decisions can be saved.
	{
		state := "build/session_open_options.json"
		os.remove(state)
		s := open_ok(t, {binary = transmute([]u8)string(FIBREC_HEX), state_path = state, options = {.No_Default_Entry}})
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, s.options, session.Options{.No_Default_Entry})
		testing.expect_value(t, s.device_note, "") // a HEX file names no core to warn about
		update_ok(t, s)
		testing.expect_value(t, len(s.analysis.fns.list), 0)
		no_error(t, session.save(s))
		testing.expect_value(t, os.remove(state), nil)
	}
}

@(test)
session_open_errors :: proc(t: ^testing.T) {
	BAD_HEX :: ":02000000AABB99\n:02000200AABB00\n:00000001FF\n"
	bad_hex := "build/session_open_errors.hex"
	bad_state := "build/session_open_errors.json"
	not_json := "build/session_open_errors.txt"
	testing.expect_value(t, os.write_entire_file(bad_hex, BAD_HEX), nil)
	defer os.remove(bad_hex)
	testing.expect_value(t, os.write_entire_file(bad_state, `{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "colour": 1}]}`), nil)
	defer os.remove(bad_state)
	testing.expect_value(t, os.write_entire_file(not_json, "facts"), nil)
	defer os.remove(not_json)
	bad_segment := slice.clone(FIBREC_ELF, context.temp_allocator)
	endian.put_u32(bad_segment[52 + 16:], .Little, 0x7fffffff) // more file bytes than memory in the first program header
	avrtiny := slice.clone(FIBREC_ELF, context.temp_allocator)
	endian.put_u32(avrtiny[36:], .Little, 100) // e_flags

	no_bytes: []u8 // nil

	Case :: struct {
		o:    session.Open_Options,
		kind: session.Error_Kind,
		text: string, // "": depends on the system
	}
	cases := [?]Case{
		{{}, .No_Input, "no binary given"},
		{{state_path = "build/session_no_such_file.json"}, .No_Input, "no binary given"},
		{{binary_path = "build/no_such_file.hex"}, .Binary_Unread, "cannot read build/no_such_file.hex: Not_Exist"},
		{{binary_path = "build"}, .Binary_Unread, ""},

		{{binary_path = UNKNOWN_FORMAT_PATH}, .Binary_Invalid, "workingdir/media: unknown format (neither Intel HEX nor ELF)"},
		{{binary_path = I386_PATH}, .Binary_Invalid, "workingdir/fibrec: ELF: Wrong_Machine (e_machine 3)"},
		{{binary_path = "workingdir/leo"}, .Binary_Invalid, "workingdir/leo: ELF: Not_Elf32"},
		{{binary_path = bad_hex}, .Binary_Invalid, "build/session_open_errors.hex:2: Bad_Checksum"},
		{{binary = bad_segment, binary_path = "a.elf"}, .Binary_Invalid, "a.elf: ELF: Bad_Segment (index 0)"},
		// Bytes without a name.
		{{binary = transmute([]u8)string(BAD_HEX)}, .Binary_Invalid, "binary:2: Bad_Checksum"},
		{{binary = MEDIA_RAW}, .Binary_Invalid, "binary: unknown format (neither Intel HEX nor ELF)"},
		// Empty bytes are bytes too, although an empty slice can be nil: the file is not read.
		{{binary = []u8{}, binary_path = FIBREC_ELF_PATH}, .Binary_Invalid, "workingdir/fibrec.elf: unknown format (neither Intel HEX nor ELF)"},
		{{binary = no_bytes, binary_path = FIBREC_ELF_PATH}, .Binary_Invalid, "workingdir/fibrec.elf: unknown format (neither Intel HEX nor ELF)"},

		{{binary_path = FIBREC_ELF_PATH, device = "nope"}, .Device,
			`unknown device "nope"; known devices: atmega8, atmega16, atmega328p, atmega32u4, atmega128, atmega2560, attiny85; ` +
			`generic cores: avr1, avr2, avr25, avr3, avr31, avr35, avr4, avr5, avr51, avr6, xmega2, xmega3, xmega4, xmega5, xmega6, xmega7`},
		{{binary = avrtiny}, .Device, "avrtiny (reduced core) is not supported"},

		{{binary_path = FIBREC_ELF_PATH, state_path = not_json}, .State, "build/session_open_errors.txt: not valid JSON"},
		{{binary_path = FIBREC_ELF_PATH, state_path = bad_state}, .State, `build/session_open_errors.json: facts[0]: unknown field "colour"`},
		{{binary_path = FIBREC_ELF_PATH, state_path = "build/session_no_such_file.json", state_must_exist = true}, .State,
			"build/session_no_such_file.json: file not found: Not_Exist"},
		{{binary = FIBREC_ELF, binary_path = "build/none.elf", state_must_exist = true}, .State,
			"build/none.elf.holodec.json: file not found: Not_Exist"},
		{{binary_path = FIBREC_ELF_PATH, state_path = "build"}, .State, ""},
		{{binary = FIBREC_ELF, state_must_exist = true}, .No_State_File, "no state file: neither its name nor the name of the binary is given"},
		// The state file comes first.
		{{binary_path = "build/no_such_file.hex", state_path = not_json, device = "nope"}, .State, "build/session_open_errors.txt: not valid JSON"},
	}
	for c, i in cases {
		// All memory comes from the allocator given to open, and the error is all that is left.
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		defer mem.tracking_allocator_destroy(&track)

		s, err := session.open(c.o, mem.tracking_allocator(&track))
		testing.expectf(t, s == nil, "case %d: a session with an error", i)
		testing.expectf(t, err.kind == c.kind, "case %d: %v, want %v", i, err.kind, c.kind)
		testing.expectf(t, err.text != "" && (c.text == "" || err.text == c.text), "case %d: text\n  %s\nwant\n  %s", i, err.text, c.text)
		testing.expectf(t, len(track.allocation_map) == 1, "case %d: %d allocations left, want only the text", i, len(track.allocation_map))
		// The error of the layer below, for exactly its kind.
		testing.expectf(t, (err.os_err != nil) == (c.kind == .Binary_Unread), "case %d: os_err %v", i, err.os_err)
		testing.expectf(t, (err.load != nil) == (c.kind == .Binary_Invalid), "case %d: load %v", i, err.load)
		testing.expectf(t, (err.project.kind != .None) == (c.kind == .State), "case %d: project %v", i, err.project.kind)
		testing.expectf(t, err.fact == .None, "case %d: fact %v", i, err.fact)

		session.error_destroy(&err)
		testing.expectf(t, err.kind == .None && err.text == "", "case %d: the error is not cleared", i)
		session.error_destroy(&err)
		testing.expectf(t, len(track.allocation_map) == 0 && len(track.bad_free_array) == 0, "case %d: leak or bad free", i)
		session.close(s)
	}

	_, hex_err := session.open({binary_path = bad_hex})
	defer session.error_destroy(&hex_err)
	testing.expect_value(t, hex_err.load.(loader.Ihex_Error) or_else {}, loader.Ihex_Error{.Bad_Checksum, 2})
}

@(test)
session_save_errors :: proc(t: ^testing.T) {
	state := "build/session_no_such_folder/state.json"
	s := open_ok(t, {binary = FIBREC_ELF, state_path = state})
	if s == nil do return
	defer session.close(s)
	err := session.save(s)
	testing.expect_value(t, err.kind, session.Error_Kind.State)
	testing.expect_value(t, err.project.kind, facts.Project_Error_Kind.Write_Failed)
	testing.expect_value(t, err.text, "build/session_no_such_folder/state.json: cannot write file: Not_Exist")
	session.error_destroy(&err)

	testing.expect_value(t, session.set_fact(s, entry_key(0x20), ENTRY, "\xFF"), facts.Error.None)
	err = session.save(s)
	defer session.error_destroy(&err)
	testing.expect_value(t, err.text, "build/session_no_such_folder/state.json: facts[0]: cannot encode JSON (field note)")
}

// The i-th change of a long session with INETSEC. Changes that reach far and ones that nobody reads,
// and all kinds of decisions. A later one often takes an earlier one back.
@(private = "file")
long_session_edit :: proc(s: ^session.Session, i: int) -> facts.Error {
	round := i / 8
	note := fmt.tprintf("edit %d", i)
	called := [?]u64{0x754, 0x2c8, 0x288, 0x5be, 0xc34}
	callee := no_return_key(called[round % len(called)])
	vector := entry_key(0x54 + 4 * u64(round % 5))
	unread := facts.make_key(.Stack_Delta, facts.function(0x144))
	switch i % 8 {
	case 0: return session.set_fact(s, callee, facts.No_Return_Info{no_return = round % 2 == 0}, note)
	case 1: return session.set_fact(s, unread, facts.Stack_Delta_Info{delta = i64(i)}, note)
	case 2: return session.set_fact_enabled(s, vector, .Heuristic, round % 3 == 0)
	case 3: return session.set_fact(s, entry_key(0xd0 + 2 * u64(round % 4)), facts.Entry_Info{is_entry = true, name = note}, note)
	case 4: return session.set_fact_enabled(s, callee, .User, false)
	case 5: session.set_source_enabled(s, .Heuristic, round % 4 != 1)
	case 6: return session.set_fact_enabled(s, no_return_key(0x10), .Proven, round % 5 != 2)
	case 7: if round % 3 != 0 do return session.remove_fact(s, callee)
	}
	return .None
}

// With facts that contradict each other, every update adds all claims and guesses anew. The store
// must not keep them all, and nobody may notice when it is replaced: the session is always what a
// save and reopen would give.
@(test)
session_long_contradiction_stays_small :: proc(t: ^testing.T) {
	Case :: struct {
		name:         string,
		binary:       []u8,
		contradicted: u64, // called, returns, "is no entry and does not return"
		edits:        int,
		edit:         proc(s: ^session.Session, i: int) -> facts.Error,
		growth_limit: int,
		max_facts:    int, // reached are 142 and 21, without rebuilds 2710 and 363; a fresh store has 57 and 9
		outcome:      functions.Update_Error_Kind,
	}
	// 0x00  main: rcall X
	// 0x02        rcall T
	// 0x04        ret
	// 0x06  X:    rjmp A
	// 0x08  A:    rjmp T
	// 0x0a  T:    ret
	// No set of claims agrees with the facts about T, see rebuild_after_a_contradiction.
	no_answer := make_hex({0xD002, 0xD003, 0x9508, 0xC000, 0xC000, 0x9508})
	cases := [?]Case{
		{"inetsec", INETSEC, 0x144, 200, long_session_edit, 64, 180, .None},
		{"no answer", no_answer, 0xa, 60, proc(s: ^session.Session, i: int) -> facts.Error {
			return session.set_fact(s, entry_key(0x8), ENTRY, fmt.tprintf("edit %d", i))
		}, 8, 30, .Not_Converged},
	}
	for c in cases {
		state := "build/session_long_contradiction.json"
		os.remove(state)
		defer os.remove(state)
		s := open_ok(t, {binary = c.binary, state_path = state})
		if s == nil do return
		defer session.close(s)
		s.growth_limit = c.growth_limit
		testing.expect_value(t, session.set_fact(s, no_return_key(c.contradicted), NO_RETURN, "wrong"), facts.Error.None)
		testing.expect_value(t, session.set_fact(s, entry_key(c.contradicted), NOT_AN_ENTRY, "wrong"), facts.Error.None)

		rebuilds, most := 0, 0
		for i in 0 ..< c.edits {
			testing.expectf(t, c.edit(s, i) == .None, "%s: edit %d is refused", c.name, i)
			no_error(t, session.save(s)) // before update, which could lose a decision
			before := len(s.fs.facts)
			err := session.update(s)
			rebuilt := len(s.fs.facts) < before
			if rebuilt do rebuilds += 1
			most = max(most, len(s.fs.facts))

			// Without a change update does nothing, also when the store is large enough for a rebuild.
			n, generation := len(s.fs.facts), s.fs.generation
			blocks_before := raw_data(s.analysis.discovery.blocks)
			testing.expect_value(t, session.update(s), err)
			testing.expect_value(t, len(s.analysis.built), 0)
			testing.expect(t, len(s.fs.facts) == n && s.fs.generation == generation, "an update without a change has changed facts")
			testing.expect(t, raw_data(s.analysis.discovery.blocks) == blocks_before, "an update without a change has made new results")

			if i % 20 != 19 && !rebuilt do continue
			fresh := open_ok(t, {binary = c.binary, state_path = state, state_must_exist = true})
			if fresh == nil do return
			defer session.close(fresh)
			testing.expect_value(t, session.update(fresh), err)
			testing.expect_value(t, err.kind, c.outcome)
			what := fmt.tprintf("%s, edit %d: ", c.name, i)
			expect_same_text(t, results_text(s), results_text(fresh), fmt.tprint(what, "results", sep = ""))
			expect_same_text(t, winners_text(s), winners_text(fresh), fmt.tprint(what, "winning facts", sep = ""))
			// Right after a rebuild there is no history either.
			if rebuilt do expect_same_text(t, facts_text(s), facts_text(fresh), fmt.tprint(what, "facts", sep = ""))
		}
		testing.expectf(t, most <= c.max_facts, "%s: up to %d facts, want at most %d", c.name, most, c.max_facts)
		testing.expectf(t, rebuilds >= 5, "%s: only %d rebuilds, so this tests little", c.name, rebuilds)
	}
}

// Replaces a fact that nobody reads until update has to start a new store. Returns whether it did.
@(private = "file")
force_rebuild :: proc(t: ^testing.T, s: ^session.Session, loc := #caller_location) -> bool {
	s.growth_limit = 0
	fresh, counted := s.fresh_facts.?
	testing.expect(t, counted, "no update yet", loc = loc)
	key := facts.make_key(.Stack_Delta, facts.function(0))
	for len(s.fs.facts) <= 2 * fresh {
		testing.expect_value(t, session.set_fact(s, key, facts.Stack_Delta_Info{}, "unread"), facts.Error.None, loc = loc)
	}
	before := len(s.fs.facts)
	update_ok(t, s, loc)
	return testing.expect(t, len(s.fs.facts) < before, "the store was not replaced", loc = loc)
}

@(test)
session_rebuild_lifts_nothing :: proc(t: ^testing.T) {
	UNREACHED :: u64(0x1cc) // code that is found only with an entry there
	for options in ([?]session.Options{{}, {.No_Default_Entry}}) {
		s := open_ok(t, {binary = INETSEC, options = options})
		if s == nil do return
		defer session.close(s)
		update_ok(t, s)
		// An entry for a while, so that the block store has more than the results need. A new block
		// store would not.
		needed := len(s.code.instrs)
		testing.expect_value(t, session.set_fact(s, entry_key(UNREACHED), ENTRY), facts.Error.None)
		update_ok(t, s)
		testing.expect_value(t, session.remove_fact(s, entry_key(UNREACHED)), facts.Error.None)
		update_ok(t, s)
		testing.expect(t, len(s.code.instrs) > needed, "the extra entry lifted nothing")
		results := results_text(s)
		has_reset :: proc(s: ^session.Session) -> bool {
			for f in s.fs.facts do if f.note == "reset vector" do return true
			return false
		}
		instrs, ops := len(s.code.instrs), len(s.code.ops)
		if !force_rebuild(t, s) do return

		testing.expect_value(t, len(s.code.instrs), instrs)
		testing.expect_value(t, len(s.code.ops), ops)
		expect_same_text(t, results_text(s), results, "results")
		// The analysis is a new one, and the options of the session still hold.
		testing.expect_value(t, len(s.analysis.built), len(s.analysis.fns.list))
		testing.expect_value(t, s.options, options)
		testing.expect_value(t, has_reset(s), .No_Default_Entry not_in options)
	}
}

// -returns and -no-proven, given as the command line gives them, are in the state file.
@(test)
session_returns_and_no_proven_are_saved :: proc(t: ^testing.T) {
	Case :: struct {
		flags:   []string,
		returns: bool, // the user says that 0x754 does
		proven:  bool, // whether claims count
	}
	cases := [?]Case{
		{{"-returns=0x754"}, true, true},
		{{"-noreturn=0x754", "-returns=0x754"}, true, true}, // the last one wins
		{{"-no-proven"}, false, false},
		{{"-returns=0x754", "-no-proven"}, true, false},
	}
	state := "build/session_returns_and_no_proven.json"
	os.remove(state)
	defer os.remove(state)
	for c in cases {
		check :: proc(t: ^testing.T, s: ^session.Session, c: Case, loc := #caller_location) {
			f, found := facts.peek(&s.fs, no_return_key(0x754))
			testing.expectf(t, found == c.returns, "%v: the winning fact is %v", c.flags, f, loc = loc)
			if found {
				testing.expect_value(t, f.source, facts.Source.User, loc = loc)
				testing.expect_value(t, f.value.(facts.No_Return_Info).no_return, false, loc = loc)
				testing.expect_value(t, f.note, facts.CLI_NOTE, loc = loc)
			}
			testing.expect_value(t, facts.source_enabled(&s.fs, .Proven), c.proven, loc = loc)
			testing.expect_value(t, facts.source_enabled(&s.fs, .Heuristic), true, loc = loc)
			proven := 0
			for k in facts.keys(&s.fs, context.temp_allocator) {
				if w, ok := facts.peek(&s.fs, k); ok && w.source == .Proven do proven += 1
			}
			testing.expectf(t, (proven > 0) == c.proven, "%v: %d claims count", c.flags, proven, loc = loc)
		}

		s := open_ok(t, {binary = INETSEC, state_path = state})
		if s == nil do return
		update_ok(t, s)
		f, _ := facts.peek(&s.fs, no_return_key(0x754))
		testing.expect_value(t, f.source, facts.Source.Proven)
		before := results_text(s)
		for arg in c.flags {
			flag, err := facts.fact_from_flag(arg)
			testing.expect_value(t, err, facts.Cli_Error.None)
			testing.expect_value(t, session.apply_flag(s, flag), facts.Error.None)
		}
		update_ok(t, s)
		check(t, s, c)
		results, winners := results_text(s), winners_text(s)
		testing.expectf(t, results != before, "%v: changes nothing", c.flags)
		no_error(t, session.save(s))
		session.close(s)

		s = open_ok(t, {binary = INETSEC, state_path = state, state_must_exist = true})
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, s.state_facts, c.returns ? 1 : 0)
		update_ok(t, s)
		check(t, s, c)
		expect_same_text(t, results_text(s), results, "results")
		expect_same_text(t, winners_text(s), winners, "winning facts")
		testing.expect_value(t, os.remove(state), nil)
	}
}

// The one entry guessed from a tail call goes, the ones guessed from the vector table stay, and
// a new fact store does not bring the guess back.
@(test)
session_no_guesses :: proc(t: ^testing.T) {
	GUESS :: 0x5658
	heuristic :: proc(s: ^session.Session) -> (from_vectors, from_tail_calls: int) {
		for k in facts.keys(&s.fs, context.temp_allocator) {
			f := facts.peek(&s.fs, k) or_continue
			if f.source != .Heuristic do continue
			if f.note == "vector table" do from_vectors += 1
			else do from_tail_calls += 1
		}
		return
	}
	binary := transmute([]u8)string(MEDIA_UNIT_FW)
	plain := open_ok(t, {binary = binary})
	if plain == nil do return
	defer session.close(plain)
	s := open_ok(t, {binary = binary, options = {.No_Guesses}})
	if s == nil do return
	defer session.close(s)
	fresh := open_ok(t, {binary = binary, options = {.No_Guesses}})
	if fresh == nil do return
	defer session.close(fresh)
	update_ok(t, plain)
	update_ok(t, s)
	update_ok(t, fresh)

	vectors, guesses := heuristic(plain)
	testing.expect(t, vectors > 0, "no entry is guessed from the vector table, so this tests little")
	testing.expect_value(t, guesses, 1)
	testing.expect(t, is_function(plain, GUESS), "the guess is missing")
	expect_no_guess :: proc(t: ^testing.T, s: ^session.Session, vectors, functions: int, loc := #caller_location) {
		v, g := heuristic(s)
		testing.expect_value(t, v, vectors, loc = loc)
		testing.expect_value(t, g, 0, loc = loc)
		testing.expect(t, !is_function(s, GUESS), "the guess is still a function", loc = loc)
		testing.expect_value(t, len(s.analysis.fns.list), functions, loc = loc)
	}
	n := len(plain.analysis.fns.list) - 1
	expect_no_guess(t, s, vectors, n)

	if !force_rebuild(t, s) do return
	testing.expect_value(t, s.options, session.Options{.No_Guesses})
	expect_no_guess(t, s, vectors, n)
	expect_same_text(t, results_text(s), results_text(fresh), "results")
	// The next update works on the new store, too.
	testing.expect_value(t, session.remove_fact(s, facts.make_key(.Stack_Delta, facts.function(0))), facts.Error.None)
	update_ok(t, s)
	expect_no_guess(t, s, vectors, n)
	expect_same_text(t, results_text(s), results_text(fresh), "results")
	expect_same_text(t, winners_text(s), winners_text(fresh), "winning facts")
}

// If the new store cannot be made, the session goes on with the old one. No proc can bring that
// about, so this puts a fact into the store that the store itself would refuse. The fact before it
// is copied first, so there is a half-built store to free: if it is not, the test runner reports a
// leak.
@(test)
session_failed_rebuild_keeps_the_session :: proc(t: ^testing.T) {
	s := open_ok(t, {binary = INETSEC})
	if s == nil do return
	defer session.close(s)
	unread := facts.make_key(.Stack_Delta, facts.function(0)) // sorts before the refused key
	testing.expect_value(t, session.set_fact(s, unread, facts.Stack_Delta_Info{}, "unread"), facts.Error.None)
	update_ok(t, s)
	results := results_text(s)
	key := facts.make_key(.Call_Contract, facts.function(0))
	append(&s.fs.facts, facts.Fact{id = facts.Fact_Id(len(s.fs.facts) + 1), key = key, source = .User})
	s.growth_limit = 0
	more := 2 * len(s.fs.facts) // the loop evaluates its bound again each time
	for _ in 0 ..= more {
		testing.expect_value(t, session.set_fact(s, no_return_key(0x144), NO_RETURN, "for a while"), facts.Error.None)
	}
	testing.expect_value(t, session.remove_fact(s, no_return_key(0x144)), facts.Error.None)
	n := len(s.fs.facts)
	update_ok(t, s)
	testing.expect(t, len(s.fs.facts) >= n, "the store was replaced")
	expect_same_text(t, results_text(s), results, "results")
}

// A rebuild costs about as much as a first analysis. A program with more facts than the limit must
// not pay that for every few small changes.
@(test)
session_large_fresh_store_is_not_rebuilt_all_the_time :: proc(t: ^testing.T) {
	s := open_ok(t, {binary = INETSEC})
	if s == nil do return
	defer session.close(s)
	s.growth_limit = 1
	update_ok(t, s)
	fresh := len(s.fs.facts)
	key := facts.make_key(.Stack_Delta, facts.function(0))
	rebuilds := 0
	for i in 0 ..< 4 * fresh {
		testing.expect_value(t, session.set_fact(s, key, facts.Stack_Delta_Info{delta = i64(i)}, "unread"), facts.Error.None)
		before := len(s.fs.facts)
		update_ok(t, s)
		if len(s.fs.facts) < before do rebuilds += 1
	}
	testing.expectf(t, rebuilds == 3, "%d rebuilds in %d small changes to %d facts, want 3", rebuilds, 4 * fresh, fresh)
}

// What the command line does: any number of flags, then one update. The second update shows that the
// facts from before the first one are not counted as growth.
@(test)
session_single_update_never_rebuilds :: proc(t: ^testing.T) {
	s := open_ok(t, {binary = transmute([]u8)string(MEDIA_UNIT_FW)})
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, s.growth_limit, session.GROWTH_LIMIT)
	s.growth_limit = 0
	key := no_return_key(0x3270)
	seeds := len(s.fs.facts)
	for _ in 0 ..= 2 * seeds {
		testing.expect_value(t, session.set_fact(s, key, NO_RETURN, "command line"), facts.Error.None)
	}
	n := len(s.fs.facts)
	update_ok(t, s)
	testing.expect_value(t, len(facts.facts_of(&s.fs, key)), 2 * seeds + 1) // the replaced ones, too
	testing.expect(t, len(s.fs.facts) > n, "update adds no facts")
	testing.expect_value(t, s.fresh_facts, len(s.fs.facts))
	testing.expect_value(t, session.remove_fact(s, key), facts.Error.None)
	update_ok(t, s)
	testing.expect(t, len(facts.facts_of(&s.fs, key)) >= 2 * seeds + 1, "the store was replaced")
}

// Scratch must not pile up in the caller's temporary memory, which a server may never free, and
// what is kept must not depend on the caller's context.
@(test)
session_leaves_the_temp_allocator_alone :: proc(t: ^testing.T) {
	bin_path, state := "build/session_temp.hex", "build/session_temp.hex.holodec.json"
	os.remove(state)
	testing.expect_value(t, os.write_entire_file(bin_path, INETSEC), nil)
	defer os.remove(bin_path)
	defer os.remove(state)

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)

	temp := Guard{backing = context.temp_allocator}
	normal := Guard{backing = context.allocator}
	failed := 0
	{
		context.temp_allocator = guard_allocator(&temp)
		context.allocator = guard_allocator(&normal)
		check :: proc(failed: ^int, ok: bool) {
			if !ok do failed^ += 1
		}
		for round in 0 ..< 2 {
			// The second time there is a state file to read.
			s, err := session.open({binary_path = bin_path, state_must_exist = round > 0}, allocator)
			check(&failed, s != nil && err.kind == .None)
			if s == nil do break
			check(&failed, session.update(s).kind == .None)
			check(&failed, session.set_fact(s, entry_key(0x5c), facts.Entry_Info{is_entry = true, name = "slot"}, "by hand") == .None)
			check(&failed, session.set_fact_enabled(s, entry_key(0x5c), .User, false) == .None)
			check(&failed, session.set_fact_enabled(s, entry_key(0x5c), .User, true) == .None)
			check(&failed, session.set_fact_enabled(s, entry_key(0x54), .Heuristic, false) == .None)
			check(&failed, session.apply_flag(s, {kind = .Fact, key = entry_key(0x58), value = NOT_AN_ENTRY}) == .None)
			check(&failed, session.apply_flag(s, {kind = .Disable_Source, source = .Calling_Convention}) == .None)
			check(&failed, session.update(s).kind == .None)
			check(&failed, session.remove_fact(s, entry_key(0x5c)) == .None)
			session.set_source_enabled(s, .Calling_Convention, true)
			check(&failed, session.update(s).kind == .None)
			// Until the next update starts a new fact store.
			s.growth_limit = 0
			more := len(s.fs.facts)
			for _ in 0 ..= more do check(&failed, session.set_fact(s, entry_key(0x5c), ENTRY, "again") == .None)
			grown := len(s.fs.facts)
			check(&failed, session.update(s).kind == .None && len(s.fs.facts) < grown)
			check(&failed, session.save(s).kind == .None)
			session.close(s)
		}
		{
			s, err := session.open({binary = FIBREC_ELF, device = "atmega328p"}, allocator) // leaves a note
			check(&failed, err.kind == .None && s.device_note != "")
			session.close(s)
		}
		for o in ([?]session.Open_Options{
			{},
			{binary_path = "build/no_such_file.hex"},
			{binary_path = I386_PATH},
			{binary_path = bin_path, device = "nope"},
			{binary_path = bin_path, state_path = bin_path},
		}) {
			s, err := session.open(o, allocator)
			check(&failed, s == nil && err.kind != .None)
			session.error_destroy(&err)
		}
	}
	testing.expect_value(t, failed, 0)
	testing.expect_value(t, temp.uses, 0)
	testing.expect_value(t, normal.uses, 0)
	testing.expect_value(t, len(track.allocation_map), 0)
	testing.expect_value(t, len(track.bad_free_array), 0)
}

// Prints, ends the process or gives up: what only the CLI may do. Works on tokens, so comments and
// strings don't count. The calls are found by the usual names of core:os and core:fmt, so importing
// one of these under another name is reported as well. Returns "line: what it is" for each place.
@(private = "file")
cli_only_calls :: proc(src: string) -> []string {
	found := make([dynamic]string, context.temp_allocator)
	tok: tokenizer.Tokenizer
	tokenizer.init(&tok, src, "")
	a, b: tokenizer.Token // the two before c
	for {
		c := tokenizer.scan(&tok)
		if c.kind == .EOF do break
		if c.kind == .Comment do continue
		member := a.kind == .Ident && b.kind == .Period && c.kind == .Ident
		switch {
		case member && a.text == "os" && c.text == "exit",
		     member && a.text == "os" && (c.text == "stdout" || c.text == "stderr"),
		     member && a.text == "fmt" && strings.has_prefix(c.text, "print"),
		     member && a.text == "fmt" && strings.has_prefix(c.text, "eprint"):
			append(&found, fmt.tprintf("%d: %s.%s", c.pos.line, a.text, c.text))
		case b.kind == .Ident && strings.has_prefix(b.text, "panic") && c.kind == .Open_Paren:
			append(&found, fmt.tprintf("%d: %s", b.pos.line, b.text))
		case a.kind == .Import && b.kind == .Ident && c.kind == .String:
			path := strings.trim(c.text, "\"`")
			if path == "core:os" && b.text != "os" || path == "core:fmt" && b.text != "fmt" {
				append(&found, fmt.tprintf("%d: import %s %s", c.pos.line, b.text, c.text))
			}
		}
		a, b = b, c
	}
	return found[:]
}

// The folders under src/ are the library, the files directly in it are the CLI. An error is a
// value there: a server or another program must be able to go on after it.
@(test)
library_does_not_print_or_exit :: proc(t: ^testing.T) {
	// The check itself.
	for call in ([?]string{
		"os.exit(1)", "fmt.print(x)", "fmt.printfln(`a`)", "fmt.eprint(x)", "fmt.eprintln(x)",
		"fmt.fprint(os.stderr, x)", "panic(`a`)", "fmt.panicf(`a`)", "f(); /* a */ os . exit(0)",
	}) {
		src := fmt.tprintf("package p\nf :: proc() {{\n\t%s\n}}\n", call)
		testing.expectf(t, len(cli_only_calls(src)) == 1, "not found: %s", call)
	}
	for call in ([?]string{
		"// os.exit(1)", "/* panic(a) /* fmt.print(a) */ */", "x = \"os.exit(1)\"", "x = `fmt.print(a) panic(a)`",
		"fmt.sbprint(&sb, x)", "fmt.tprintf(`a`)", "fmt.bprintf(b[:], `a`)", "os.remove(x)", "print(x)",
	}) {
		src := fmt.tprintf("package p\nf :: proc() {{\n\t%s\n}}\n", call)
		testing.expectf(t, len(cli_only_calls(src)) == 0, "found, but allowed: %s", call)
	}
	for decl in ([?]string{
		"import o \"core:os\"", "import f \"core:fmt\"", "import o `core:os`", "import fmt \"core:os\"",
		"import /* a */ o \"core:os\"",
	}) {
		src := fmt.tprintf("package p\n%s\nf :: proc() {{\n}}\n", decl)
		testing.expectf(t, len(cli_only_calls(src)) == 1, "not found: %s", decl)
	}
	for decl in ([?]string{
		"import \"core:os\"", "import os \"core:os\"", "import fmt \"core:fmt\"", "import s \"core:strings\"",
		"// import o \"core:os\"",
	}) {
		src := fmt.tprintf("package p\n%s\nf :: proc() {{\n}}\n", decl)
		testing.expectf(t, len(cli_only_calls(src)) == 0, "found, but allowed: %s", decl)
	}

	top, top_err := os.read_all_directory_by_path("src", context.allocator)
	defer os.file_info_slice_delete(top, context.allocator)
	testing.expectf(t, top_err == nil, "cannot read src: %v", top_err)
	files := 0
	for dir in top {
		if dir.type != .Directory do continue
		w := os.walker_create(dir.fullpath)
		defer os.walker_destroy(&w)
		for info in os.walker_walk(&w) {
			if info.type != .Regular || !strings.has_suffix(info.name, ".odin") do continue
			data, err := os.read_entire_file(info.fullpath, context.allocator)
			defer delete(data)
			if !testing.expectf(t, err == nil, "cannot read %s: %v", info.fullpath, err) do continue
			files += 1
			for call in cli_only_calls(string(data)) {
				testing.expectf(t, false, "%s:%s: only src/main.odin may do this", info.fullpath, call)
			}
		}
		path, err := os.walker_error(&w)
		testing.expectf(t, err == nil, "cannot read %s: %v", path, err)
	}
	testing.expect(t, files > 0, "no library file found; run the tests in the root of the repository")
}
