// Tests for the session library. The files they write are under build/, one name per test.
package tests

import "base:runtime"
import "core:archive/zip"
import "core:encoding/endian"
import "core:fmt"
import "core:mem"
import "core:odin/tokenizer"
import "core:os"
import "core:slice"
import "core:strings"
import win32 "core:sys/windows"
import "core:testing"
import "core:time"
import "../src/avr"
import "../src/blocks"
import "../src/facts"
import "../src/functions"
import "../src/loader"
import "../src/project"
import "../src/session"

_ :: win32 // used on Windows only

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
		given:  session.Open_Options, // the device and the options, which the project has to bring back
		change: proc(t: ^testing.T, s: ^session.Session),
		n_user: int, // user facts it leaves
	}
	cases := [?]Case{
		{"build/session_reopen.elf", FIBREC_ELF, {device = "atmega328p", overrides = {no_isa_check = true}, options = {.No_Default_Entry, .No_Guesses}}, proc(t: ^testing.T, s: ^session.Session) {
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
		{"build/session_reopen.hex", INETSEC, {}, proc(t: ^testing.T, s: ^session.Session) {
			f, _ := facts.peek(&s.fs, entry_key(0x54))
			testing.expect_value(t, f.source, facts.Source.Heuristic)
			testing.expect_value(t, session.set_fact_enabled(s, entry_key(0x54), .Heuristic, false), facts.Error.None)
			testing.expect_value(t, session.set_fact_enabled(s, no_return_key(0x754), .Proven, false), facts.Error.None)
			testing.expect_value(t, session.set_fact(s, entry_key(0x58), NOT_AN_ENTRY, "unused vector"), facts.Error.None)
			session.set_source_enabled(s, .Calling_Convention, false)
		}, 1},
	}
	for c in cases {
		state := strings.concatenate({c.path, session.PROJECT_SUFFIX}, context.temp_allocator)
		os.remove(state) // from a run that was killed
		testing.expect_value(t, os.write_entire_file(c.path, c.data), nil)
		defer os.remove(c.path)
		defer os.remove(state)

		given := c.given
		given.binary_path = c.path
		s := open_ok(t, given)
		if s == nil do return
		testing.expect_value(t, s.state_path, state)
		testing.expect_value(t, s.state_from, "") // there is no state file yet
		testing.expect_value(t, len(s.analysis.fns.list), 0) // open does not analyse
		update_ok(t, s)
		before := results_text(s)
		c.change(t, s)
		update_ok(t, s)
		results, evidence := results_text(s), facts_text(s)
		testing.expectf(t, results != before, "%s: the changes change nothing", c.path)
		testing.expect(t, !os.exists(state), "only save may write the state file")
		no_error(t, session.save(s))
		cfg := s.cfg
		session.close(s)
		testing.expect_value(t, os.remove(c.path), nil) // the project has it

		s = open_ok(t, {binary_path = state, state_must_exist = true})
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, s.state_from, state)
		testing.expect_value(t, s.state_facts, c.n_user)
		testing.expect_value(t, s.device, c.given.device)
		testing.expect_value(t, s.overrides, c.given.overrides)
		testing.expect_value(t, s.options, c.given.options)
		testing.expect(t, s.cfg == cfg, "another configuration")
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
		testing.expect_value(t, s.state_path, "") // no file is looked for by the name of an upload
		testing.expect_value(t, s.device, "atmega328p") // its own name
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
		testing.expect_value(t, err.text, "no state file: its name is not given")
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
	no_project := "build/session_open_errors.elf"
	os.remove("build/session_open_errors.elf.holodec")
	testing.expect_value(t, os.write_entire_file(no_project, FIBREC_ELF), nil)
	defer os.remove(no_project)
	truncated, empty := "build/session_open_errors2.json", "build/session_open_errors.empty"
	testing.expect_value(t, os.write_entire_file(truncated, `{"holodec_project": 1, "fac`), nil)
	defer os.remove(truncated)
	testing.expect_value(t, os.write_entire_file(empty, ""), nil)
	defer os.remove(empty)
	bad_segment := slice.clone(FIBREC_ELF, context.temp_allocator)
	endian.put_u32(bad_segment[52 + 16:], .Little, 0x7fffffff) // more file bytes than memory in the first program header
	avrtiny := slice.clone(FIBREC_ELF, context.temp_allocator)
	endian.put_u32(avrtiny[36:], .Little, 100) // e_flags

	no_bytes: []u8 // nil

	Case :: struct {
		o:    session.Open_Options,
		kind: session.Error_Kind,
		text: string,
	}
	cases := [?]Case{
		{{}, .No_Input, "no binary given"},
		{{state_path = "build/session_no_such_file.json"}, .No_Input, "no binary given"},
		{{binary_path = "build/no_such_file.hex"}, .Binary_Unread, "cannot read build/no_such_file.hex: Not_Exist"},
		{{binary_path = "build"}, .Binary_Unread, "build: is a folder, not a file"},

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

		{{binary_path = FIBREC_ELF_PATH, state_path = not_json}, .State, "build/session_open_errors.txt: not a holodec project, or damaged"},
		{{binary_path = FIBREC_ELF_PATH, state_path = truncated}, .State, "build/session_open_errors2.json: not valid JSON"},
		{{binary_path = FIBREC_ELF_PATH, state_path = empty}, .State, "build/session_open_errors.empty: not a holodec project, or damaged"},
		{{binary_path = empty}, .Binary_Invalid, "build/session_open_errors.empty: unknown format (neither Intel HEX nor ELF)"},
		{{binary_path = FIBREC_ELF_PATH, state_path = bad_state}, .State, `build/session_open_errors.json: facts[0]: unknown field "colour"`},
		{{binary_path = FIBREC_ELF_PATH, state_path = "build/session_no_such_file.json", state_must_exist = true}, .State,
			"build/session_no_such_file.json: file not found: Not_Exist"},
		// The name of bytes says nothing about files.
		{{binary = FIBREC_ELF, binary_path = "build/none.elf", state_must_exist = true}, .No_State_File, "no state file: its name is not given"},
		{{binary_path = no_project, state_must_exist = true}, .State, "build/session_open_errors.elf.holodec: file not found: Not_Exist"},
		{{binary_path = FIBREC_ELF_PATH, state_path = "build"}, .State, "build: is a folder, not a file"},
		{{binary = FIBREC_ELF, state_must_exist = true}, .No_State_File, "no state file: its name is not given"},
		// The state file comes first.
		{{binary_path = "build/no_such_file.hex", state_path = not_json, device = "nope"}, .State, "build/session_open_errors.txt: not a holodec project, or damaged"},
	}
	for c, i in cases {
		// All memory comes from the allocator given to open, and the error is all that is left.
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		defer mem.tracking_allocator_destroy(&track)

		s, err := session.open(c.o, mem.tracking_allocator(&track))
		testing.expectf(t, s == nil, "case %d: a session with an error", i)
		testing.expectf(t, err.kind == c.kind, "case %d: %v, want %v", i, err.kind, c.kind)
		testing.expectf(t, err.text == c.text, "case %d: text\n  %s\nwant\n  %s", i, err.text, c.text)
		testing.expectf(t, len(track.allocation_map) == 1, "case %d: %d allocations left, want only the text", i, len(track.allocation_map))
		// The error of the layer below, for exactly its kind.
		testing.expectf(t, (err.os_err != nil) == (c.kind == .Binary_Unread), "case %d: os_err %v", i, err.os_err)
		testing.expectf(t, (err.load != nil) == (c.kind == .Binary_Invalid), "case %d: load %v", i, err.load)
		below := int(err.project.kind != .None) + int(err.container.kind != .None)
		testing.expectf(t, below == int(c.kind == .State || c.o.binary_path == "build"), "case %d: project %v, container %v", i, err.project.kind, err.container.kind)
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
	testing.expect_value(t, err.container.kind, project.Error_Kind.Write_Failed)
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
		defer os.remove(state)
		s := open_ok(t, {binary = c.binary})
		if s == nil do return
		defer session.close(s)
		s.growth_limit = c.growth_limit
		testing.expect_value(t, session.set_fact(s, no_return_key(c.contradicted), NO_RETURN, "wrong"), facts.Error.None)
		testing.expect_value(t, session.set_fact(s, entry_key(c.contradicted), NOT_AN_ENTRY, "wrong"), facts.Error.None)

		rebuilds, most := 0, 0
		for i in 0 ..< c.edits {
			testing.expectf(t, c.edit(s, i) == .None, "%s: edit %d is refused", c.name, i)
			// Before update, which could lose a decision. A save would take most of the time here, so
			// the decisions go through an old JSON file.
			decisions, json_err := facts.project_to_json(&s.fs, s.fe.arch, context.temp_allocator)
			testing.expect_value(t, json_err.kind, facts.Project_Error_Kind.None)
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
			testing.expect_value(t, os.write_entire_file(state, decisions), nil)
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
	bin_path, state := "build/session_temp.hex", "build/session_temp.hex.holodec"
	exported := "build/session_temp.json"
	remove_files(state, exported)
	defer os.remove(exported)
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
			check(&failed, session.state_changed(s) == .Same)
			check(&failed, session.export_decisions(s, exported).kind == .None)
			check(&failed, session.import_file(s, exported).kind == .None)
			check(&failed, session.import_file(s, state).kind == .None)
			check(&failed, session.update(s).kind == .None)
			check(&failed, os.remove(exported) == nil)
			json, json_err := session.decisions_to_json(s, allocator)
			check(&failed, json_err.kind == .None && session.import_decisions(s, json).kind == .None)
			bad := session.import_decisions(s, json[1:])
			check(&failed, bad.kind == .Import)
			session.error_destroy(&bad)
			delete(json, allocator)
			sb := strings.builder_make(allocator)
			session.write_decisions(&sb, s)
			check(&failed, strings.builder_len(sb) > 0)
			strings.builder_destroy(&sb)
			check(&failed, session.forget_address(s, 0x58))
			session.close(s)
			s, err = session.open({binary_path = state, forget = {{addr = 0x58}}}, allocator)
			check(&failed, s != nil && err.kind == .None)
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
			{binary_path = FIBREC_ELF_PATH, state_path = state}, // another binary
			{binary_path = state, state_path = state},
			{binary_path = state, forget = {{kind = .Device}}},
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

// --- project files ----------------------------------------------------------------------

// The files of one test, under build/ and removed at its start and end.
@(private = "file")
remove_files :: proc(paths: ..string) {
	for path in paths do os.remove(path)
}

@(private = "file")
file_text :: proc(t: ^testing.T, path: string, loc := #caller_location) -> string {
	data, err := os.read_entire_file(path, context.temp_allocator)
	testing.expectf(t, err == nil, "cannot read %s: %v", path, err, loc = loc)
	return string(data)
}

@(private = "file")
expect_error :: proc(t: ^testing.T, err: session.Error, kind: session.Error_Kind, text: string, loc := #caller_location) {
	e := err
	defer session.error_destroy(&e)
	testing.expectf(t, e.kind == kind && e.text == text, "got  %v: %s\nwant %v: %s", e.kind, e.text, kind, text, loc = loc)
}

// Opening `o` fails.
@(private = "file")
open_fails :: proc(t: ^testing.T, o: session.Open_Options, kind: session.Error_Kind, text: string, loc := #caller_location) {
	s, err := session.open(o)
	testing.expect(t, s == nil, "it opens", loc = loc)
	session.close(s)
	expect_error(t, err, kind, text, loc)
}

// As holodec writes it, or a save would find a change.
@(private = "file")
NO_DECISIONS :: `{
	"holodec_project": 1,
	"facts": [],
	"suppressed": [],
	"disabled_sources": []
}
`

@(private = "file")
fibrec_project :: proc() -> project.Contents {
	return {binary_name = "fibrec.elf", binary = FIBREC_ELF, decisions = transmute([]u8)string(NO_DECISIONS)}
}

// The project is enough: the same result after the binary was deleted, by either way to name it.
@(test)
session_project_opens_without_the_binary :: proc(t: ^testing.T) {
	BIN :: "build/session_alone.elf"
	PROJECT :: BIN + ".holodec"
	remove_files(BIN, PROJECT)
	defer remove_files(BIN, PROJECT)
	testing.expect_value(t, os.write_entire_file(BIN, FIBREC_ELF), nil)
	results: string
	{
		s := open_ok(t, {binary_path = BIN})
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, session.set_fact(s, no_return_key(0x28), NO_RETURN, "it loops"), facts.Error.None)
		update_ok(t, s)
		results = results_text(s)
		no_error(t, session.save(s))
		testing.expect_value(t, s.revision, 1)
		testing.expect_value(t, s.state_note, "") // nothing was moved
		testing.expect_value(t, s.state_from, "") // what open has read
		expect_saved(t, PROJECT, "", {}, {}) // the ELF names a core, but that is no decision
	}
	testing.expect_value(t, os.remove(BIN), nil)
	for o in ([?]session.Open_Options{{binary_path = PROJECT}, {state_path = PROJECT, state_must_exist = true}}) {
		s := open_ok(t, o)
		if s == nil do return
		defer session.close(s)
		testing.expect(t, string(s.binary_data) == string(FIBREC_ELF), "other bytes")
		testing.expect_value(t, s.binary_path, "")
		testing.expect_value(t, s.binary_name, "session_alone.elf")
		testing.expect_value(t, s.state_path, PROJECT)
		testing.expect_value(t, s.state_from, PROJECT)
		testing.expect_value(t, s.state_facts, 1)
		update_ok(t, s)
		expect_same_text(t, results_text(s), results, "results")
	}
}

@(test)
session_refuses_a_changed_binary :: proc(t: ^testing.T) {
	OLD :: "build/session_changed.elf"
	NEW :: "build/session_changed2.elf"
	PROJECT :: OLD + ".holodec"
	remove_files(OLD, NEW, PROJECT)
	defer remove_files(OLD, NEW, PROJECT)
	make_project(t, PROJECT, fibrec_project())
	before := file_text(t, PROJECT)
	changed := slice.clone(FIBREC_ELF, context.temp_allocator)
	code, _ := endian.get_u32(changed[52 + 4:], .Little) // where the first program header has its bytes
	changed[code + 0x20] ~= 1
	testing.expect_value(t, os.write_entire_file(OLD, changed), nil)
	testing.expect_value(t, os.write_entire_file(NEW, changed), nil)

	TEXT :: " is not the binary in " + PROJECT + ", so the saved addresses may be wrong for it: use holodec " + PROJECT +
		" for the one in the project, or -replace-binary for this one"
	open_fails(t, {binary_path = OLD}, .Binary_Changed, OLD + TEXT)
	open_fails(t, {binary = changed, state_path = PROJECT}, .Binary_Changed, "the binary" + TEXT)
	{
		// Only a look.
		s := open_ok(t, {binary_path = OLD, replace_binary = true})
		session.close(s)
		testing.expect(t, file_text(t, PROJECT) == before, "opening has changed the project")
	}
	{
		s := open_ok(t, {binary_path = NEW, state_path = PROJECT, replace_binary = true})
		if s == nil do return
		defer session.close(s)
		testing.expect(t, string(s.binary_data) == string(changed), "not the given binary")
		no_error(t, session.save(s))
	}
	s := open_ok(t, {binary_path = NEW, state_path = PROJECT})
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, s.binary_name, "session_changed2.elf")
	testing.expect_value(t, s.revision, 2)
	open_fails(t, {binary = FIBREC_ELF, state_path = PROJECT}, .Binary_Changed, "the binary" + TEXT)

	SPACED :: "build/session changed.holodec"
	defer os.remove(SPACED)
	make_project(t, SPACED, fibrec_project())
	open_fails(t, {binary = changed, state_path = SPACED}, .Binary_Changed, "the binary is not the binary in " + SPACED +
		`, so the saved addresses may be wrong for it: use holodec "` + SPACED + `" for the one in the project, or -replace-binary for this one`)
}

// Another file name is no other binary, and no change to save. Also with replace_binary.
@(test)
session_same_binary_under_another_name :: proc(t: ^testing.T) {
	PROJECT :: "build/session_same_binary.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec_project())
	before := file_text(t, PROJECT)
	for replace in ([?]bool{false, true}) {
		s := open_ok(t, {binary = FIBREC_ELF, binary_path = "other.elf", state_path = PROJECT, replace_binary = replace})
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, s.binary_name, "fibrec.elf")
		no_error(t, session.save(s))
		testing.expect_value(t, s.revision, 1)
		testing.expect(t, file_text(t, PROJECT) == before, "the project was written")
	}
}

// The name in the project comes from the path, and is one that every system allows.
@(test)
session_binary_names :: proc(t: ^testing.T) {
	Case :: struct { path, name: string }
	cases := [?]Case{
		{"fw.hex", "fw.hex"},
		{"a/b.x/fw v1.hex", "fw v1.hex"},
		{"", "firmware"},
		{"a/con", "firmware"},
		{"a/fw?.hex", "firmware"},
		{"a/\xff.hex", "firmware"},
		{`a\b/c\fw.hex`, ODIN_OS == .Windows ? "fw.hex" : "firmware"}, // there `\` is part of the name
	}
	for c in cases {
		s := open_ok(t, {binary = FIBREC_ELF, binary_path = c.path})
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, s.binary_name, c.name)
	}
}

// An upload called fw.elf must not pick up what lies around under that name.
@(test)
session_bytes_find_no_project_by_name :: proc(t: ^testing.T) {
	NAME :: "build/session_upload.elf"
	remove_files(NAME + ".holodec", NAME + ".holodec.json")
	defer remove_files(NAME + ".holodec", NAME + ".holodec.json")
	for suffix in ([?]string{".holodec", ".holodec.json"}) {
		testing.expect_value(t, os.write_entire_file(strings.concatenate({NAME, suffix}, context.temp_allocator), "not looked at"), nil)
	}
	s := open_ok(t, {binary = FIBREC_ELF, binary_path = NAME})
	if s == nil do return
	defer session.close(s)
	testing.expect(t, s.state_path == "" && s.state_from == "" && s.state_note == "", "a file was found")
	expect_error(t, session.save(s), .No_State_File, "no state file: its name is not given")
}

@(private = "file")
OLD_DOCUMENT :: `{
	"holodec_project": 1,
	"facts": [
		{"kind": "Function_Entry", "subject": "code", "addr": "0x0028", "entry": true, "name": "fib", "size": "0x20"},
		{"kind": "No_Return", "subject": "function", "addr": "0x0106", "no_return": true, "disabled": true},
		{"kind": "Jump_Targets", "subject": "code", "addr": "0x0200", "targets": ["0x0210"], "complete": false},
		{"kind": "Call_Target", "subject": "call_site", "addr": "0x0204", "targets": ["0x0028"], "complete": true},
		{"kind": "Location_Value", "subject": "global", "reg": "r1", "value": "0x0", "note": "avr-gcc ABI"},
		{"kind": "Location_Value", "subject": "code", "addr": "0x0040", "space": "dmem", "loc_addr": "0x0060", "loc_size": 2, "value": "0x1234"},
		{"kind": "Stack_Delta", "subject": "call_site", "addr": "0x0100", "delta": 0}
	],
	"suppressed": [{"kind": "Function_Entry", "subject": "code", "addr": "0x0068", "source": "Binary_Metadata"}],
	"disabled_sources": ["Heuristic"]
}
`

@(test)
session_reads_an_old_project_and_saves_a_new_one :: proc(t: ^testing.T) {
	BIN :: "build/session_old.elf"
	OLD :: BIN + ".holodec.json"
	NEW :: BIN + ".holodec"
	remove_files(BIN, OLD, NEW)
	defer remove_files(BIN, OLD, NEW)
	testing.expect_value(t, os.write_entire_file(BIN, FIBREC_ELF), nil)
	testing.expect_value(t, os.write_entire_file(OLD, OLD_DOCUMENT), nil)
	evidence: string
	{
		s := open_ok(t, {binary_path = BIN})
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, s.state_from, OLD)
		testing.expect_value(t, s.state_path, NEW)
		testing.expect_value(t, s.state_facts, 7)
		testing.expect_value(t, s.state_note, "")
		evidence = facts_text(s)
		no_error(t, session.save(s))
		testing.expect_value(t, s.state_note, "wrote " + NEW + ", so " + OLD + " is no longer used")
		testing.expect_value(t, s.state_from, OLD)
		no_error(t, session.save(s))
		testing.expect_value(t, s.state_note, "") // it is news only once
	}
	testing.expect_value(t, file_text(t, OLD), OLD_DOCUMENT)
	// From now on the new one counts, whatever the old one says.
	testing.expect_value(t, os.write_entire_file(OLD, "{"), nil)
	s := open_ok(t, {binary_path = BIN})
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, s.state_from, NEW)
	testing.expect_value(t, s.state_note, OLD + " is no longer used, " + NEW + " is")
	expect_same_text(t, facts_text(s), evidence, "facts")
}

// A project that is named but missing: its old JSON file is used, as with the default name.
@(test)
session_named_project_takes_over_the_old_one :: proc(t: ^testing.T) {
	NEW :: "build/session_named_new.holodec"
	OLD :: NEW + ".json"
	remove_files(NEW, OLD)
	defer remove_files(NEW, OLD)
	{
		s := open_ok(t, {binary = FIBREC_ELF, state_path = NEW})
		if s == nil do return
		defer session.close(s)
		testing.expect(t, s.state_from == "" && s.state_note == "", "there is nothing to read yet")
	}
	testing.expect_value(t, os.write_entire_file(OLD, OLD_DOCUMENT), nil)
	open_fails(t, {state_path = NEW, state_must_exist = true}, .State, NEW + ": file not found: Not_Exist") // no binary
	{
		s := open_ok(t, {binary = FIBREC_ELF, state_path = NEW, state_must_exist = true})
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, s.state_from, OLD)
		testing.expect_value(t, s.state_path, NEW)
		testing.expect_value(t, s.state_facts, 7)
		testing.expect_value(t, s.state_note, "") // it is in use
		no_error(t, session.save(s))
		testing.expect_value(t, s.state_note, "wrote " + NEW + ", so " + OLD + " is no longer used")
	}
	testing.expect_value(t, file_text(t, OLD), OLD_DOCUMENT)
	{
		s := open_ok(t, {binary = FIBREC_ELF, state_path = NEW})
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, s.state_facts, 7)
		testing.expect_value(t, s.state_note, OLD + " is no longer used, " + NEW + " is")
	}
	// Two old files: neither has replaced the other.
	testing.expect_value(t, os.write_entire_file(NEW, OLD_DOCUMENT), nil)
	s := open_ok(t, {binary = FIBREC_ELF, state_path = NEW})
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, s.state_from, NEW)
	testing.expect_value(t, s.state_note, "")
}

// `-project=fw` has nothing to do with a fw.json, whatever is in it.
@(test)
session_old_project_needs_the_ending :: proc(t: ^testing.T) {
	NAME :: "build/session_unrelated"
	JSON :: NAME + ".json"
	remove_files(NAME, JSON)
	defer remove_files(NAME, JSON)
	for text in ([?]string{OLD_DOCUMENT, `{"name": "fw"}`}) {
		testing.expect_value(t, os.write_entire_file(JSON, text), nil)
		open_fails(t, {binary = FIBREC_ELF, state_path = NAME, state_must_exist = true}, .State, NAME + ": file not found: Not_Exist")
		s := open_ok(t, {binary = FIBREC_ELF, state_path = NAME})
		if s == nil do return
		defer session.close(s)
		testing.expect(t, s.state_from == "" && s.state_facts == 0, "an unrelated file was read")
		testing.expect_value(t, s.state_path, NAME)
	}
}

// On Windows the binary, the project or the old JSON file, or all of them, have paths of more than 259
// characters here. The user names them by relative paths, and sees those.
@(test)
session_long_relative_paths :: proc(t: ^testing.T) {
	FOLDER :: "build/session_long_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	os.remove_all(project.full_path(FOLDER))
	testing.expect_value(t, os.make_directory(FOLDER), nil)
	defer os.remove_all(project.full_path(FOLDER))
	for length in ([?]int{248, 253, 265}) { // only the JSON file is too long, the project as well, all
		bin := long_path(FOLDER, length, ".elf")
		new := fmt.tprintf("%s.holodec", bin)
		old := fmt.tprintf("%s.json", new)
		testing.expect_value(t, os.write_entire_file(project.full_path(bin), FIBREC_ELF), nil)
		testing.expect_value(t, os.write_entire_file(project.full_path(old), OLD_DOCUMENT), nil)
		// Each run adds a fact to those of the run before, like the command line with -save.
		for addr, run in ([?]u64{0x20, 0x24}) {
			s := open_ok(t, {binary_path = bin})
			if s == nil do return
			defer session.close(s)
			testing.expect_value(t, s.state_from, run == 0 ? old : new)
			testing.expect_value(t, s.state_path, new)
			testing.expect_value(t, s.state_facts, 7 + run)
			testing.expect_value(t, s.state_note, run == 0 ? "" : fmt.tprintf("%s is no longer used, %s is", old, new))
			testing.expect_value(t, session.set_fact(s, entry_key(addr), ENTRY), facts.Error.None)
			expect_state(t, s, .Same)
			no_error(t, session.save(s))
			settle(t, s)
			testing.expect_value(t, s.revision, i64(run + 1))
		}
		s := open_ok(t, {binary_path = new}) // as a project
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, s.state_facts, 9)
		exported := fmt.tprintf("%s.export", bin)
		no_error(t, session.export_decisions(s, exported))
		no_error(t, session.import_file(s, exported))
		err := session.export_decisions(s, exported)
		testing.expect_value(t, err.kind, session.Error_Kind.Export)
		session.error_destroy(&err)
	}
}

// A project under the name of the old JSON file stays there.
@(test)
session_project_under_the_old_name :: proc(t: ^testing.T) {
	BIN :: "build/session_old_name.elf"
	PROJECT :: BIN + ".holodec.json"
	remove_files(BIN + ".holodec")
	defer remove_files(BIN, PROJECT, BIN + ".holodec")
	testing.expect_value(t, os.write_entire_file(BIN, FIBREC_ELF), nil)
	make_project(t, PROJECT, fibrec_project())
	s := open_ok(t, {binary_path = BIN})
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, s.state_path, PROJECT)
	testing.expect_value(t, s.state_from, PROJECT)
	testing.expect_value(t, s.state_note, "")
	testing.expect_value(t, session.set_fact(s, entry_key(0x20), ENTRY), facts.Error.None)
	no_error(t, session.save(s))
	testing.expect_value(t, s.revision, 2)
	testing.expect_value(t, s.state_note, "")
	testing.expect(t, !os.exists(BIN + ".holodec"), "a second project was made")
}

@(test)
session_never_writes_over_an_old_project :: proc(t: ^testing.T) {
	NAME :: "build/session_named_old.holodec"
	OLD :: NAME + ".json"
	OTHER :: "build/session_named_old.json" // without .holodec there is no project that belongs to it
	remove_files(NAME)
	defer remove_files(OLD, OTHER, NAME)
	testing.expect_value(t, os.write_entire_file(OLD, OLD_DOCUMENT), nil)
	testing.expect_value(t, os.write_entire_file(OTHER, OLD_DOCUMENT), nil)
	TEXT :: ": an old project file (JSON) is only read, never changed; to save its decisions in a project, use -import="
	INSTEAD :: " instead of -project; it replaces the decisions in the project, if there is one already"
	{
		s := open_ok(t, {binary = FIBREC_ELF, state_path = OLD})
		if s == nil do return
		defer session.close(s)
		for overwrite in ([?]bool{false, true}) {
			expect_error(t, session.save(s, overwrite), .State_Old, OLD + TEXT + OLD + INSTEAD)
		}

		other := open_ok(t, {binary = FIBREC_ELF, state_path = OTHER})
		if other == nil do return
		defer session.close(other)
		expect_error(t, session.save(other), .State_Old, OTHER + TEXT + OTHER + INSTEAD)
	}
	testing.expect_value(t, file_text(t, OLD), OLD_DOCUMENT)
	// Naming the project takes them over, too. For -import see session_import_reads_an_old_project_file.
	s := open_ok(t, {binary = FIBREC_ELF, state_path = NAME})
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, s.state_facts, 7)
	no_error(t, session.save(s))
	testing.expect(t, os.exists(NAME), "nothing was made")
	testing.expect_value(t, file_text(t, OLD), OLD_DOCUMENT)
}

// Two sessions on one file. Whoever saves second is refused and can go on.
@(test)
session_refuses_to_save_over_a_newer_revision :: proc(t: ^testing.T) {
	PROJECT :: "build/session_two.holodec"
	os.remove(PROJECT)
	defer os.remove(PROJECT)
	NOW :: "; nothing was saved, open the file again to see what it has now"
	CHANGED :: PROJECT + ": changed by another program since it was last read or saved here "

	a := open_ok(t, {binary = FIBREC_ELF, state_path = PROJECT})
	b := open_ok(t, {binary = FIBREC_ELF, state_path = PROJECT})
	if a == nil || b == nil do return
	defer session.close(a)
	defer session.close(b)
	testing.expect_value(t, session.set_fact(a, entry_key(0x20), ENTRY, "a"), facts.Error.None)
	testing.expect_value(t, session.set_fact(b, entry_key(0x22), ENTRY, "b"), facts.Error.None)
	no_error(t, session.save(a))
	saved := file_text(t, PROJECT)
	expect_error(t, session.save(b), .State_Changed, PROJECT + ": file exists already" + NOW)

	c := open_ok(t, {state_path = PROJECT})
	if c == nil do return
	defer session.close(c)
	testing.expect_value(t, c.revision, 1)
	testing.expect_value(t, session.set_fact(a, entry_key(0x24), ENTRY, "a"), facts.Error.None)
	no_error(t, session.save(a)) // its own save is no change by others
	testing.expect_value(t, a.revision, 2)
	testing.expect(t, file_text(t, PROJECT) != saved, "nothing was saved")
	saved = file_text(t, PROJECT)
	testing.expect_value(t, session.set_fact(c, entry_key(0x26), ENTRY, "c"), facts.Error.None)
	for _ in 0 ..< 2 { // it compares again
		expect_error(t, session.save(c), .State_Changed, CHANGED + "(revision 2 now, 1 before)" + NOW)
	}
	testing.expect_value(t, c.revision, 1)
	testing.expect(t, file_text(t, PROJECT) == saved, "a refused save has changed the file")
	update_ok(t, c)
	testing.expect(t, is_function(c, 0x26), "the change is lost")

	no_error(t, session.save(c, overwrite = true))
	testing.expect_value(t, c.revision, 3)
	again := open_ok(t, {binary_path = PROJECT})
	if again == nil do return
	defer session.close(again)
	testing.expect_value(t, again.state_facts, 2) // 0x20 and 0x26

	testing.expect_value(t, os.remove(PROJECT), nil)
	testing.expect_value(t, session.set_fact(c, entry_key(0x26), NOT_AN_ENTRY), facts.Error.None)
	expect_error(t, session.save(c), .State_Changed, PROJECT + ": the file is gone since it was last read or saved here; " +
		"nothing was saved, put it back or overwrite, which makes it again")
	testing.expect(t, !os.exists(PROJECT), "made again without overwrite")
	no_error(t, session.save(c, overwrite = true))
	testing.expect_value(t, c.revision, 4)
	anew := open_ok(t, {binary_path = PROJECT})
	if anew == nil do return
	defer session.close(anew)
	testing.expect_value(t, anew.revision, 4)
	testing.expect_value(t, anew.state_facts, 2)
}

@(test)
session_save_keeps_unknown_files :: proc(t: ^testing.T) {
	PROJECT :: "build/session_unknown_files.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec_project())
	{
		context.allocator = context.temp_allocator
		zw: zip.Writer
		testing.expect_value(t, zip.update(&zw, PROJECT), nil)
		defer zip.close(&zw)
		testing.expect_value(t, zip.write_entry(&zw, "notes/todo.txt", transmute([]u8)string("look at 0x28")), nil)
		testing.expect_value(t, zip.commit(&zw), nil)
	}
	s := open_ok(t, {binary_path = PROJECT})
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, session.set_fact(s, entry_key(0x20), ENTRY), facts.Error.None)
	no_error(t, session.save(s))
	testing.expect_value(t, s.revision, 2)

	context.allocator = context.temp_allocator
	r: zip.Reader
	testing.expect_value(t, zip.open(&r, PROJECT), nil)
	defer zip.close(&r)
	fi, find_err := zip.find(&r, "notes/todo.txt")
	testing.expect_value(t, find_err, nil)
	sb := strings.builder_make()
	testing.expect_value(t, zip.extract(&r, fi.handle, strings.to_writer(&sb)), nil)
	testing.expect_value(t, strings.to_string(sb), "look at 0x28")
}

// Another program holds the file: a clear error after the waiting time, and it works afterwards.
@(test)
session_waits_for_a_held_project :: proc(t: ^testing.T) {
	PROJECT :: "build/session_held.holodec"
	WAIT :: 30 * time.Millisecond
	BUSY :: PROJECT + ": another program is using the file: Busy"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec_project())
	context.allocator = context.temp_allocator // zip.update leaves some of its memory to this one
	{
		writer: zip.Writer
		testing.expect_value(t, zip.update(&writer, PROJECT), nil)
		defer zip.close(&writer)
		for o in ([?]session.Open_Options{
			{binary_path = PROJECT, lock_wait = WAIT},
			{binary_path = PROJECT, state_must_exist = true, lock_wait = WAIT}, // not about PROJECT.holodec
			{state_path = PROJECT, lock_wait = WAIT},
		}) {
			start := time.tick_now()
			open_fails(t, o, .State_Locked, BUSY + "; try again")
			testing.expect(t, time.tick_since(start) >= WAIT, "it has not waited")
		}
	}
	s := open_ok(t, {binary_path = PROJECT, lock_wait = WAIT})
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, session.set_fact(s, entry_key(0x20), ENTRY), facts.Error.None)
	{
		reader: zip.Reader
		testing.expect_value(t, zip.open(&reader, PROJECT), nil)
		defer zip.close(&reader)
		expect_error(t, session.save(s), .State_Locked, BUSY + "; nothing was saved, try again")
	}
	no_error(t, session.save(s))
	testing.expect_value(t, s.revision, 2)
}

// --- changes by others ------------------------------------------------------------------

@(private = "file")
expect_state :: proc(t: ^testing.T, s: ^session.Session, want: session.State_Check, loc := #caller_location) {
	testing.expect_value(t, session.state_changed(s), want, loc = loc)
}

// As if the time of the file had been seen long ago. For a file whose time is new to `s`. The next check still reads, the one after it does not.
@(private = "file")
settle :: proc(t: ^testing.T, s: ^session.Session, loc := #caller_location) {
	expect_state(t, s, .Same, loc)
	first, known := s.unchanged.first_seen.?
	testing.expect(t, known && !s.unchanged.settled, "the time of the file is trusted too early, or not kept", loc = loc)
	s.unchanged.first_seen = time.Tick{first._nsec - i64(10 * time.Second)}
	expect_state(t, s, .Same, loc)
	testing.expect(t, s.unchanged.settled, "it would read the file every time", loc = loc)
}

@(test)
session_notices_a_changed_project :: proc(t: ^testing.T) {
	PROJECT :: "build/session_notice.holodec"
	os.remove(PROJECT)
	defer os.remove(PROJECT)
	a := open_ok(t, {binary = FIBREC_ELF, state_path = PROJECT})
	b := open_ok(t, {binary = FIBREC_ELF, state_path = PROJECT})
	if a == nil || b == nil do return
	defer session.close(a)
	defer session.close(b)
	expect_state(t, a, .Same) // no file then and now
	no_error(t, session.save(a))
	settle(t, a) // its own save is no change
	expect_state(t, b, .Changed)
	expect_state(t, b, .Changed) // until it is opened again

	c := open_ok(t, {binary_path = PROJECT})
	if c == nil do return
	defer session.close(c)
	settle(t, c)
	testing.expect_value(t, session.set_fact(a, entry_key(0x20), ENTRY), facts.Error.None)
	expect_state(t, a, .Same) // a change that is not saved
	no_error(t, session.save(a))
	expect_state(t, c, .Changed)
	testing.expect(t, !a.unchanged.settled, "a save must not leave the old time")
	settle(t, a)
	testing.expect_value(t, c.revision, 1) // a check changes nothing in the session
	refused := session.save(c)
	testing.expect_value(t, refused.kind, session.Error_Kind.State_Changed)
	session.error_destroy(&refused)

	saved := file_text(t, PROJECT)
	testing.expect_value(t, os.remove(PROJECT), nil)
	expect_state(t, a, .Gone)
	expect_state(t, b, .Same)
	testing.expect_value(t, os.write_entire_file(PROJECT, saved), nil)
	expect_state(t, a, .Same)
	expect_state(t, b, .Changed)

	testing.expect_value(t, os.write_entire_file(PROJECT, saved[:len(saved) - 30]), nil)
	expect_state(t, a, .Unreadable)
	testing.expect_value(t, os.remove(PROJECT), nil)
	testing.expect_value(t, os.make_directory(PROJECT), nil)
	expect_state(t, a, .Unreadable)
	testing.expect_value(t, os.remove(PROJECT), nil)
	testing.expect_value(t, os.write_entire_file(PROJECT, saved), nil)
	expect_state(t, a, .Same)
}

// On Windows a file that is just being replaced can look as if it had no type, so state_changed looks
// again before it answers. A pipe looks like that all the time. Only the least time can be tested: a
// busy computer may always take longer.
@(test)
session_waits_for_a_file_without_a_type :: proc(t: ^testing.T) {
	when ODIN_OS == .Windows {
		PROJECT :: "build/session_no_type.holodec"
		s := open_ok(t, {binary = FIBREC_ELF, state_path = PROJECT})
		if s == nil do return
		defer session.close(s)
		// Every look uses up some instances of the pipe.
		pipes: [64]win32.HANDLE
		name := fmt.tprintf(`\\.\pipe\holodec_test_%d`, os.get_pid())
		for &pipe in pipes {
			pipe = win32.CreateNamedPipeW(win32.utf8_to_wstring(name), win32.PIPE_ACCESS_DUPLEX, win32.PIPE_REJECT_REMOTE_CLIENTS, len(pipes), 0, 0, 0, nil)
			testing.expect(t, pipe != win32.INVALID_HANDLE_VALUE)
		}
		defer for pipe in pipes do win32.CloseHandle(pipe)
		delete(s.state_path, s.allocator)
		s.state_path = strings.clone(name, s.allocator)
		start := time.tick_now()
		expect_state(t, s, .Unreadable)
		took := time.tick_since(start)
		testing.expectf(t, took >= 30 * time.Millisecond, "it gave up after %v", took)
	}
}

// Another file with the same size, and even the same time, as after two saves within one step of the
// clock of the file system.
@(test)
session_notices_a_change_of_the_same_size :: proc(t: ^testing.T) {
	PROJECT :: "build/session_same_size.holodec"
	defer os.remove(PROJECT)
	mine, other: string
	for letter in 'a' ..= 'z' { // the packed size depends on it a little
		c := fibrec_project()
		c.decisions = transmute([]u8)fmt.tprintf(`{{"holodec_project": 1, "facts": [{{"kind": "Function_Entry", "subject": "code", "addr": "0x0020", "entry": true, "note": "%c"}}], "suppressed": [], "disabled_sources": []}}`, letter)
		make_project(t, PROJECT, c)
		other = file_text(t, PROJECT)
		if letter == 'a' do mine = other
		else if len(other) == len(mine) do break
	}
	testing.expect(t, len(mine) == len(other) && mine != other, "the files do not test this")
	put :: proc(t: ^testing.T, data: string, seconds: i64, loc := #caller_location) {
		testing.expect_value(t, os.write_entire_file(PROJECT, data), nil, loc = loc)
		at := time.unix(seconds, 0)
		testing.expect_value(t, os.change_times(PROJECT, at, at), nil, loc = loc)
	}
	OLD :: 1_700_000_000
	put(t, mine, OLD)
	s := open_ok(t, {binary_path = PROJECT})
	if s == nil do return
	defer session.close(s)
	put(t, other, OLD) // right after the open
	expect_state(t, s, .Changed)
	put(t, mine, OLD)
	expect_state(t, s, .Same)
	put(t, other, OLD) // right after a check
	expect_state(t, s, .Changed)
	put(t, mine, OLD)
	expect_state(t, s, .Same)
	// A file time can be 2 s coarse, so after 2.5 s it is not trusted yet.
	s.unchanged.first_seen = time.Tick{time.tick_now()._nsec - i64(2500 * time.Millisecond)}
	expect_state(t, s, .Same)
	testing.expect(t, !s.unchanged.settled, "the time of the file is trusted too early")
	put(t, other, OLD)
	expect_state(t, s, .Changed)
	put(t, mine, OLD)
	settle(t, s)
	// From now on it does not even look into the file, which only this trick can show.
	put(t, other, OLD)
	expect_state(t, s, .Same)
	put(t, other, OLD - 10) // an older file counts, too
	expect_state(t, s, .Changed)
	put(t, mine, OLD + 10) // copied over itself: read again until the new time has settled
	settle(t, s)
	put(t, other, OLD + 10)
	expect_state(t, s, .Same)
}

// Positions of blocks and notes of others are no change of the decisions.
@(test)
session_other_members_are_no_change :: proc(t: ^testing.T) {
	PROJECT :: "build/session_layout_member.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec_project())
	s := open_ok(t, {binary_path = PROJECT})
	if s == nil do return
	defer session.close(s)
	settle(t, s)
	context.allocator = context.temp_allocator // zip.update leaves some of its memory to this one
	for data in ([?]string{`{"holodec_layout": 1, "functions": []}`, "changed"}) {
		before := file_text(t, PROJECT)
		zw: zip.Writer
		testing.expect_value(t, zip.update(&zw, PROJECT), nil)
		if data == "changed" do testing.expect_value(t, zip.remove_entry(&zw, "layout.json"), nil)
		testing.expect_value(t, zip.write_entry(&zw, "layout.json", transmute([]u8)data), nil)
		testing.expect_value(t, zip.commit(&zw), nil)
		zip.close(&zw)
		testing.expect(t, file_text(t, PROJECT) != before, "nothing was written")
		settle(t, s)
	}
}

@(test)
session_state_check_of_a_held_project :: proc(t: ^testing.T) {
	PROJECT :: "build/session_check_held.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec_project())
	s := open_ok(t, {binary_path = PROJECT})
	if s == nil do return
	defer session.close(s)
	{
		context.allocator = context.temp_allocator
		writer: zip.Writer
		testing.expect_value(t, zip.update(&writer, PROJECT), nil)
		defer zip.close(&writer)
		expect_state(t, s, .Busy)
	}
	settle(t, s)
	{
		context.allocator = context.temp_allocator
		writer: zip.Writer
		testing.expect_value(t, zip.update(&writer, PROJECT), nil)
		defer zip.close(&writer)
		expect_state(t, s, .Same) // it is not opened, so it does not matter who holds it
	}
	// It does not keep the file open: a save works at once.
	s.lock_wait = 0
	testing.expect_value(t, session.set_fact(s, entry_key(0x20), ENTRY), facts.Error.None)
	no_error(t, session.save(s))
}

// Without a project to compare with there is no change, until there is one.
@(test)
session_state_check_without_a_project :: proc(t: ^testing.T) {
	NEW :: "build/session_check_old.holodec"
	OLD :: NEW + ".json"
	remove_files(NEW, OLD)
	defer remove_files(NEW, OLD)
	bytes_only := open_ok(t, {binary = FIBREC_ELF})
	if bytes_only == nil do return
	defer session.close(bytes_only)
	expect_state(t, bytes_only, .Same)

	testing.expect_value(t, os.write_entire_file(OLD, OLD_DOCUMENT), nil)
	named := open_ok(t, {binary = FIBREC_ELF, state_path = OLD})
	found := open_ok(t, {binary = FIBREC_ELF, state_path = NEW}) // takes the decisions of the old file
	if named == nil || found == nil do return
	defer session.close(named)
	defer session.close(found)
	expect_state(t, named, .Same)
	expect_state(t, found, .Same)
	testing.expect_value(t, os.write_entire_file(OLD, "{"), nil)
	expect_state(t, named, .Same)
	expect_state(t, found, .Same)
	testing.expect_value(t, os.remove(OLD), nil)
	expect_state(t, named, .Same)
	expect_state(t, found, .Same)
	make_project(t, NEW, fibrec_project())
	expect_state(t, found, .Changed)
}

// A file of `size` bytes that starts with `start`, the rest are zeros. They are not written.
@(private = "file")
make_large_file :: proc(t: ^testing.T, path, start: string, size: i64, loc := #caller_location) {
	f, err := os.create(path)
	testing.expect_value(t, err, nil, loc = loc)
	defer os.close(f)
	_, err = os.write_string(f, start)
	testing.expect_value(t, err, nil, loc = loc)
	testing.expect_value(t, os.truncate(f, size), nil, loc = loc)
}

// What is too large for a project is refused, at the limit it is still read.
@(test)
session_refuses_files_too_large_for_a_project :: proc(t: ^testing.T) {
	BIN :: "build/session_large.hex"
	OLD :: "build/session_large.json"
	defer remove_files(BIN, OLD)

	make_large_file(t, BIN, "", project.BINARY_MAX)
	open_fails(t, {binary_path = BIN}, .Binary_Invalid, BIN + ": unknown format (neither Intel HEX nor ELF)")
	make_large_file(t, BIN, "", project.BINARY_MAX + 1)
	TOO_LARGE :: ": too large (more than 67108864 bytes)"
	open_fails(t, {binary_path = BIN}, .Binary_Unread, BIN + TOO_LARGE)
	open_fails(t, {binary_path = FIBREC_ELF_PATH, state_path = BIN}, .State, BIN + ": not a holodec project, or damaged")
	bytes := make([]u8, project.BINARY_MAX + 1)
	defer delete(bytes)
	open_fails(t, {binary = bytes}, .Binary_Unread, "the binary" + TOO_LARGE)
	open_fails(t, {binary = bytes, binary_path = "fw.hex"}, .Binary_Unread, "fw.hex" + TOO_LARGE)

	spaces := strings.repeat(" ", 5000, context.temp_allocator) // more than is read to see what the file is
	for start in ([?]string{"{", strings.concatenate({spaces, "{"}, context.temp_allocator)}) {
		make_large_file(t, OLD, start, project.DECISIONS_MAX)
		open_fails(t, {binary = FIBREC_ELF, state_path = OLD}, .State, OLD + ": not valid JSON")
		make_large_file(t, OLD, start, project.DECISIONS_MAX + 1)
		open_fails(t, {binary = FIBREC_ELF, state_path = OLD}, .State, OLD + ": too large (more than 16777216 bytes)")
	}
	when ODIN_OS == .Linux {
		// No size is known, and it never ends.
		open_fails(t, {binary_path = "/dev/zero"}, .Binary_Unread, "/dev/zero" + TOO_LARGE)
	}
}

// What a file is, its first bytes say.
@(test)
session_error_texts_for_projects :: proc(t: ^testing.T) {
	A :: "build/session_texts.elf" // a project, whatever it is called
	B :: "build/session_texts2.holodec"
	OLD :: "build/session_texts.hex" // JSON
	defer remove_files(A, B, OLD)
	make_project(t, A, fibrec_project())
	testing.expect_value(t, os.write_entire_file(OLD, " \n" + OLD_DOCUMENT), nil)
	testing.expect_value(t, os.write_entire_file(B, "PK\x03\x04 and no more"), nil)

	open_fails(t, {binary_path = A, state_path = B}, .Two_Projects, A + " is a project already, so " + B + " cannot be used as well")
	open_fails(t, {binary_path = A, replace_binary = true}, .No_Input, "no binary given to replace the one in the project")
	OLD_ALONE :: OLD + ": an old project file (JSON) has no binary in it; give the binary as well"
	open_fails(t, {binary_path = OLD}, .No_Input, OLD_ALONE)
	open_fails(t, {state_path = OLD}, .No_Input, OLD_ALONE)
	open_fails(t, {state_path = FIBREC_ELF_PATH}, .State, "workingdir/fibrec.elf: not a holodec project, or damaged")
	open_fails(t, {state_path = "build/session_no_such_file", state_must_exist = true}, .State, "build/session_no_such_file: file not found: Not_Exist")
	open_fails(t, {binary_path = B}, .State, B + ": not a holodec project, or damaged: End_Not_Found")
	{
		s := open_ok(t, {binary = FIBREC_ELF, state_path = OLD}) // JSON after white space, as before
		session.close(s)
	}

	bad := [?]struct { change: proc(c: ^project.Contents), kind: session.Error_Kind, text: string }{
		{proc(c: ^project.Contents) { c.decisions = transmute([]u8)string(`{"holodec_project": 1, "facts": [{"kind": "Nope"}]}`) },
			.State, B + ": decisions.json: facts[0]: unknown fact kind (field kind)"},
		{proc(c: ^project.Contents) { c.binary = MEDIA_RAW; c.binary_name = "media" },
			.Binary_Invalid, B + ": binary/media: unknown format (neither Intel HEX nor ELF)"},
	}
	for b in bad {
		c := fibrec_project()
		b.change(&c)
		make_project(t, B, c)
		open_fails(t, {binary_path = B}, b.kind, b.text)
	}
}

// --- device, overrides and options in the project ------------------------------------------

@(private = "file")
project_with :: proc(device: string, overrides, options: []string) -> project.Contents {
	c := fibrec_project()
	c.binary, c.binary_name = INETSEC, "inetsec.hex"
	c.device, c.overrides, c.options = device, overrides, options
	return c
}

// What the project at `path` has.
@(private = "file")
expect_saved :: proc(t: ^testing.T, path, device: string, overrides, options: []string, loc := #caller_location) {
	c, seen, err := project.read(path, context.temp_allocator)
	defer project.seen_destroy(&seen, context.temp_allocator)
	testing.expect_value(t, err.kind, project.Error_Kind.None, loc = loc)
	testing.expect_value(t, c.device, device, loc = loc)
	testing.expectf(t, slice.equal(c.overrides, overrides), "overrides %v, want %v", c.overrides, overrides, loc = loc)
	testing.expectf(t, slice.equal(c.options, options), "options %v, want %v", c.options, options, loc = loc)
}

@(test)
session_device_comes_from_the_project :: proc(t: ^testing.T) {
	PROJECT :: "build/session_device.holodec"
	os.remove(PROJECT)
	defer os.remove(PROJECT)
	plain := open_ok(t, {binary = INETSEC})
	s := open_ok(t, {binary = INETSEC, state_path = PROJECT, device = "ATmega2560", overrides = {no_isa_check = true}})
	defer session.close(plain)
	defer session.close(s)
	if plain == nil || s == nil do return
	update_ok(t, plain)
	update_ok(t, s)
	testing.expect(t, winners_text(s) != winners_text(plain), "the device changes nothing, so this tests little")
	no_error(t, session.save(s))
	expect_saved(t, PROJECT, "atmega2560", {"no_isa_check"}, {})

	again := open_ok(t, {state_path = PROJECT})
	if again == nil do return
	defer session.close(again)
	testing.expect_value(t, again.device, "atmega2560")
	testing.expect(t, again.state_device && !s.state_device, "wrong source of the device")
	testing.expect(t, again.cfg == s.cfg, "another configuration")
	update_ok(t, again)
	expect_same_text(t, results_text(again), results_text(s), "results")
	expect_same_text(t, facts_text(again), facts_text(s), "facts") // also the vector entries
	no_error(t, session.save(again))
	testing.expect_value(t, again.revision, 1) // nothing has changed
}

// The saved overrides correct the saved device, so they go with it. A save writes what is in effect,
// also over what somebody else has saved meanwhile, if it is told to.
@(test)
session_device_flag_replaces_saved_device_and_overrides :: proc(t: ^testing.T) {
	PROJECT :: "build/session_device_flag.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, project_with("atmega2560", {"pc3", "rampz"}, {"no_guess"}))
	s := open_ok(t, {state_path = PROJECT, device = "atmega328p", overrides = {eind = true}})
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, s.device, "atmega328p")
	testing.expect(t, !s.state_device, "the device is not from the project")
	testing.expect_value(t, s.overrides, avr.Overrides{eind = true})
	testing.expect_value(t, s.state_overrides, avr.Overrides{})
	testing.expect_value(t, s.options, session.Options{.No_Guesses})
	testing.expect_value(t, s.cfg.profile.pc_bytes, 2)

	make_project(t, PROJECT, project_with("atmega8", {"pc3"}, {"no_default_entry"}))
	err := session.save(s)
	testing.expect_value(t, err.kind, session.Error_Kind.State_Changed)
	session.error_destroy(&err)
	expect_saved(t, PROJECT, "atmega8", {"pc3"}, {"no_default_entry"})
	no_error(t, session.save(s, overwrite = true))
	expect_saved(t, PROJECT, "atmega328p", {"eind"}, {"no_guess"})
}

@(test)
session_override_flags_add_to_saved_ones :: proc(t: ^testing.T) {
	PROJECT :: "build/session_overrides.holodec"
	defer os.remove(PROJECT)
	// With and without a device in the project.
	for device in ([?]string{"", "atmega328p"}) {
		make_project(t, PROJECT, project_with(device, {"rampz", "eind"}, {}))
		before := file_text(t, PROJECT)
		s := open_ok(t, {state_path = PROJECT, overrides = {pc3 = true, eind = true}})
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, s.device, device)
		testing.expect_value(t, s.overrides, avr.Overrides{pc3 = true, rampz = true, eind = true})
		testing.expect_value(t, s.state_overrides, avr.Overrides{rampz = true, eind = true})
		testing.expect_value(t, s.cfg.profile.pc_bytes, 3)
		testing.expect(t, avr.has_rampz(s.cfg.profile) && avr.has_eind(s.cfg.profile), "RAMPZ or EIND is missing")
		update_ok(t, s)
		testing.expect(t, file_text(t, PROJECT) == before, "only save may write")
		if device == "" do continue
		no_error(t, session.save(s))
		expect_saved(t, PROJECT, device, {"pc3", "rampz", "eind"}, {})
	}
}

@(test)
session_options_survive_reopening :: proc(t: ^testing.T) {
	PROJECT :: "build/session_options.holodec"
	os.remove(PROJECT)
	defer os.remove(PROJECT)
	BOTH :: session.Options{.No_Default_Entry, .No_Guesses}
	has_reset :: proc(s: ^session.Session) -> bool {
		for f in s.fs.facts do if f.note == "reset vector" do return true
		return false
	}
	binary := transmute([]u8)string(MEDIA_UNIT_FW)
	{
		s := open_ok(t, {binary = binary, state_path = PROJECT, options = BOTH})
		if s == nil do return
		defer session.close(s)
		update_ok(t, s)
		no_error(t, session.save(s))
		expect_saved(t, PROJECT, "", {}, {"no_default_entry", "no_guess"})

		again := open_ok(t, {state_path = PROJECT})
		if again == nil do return
		defer session.close(again)
		testing.expect_value(t, again.options, BOTH)
		update_ok(t, again)
		expect_same_text(t, results_text(again), results_text(s), "results")
		expect_same_text(t, facts_text(again), facts_text(s), "facts")
		// They hold for a new fact store as well.
		if !force_rebuild(t, again) do return
		expect_same_text(t, results_text(again), results_text(s), "results after a rebuild")
		testing.expect(t, again.analysis.no_guesses && !has_reset(again), "an option is lost")
	}
	// Given ones are added, and each of the two works alone.
	for option in session.Option {
		make_project(t, PROJECT, project_with("", {}, {session.option_names[option].name}))
		alone := open_ok(t, {state_path = PROJECT})
		both := open_ok(t, {state_path = PROJECT, options = BOTH - {option}})
		defer session.close(alone)
		defer session.close(both)
		if alone == nil || both == nil do return
		testing.expect_value(t, alone.options, session.Options{option})
		testing.expect_value(t, alone.analysis.no_guesses, option == .No_Guesses)
		testing.expect_value(t, has_reset(alone), option != .No_Default_Entry)
		testing.expect_value(t, both.options, BOTH)
		testing.expect_value(t, both.state_options, session.Options{option})
		testing.expect(t, both.analysis.no_guesses && !has_reset(both), "an option has no effect")
	}
}

@(test)
session_unknown_saved_names_are_state_errors :: proc(t: ^testing.T) {
	PROJECT :: "build/session_unknown_names.holodec"
	defer os.remove(PROJECT)
	WAY_OUT :: "; -forget=device removes the saved device and overrides"
	cases := [?]struct { c: project.Contents, field, text: string }{
		{project_with("nope", {}, {}), "device", `unknown device "nope"; known devices: atmega8, atmega16, atmega328p, atmega32u4, atmega128, ` +
			`atmega2560, attiny85; generic cores: avr1, avr2, avr25, avr3, avr31, avr35, avr4, avr5, avr51, avr6, xmega2, xmega3, xmega4, ` +
			`xmega5, xmega6, xmega7` + WAY_OUT},
		{project_with("atmega8", {"pc3", "PC3"}, {}), "overrides", `unknown override "PC3"; known overrides: pc3, rampz, eind, no_isa_check` + WAY_OUT},
		{project_with("", {}, {"no_guess", "-no-guess"}), "options", `unknown option "-no-guess"; known options: no_default_entry, no_guess; ` +
			"only -forget=all removes it, with everything else that is saved"},
	}
	for c in cases {
		make_project(t, PROJECT, c.c)
		s, err := session.open({state_path = PROJECT})
		testing.expect(t, s == nil, "it opens")
		session.close(s)
		testing.expect_value(t, err.container.kind, project.Error_Kind.Bad_Value)
		testing.expect_value(t, err.container.field, c.field)
		expect_error(t, err, .State, strings.concatenate({PROJECT + ": project.json: ", c.text}, context.temp_allocator))

		// What a given device replaces does not matter.
		if c.field == "options" {
			s, err = session.open({state_path = PROJECT, device = "avr5"})
			testing.expect_value(t, err.kind, session.Error_Kind.State)
			session.error_destroy(&err)
		} else {
			s = open_ok(t, {state_path = PROJECT, device = "avr5"})
		}
		session.close(s)
	}
	// This one is about the command line.
	_, err := session.open({state_path = PROJECT, device = "nope"})
	testing.expect_value(t, err.kind, session.Error_Kind.State) // the options are still bad, and come first
	session.error_destroy(&err)
	make_project(t, PROJECT, project_with("nope", {}, {}))
	_, err = session.open({state_path = PROJECT, device = "nope2"})
	testing.expect_value(t, err.kind, session.Error_Kind.Device)
	testing.expectf(t, strings.has_prefix(err.text, `unknown device "nope2"; `), "%s", err.text)
	session.error_destroy(&err)
}

// The saved device also wins over the core of another binary, and the note says where it is from. An
// ELF for avrtiny is refused because of its code, whatever the project says.
@(test)
session_saved_device_and_another_core :: proc(t: ^testing.T) {
	PROJECT :: "build/session_other_core.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, project_with("atmega2560", {}, {}))
	s := open_ok(t, {binary = FIBREC_ELF, state_path = PROJECT, replace_binary = true})
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, s.cfg.profile.name, "atmega2560")
	testing.expect_value(t, s.device_note, "project file device atmega2560 (avr6) overrides the ELF core avr2")

	avrtiny := slice.clone(FIBREC_ELF, context.temp_allocator)
	endian.put_u32(avrtiny[36:], .Little, 100) // e_flags
	open_fails(t, {binary = avrtiny, state_path = PROJECT, replace_binary = true}, .Device,
		"avrtiny (reduced core) is not supported; project file device does not change the code in the file")
}

@(test)
option_names_are_complete :: proc(t: ^testing.T) {
	want := [session.Option]string{.No_Default_Entry = "no_default_entry", .No_Guesses = "no_guess"}
	for name, option in want {
		testing.expect_value(t, session.option_names[option].name, name) // it is in saved files
		testing.expect(t, session.option_names[option].text != "" && session.option_names[option].word != "", "no text or flag")
		found, ok := session.option_from_name(name)
		testing.expect(t, ok && found == option, "not found by its name")
	}
	for name in ([?]string{"", "No_Guesses", "no guesses"}) {
		_, ok := session.option_from_name(name)
		testing.expectf(t, !ok, "%q is accepted", name)
	}
}

// Each row is a command line. Its last argument gives `result`, the ones before it are good.
@(test)
session_parse_open_flag :: proc(t: ^testing.T) {
	cases := [?]struct {
		args:   []string,
		result: session.Flag_Result,
		o:      session.Open_Options, // after all arguments
		text:   string,
	}{
		{{"fw.hex"}, .Handled, {binary_path = "fw.hex"}, ""},
		{{""}, .Handled, {}, ""},
		{{"-pc3"}, .Handled, {overrides = {pc3 = true}}, ""},
		{{"-rampz"}, .Handled, {overrides = {rampz = true}}, ""},
		{{"-eind"}, .Handled, {overrides = {eind = true}}, ""},
		{{"-no-isa-check"}, .Handled, {overrides = {no_isa_check = true}}, ""},
		{{"-no-default-entry"}, .Handled, {options = {.No_Default_Entry}}, ""},
		{{"-no-guess"}, .Handled, {options = {.No_Guesses}}, ""},
		{{"-device=avr5"}, .Handled, {device = "avr5"}, ""},
		{{"-project=a=b.holodec"}, .Handled, {state_path = "a=b.holodec"}, ""},
		// They add up in any order, and the last device counts.
		{{"-pc3", "-no-guess", "-device=avr5", "fw.hex", "-eind", "-pc3", "-project=p", "-no-default-entry", "-device=avr6"}, .Handled,
			{binary_path = "fw.hex", state_path = "p", device = "avr6", overrides = {pc3 = true, eind = true}, options = {.No_Default_Entry, .No_Guesses}}, ""},

		{{"-device="}, .Missing_Value, {}, "missing name in -device="},
		{{"-device=avr5", "-device="}, .Missing_Value, {device = "avr5"}, "missing name in -device="},
		{{"-project="}, .Missing_Value, {}, "missing file name in -project="},
		{{"-project=p", "-project="}, .Missing_Value, {state_path = "p"}, "missing file name in -project="},
		{{"-project=a=b", "-project=c=d"}, .Given_Twice, {state_path = "a=b"}, "-project= given twice, with a=b and c=d: only one can be used"},
		{{"-project=p", "-project=p"}, .Given_Twice, {state_path = "p"}, "-project= given twice, with p and p: only one can be used"},
		{{"a.hex", "b=c.holodec"}, .Given_Twice, {binary_path = "a.hex"},
			"two input files, a.hex and b=c.holodec: only one can be given; the project for it is named with -project=FILE"},

		{{"-"}, .Not_Ours, {}, ""},
		{{"--pc3"}, .Not_Ours, {}, ""},
		{{"-PC3"}, .Not_Ours, {}, ""},
		{{"-pc3=1"}, .Not_Ours, {}, ""},
		{{"-device"}, .Not_Ours, {}, ""},
		{{"-project"}, .Not_Ours, {}, ""},
		{{"-no_guess"}, .Not_Ours, {}, ""},
		// For facts.fact_from_flag, and those that not every program has.
		{{"-entry=0x10"}, .Not_Ours, {}, ""},
		{{"-no-heuristic"}, .Not_Ours, {}, ""},
		{{"-replace-binary"}, .Not_Ours, {}, ""},
		{{"-forget=all"}, .Not_Ours, {}, ""},
		{{"-import=a"}, .Not_Ours, {}, ""},
	}
	for c in cases {
		o: session.Open_Options
		for arg, i in c.args {
			result, earlier := session.parse_open_flag(&o, arg)
			last := i == len(c.args) - 1
			testing.expectf(t, result == (last ? c.result : .Handled), "%v: %s gives %v", c.args, arg, result)
			if !last do continue
			sb := strings.builder_make(context.temp_allocator)
			session.write_flag_error(&sb, result, arg, earlier)
			testing.expect_value(t, strings.to_string(sb), c.text)
		}
		same := o.binary_path == c.o.binary_path && o.state_path == c.o.state_path && o.device == c.o.device
		same &&= o.overrides == c.o.overrides && o.options == c.o.options
		same &&= !o.state_must_exist && !o.replace_binary && o.forget == nil && o.binary == nil
		testing.expectf(t, same, "%v gives %v", c.args, o)
	}

	// The same for the flags of a single program.
	name: string
	result, _ := session.parse_file_flag(&name, "-jsonx=a", "-json=")
	testing.expect(t, result == .Not_Ours && name == "", "another flag")
	result, _ = session.parse_file_flag(&name, "-json=a", "-json=")
	testing.expect(t, result == .Handled && name == "a", "not set")
	earlier: string
	result, earlier = session.parse_file_flag(&name, "-json=b", "-json=")
	testing.expect(t, result == .Given_Twice && earlier == "a" && name == "a", "given twice")
}

// --- listing, forgetting, exporting and importing decisions ---------------------------------

@(private = "file")
decisions_text :: proc(s: ^session.Session) -> string {
	sb := strings.builder_make(context.temp_allocator)
	session.write_decisions(&sb, s)
	return strings.to_string(sb)
}

@(private = "file")
decisions_json :: proc(t: ^testing.T, s: ^session.Session, loc := #caller_location) -> string {
	data, err := session.decisions_to_json(s, context.temp_allocator)
	no_error(t, err, loc)
	return string(data)
}

@(private = "file")
fact_flag :: proc(t: ^testing.T, s: ^session.Session, arg: string, loc := #caller_location) {
	flag, err := facts.fact_from_flag(arg)
	testing.expect_value(t, err, facts.Cli_Error.None, loc = loc)
	testing.expect_value(t, session.apply_flag(s, flag), facts.Error.None, loc = loc)
}

// Every kind of fact and subject, a disabled fact, suppressions of every subject and all sources. Two
// facts and a suppression are on 0x100, as code, function and call site.
@(private = "file")
ALL_DECISIONS :: `{
	"holodec_project": 1,
	"facts": [
		{"kind": "Function_Entry", "subject": "code", "addr": "0x0028", "entry": true, "name": "fib", "size": "0x20"},
		{"kind": "Function_Entry", "subject": "code", "addr": "0x0100", "entry": false, "note": "line 1\nline 2"},
		{"kind": "No_Return", "subject": "function", "addr": "0x0106", "no_return": true, "disabled": true},
		{"kind": "Jump_Targets", "subject": "code", "addr": "0x0200", "targets": ["0x0210"], "complete": false},
		{"kind": "Call_Target", "subject": "call_site", "addr": "0x0204", "targets": ["0x0028"], "complete": true},
		{"kind": "Location_Value", "subject": "global", "reg": "r1", "value": "0x0", "note": "avr-gcc ABI"},
		{"kind": "Location_Value", "subject": "code", "addr": "0x0040", "space": "dmem", "loc_addr": "0x0060", "loc_size": 2, "value": "0x1234"},
		{"kind": "Stack_Delta", "subject": "call_site", "addr": "0x0100", "delta": 0}
	],
	"suppressed": [
		{"kind": "Location_Value", "subject": "global", "reg": "r2", "source": "Calling_Convention"},
		{"kind": "Function_Entry", "subject": "code", "addr": "0x0068", "source": "Binary_Metadata"},
		{"kind": "Function_Entry", "subject": "code", "addr": "0x0068", "source": "Heuristic"},
		{"kind": "No_Return", "subject": "function", "addr": "0x0100", "source": "Proven"},
		{"kind": "Call_Target", "subject": "call_site", "addr": "0x0300", "source": "Heuristic"}
	],
	"disabled_sources": ["Heuristic", "Calling_Convention", "Binary_Metadata", "Proven", "User"]
}
`

@(private = "file")
all_decisions_project :: proc() -> project.Contents {
	@(static, rodata) overrides := [?]string{"pc3", "no_isa_check"}
	@(static, rodata) options := [?]string{"no_default_entry", "no_guess"}
	c := project_with("atmega2560", overrides[:], options[:])
	c.decisions = transmute([]u8)string(ALL_DECISIONS)
	return c
}

// The exact text, and every flag in it removes its line, and only the lines that end with it.
@(test)
session_decisions_text :: proc(t: ^testing.T) {
	PROJECT :: "build/session_decisions.holodec"
	OTHER :: "build/a1b2_session_decisions"
	defer remove_files(PROJECT, OTHER)
	TEXT :: `device atmega2560  -forget=device
override -pc3  -forget=device
override -no-isa-check  -forget=device
no default entry  -forget=no-default-entry
no guesses  -forget=no-guess
Location_Value global r1: value 0x0 (avr-gcc ABI)  -forget=global
Function_Entry 0x0028: entry fib (32 bytes)  -forget=0x0028
Location_Value 0x0040 [dmem 0x0060, 2 bytes]: value 0x1234  -forget=0x0040
Function_Entry 0x0100: not an entry (line 1\x0aline 2)  -forget=0x0100
Jump_Targets 0x0200: targets 0x0210 (maybe more)  -forget=0x0200
No_Return function 0x0106: disabled: does not return  -forget=0x0106
Stack_Delta call 0x0100: stack delta 0  -forget=0x0100
Call_Target call 0x0204: targets 0x0028 (complete)  -forget=0x0204
suppressed: Location_Value global r2 from Calling_Convention  -forget=global
suppressed: Function_Entry 0x0068 from Heuristic  -forget=0x0068
suppressed: Function_Entry 0x0068 from Binary_Metadata  -forget=0x0068
suppressed: No_Return function 0x0100 from Proven  -forget=0x0100
suppressed: Call_Target call 0x0300 from Heuristic  -forget=0x0300
disabled source: Heuristic  -forget=no-heuristic
disabled source: Calling_Convention  -forget=no-calling-convention
disabled source: Binary_Metadata  -forget=no-binary-metadata
disabled source: Proven  -forget=no-proven
disabled source: User  -forget=no-user
`
	want, _ := strings.replace_all(TEXT, "\r", "", context.temp_allocator)
	// The same under any file name: git makes one up.
	for path in ([?]string{PROJECT, OTHER}) {
		make_project(t, path, all_decisions_project())
		s := open_ok(t, {binary_path = path})
		if s == nil do return
		defer session.close(s)
		expect_same_text(t, decisions_text(s), want, "decisions")
	}
	lines := strings.split_lines(strings.trim_suffix(want, "\n"), context.temp_allocator)
	for line in lines {
		at := strings.last_index(line, "  -forget=")
		flag := line[at:]
		what, ok := session.forget_from_word(flag[len("  -forget="):])
		testing.expectf(t, ok, "not a flag: %s", line)
		s := open_ok(t, {binary_path = PROJECT, forget = {what}})
		if s == nil do return
		defer session.close(s)
		left := strings.builder_make(context.temp_allocator)
		for other in lines do if !strings.has_suffix(other, flag) do fmt.sbprintln(&left, other)
		expect_same_text(t, decisions_text(s), strings.to_string(left), line)
	}

	// Entries of the file, guesses and claims are no decisions.
	s := open_ok(t, {binary = INETSEC})
	if s == nil do return
	defer session.close(s)
	update_ok(t, s)
	testing.expect_value(t, decisions_text(s), "")
}

@(test)
session_forget_words :: proc(t: ^testing.T) {
	words := [?]struct { word: string, f: session.Forget }{
		{"0x0100", {kind = .Address, addr = 0x100}},
		{"0x12345", {kind = .Address, addr = 0x12345}},
		{"global", {kind = .Global}},
		{"device", {kind = .Device}},
		{"no-default-entry", {kind = .Option, option = .No_Default_Entry}},
		{"no-guess", {kind = .Option, option = .No_Guesses}},
		{"no-heuristic", {kind = .Source, source = .Heuristic}},
		{"no-calling-convention", {kind = .Source, source = .Calling_Convention}},
		{"no-binary-metadata", {kind = .Source, source = .Binary_Metadata}},
		{"no-proven", {kind = .Source, source = .Proven}},
		{"no-user", {kind = .Source, source = .User}},
		{"all", {kind = .All}},
	}
	known := strings.builder_make(context.temp_allocator)
	session.write_forget_words(&known)
	for w in words {
		f, ok := session.forget_from_word(w.word)
		testing.expectf(t, ok && f == w.f, "%s gives %v", w.word, f)
		sb := strings.builder_make(context.temp_allocator)
		session.write_forget(&sb, f)
		testing.expect_value(t, strings.to_string(sb), w.word)
		if f.kind != .Address do testing.expectf(t, strings.contains(strings.to_string(known), w.word), "%s is not listed", w.word)
	}
	f, ok := session.forget_from_word("256")
	testing.expect(t, ok && f == session.Forget{kind = .Address, addr = 256}, "decimal addresses")
	for bad in ([?]string{"", "0x", "pc3", "Device", "no_guess", "-no-guess", "options", "0x100 "}) {
		_, ok = session.forget_from_word(bad)
		testing.expectf(t, !ok, "%q is accepted", bad)
	}
}

// What is not saved cannot be forgotten, one save makes it last, and `all` leaves nothing.
@(test)
session_forget_each_kind :: proc(t: ^testing.T) {
	PROJECT :: "build/session_forget.holodec"
	defer remove_files(PROJECT)
	make_project(t, PROJECT, fibrec_project())
	for word in ([?]string{
		"0x0028", "global", "device", "no-default-entry", "no-guess", "no-heuristic", "no-calling-convention",
		"no-binary-metadata", "no-proven", "no-user", "all",
	}) {
		f, _ := session.forget_from_word(word)
		// It is about what is saved, so the same thing given on the command line does not count.
		open_fails(t, {binary_path = PROJECT, forget = {f}, device = "avr5", overrides = {pc3 = true}, options = {.No_Guesses, .No_Default_Entry}},
			.Not_Saved, fmt.tprintf("%s: nothing is saved that -forget=%s would remove", PROJECT, word))
	}
	{
		// What is given counts all the same.
		make_project(t, PROJECT, all_decisions_project())
		s := open_ok(t, {binary_path = PROJECT, forget = {{kind = .Option, option = .No_Guesses}}, options = {.No_Guesses}})
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, s.options, session.Options{.No_Default_Entry, .No_Guesses})
		testing.expect_value(t, s.state_options, session.Options{.No_Default_Entry})
	}
	all := []session.Forget{{kind = .All}}
	open_fails(t, {binary = FIBREC_ELF, forget = all}, .No_State_File, "no state file: its name is not given")
	open_fails(t, {binary = FIBREC_ELF, state_path = "build/session_no_such.holodec", forget = all}, .State,
		"build/session_no_such.holodec: file not found: Not_Exist")

	make_project(t, PROJECT, all_decisions_project())
	{
		// Twice the same is fine. One of several that is not saved refuses all.
		s := open_ok(t, {binary_path = PROJECT, forget = {{addr = 0x28}, {addr = 0x28}, {kind = .Option, option = .No_Guesses}, {kind = .Source, source = .User}}})
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, s.state_facts, 7)
		testing.expect_value(t, s.options, session.Options{.No_Default_Entry})
		testing.expect_value(t, s.state_options, session.Options{.No_Default_Entry})
		open_fails(t, {binary_path = PROJECT, forget = {{addr = 0x28}, {addr = 0x2a}}}, .Not_Saved,
			PROJECT + ": nothing is saved that -forget=0x002a would remove")
	}
	{
		s := open_ok(t, {binary_path = PROJECT, forget = all})
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, decisions_text(s), "")
		testing.expect_value(t, s.state_facts, 0)
		expect_saved(t, PROJECT, "atmega2560", {"pc3", "no_isa_check"}, {"no_default_entry", "no_guess"}) // not yet
		// As if there had never been any.
		plain := open_ok(t, {binary = INETSEC})
		if plain == nil do return
		defer session.close(plain)
		update_ok(t, s)
		update_ok(t, plain)
		expect_same_text(t, results_text(s), results_text(plain), "results")
		no_error(t, session.save(s))
	}
	expect_saved(t, PROJECT, "", {}, {})
	s := open_ok(t, {binary_path = PROJECT})
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, decisions_json(t, s), NO_DECISIONS)
	open_fails(t, {binary_path = PROJECT, forget = all}, .Not_Saved, PROJECT + ": nothing is saved that -forget=all would remove")
}

@(test)
session_forget_device_before_a_new_one :: proc(t: ^testing.T) {
	PROJECT :: "build/session_forget_device.holodec"
	defer remove_files(PROJECT)
	forget := []session.Forget{{kind = .Device}}
	cases := [?]struct { device: string, overrides: []string, o: session.Open_Options, want: string }{
		{"atmega2560", {"pc3"}, {}, "unknown"},
		{"atmega2560", {}, {device = "atmega328p"}, "atmega328p"},
		{"atmega2560", {"pc3"}, {overrides = {eind = true}}, "unknown"},
		{"", {"pc3"}, {}, "unknown"}, // the only way to drop an override
	}
	for c in cases {
		make_project(t, PROJECT, project_with(c.device, c.overrides, {"no_guess"}))
		o := c.o
		o.binary_path, o.forget = PROJECT, forget
		s := open_ok(t, o)
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, s.cfg.profile.name, c.want)
		testing.expect_value(t, s.overrides, c.o.overrides)
		testing.expect(t, !s.state_device && s.state_overrides == avr.Overrides{}, "still from the project")
		testing.expect_value(t, s.options, session.Options{.No_Guesses})
	}
}

// A project that does not open can be mended by forgetting what is wrong with it, not anything else.
@(test)
session_forget_repairs_a_project :: proc(t: ^testing.T) {
	PROJECT :: "build/session_forget_repairs.holodec"
	OLD :: PROJECT + ".json"
	defer remove_files(PROJECT, OLD)
	device, all := session.Forget{kind = .Device}, session.Forget{kind = .All}
	bad_facts := project_with("", {}, {}) // nothing else to forget
	bad_facts.decisions = transmute([]u8)string(`{"holodec_project": 1, "facts": [{"kind": "Nope"}]}`)
	cases := [?]struct { c: project.Contents, by_device: bool }{
		{project_with("nope", {}, {}), true},
		{project_with("avr5", {"nope"}, {}), true},
		{project_with("avr5", {}, {"nope"}), false},
		{bad_facts, false},
	}
	for c in cases {
		make_project(t, PROJECT, c.c)
		for forget in ([?]session.Forget{device, all}) {
			s, err := session.open({binary_path = PROJECT, forget = {forget}})
			defer session.close(s)
			defer session.error_destroy(&err)
			testing.expect_value(t, err.kind, forget == all || c.by_device ? session.Error_Kind.None : .State)
			if s != nil do testing.expect_value(t, decisions_text(s), "")
		}
	}

	// An old JSON file, too. It stays, and the project has none of it.
	remove_files(PROJECT)
	testing.expect_value(t, os.write_entire_file(OLD, bad_facts.decisions), nil)
	open_fails(t, {binary = FIBREC_ELF, state_path = PROJECT, forget = {device}}, .State, OLD + ": facts[0]: unknown fact kind (field kind)")
	s := open_ok(t, {binary = FIBREC_ELF, state_path = PROJECT, forget = {all}})
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, decisions_text(s), "")
	no_error(t, session.save(s))
	testing.expect_value(t, file_text(t, OLD), string(bad_facts.decisions))
	expect_saved(t, PROJECT, "", {}, {})
}

// In an open session, as a server does it.
@(test)
session_forget_address :: proc(t: ^testing.T) {
	PROJECT :: "build/session_forget_address.holodec"
	defer remove_files(PROJECT)
	make_project(t, PROJECT, all_decisions_project())
	s := open_ok(t, {binary_path = PROJECT})
	want := open_ok(t, {binary_path = PROJECT, forget = {{addr = 0x100}}})
	defer session.close(s)
	defer session.close(want)
	if s == nil || want == nil do return
	testing.expect(t, session.forget_address(s, 0x100), "nothing found")
	testing.expect(t, !session.forget_address(s, 0x100), "still something there")
	testing.expect_value(t, decisions_json(t, s), decisions_json(t, want))
}

// -export writes what save would, and importing that gives the same again.
@(test)
session_export_import_round_trip :: proc(t: ^testing.T) {
	PROJECT :: "build/session_export.holodec"
	EXPORT :: "build/session_export.json"
	remove_files(PROJECT, EXPORT)
	defer remove_files(PROJECT, EXPORT)
	s := open_ok(t, {binary = INETSEC, state_path = PROJECT})
	if s == nil do return
	defer session.close(s)
	no_error(t, session.import_decisions(s, transmute([]u8)string(ALL_DECISIONS)))
	fact_flag(t, s, "-noreturn=0x54") // not saved yet, but in effect
	no_error(t, session.export_decisions(s, EXPORT))
	no_error(t, session.save(s))
	c, seen, err := project.read(PROJECT, context.temp_allocator)
	defer project.seen_destroy(&seen, context.temp_allocator)
	testing.expect_value(t, err.kind, project.Error_Kind.None)
	testing.expect(t, strings.contains(string(c.decisions), "0x0054"), "the new fact is missing")
	testing.expect_value(t, file_text(t, EXPORT), string(c.decisions))

	other := open_ok(t, {binary = FIBREC_ELF}) // JSON does not say for which binary it is
	if other == nil do return
	defer session.close(other)
	no_error(t, session.import_file(other, EXPORT))
	testing.expect_value(t, decisions_json(t, other), string(c.decisions))

	// Nothing is replaced, and a failed export leaves nothing.
	err_exists := session.export_decisions(other, PROJECT)
	expect_error(t, err_exists, .Export, PROJECT + ": file exists already and is not replaced; remove it or give another name")
	expect_saved(t, PROJECT, "", {}, {})
	expect_error(t, session.export_decisions(other, "build/session_no_such_dir/a.json"), .Export, "cannot write build/session_no_such_dir/a.json: Not_Exist")
	testing.expect_value(t, session.set_fact(other, entry_key(0x20), ENTRY, "\xff"), facts.Error.None)
	remove_files(EXPORT)
	expect_error(t, session.export_decisions(other, EXPORT), .Export, EXPORT + ": facts[1]: cannot encode JSON (field note)")
	testing.expect(t, !os.exists(EXPORT), "a failed export left a file")
}

// More decisions than a project may have: nothing is written, and such a project still opens without them.
@(test)
session_too_many_values :: proc(t: ^testing.T) {
	PROJECT :: "build/session_too_many_values.holodec"
	EXPORT :: "build/session_too_many_values.json"
	TEXT :: "too many values (at most 262144)"
	remove_files(PROJECT, EXPORT)
	defer remove_files(PROJECT, EXPORT)
	s := open_ok(t, {binary = FIBREC_ELF, state_path = PROJECT})
	if s == nil do return
	defer session.close(s)
	addrs := make([]u64, facts.PROJECT_VALUES_MAX)
	defer delete(addrs)
	for &addr, i in addrs do addr = u64(i)
	key := facts.make_key(.Jump_Targets, facts.code(0x10))
	testing.expect_value(t, session.set_fact(s, key, facts.Targets{addrs = addrs, complete = true}), facts.Error.None)
	expect_error(t, session.save(s), .State, PROJECT + ": " + TEXT)
	expect_error(t, session.export_decisions(s, EXPORT), .Export, EXPORT + ": " + TEXT)
	testing.expect(t, !os.exists(PROJECT) && !os.exists(EXPORT), "something was written")
	data, err := session.decisions_to_json(s)
	testing.expect(t, data == nil)
	testing.expect_value(t, err.project.kind, facts.Project_Error_Kind.Too_Many_Values)
	expect_error(t, err, .Export, "the decisions: " + TEXT)

	many := strings.repeat("[", facts.PROJECT_VALUES_MAX)
	defer delete(many)
	expect_error(t, session.import_decisions(s, transmute([]u8)many), .Import, "the decisions: " + TEXT)
	c := fibrec_project()
	c.decisions = transmute([]u8)many
	make_project(t, PROJECT, c)
	open_fails(t, {binary_path = PROJECT}, .State, PROJECT + ": decisions.json: " + TEXT)
	mended := open_ok(t, {binary_path = PROJECT, forget = {{kind = .All}}})
	if mended == nil do return
	defer session.close(mended)
	no_error(t, session.save(mended))
	expect_saved(t, PROJECT, "", {}, {})
}

// Nor more bytes than a project or an import may have. Their own limits are tested in
// session_import_of_a_bad_file_changes_nothing and container_limits. Each \x01 is six bytes of JSON, so there is less work than with a plain note.
@(test)
session_decisions_too_large :: proc(t: ^testing.T) {
	EXPORT :: "build/session_decisions_too_large.json"
	remove_files(EXPORT)
	defer remove_files(EXPORT)
	s := open_ok(t, {binary = FIBREC_ELF})
	if s == nil do return
	defer session.close(s)

	testing.expect_value(t, session.set_fact(s, entry_key(0x20), ENTRY, "x"), facts.Error.None)
	small, small_err := session.decisions_to_json(s)
	no_error(t, small_err)
	defer delete(small)
	room := project.DECISIONS_MAX - len(small) + 1
	head := strings.repeat("x", room % 6 + 1)
	defer delete(head)
	tail := strings.repeat("\x01", room / 6)
	defer delete(tail)
	note := strings.concatenate({head, tail}) // one byte too many
	defer delete(note)

	testing.expect_value(t, session.set_fact(s, entry_key(0x20), ENTRY, note[1:]), facts.Error.None)
	data, json_err := session.decisions_to_json(s)
	defer delete(data)
	no_error(t, json_err)
	testing.expect_value(t, len(data), project.DECISIONS_MAX)

	testing.expect_value(t, session.set_fact(s, entry_key(0x20), ENTRY, note), facts.Error.None)
	err := session.export_decisions(s, EXPORT)
	testing.expect_value(t, err.container.kind, project.Error_Kind.Too_Large)
	expect_error(t, err, .Export, EXPORT + ": too large (more than 16777216 bytes)")
	testing.expect(t, !os.exists(EXPORT), "a refused export left a file")
}

// The file is closed: on Windows package project does not open a file that is open for writing.
@(test)
session_export_closes_the_file :: proc(t: ^testing.T) {
	EXPORT :: "build/session_export_closed.json"
	remove_files(EXPORT)
	defer remove_files(EXPORT)
	s := open_ok(t, {binary = FIBREC_ELF})
	if s == nil do return
	defer session.close(s)
	no_error(t, session.export_decisions(s, EXPORT))
	_, _, err := project.read(EXPORT)
	testing.expect_value(t, err.kind, project.Error_Kind.Not_A_Project)
	// The name is free again as soon as it is removed.
	testing.expect_value(t, os.remove(EXPORT), nil)
	no_error(t, session.export_decisions(s, EXPORT))
}

// Asked before a save, which must not happen if the export is refused then.
@(test)
session_check_export :: proc(t: ^testing.T) {
	BIN :: "build/session_check_export.hex"
	PROJECT :: BIN + ".holodec"
	OTHER :: "build/session_check_export_other.holodec"
	PLAIN :: "build/session_check_export.project"
	FREE :: "build/session_check_export.json"
	remove_files(PROJECT, PROJECT + ".json", OTHER, OTHER + ".json", PLAIN, FREE)
	defer remove_files(BIN, PROJECT, PROJECT + ".json", OTHER, OTHER + ".json", PLAIN, FREE)
	testing.expect_value(t, os.write_entire_file(BIN, INETSEC), nil)
	TAKEN :: "%s: a later run would use a file of this name as the project; give another name"
	EXISTS :: "%s: file exists already and is not replaced; remove it or give another name"
	SAVING :: "%s: saving the project uses and removes a file of this name; give another name"

	refused :: proc(t: ^testing.T, s: ^session.Session, path, text: string, loc := #caller_location) {
		want := fmt.tprintf(text, path)
		expect_error(t, session.check_export(s, path), .Export, want, loc)
		expect_error(t, session.export_decisions(s, path), .Export, want, loc)
	}
	for state in ([?]string{"", PROJECT, OTHER, PLAIN}) {
		s := open_ok(t, {binary_path = BIN, state_path = state})
		if s == nil do return
		defer session.close(s)
		for saved in ([?]bool{false, true}) {
			if saved do no_error(t, session.save(s)) // still the same text, not to remove it
			for path in ([?]string{PROJECT, PROJECT + ".json", "./build/../" + PROJECT, "build//session_check_export.hex.holodec.json"}) {
				refused(t, s, path, TAKEN)
			}
			if state != "" do refused(t, s, state, TAKEN)
			if state == OTHER do refused(t, s, OTHER + ".json", TAKEN)
			for suffix in ([?]string{"-temp", "-journal", "-lock"}) {
				refused(t, s, fmt.tprintf("%s%s", PROJECT, suffix), SAVING)
				refused(t, s, fmt.tprintf("./build/../%s%s", PROJECT, suffix), SAVING)
				if state != "" do refused(t, s, fmt.tprintf("%s%s", state, suffix), SAVING)
			}
			when ODIN_OS == .Windows {
				refused(t, s, `BUILD\Session_Check_Export.HEX.holodec.JSON`, TAKEN)
				refused(t, s, `BUILD\Session_Check_Export.HEX.holodec-TEMP`, SAVING)
			}
		}
		refused(t, s, BIN, EXISTS)
		refused(t, s, "build", EXISTS)
		refused(t, s, "build/session_no_such_dir/a.json", "cannot write %s: Not_Exist")
		// Only the check: it leaves nothing. Names that are only similar are fine.
		for path in ([?]string{FREE, OTHER + ".json2", PLAIN + ".json"}) do no_error(t, session.check_export(s, path))
		if state != OTHER do no_error(t, session.check_export(s, OTHER + ".json"))
		testing.expect(t, !os.exists(FREE), "the check made the file")
		when ODIN_OS == .Windows {
			// A stream of a file that is not there would make that file.
			STREAM :: "%s: a file name cannot have a colon in it; give another name"
			remove_files(PROJECT)
			full, _ := os.get_absolute_path(PROJECT, context.temp_allocator)
			for path in ([?]string{PROJECT + ":x", PROJECT + "::$DATA", FREE + ":x", "build::$INDEX_ALLOCATION/session_check_export.json",
				fmt.tprintf("%s:x", full), fmt.tprintf(`\\?\%s:x`, full), fmt.tprintf("//./%s:x", full)}) {
				refused(t, s, path, STREAM)
			}
			testing.expect(t, !os.exists(PROJECT) && !os.exists(FREE), "a refused export left a file")
			// The colon of a drive is fine, however the path is written.
			free, _ := os.get_absolute_path(FREE, context.temp_allocator)
			for path in ([?]string{free, fmt.tprintf(`\\?\%s`, free), fmt.tprintf(`\\.\%s`, free), fmt.tprintf("//?/%s", free),
				fmt.tprintf("%s%s", free[:2], FREE)}) { // the last: C:build/..., from the current folder of the drive
				no_error(t, session.export_decisions(s, path))
				testing.expectf(t, os.exists(FREE), "%s was not written", path)
				remove_files(FREE)
			}
		}
		no_error(t, session.export_decisions(s, FREE))
		refused(t, s, FREE, EXISTS)
		remove_files(FREE, PROJECT, OTHER, PLAIN)
	}

	// The project alone.
	make_project(t, PROJECT, fibrec_project())
	s := open_ok(t, {binary_path = PROJECT})
	if s == nil do return
	defer session.close(s)
	refused(t, s, PROJECT, TAKEN)
	refused(t, s, PROJECT + ".json", TAKEN)
	no_error(t, session.check_export(s, FREE))

	when ODIN_OS == .Windows { // a save to "p.holodec." uses p.holodec-temp
		dotted := open_ok(t, {binary_path = BIN, state_path = OTHER + "."})
		if dotted == nil do return
		defer session.close(dotted)
		refused(t, dotted, OTHER + "-temp", SAVING)
	}
}

// Old decisions at the name of the project: they must be moved out of the way first, and then the
// advice works.
@(test)
session_old_file_at_the_name_of_the_project :: proc(t: ^testing.T) {
	BIN :: "build/session_in_the_way.hex"
	PROJECT :: BIN + ".holodec"
	RENAMED :: BIN + ".json"
	OTHER :: "build/session_in_the way2.holodec"
	UPPER :: "build/session_in_the_way3.HOLODEC"
	remove_files(RENAMED, OTHER, UPPER)
	defer remove_files(BIN, PROJECT, RENAMED, OTHER, UPPER)
	testing.expect_value(t, os.write_entire_file(BIN, FIBREC_ELF), nil)
	testing.expect_value(t, os.write_entire_file(PROJECT, OLD_DOCUMENT), nil)
	testing.expect_value(t, os.write_entire_file(OTHER, OLD_DOCUMENT), nil)
	testing.expect_value(t, os.write_entire_file(UPPER, OLD_DOCUMENT), nil)
	TEXT :: ": an old project file (JSON) is only read, never changed; to save its decisions in a project, rename it, e.g. to "
	{
		s := open_ok(t, {binary_path = BIN})
		other := open_ok(t, {binary_path = BIN, state_path = OTHER})
		defer session.close(s)
		defer session.close(other)
		if s == nil || other == nil do return
		expect_error(t, session.save(s), .State_Old, PROJECT + TEXT + RENAMED + ", and add -import=" + RENAMED)
		expect_error(t, session.save(other), .State_Old, OTHER + TEXT +
			`build/session_in_the way2.json, and add -import="build/session_in_the way2.json"`)
	}
	{
		s := open_ok(t, {binary_path = BIN, state_path = UPPER})
		if s == nil do return
		defer session.close(s)
		expect_error(t, session.save(s), .State_Old, UPPER + TEXT + "build/session_in_the_way3.json, and add -import=build/session_in_the_way3.json")
	}
	when ODIN_OS == .Windows { // the same file as PROJECT, but without the suffix
		DOT :: PROJECT + "."
		dotted := open_ok(t, {binary_path = BIN, state_path = DOT})
		if dotted == nil do return
		defer session.close(dotted)
		expect_error(t, session.save(dotted), .State_Old, DOT + TEXT + DOT + ".json, and add -import=" + DOT + ".json")
	}
	testing.expect_value(t, os.rename(PROJECT, RENAMED), nil)
	s := open_ok(t, {binary_path = BIN})
	if s == nil do return
	defer session.close(s)
	no_error(t, session.import_file(s, RENAMED))
	no_error(t, session.save(s))
	testing.expect_value(t, s.state_path, PROJECT)
	testing.expect_value(t, len(facts.user_facts(&s.fs, context.temp_allocator)), 7)
}

// A line is always one line that shows what is in it, and the names and notes in it cannot pass for
// anything else.
@(test)
session_decisions_text_escapes :: proc(t: ^testing.T) {
	s := open_ok(t, {binary = FIBREC_ELF})
	if s == nil do return
	defer session.close(s)
	cases := [?]struct { note, want: string }{
		{"a\nb\tc\x00\x1f\x7f~", `a\x0ab\x09c\x00\x1f\x7f~`},
		{`a\x0ab \`, `a\\x0ab \\`}, // not a line end
		{"\u0080\u009f\u00a0\u00e4\u20ac", "\\u0080\\u009f\u00a0\u00e4\u20ac"},
		{"\u061c\u200e\u200f\u2028\u202e\u2066\u2069", `\u061c\u200e\u200f\u2028\u202e\u2066\u2069`},
		{"\u200d\u2027\u202f\u2065\u206a\ufffd", "\u200d\u2027\u202f\u2065\u206a\ufffd"},
		{"\xff\xc3", `\xff\xc3`},
	}
	for c in cases {
		testing.expect_value(t, session.set_fact(s, entry_key(0x20), ENTRY, c.note), facts.Error.None)
		testing.expect_value(t, decisions_text(s), fmt.tprintf("Function_Entry 0x0020: entry (%s)  -forget=0x0020\n", c.want))
	}
	denied := facts.Entry_Info{is_entry = false, name = "old\n", size = 4}
	testing.expect_value(t, session.set_fact(s, entry_key(0x20), denied), facts.Error.None)
	testing.expect_value(t, decisions_text(s), "Function_Entry 0x0020: not an entry, name old\\x0a (4 bytes)  -forget=0x0020\n")
}

// The session is then the same as one opened with the imported decisions, whatever it had before, and
// the store they came from is gone.
@(test)
session_import_replaces_and_keeps_the_device :: proc(t: ^testing.T) {
	PROJECT :: "build/session_import.holodec"
	SOURCE :: "build/session_import_source.holodec"
	defer remove_files(PROJECT, SOURCE)
	NEW :: `{"holodec_project": 1, "facts": [
		{"kind": "Function_Entry", "subject": "code", "addr": "0x0754", "entry": true, "name": "stop", "note": "by hand"},
		{"kind": "Jump_Targets", "subject": "code", "addr": "0x0200", "targets": ["0x0210", "0x0220"], "complete": true}
	], "suppressed": [{"kind": "No_Return", "subject": "function", "addr": "0x0754", "source": "Proven"}]}`
	c := all_decisions_project()
	make_project(t, PROJECT, c)
	c.decisions = transmute([]u8)string(NEW)
	make_project(t, SOURCE, c)
	want := open_ok(t, {binary_path = SOURCE})
	if want == nil do return
	defer session.close(want)
	fact_flag(t, want, "-noentry=0x58")
	update_ok(t, want)

	from_file :: proc(s: ^session.Session) -> session.Error { return session.import_file(s, SOURCE) }
	from_data :: proc(s: ^session.Session) -> session.Error { return session.import_decisions(s, transmute([]u8)string(NEW)) }
	for load, i in ([?]proc(s: ^session.Session) -> session.Error{from_file, from_data}) {
		s := open_ok(t, {binary_path = PROJECT})
		if s == nil do return
		defer session.close(s)
		if i == 1 do update_ok(t, s) // also with results that are there
		no_error(t, load(s))
		testing.expect_value(t, len(s.analysis.fns.list), 0) // as after open
		testing.expect_value(t, s.fresh_facts, nil) // counted anew, see update
		fact_flag(t, s, "-noentry=0x58")
		update_ok(t, s)
		testing.expect_value(t, s.fresh_facts, len(s.fs.facts))
		listing := strings.builder_make(context.temp_allocator)
		session.write_listing(&listing, s)
		testing.expect(t, strings.contains(strings.to_string(listing), "\n; project: " + PROJECT + " (facts replaced by an import, no default entry, no guesses)\n"), "wrong project line")
		expect_same_text(t, decisions_text(s), decisions_text(want), "decisions") // with device and options
		expect_same_text(t, results_text(s), results_text(want), "results")
		expect_same_text(t, facts_text(s), facts_text(want), "facts")
		testing.expect(t, s.analysis.no_guesses, "an option is lost")
		if i == 1 do continue
		expect_saved(t, PROJECT, "atmega2560", {"pc3", "no_isa_check"}, {"no_default_entry", "no_guess"})
		no_error(t, session.save(s))
		again := open_ok(t, {binary_path = PROJECT})
		if again == nil do return
		defer session.close(again)
		expect_same_text(t, decisions_text(again), decisions_text(want), "saved decisions")
	}
}

@(test)
session_import_of_a_bad_file_changes_nothing :: proc(t: ^testing.T) {
	PROJECT :: "build/session_bad_import.holodec"
	FILE :: "build/session_bad_import.json"
	OTHER :: "build/session_bad_import2.holodec"
	defer remove_files(PROJECT, FILE, OTHER)
	c := all_decisions_project()
	make_project(t, PROJECT, c)
	s := open_ok(t, {binary_path = PROJECT, options = {}})
	if s == nil do return
	defer session.close(s)
	session.set_source_enabled(s, .User, true)
	session.set_source_enabled(s, .Binary_Metadata, true)
	update_ok(t, s)
	before, results, n := decisions_json(t, s), results_text(s), len(s.fs.facts)

	cases := [?]struct { data, text: string }{
		{"", "not valid JSON"},
		{"hello", "not valid JSON"},
		{"[1]", "not a holodec project (expected a JSON object)"},
		{`{"holodec_project": 2}`, "unsupported holodec_project version (expected 1) (field holodec_project)"},
		// The first entry is fine, and must not be used either.
		{`{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": "0x20", "entry": true}, {"kind": "Nope"}]}`,
			"facts[1]: unknown fact kind (field kind)"},
		{`{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": "0x20", "entry": true}], "disabled_sources": ["X"]}`,
			"disabled_sources[0]: unknown source"},
	}
	for bad in cases {
		testing.expect_value(t, os.write_entire_file(FILE, bad.data), nil)
		expect_error(t, session.import_file(s, FILE), .Import, fmt.tprintf("%s: %s", FILE, bad.text))
		expect_error(t, session.import_decisions(s, transmute([]u8)bad.data), .Import, fmt.tprintf("the decisions: %s", bad.text))
	}
	make_large_file(t, FILE, "{", project.DECISIONS_MAX + 1)
	expect_error(t, session.import_file(s, FILE), .Import, FILE + ": too large (more than 16777216 bytes)")
	make_large_file(t, FILE, "[", project.DECISIONS_MAX + 1) // read like a binary, but still no JSON to parse
	expect_error(t, session.import_file(s, FILE), .Import, FILE + ": too large (more than 16777216 bytes)")
	large := make([]u8, project.DECISIONS_MAX + 1)
	defer delete(large)
	expect_error(t, session.import_decisions(s, large), .Import, "the decisions: too large (more than 16777216 bytes)")
	expect_error(t, session.import_decisions(s, large[1:]), .Import, "the decisions: not valid JSON")
	expect_error(t, session.import_file(s, "build"), .Import, "build: is a folder, not a file")
	expect_error(t, session.import_file(s, "build/session_no_such.json"), .Import, "build/session_no_such.json: file not found: Not_Exist")
	testing.expect_value(t, os.write_entire_file(FILE, "PK\x03\x04 and no more"), nil)
	expect_error(t, session.import_file(s, FILE), .Import, FILE + ": not a holodec project, or damaged: End_Not_Found")
	c.decisions = transmute([]u8)cases[4].data
	make_project(t, OTHER, c)
	expect_error(t, session.import_file(s, OTHER), .Import, OTHER + ": decisions.json: facts[1]: unknown fact kind (field kind)")
	make_project(t, OTHER, fibrec_project())
	expect_error(t, session.import_file(s, OTHER), .Binary_Changed, OTHER +
		" is a project for another binary, so its addresses may be wrong here: to use its decisions anyway, -export them from it and import that file")

	testing.expect_value(t, decisions_json(t, s), before)
	testing.expect_value(t, len(s.fs.facts), n)
	expect_same_text(t, results_text(s), results, "results") // still there, without an update
}

// What the text of .State_Old says works.
@(test)
session_import_reads_an_old_project_file :: proc(t: ^testing.T) {
	OLD :: "build/session_import_old.json"
	NEW :: "build/session_import_old.holodec"
	remove_files(NEW)
	defer remove_files(OLD, NEW)
	testing.expect_value(t, os.write_entire_file(OLD, OLD_DOCUMENT), nil)
	old := open_ok(t, {binary = FIBREC_ELF, state_path = OLD})
	s := open_ok(t, {binary = FIBREC_ELF, state_path = NEW})
	defer session.close(old)
	defer session.close(s)
	if old == nil || s == nil do return
	no_error(t, session.import_file(s, OLD))
	testing.expect_value(t, decisions_json(t, s), decisions_json(t, old))
	no_error(t, session.save(s))
	testing.expect_value(t, s.state_note, "")
	testing.expect_value(t, file_text(t, OLD), OLD_DOCUMENT)
	c, seen, err := project.read(NEW, context.temp_allocator)
	defer project.seen_destroy(&seen, context.temp_allocator)
	testing.expect_value(t, err.kind, project.Error_Kind.None)
	testing.expect_value(t, string(c.decisions), decisions_json(t, old))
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
