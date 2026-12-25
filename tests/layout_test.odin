// The positions of blocks in the project (src/session/layout.odin): what is kept, and that nothing else in
// the project is ever lost or changed by them. The container side is in project_file_test.odin.
package tests

import "base:runtime"
import "core:archive/zip"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:thread"
import "core:time"
import "../src/facts"
import "../src/project"
import "../src/session"

@(private = "file")
Pos :: session.Block_Position

@(private = "file")
NOT_SAVED :: "; the positions of the blocks were not saved"
@(private = "file")
NOT_READ :: "; the positions of the blocks cannot be used"

@(private = "file")
NO_DECISIONS :: "{\n\t\"holodec_project\": 1,\n\t\"facts\": [],\n\t\"suppressed\": [],\n\t\"disabled_sources\": []\n}\n"

@(private = "file")
fibrec :: proc() -> project.Contents {
	return {binary_name = "fibrec.elf", binary = FIBREC_ELF, decisions = transmute([]u8)string(NO_DECISIONS)}
}

@(private = "file")
open_ok :: proc(t: ^testing.T, o: session.Open_Options, loc := #caller_location) -> ^session.Session {
	s, err := session.open(o)
	defer session.error_destroy(&err)
	testing.expectf(t, s != nil, "open failed: %s", err.text, loc = loc)
	return s
}

@(private = "file")
expect_error :: proc(t: ^testing.T, err: session.Error, kind: session.Error_Kind, text: string, loc := #caller_location) {
	e := err
	defer session.error_destroy(&e)
	testing.expectf(t, e.kind == kind && e.text == text, "got  %v: %s\nwant %v: %s", e.kind, e.text, kind, text, loc = loc)
}

@(private = "file")
no_error :: proc(t: ^testing.T, err: session.Error, loc := #caller_location) { expect_error(t, err, .None, "", loc) }

@(private = "file")
expect_layout :: proc(t: ^testing.T, s: ^session.Session, entry: u64, want: []Pos, loc := #caller_location) {
	got, err := session.function_layout(s, entry)
	defer delete(got)
	no_error(t, err, loc)
	testing.expectf(t, slice.equal(got, want), "0x%x: got %v, want %v", entry, got, want, loc = loc)
}

// The text of one member; false if there is none.
@(private = "file")
member :: proc(t: ^testing.T, path, name: string, loc := #caller_location) -> (text: string, found: bool) {
	context.allocator = context.temp_allocator
	r: zip.Reader
	testing.expect_value(t, zip.open(&r, path), nil, loc = loc)
	defer zip.close(&r)
	fi, err := zip.find(&r, name)
	if err != nil do return "", false
	sb := strings.builder_make()
	testing.expect_value(t, zip.extract(&r, fi.handle, strings.to_writer(&sb)), nil, loc = loc)
	return strings.to_string(sb), true
}

// Puts a member into a project, in place of the one with that name.
@(private = "file")
put_member :: proc(t: ^testing.T, path, name, text: string, loc := #caller_location) {
	context.allocator = context.temp_allocator // zip.update leaves some of its memory to this one
	zw: zip.Writer
	testing.expect_value(t, zip.update(&zw, path, {no_sync = true}), nil, loc = loc)
	defer zip.close(&zw)
	_ = zip.remove_entry(&zw, name)
	testing.expect_value(t, zip.write_entry(&zw, name, transmute([]u8)text), nil, loc = loc)
	testing.expect_value(t, zip.commit(&zw), nil, loc = loc)
}

@(private = "file")
file_text :: proc(t: ^testing.T, path: string, loc := #caller_location) -> string {
	data, err := os.read_entire_file(path, context.temp_allocator)
	testing.expect_value(t, err, nil, loc = loc)
	return string(data)
}

@(private = "file")
add_entry :: proc(t: ^testing.T, s: ^session.Session, addr: u64, loc := #caller_location) {
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Function_Entry, facts.code(addr)), facts.Entry_Info{is_entry = true}), facts.Error.None, loc = loc)
}

@(test)
layout_survives_reopening :: proc(t: ^testing.T) {
	PROJECT :: "build/layout_reopen.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec())
	put_member(t, PROJECT, "cache/x", "x")
	put_member(t, PROJECT, "notes.txt", "mine")
	NAMES :: [?]string{"project.json", "decisions.json", "binary/fibrec.elf", "cache/x", "notes.txt"}
	before: [5]string
	for name, i in NAMES do before[i], _ = member(t, PROJECT, name)

	s := open_ok(t, {binary_path = PROJECT})
	if s == nil do return
	defer session.close(s)
	expect_layout(t, s, 0x610, nil)
	no_error(t, session.set_function_layout(s, 0x610, {{0x620, -1000000, 1000000}, {0x610, 40, 120}}))
	no_error(t, session.set_function_layout(s, 0x20, {{max(u64), 0, -1}}))
	expect_layout(t, s, 0x610, {{0x610, 40, 120}, {0x620, -1000000, 1000000}})
	text, _ := member(t, PROJECT, "layout.json")
	testing.expect_value(t, text, `{"holodec_layout": 1, "functions": [
{"entry": "0x0020", "blocks": [{"start": "0xffffffffffffffff", "x": 0, "y": -1}]},
{"entry": "0x0610", "blocks": [{"start": "0x0610", "x": 40, "y": 120}, {"start": "0x0620", "x": -1000000, "y": 1000000}]}
]}
`)
	for name, i in NAMES {
		now, _ := member(t, PROJECT, name)
		testing.expectf(t, now == before[i], "%s has changed", name)
	}
	testing.expect_value(t, s.revision, 1)
	testing.expect_value(t, session.state_changed(s), session.State_Check.Same)

	again := open_ok(t, {binary_path = PROJECT})
	if again == nil do return
	defer session.close(again)
	testing.expect_value(t, again.revision, 1)
	expect_layout(t, again, 0x610, {{0x610, 40, 120}, {0x620, -1000000, 1000000}})
	expect_layout(t, again, 0x20, {{max(u64), 0, -1}})
	expect_layout(t, again, 0x22, nil)

	// The whole entry is replaced. Without any function the member goes.
	no_error(t, session.set_function_layout(again, 0x610, {{0x630, 1, 2}}))
	expect_layout(t, s, 0x610, {{0x630, 1, 2}}) // the other session sees it at once
	no_error(t, session.set_function_layout(again, 0x610, nil))
	expect_layout(t, s, 0x610, nil)
	no_error(t, session.set_function_layout(s, 0x20, {}))
	_, found := member(t, PROJECT, "layout.json")
	testing.expect(t, !found, "an empty layout was written")
	for name, i in NAMES {
		now, _ := member(t, PROJECT, name)
		testing.expectf(t, now == before[i], "%s has changed", name)
	}
}

// Decisions and layouts do not get in each other's way, in one session or in two.
@(test)
layout_and_decisions_are_independent :: proc(t: ^testing.T) {
	PROJECT :: "build/layout_independent.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec())
	a := open_ok(t, {binary_path = PROJECT})
	b := open_ok(t, {binary_path = PROJECT})
	if a == nil || b == nil do return
	defer session.close(a)
	defer session.close(b)

	no_error(t, session.set_function_layout(a, 0x20, {{0x20, 1, 1}}))
	no_error(t, session.set_function_layout(b, 0x40, {{0x40, 2, 2}}))
	add_entry(t, b, 0x24)
	no_error(t, session.save(b)) // opened before the layouts
	expect_layout(t, a, 0x20, {{0x20, 1, 1}})
	expect_layout(t, a, 0x40, {{0x40, 2, 2}})

	// `a` does not know the new decisions. It can save layouts, but that must not hide the change from it.
	no_error(t, session.set_function_layout(a, 0x20, {{0x20, 3, 3}}))
	testing.expect_value(t, session.state_changed(a), session.State_Check.Changed)
	add_entry(t, a, 0x26)
	err := session.save(a)
	testing.expectf(t, err.kind == .State_Changed, "%s", err.text)
	session.error_destroy(&err)
	c := open_ok(t, {binary_path = PROJECT})
	if c == nil do return
	defer session.close(c)
	testing.expect_value(t, c.state_facts, 1)
	testing.expect_value(t, c.revision, 2)
	expect_layout(t, c, 0x20, {{0x20, 3, 3}})
}

@(test)
layout_belongs_to_one_binary :: proc(t: ^testing.T) {
	PROJECT :: "build/layout_binary.holodec"
	defer os.remove(PROJECT)
	OTHER :: PROJECT + ": the file has another binary"
	make_project(t, PROJECT, fibrec())
	old := open_ok(t, {binary_path = PROJECT})
	if old == nil do return
	defer session.close(old)
	no_error(t, session.set_function_layout(old, 0x20, {{0x20, 1, 1}}))

	new := open_ok(t, {binary = #load("../workingdir/fibrec.hex"), state_path = PROJECT, replace_binary = true})
	if new == nil do return
	defer session.close(new)
	before := file_text(t, PROJECT)
	expect_error(t, session.set_function_layout(new, 0x20, {{0x20, 2, 2}}), .Layout, OTHER + NOT_SAVED)
	_, err := session.function_layout(new, 0x20)
	expect_error(t, err, .Layout, OTHER + NOT_READ)
	testing.expect(t, file_text(t, PROJECT) == before, "the file has changed")

	no_error(t, session.save(new))
	expect_layout(t, new, 0x20, nil)
	_, found := member(t, PROJECT, "layout.json")
	testing.expect(t, !found, "the layout of the old binary is still there")
	no_error(t, session.set_function_layout(new, 0x20, {{0x20, 2, 2}}))
	expect_error(t, session.set_function_layout(old, 0x20, nil), .Layout, OTHER + NOT_SAVED)
	expect_layout(t, new, 0x20, {{0x20, 2, 2}})
}

@(test)
layout_that_cannot_be_read :: proc(t: ^testing.T) {
	PROJECT :: "build/layout_damaged.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec())
	s := open_ok(t, {binary_path = PROJECT})
	if s == nil do return
	defer session.close(s)

	BLOCK :: `{"start": "0x20", "x": 1, "y": 2}`
	many := strings.builder_make(context.temp_allocator)
	strings.write_string(&many, `{"holodec_layout": 1, "functions": [{"entry": "0x20", "blocks": [`)
	for i in 0 ..< session.LAYOUT_BLOCKS_MAX do fmt.sbprintf(&many, `{{"start": "%d", "x": 0, "y": 0}},`, i)
	full := fmt.tprintf(`%s]}}]}`, strings.trim_suffix(strings.to_string(many), ","))
	strings.write_string(&many, `{"start": "0x20000", "x": 0, "y": 0}]}]}`)

	Case :: struct { text, problem: string }
	cases := [?]Case{
		{"", "damaged in line 1: not the expected JSON"},
		{"changed", "damaged in line 1: not the expected JSON"},
		{"[]", "damaged in line 1: not the expected JSON"},
		{"{}", "damaged in line 1: missing field"},
		{`{"holodec_layout": 1}`, "damaged in line 1: missing field"},
		{`{"functions": []}`, "damaged in line 1: missing field"},
		{`{"holodec_layout": 2, "new": [[[1.5]]]}`, "unsupported holodec_layout version 2 (expected 1)"},
		{`{"new": {"holodec_layout": 1}, "holodec_layout": 0}`, "unsupported holodec_layout version 0 (expected 1)"},
		{`{"holodec_layout": 18446744073709551617, "functions": []}`, "unsupported holodec_layout version 9223372036854775807 (expected 1)"},
		{`{"holodec_layout": "1", "functions": []}`, "damaged in line 1: not the expected JSON"},
		{`{"holodec_layout": 1.0, "functions": []}`, "damaged in line 1: not the expected JSON"},
		{`{"holodec_layout": 1, "holodec_layout": 1, "functions": []}`, "damaged in line 1: field given twice"},
		{`{"holodec_layout": 1, "functions": [], "functions": []}`, "damaged in line 1: field given twice"},
		{`{"holodec_layout": 1, "functions": [],}`, "damaged in line 1: not the expected JSON"},
		{`{"holodec_layout": 1, "functions": []} x`, "damaged in line 1: not the expected JSON"},
		{"{\"holodec_layout\": 1, \"functions\": []}\x00", "damaged in line 1: not valid JSON"},
		{"{\"holodec_layout\": 1, \"functions\": [], \"\xff\": 1}", "damaged in line 1: not valid JSON"},
		{"{\"holodec_layout\": 1,\n\"functions\": [],\n\"x\": 1}", "damaged in line 3: unknown field"},
		{`{"holodec_layout": 1, "functions": [{"entry": "0x20", "blocks": [], "z": 1}]}`, "damaged in line 1: unknown field"},
		{`{"holodec_layout": 1, "functions": [{"entry": "0x20"}]}`, "damaged in line 1: missing field"},
		{`{"holodec_layout": 1, "functions": [{"entry": "0x20", "blocks": []}, {"entry": "32", "blocks": []}]}`, "damaged in line 1: a function is there twice"},
		{`{"holodec_layout": 1, "functions": [{"entry": "0x20", "blocks": [` + BLOCK + "," + BLOCK + `]}]}`, "damaged in line 1: a block is there twice"},
		{`{"holodec_layout": 1, "functions": [{"entry": "0x20", "blocks": [{"start": "0x20", "x": 1}]}]}`, "damaged in line 1: missing field"},
		{`{"holodec_layout": 1, "functions": [{"entry": "0x20", "blocks": [{"start": "0x20", "x": 1, "x": 1, "y": 1}]}]}`, "damaged in line 1: field given twice"},
		{`{"holodec_layout": 1, "functions": [{"entry": 32, "blocks": []}]}`, "damaged in line 1: not the expected JSON"},
		{`{"holodec_layout": 1, "functions": [{"entry": "0x1ffffffffffffffff", "blocks": []}]}`, "damaged in line 1: bad address"},
		{`{"holodec_layout": 1, "functions": [{"entry": "\u0032", "blocks": []}]}`, "damaged in line 1: bad address"},
		{`{"holodec_layout": 1, "functions": [{"entry": "0x20", "blocks": [{"start": "0x20", "x": 1000001, "y": 1}]}]}`, "damaged in line 1: position out of range"},
		{`{"holodec_layout": 1, "functions": [{"entry": "0x20", "blocks": [{"start": "0x20", "x": 1, "y": -1000001}]}]}`, "damaged in line 1: position out of range"},
		{`{"holodec_layout": 1, "functions": [{"entry": "0x20", "blocks": [{"start": "0x20", "x": 1, "y": 18446744073709551617}]}]}`, "damaged in line 1: position out of range"},
		{`{"holodec_layout": 1, "functions": [{"entry": "0x20", "blocks": [{"start": "0x20", "x": 1, "y": 1e3}]}]}`, "damaged in line 1: not the expected JSON"},
		{strings.repeat("[", 100_000, context.temp_allocator), "damaged in line 1: not the expected JSON"},
		{strings.repeat("[", facts.PROJECT_VALUES_MAX, context.temp_allocator), "damaged in line 1: too many values"},
		{strings.to_string(many), "damaged in line 1: too many blocks in a function"},
	}
	for c in cases {
		put_member(t, PROJECT, "layout.json", c.text)
		what := c.text[:min(len(c.text), 100)]
		before := file_text(t, PROJECT)
		got, err := session.function_layout(s, 0x20)
		testing.expectf(t, got == nil, "%s: positions with an error", what)
		want := fmt.tprintf("%s: layout.json: %s", PROJECT, c.problem)
		expect_error(t, err, .Layout, fmt.tprintf("%s%s", want, NOT_READ))
		expect_error(t, session.set_function_layout(s, 0x20, {{0x20, 0, 0}}), .Layout, fmt.tprintf("%s%s", want, NOT_SAVED))
		testing.expectf(t, file_text(t, PROJECT) == before, "%s: the file has changed", what)
	}

	// Such a project opens as always, and an ordinary save keeps the member.
	NEWER :: `{"holodec_layout": 2, "new": 1}`
	put_member(t, PROJECT, "layout.json", NEWER)
	again := open_ok(t, {binary_path = PROJECT})
	if again == nil do return
	defer session.close(again)
	testing.expect_value(t, again.state_note, "")
	add_entry(t, again, 0x24)
	no_error(t, session.save(again))
	testing.expect_value(t, again.state_note, "")
	text, _ := member(t, PROJECT, "layout.json")
	testing.expect_value(t, text, NEWER)

	// What a hand may write, in any order, and the largest entry.
	put_member(t, PROJECT, "layout.json", "{\"functions\": [\n{\"blocks\": [{\"y\": -0, \"x\": 5, \"start\": \"33\"}, " + BLOCK + "], \"entry\": \"0X20\"}\n], \"holodec_layout\": 1}")
	expect_layout(t, again, 0x20, {{0x20, 1, 2}, {0x21, 5, 0}})
	put_member(t, PROJECT, "layout.json", full)
	got, err := session.function_layout(again, 0x20)
	no_error(t, err)
	testing.expect_value(t, len(got), session.LAYOUT_BLOCKS_MAX)
	no_error(t, session.set_function_layout(again, 0x20, got))
	delete(got)
}

@(test)
layout_that_cannot_be_saved :: proc(t: ^testing.T) {
	PROJECT :: "build/layout_refused.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec())
	in_file := open_ok(t, {binary_path = PROJECT})
	in_memory := open_ok(t, {binary = FIBREC_ELF})
	if in_file == nil || in_memory == nil do return
	defer session.close(in_file)
	defer session.close(in_memory)

	many := make([]Pos, session.LAYOUT_BLOCKS_MAX + 1, context.temp_allocator)
	for &p, i in many do p = {0xffff_ffff_ffff_0000 + u64(i), -1000000, -1000000}
	for s in ([?]^session.Session{in_file, in_memory}) {
		no_error(t, session.set_function_layout(s, 0x20, {{0x20, 1, 1}}))
		expect_error(t, session.set_function_layout(s, 0x20, many), .Layout, "positions for 4097 blocks, but a function can have only 4096")
		expect_error(t, session.set_function_layout(s, 0x20, {{0x22, 1, 1}, {0x20, 1, 1}, {0x22, 2, 2}}), .Layout, "two positions for the block 0x0022")
		for p in ([?]Pos{{0x20, 1000001, 0}, {0x20, 0, -1000001}, {0x20, min(i32), 0}}) {
			expect_error(t, session.set_function_layout(s, 0x20, {p}), .Layout, "the position of the block 0x0020 is out of range (-1000000 to 1000000)")
		}
		// All functions together: each of these takes about 250 KiB.
		for entry in ([?]u64{1, 2, 3, 4}) do no_error(t, session.set_function_layout(s, entry, many[1:]))
		err := session.set_function_layout(s, 5, many[1:])
		testing.expectf(t, err.kind == .Layout && err.container.kind == .Too_Large && err.container.member == .Layout, "%v: %s", err.kind, err.text)
		session.error_destroy(&err)
		expect_layout(t, s, 0x20, {{0x20, 1, 1}})
		expect_layout(t, s, 4, many[1:])
		expect_layout(t, s, 5, nil)
	}

	{
		context.allocator = context.temp_allocator
		writer: zip.Writer
		testing.expect_value(t, zip.update(&writer, PROJECT), nil)
		defer zip.close(&writer)
		BUSY :: PROJECT + ": another program is using the file: Busy"
		in_file.lock_wait = 30 * time.Millisecond // only here: the saves above must not give up early
		defer in_file.lock_wait = time.Second
		expect_error(t, session.set_function_layout(in_file, 0x20, nil), .State_Locked, BUSY + NOT_SAVED + ", try again")
		_, err := session.function_layout(in_file, 0x20)
		expect_error(t, err, .State_Locked, BUSY + NOT_READ + ", try again")
	}

	testing.expect_value(t, os.remove(PROJECT), nil)
	expect_error(t, session.set_function_layout(in_file, 0x20, nil), .State_Changed, PROJECT + ": the file is gone since it was last read or saved here" + NOT_SAVED)
	_, err := session.function_layout(in_file, 0x20)
	testing.expect_value(t, err.kind, session.Error_Kind.State_Changed)
	session.error_destroy(&err)
	testing.expect(t, !os.exists(PROJECT), "a file was made")
}

@(test)
layout_without_a_project :: proc(t: ^testing.T) {
	PROJECT :: "build/layout_none.holodec"
	OLD :: PROJECT + ".json"
	os.remove(PROJECT)
	os.remove(OLD)
	defer os.remove(PROJECT)
	defer os.remove(OLD)

	// No name, a name without a file, and an old JSON file named by it.
	testing.expect_value(t, os.write_entire_file(OLD, NO_DECISIONS), nil)
	for o in ([?]session.Open_Options{{binary = FIBREC_ELF}, {binary = FIBREC_ELF, state_path = PROJECT}, {binary = FIBREC_ELF, state_path = OLD}}) {
		s := open_ok(t, o)
		if s == nil do return
		defer session.close(s)
		expect_layout(t, s, 0x20, nil)
		no_error(t, session.set_function_layout(s, 0x20, {{0x20, 1, 1}}))
		no_error(t, session.set_function_layout(s, 0x40, {{0x40, 2, 2}}))
		no_error(t, session.save_layouts(s))
		expect_layout(t, s, 0x20, {{0x20, 1, 1}})
		no_error(t, session.set_function_layout(s, 0x20, nil))
		expect_layout(t, s, 0x20, nil)
		expect_layout(t, s, 0x40, {{0x40, 2, 2}})
		testing.expect_value(t, session.state_changed(s), session.State_Check.Same)
		testing.expect(t, !os.exists(PROJECT) && file_text(t, OLD) == NO_DECISIONS, "a file was written")
	}

	// The save that makes the project takes them along.
	a := open_ok(t, {binary = FIBREC_ELF, state_path = PROJECT})
	b := open_ok(t, {binary = FIBREC_ELF, state_path = PROJECT})
	c := open_ok(t, {binary = FIBREC_ELF, state_path = PROJECT})
	if a == nil || b == nil || c == nil do return
	defer session.close(a)
	defer session.close(b)
	defer session.close(c)
	for s, i in ([?]^session.Session{a, b, c}) {
		no_error(t, session.set_function_layout(s, 0x20, {{0x20, i32(i), 0}}))
		no_error(t, session.set_function_layout(s, 0x100 + u64(i), {{0x100, i32(i), 0}}))
	}
	no_error(t, session.save(a))
	testing.expect(t, a.layout == nil)
	testing.expect_value(t, a.state_note, "wrote " + PROJECT + ", so " + OLD + " is no longer used")
	expect_layout(t, a, 0x20, {{0x20, 0, 0}})
	expect_layout(t, a, 0x100, {{0x100, 0, 0}})

	// The others did not know of that project. Their positions come first, and go into it with the next one, or
	// before the session is replaced. What it has for other functions stays.
	testing.expect_value(t, session.state_changed(b), session.State_Check.Changed)
	expect_layout(t, b, 0x20, {{0x20, 1, 0}})
	expect_layout(t, b, 0x100, {{0x100, 0, 0}})
	no_error(t, session.set_function_layout(b, 0x40, {{0x40, 9, 9}}))
	testing.expect(t, b.layout == nil)
	testing.expect_value(t, session.state_changed(b), session.State_Check.Changed)
	expect_layout(t, a, 0x20, {{0x20, 1, 0}})
	no_error(t, session.save_layouts(c))
	testing.expect(t, c.layout == nil)
	for entry, i in ([?]u64{0x100, 0x101, 0x102}) do expect_layout(t, a, entry, {{0x100, i32(i), 0}})
	expect_layout(t, a, 0x20, {{0x20, 2, 0}})
	expect_layout(t, a, 0x40, {{0x40, 9, 9}})
	testing.expect_value(t, a.revision, 1)
	testing.expect_value(t, session.state_changed(a), session.State_Check.Same)
}

// The save itself has worked, so it is no error.
@(test)
layout_that_fails_after_the_save :: proc(t: ^testing.T) {
	PROJECT :: "build/layout_after_save.holodec"
	os.remove(PROJECT)
	defer os.remove(PROJECT)
	s := open_ok(t, {binary = FIBREC_ELF, state_path = PROJECT})
	if s == nil do return
	defer session.close(s)
	no_error(t, session.set_function_layout(s, 0x20, {{0x20, 1, 1}}))
	make_project(t, PROJECT, fibrec())
	put_member(t, PROJECT, "layout.json", "damaged")
	add_entry(t, s, 0x24)
	no_error(t, session.save(s, overwrite = true))
	testing.expect_value(t, s.layout_note, PROJECT + ": layout.json: damaged in line 1: not the expected JSON" + NOT_SAVED)
	testing.expect_value(t, s.state_note, "") // which is in the export
	testing.expect_value(t, s.revision, 2)
	expect_layout(t, s, 0x20, {{0x20, 1, 1}}) // still in memory
	text, _ := member(t, PROJECT, "layout.json")
	testing.expect_value(t, text, "damaged")
	put_member(t, PROJECT, "layout.json", `{"holodec_layout": 1, "functions": []}`)
	no_error(t, session.save(s)) // nothing new but the positions
	testing.expect(t, s.layout_note == "" && s.layout == nil && s.revision == 2)
	expect_layout(t, s, 0x20, {{0x20, 1, 1}})
}

@(private = "file")
no_memory :: proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]u8, mem.Allocator_Error) {
	return nil, .Out_Of_Memory
}

@(test)
layout_leaves_no_memory :: proc(t: ^testing.T) {
	PROJECT :: "build/layout_allocators.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec())
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	allocator := mem.tracking_allocator(&track)
	failed := 0
	{
		context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()
		for o in ([?]session.Open_Options{{binary_path = PROJECT}, {binary = FIBREC_ELF}}) {
			s, err := session.open(o, allocator)
			if err.kind != .None do failed += 1
			for _ in 0 ..< 2 {
				err = session.set_function_layout(s, 0x20, {{0x20, 1, 1}})
				if err.kind != .None do failed += 1
			}
			list: []Pos
			list, err = session.function_layout(s, 0x20, allocator)
			if err.kind != .None || len(list) != 1 do failed += 1
			delete(list, allocator)
			list, err = session.function_layout(s, 0x20, {no_memory, nil})
			if err.kind != .Layout || list != nil do failed += 1
			session.error_destroy(&err)
			err = session.set_function_layout(s, 0x20, {{0x20, max(i32), 1}})
			if err.kind != .Layout do failed += 1
			session.error_destroy(&err)
			session.close(s)
		}
	}
	testing.expect_value(t, failed, 0)
	testing.expect_value(t, len(track.allocation_map), 0)
	testing.expect_value(t, len(track.bad_free_array), 0)
}

// --- several at a time ------------------------------------------------------------------

@(private = "file")
ROUNDS :: 4

@(private = "file")
Mover :: struct {
	path:      string,
	id:        int,
	decisions: bool, // saves those, else a layout
	done:      int,
	kind:      session.Error_Kind, // of the first error
	text:      [200]u8,
}

@(private = "file")
mover_run :: proc(m: ^Mover) {
	// The allocators of a test are for its own thread only.
	context.allocator = runtime.heap_allocator()
	s, err := session.open({binary_path = m.path, lock_wait = 20 * time.Second})
	defer session.close(s)
	for err.kind == .None && m.done < ROUNDS {
		if m.decisions {
			key := facts.make_key(.Function_Entry, facts.code(0x20 + 2 * u64(m.done)))
			session.set_fact(s, key, facts.Entry_Info{is_entry = true})
			err = session.save(s) // no layout of the others may make this fail
		} else {
			err = session.set_function_layout(s, 0x1000 * u64(m.id) + u64(m.done), {{0x20, i32(m.id), i32(m.done)}})
		}
		if err.kind == .None do m.done += 1
	}
	m.kind = err.kind
	copy(m.text[:], err.text)
	session.error_destroy(&err)
}

@(test)
layout_and_decisions_at_the_same_time :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	PROJECT :: "build/layout_threads.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec())
	put_member(t, PROJECT, "notes.txt", "mine")
	movers: [3]Mover
	threads: [3]^thread.Thread
	for &m, i in movers {
		m = {path = PROJECT, id = i, decisions = i == 0}
		threads[i] = thread.create_and_start_with_poly_data(&m, mover_run)
	}
	for th in threads do thread.join(th)
	for th in threads do thread.destroy(th)
	for &m in movers do testing.expectf(t, m.done == ROUNDS, "thread %d has stopped after %d saves: %v %s", m.id, m.done, m.kind, string(m.text[:]))

	s := open_ok(t, {binary_path = PROJECT})
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, s.revision, 1 + ROUNDS)
	testing.expect_value(t, s.state_facts, ROUNDS)
	testing.expect(t, slice.equal(s.binary_data, FIBREC_ELF), "another binary")
	for id in 1 ..= 2 {
		for i in 0 ..< ROUNDS do expect_layout(t, s, 0x1000 * u64(id) + u64(i), {{0x20, i32(id), i32(i)}})
	}
	text, _ := member(t, PROJECT, "notes.txt")
	testing.expect_value(t, text, "mine")
}
