// The website when others change the project it shows (src/web/reload.odin).
package tests

import "core:archive/zip"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import win32 "core:sys/windows"
import "core:testing"
import "core:thread"
import "core:time"
import "../src/facts"
import "../src/functions"
import "../src/project"
import "../src/session"
import "../src/ssa"
import "../src/web"

_ :: win32 // used on Windows only

@(private = "file")
PORT :: 8017
@(private = "file")
STATE :: "/api/state"

// fibrec.elf with these user facts.
@(private = "file")
fibrec_with :: proc(list: ..string) -> project.Contents {
	text := fmt.tprintf(`{{"holodec_project": 1, "facts": [%s], "suppressed": [], "disabled_sources": []}}`, strings.join(list, ", ", context.temp_allocator))
	return {binary_name = "fibrec.elf", binary = FIBREC_ELF, decisions = transmute([]u8)text}
}

@(private = "file")
entry_at :: proc(addr: string) -> string {
	return fmt.tprintf(`{{"kind": "Function_Entry", "subject": "code", "addr": "%s", "entry": true, "note": "by hand"}}`, addr)
}

@(private = "file")
open_app :: proc(t: ^testing.T, o: session.Open_Options, flags: []facts.Cli_Flag = nil, allocator := context.allocator, loc := #caller_location) -> (a: web.App, ok: bool) {
	err: session.Error
	a, err = web.open_app({o, flags}, allocator)
	defer session.error_destroy(&err)
	testing.expectf(t, err.kind == .None, "open failed: %s", err.text, loc = loc)
	a.port = PORT
	a.state = 1 // not the time
	return a, err.kind == .None
}

// As the server does it.
@(private = "file")
ask :: proc(a: ^web.App, target: string, method := "GET", host := "127.0.0.1:8017") -> web.Response {
	hosts := [?]string{host}
	r := web.Request{method = method, target = target, hosts = hosts[:]}
	web.refresh(a, r)
	return web.respond(a, r, context.temp_allocator)
}

// What /api/state says. `error` "": it must be null.
@(private = "file")
expect_state :: proc(t: ^testing.T, a: ^web.App, state, revision: int, error: string, loc := #caller_location) {
	context.allocator = context.temp_allocator
	r := ask(a, STATE)
	v := read_json(t, r.body, loc)
	testing.expect_value(t, r.status, 200, loc = loc)
	testing.expect_value(t, json_count(v, "state"), state, loc = loc)
	testing.expect_value(t, json_count(v, "revision"), revision, loc = loc)
	got := json_text(v, "reload_error")
	testing.expectf(t, got == error && json_is_null(v, "reload_error") == (error == ""), "got  %s\nwant %s", got, error, loc = loc)
}

@(private = "file")
has_function :: proc(a: ^web.App, entry: string) -> bool {
	return ask(a, fmt.tprintf("/api/function?entry=%s", entry)).status == 200
}

@(private = "file")
file_text :: proc(t: ^testing.T, path: string, loc := #caller_location) -> string {
	data, err := os.read_entire_file(path, context.temp_allocator)
	testing.expect_value(t, err, nil, loc = loc)
	return string(data)
}

@(private = "file")
put_file :: proc(t: ^testing.T, path, text: string, loc := #caller_location) {
	testing.expect_value(t, os.write_entire_file(path, text), nil, loc = loc)
}

// Another program that opens the project, adds an entry and saves.
@(private = "file")
save_entry :: proc(t: ^testing.T, o: session.Open_Options, addr: u64, loc := #caller_location) {
	s, err := session.open(o)
	defer session.error_destroy(&err)
	if !testing.expectf(t, s != nil, "open failed: %s", err.text, loc = loc) do return
	defer session.close(s)
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Function_Entry, facts.code(addr)), facts.Entry_Info{is_entry = true}, "by hand"), facts.Error.None, loc = loc)
	err = session.save(s)
	testing.expectf(t, err.kind == .None, "save failed: %s", err.text, loc = loc)
}

@(test)
web_reload_shows_what_others_have_saved :: proc(t: ^testing.T) {
	PROJECT :: "build/web_reload_saved.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec_with())
	// The last flag on an address wins, and flags win over saved facts, at the start and after a reload.
	flags: [3]facts.Cli_Flag
	for arg, i in ([?]string{"-noentry=0x24", "-entry=0x24", "-noentry=0x26"}) {
		err: facts.Cli_Error
		flags[i], err = facts.fact_from_flag(arg)
		testing.expect_value(t, err, facts.Cli_Error.None)
	}
	options := session.Open_Options{binary_path = PROJECT, device = "atmega328p", options = {.No_Guesses}, lock_wait = 7 * time.Second}
	a, ok := open_app(t, options, flags[:])
	if !ok do return
	defer web.close_app(&a)
	testing.expect(t, has_function(&a, "0x0024") && !has_function(&a, "0x0020") && !has_function(&a, "0x0026"))
	expect_state(t, &a, 1, 1, "")

	save_entry(t, {binary_path = PROJECT}, 0x20)
	save_entry(t, {binary_path = PROJECT}, 0x26)
	// Only the one request that asks for it does anything.
	old := a.session
	for c in ([?]struct{target, method, host: string, status: int}{
		{STATE, "GET", "marker.example:8017", 403},
		{STATE, "POST", "127.0.0.1:8017", 405},
		{STATE, "HEAD", "127.0.0.1:8017", 200},
		{STATE + "?marker", "GET", "127.0.0.1:8017", 400},
		{STATE + "/", "GET", "127.0.0.1:8017", 404},
		{"/", "GET", "127.0.0.1:8017", 200},
		{"/api/facts", "GET", "127.0.0.1:8017", 200},
		{"/api/export", "GET", "127.0.0.1:8017", 200},
	}) {
		testing.expect_value(t, ask(&a, c.target, c.method, c.host).status, c.status)
		testing.expectf(t, a.session == old && a.state == 1 && a.reload_error == "", "%s %s has changed something", c.method, c.target)
	}
	at_start := ssa.live_functions
	testing.expect_value(t, ask(&a, "/api/ssa?entry=0x0024").status, 200)
	testing.expect_value(t, ssa.live_functions, at_start + 1)
	before := string(ask(&a, "/api/facts").body)
	kept := strings.clone(before, context.temp_allocator)

	expect_state(t, &a, 2, 3, "")
	testing.expect(t, before == kept, "an old answer has changed")
	testing.expect(t, ssa.live_functions == at_start && len(a.session.ssa_forms) == 0, "the reload has left an SSA form")
	testing.expect(t, has_function(&a, "0x0020"), "the saved entry is not there")
	testing.expect(t, has_function(&a, "0x0024") && !has_function(&a, "0x0026"), "the flags are not there")
	testing.expect_value(t, a.session.device, "atmega328p")
	testing.expect(t, .No_Guesses in a.session.options)
	testing.expect_value(t, a.session.lock_wait, 7 * time.Second)
	testing.expect(t, strings.contains(string(ask(&a, "/api/facts").body), `"note":"by hand"`))
	// It is not a change again.
	expect_state(t, &a, 2, 3, "")
	now := a.session
	expect_state(t, &a, 2, 3, "")
	testing.expect(t, a.session == now)

	// Without `input` the session is the caller's.
	by_hand := web.App{session = a.session, state = 9, port = PORT}
	save_entry(t, {binary_path = PROJECT}, 0x28)
	expect_state(t, &by_hand, 9, 3, "")
	expect_state(t, &a, 3, 4, "")
}

@(test)
web_reload_keeps_the_old_results :: proc(t: ^testing.T) {
	PROJECT :: "build/web_reload_broken.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec_with(entry_at("0x0020")))
	good := file_text(t, PROJECT)
	make_project(t, PROJECT, fibrec_with(entry_at("0x0020"), entry_at("0x0024")))
	better := file_text(t, PROJECT)
	put_file(t, PROJECT, good)
	a, ok := open_app(t, {binary_path = PROJECT})
	if !ok do return
	defer web.close_app(&a)
	old := a.session

	// Damaged: opening gives the reason, but only once.
	put_file(t, PROJECT, better[:len(better) - 30])
	ask(&a, STATE)
	testing.expect(t, strings.has_prefix(a.reload_error, PROJECT + ": "), a.reload_error)
	reason := strings.clone(a.reload_error, context.temp_allocator)
	first, failed := a.failed.?
	testing.expect(t, failed && first.wait >= 10 * time.Second)
	expect_state(t, &a, 1, 1, reason)
	again, _ := a.failed.?
	testing.expect(t, again == first, "it was opened again")
	testing.expect(t, has_function(&a, "0x0020"))
	// But again after a while, or if the file is another one.
	again.wait = 0
	a.failed = again
	expect_state(t, &a, 1, 1, reason)
	again, _ = a.failed.?
	testing.expect(t, again.at != first.at && again.wait == first.wait, "it was not opened again")
	put_file(t, PROJECT, "PK\x03\x04")
	ask(&a, STATE)
	testing.expect(t, a.failed != again)

	// Gone, and back as it was: there is nothing new.
	testing.expect_value(t, os.remove(PROJECT), nil)
	for _ in 0 ..< 2 do expect_state(t, &a, 1, 1, PROJECT + " is gone")
	testing.expect(t, a.failed == nil)
	put_file(t, PROJECT, good)
	expect_state(t, &a, 1, 1, "")
	testing.expect(t, a.session == old)

	// Good decisions around a bad binary, which only opening finds. Then all is good again.
	bad := transmute([]u8)strings.clone(better, context.temp_allocator)
	at := strings.index(better, "binary/fibrec.elf")
	if testing.expect(t, at > 0) do bad[at + 200] ~= 0xFF
	put_file(t, PROJECT, string(bad))
	testing.expect_value(t, session.state_changed(a.session), session.State_Check.Changed)
	ask(&a, STATE)
	testing.expect(t, a.state == 1 && a.reload_error != "" && a.failed != nil && a.session == old)
	put_file(t, PROJECT, better)
	expect_state_soon(t, &a, 2, 1)
	testing.expect(t, has_function(&a, "0x0024") && a.failed == nil)
}

// `better` can have the size and time of the bad file before it, then it is tried after the wait.
@(private = "file")
expect_state_soon :: proc(t: ^testing.T, a: ^web.App, state, revision: int, loc := #caller_location) {
	if f, failed := a.failed.?; failed {
		f.wait = 0
		a.failed = f
	}
	expect_state(t, a, state, revision, "", loc)
}

// A project that comes later, for a binary file, and one that does not fit it.
@(test)
web_reload_finds_a_new_project :: proc(t: ^testing.T) {
	BINARY :: "build/web_reload_new.elf"
	PROJECT :: BINARY + ".holodec"
	os.remove(PROJECT)
	defer os.remove(PROJECT)
	defer os.remove(BINARY)
	testing.expect_value(t, os.write_entire_file(BINARY, FIBREC_ELF), nil)
	a, ok := open_app(t, {binary_path = BINARY})
	if !ok do return
	defer web.close_app(&a)
	expect_state(t, &a, 1, 0, "")
	save_entry(t, {binary_path = BINARY}, 0x20)
	expect_state(t, &a, 2, 1, "")
	testing.expect(t, has_function(&a, "0x0020"))

	// The binary has changed, then the project follows. Only then do they fit again.
	other := make_hex({0x9508, 0x9508})
	c := project.Contents{binary_name = "fw.hex", binary = other, decisions = fibrec_with().decisions}
	make_project(t, PROJECT, c)
	ask(&a, STATE)
	testing.expect(t, strings.contains(a.reload_error, "is not the binary in " + PROJECT), a.reload_error)
	testing.expect_value(t, a.state, 2)
	testing.expect_value(t, os.write_entire_file(BINARY, other), nil)
	expect_state(t, &a, 3, 1, "") // at once, as the binary counts, too
	testing.expect(t, !has_function(&a, "0x0020"))
}

@(test)
web_reload_results_that_count :: proc(t: ^testing.T) {
	PROJECT :: "build/web_reload_results.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec_with())
	flags: [1]facts.Cli_Flag
	a, ok := open_app(t, {binary_path = PROJECT, options = {.No_Default_Entry}}, nil)
	if !ok do return
	defer web.close_app(&a)

	// No entry at all is no error.
	c := fibrec_with()
	c.decisions = transmute([]u8)string(`{"holodec_project": 1, "facts": [], "suppressed": [], "disabled_sources": ["Binary_Metadata", "Heuristic"]}`)
	make_project(t, PROJECT, c)
	expect_state(t, &a, 2, 1, "")
	testing.expect_value(t, len(a.session.analysis.discovery.functions), 0)

	// Facts that contradict each other are a warning.
	c = fibrec_with(entry_at("0x0000"), entry_at("0x0008"), `{"kind": "Function_Entry", "subject": "code", "addr": "0x000a", "entry": false}`,
		`{"kind": "No_Return", "subject": "function", "addr": "0x000a", "no_return": true}`)
	c.binary_name, c.binary = "fw.hex", make_hex({0xD002, 0xD003, 0x9508, 0xC000, 0xC000, 0x9508}) // as in export_test.odin
	make_project(t, PROJECT, c)
	expect_state(t, &a, 3, 1, "")
	testing.expect_value(t, a.session.analysis.outcome.kind, functions.Update_Error_Kind.Not_Converged)

	// Without results the old ones stay. A flag that cannot be applied stands for all such errors.
	flags[0] = {kind = .Fact, key = facts.make_key(.No_Return, facts.function(0x20)), value = facts.Entry_Info{is_entry = true}}
	input := a.input.?
	good := input
	input.flags = flags[:]
	a.input = input
	make_project(t, PROJECT, fibrec_with(entry_at("0x0020")))
	expect_state(t, &a, 3, 1, "cannot add a command-line fact: Kind_Value_Mismatch")
	a.input = good
	expect_state_soon(t, &a, 4, 1)
	testing.expect(t, has_function(&a, "0x0020"))
	_, err := web.open_app(input)
	defer session.error_destroy(&err)
	testing.expect(t, err.kind == .Fact && err.fact == .Kind_Value_Mismatch)
}

@(test)
web_reload_waits_for_nobody :: proc(t: ^testing.T) {
	PROJECT :: "build/web_reload_busy.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec_with())
	a, ok := open_app(t, {binary_path = PROJECT})
	if !ok do return
	defer web.close_app(&a)
	make_project(t, PROJECT, fibrec_with(entry_at("0x0020")))
	{
		context.allocator = context.temp_allocator
		writer: zip.Writer
		testing.expect_value(t, zip.update(&writer, PROJECT), nil)
		defer zip.close(&writer)
		expect_state(t, &a, 1, 1, "")
		testing.expect(t, a.failed == nil)
	}
	expect_state(t, &a, 2, 1, "")
}

// Positions of blocks that were only in memory go into the project, or else into the new session.
@(test)
web_reload_keeps_positions :: proc(t: ^testing.T) {
	PROJECT :: "build/web_reload_layout.holodec"
	os.remove(PROJECT)
	defer os.remove(PROJECT)
	Pos :: session.Block_Position
	expect_position :: proc(t: ^testing.T, s: ^session.Session, want: ..Pos, loc := #caller_location) {
		got, err := session.function_layout(s, 0x20, context.temp_allocator)
		defer session.error_destroy(&err)
		testing.expectf(t, err.kind == .None && fmt.tprint(got) == fmt.tprint(want), "got %v %s, want %v", got, err.text, want, loc = loc)
	}
	put_layout :: proc(t: ^testing.T, text: string, loc := #caller_location) {
		context.allocator = context.temp_allocator
		zw: zip.Writer
		testing.expect_value(t, zip.update(&zw, PROJECT, {no_sync = true}), nil, loc = loc)
		defer zip.close(&zw)
		_ = zip.remove_entry(&zw, "layout.json")
		testing.expect_value(t, zip.write_entry(&zw, "layout.json", transmute([]u8)text), nil, loc = loc)
		testing.expect_value(t, zip.commit(&zw), nil, loc = loc)
	}
	set :: proc(t: ^testing.T, s: ^session.Session, loc := #caller_location) {
		err := session.set_function_layout(s, 0x20, {{0x20, 4, 5}})
		defer session.error_destroy(&err)
		testing.expectf(t, err.kind == .None && s.layout != nil, "not in memory: %s", err.text, loc = loc)
	}
	options := session.Open_Options{binary = FIBREC_ELF, state_path = PROJECT}

	{ // into the project
		a, ok := open_app(t, options)
		if !ok do return
		defer web.close_app(&a)
		set(t, a.session)
		make_project(t, PROJECT, fibrec_with())
		expect_state(t, &a, 2, 1, "")
		testing.expect(t, a.session.layout == nil)
		expect_position(t, a.session, Pos{0x20, 4, 5})
		expect_state(t, &a, 2, 1, "") // that was no change of the project
	}
	testing.expect_value(t, os.remove(PROJECT), nil)
	{ // the project does not take them
		a, ok := open_app(t, options)
		if !ok do return
		defer web.close_app(&a)
		set(t, a.session)
		make_project(t, PROJECT, fibrec_with())
		put_layout(t, "damaged")
		expect_state(t, &a, 2, 1, "")
		testing.expect(t, a.session.layout != nil && strings.contains(a.session.layout_note, "the positions of the blocks were not saved"), a.session.layout_note)
		testing.expect_value(t, a.session.state_note, "") // which is in the export
		expect_position(t, a.session, Pos{0x20, 4, 5})
		// The next reload tries again.
		put_layout(t, `{"holodec_layout": 1, "functions": []}`)
		save_entry(t, options, 0x24)
		expect_state(t, &a, 3, 2, "")
		testing.expect(t, a.session.layout == nil && a.session.layout_note == "")
		expect_position(t, a.session, Pos{0x20, 4, 5})
	}
	testing.expect_value(t, os.remove(PROJECT), nil)
	{ // for another binary they mean nothing
		from, from_err := session.open(options)
		to, to_err := session.open({binary = #load("../workingdir/fibrec.hex")})
		defer session.close(from)
		defer session.close(to)
		if !testing.expect(t, from_err.kind == .None && to_err.kind == .None) do return
		set(t, from)
		err := session.hand_over_layouts(from, to)
		testing.expect(t, err.kind == .None && to.layout == nil && to.layout_note == "" && from.layout != nil)
	}
}

// A page can stay open while the program is started again, maybe with another binary of the same name.
@(test)
web_reload_state_of_another_start :: proc(t: ^testing.T) {
	states: [2]int
	for &state in states {
		a, err := web.open_app({options = {binary = FIBREC_ELF}})
		defer session.error_destroy(&err)
		if !testing.expect(t, err.kind == .None) do return
		defer web.close_app(&a)
		state = a.state
	}
	testing.expect(t, 0 < states[0] && states[0] < states[1] && states[1] < 1 << 53)
}

// The user's lock_wait is for a save. While a reload waits there are no answers, so it is much shorter here.
// Only that nobody waited for all of LONG is tested, as a busy computer may take its time.
@(test)
web_reload_hardly_waits_for_locks :: proc(t: ^testing.T) {
	when ODIN_OS == .Windows {
		LONG :: 20 * time.Second
		BINARY :: "build/web_reload_held.elf"
		PROJECT :: BINARY + ".holodec"
		LOCK :: PROJECT + project.LOCK_SUFFIX
		os.remove(PROJECT)
		defer os.remove(PROJECT)
		defer os.remove(BINARY)
		testing.expect_value(t, os.write_entire_file(BINARY, FIBREC_ELF), nil)
		a, ok := open_app(t, {binary_path = BINARY, lock_wait = LONG})
		if !ok do return
		defer web.close_app(&a)
		layout_err := session.set_function_layout(a.session, 0x20, {{0x20, 4, 5}})
		testing.expect(t, layout_err.kind == .None)
		make_project(t, PROJECT, fibrec_with())

		// Another program uses the binary. It can end at any moment, so every request tries.
		held := win32.CreateFileW(BINARY, win32.GENERIC_READ, 0, nil, win32.OPEN_EXISTING, 0, nil)
		testing.expect(t, held != win32.INVALID_HANDLE_VALUE)
		start := time.tick_now()
		last: time.Tick
		for _ in 0 ..< 2 {
			before := time.tick_now()
			ask(&a, STATE)
			f, failed := a.failed.?
			// It has waited 100 ms for the lock.
			testing.expect(t, time.tick_diff(before, f.at) >= 100 * time.Millisecond, "the time is not that of the end")
			testing.expect(t, failed && f.wait == 0 && f.at != last, "it has not tried")
			testing.expect(t, a.state == 1 && strings.has_suffix(a.reload_error, "try again"), a.reload_error)
			last = f.at
		}
		testing.expect(t, time.tick_since(start) < LONG, "opening waits too long")
		testing.expect_value(t, a.session.lock_wait, LONG)
		win32.CloseHandle(held)

		// Another program is saving: the project can be read, but not written.
		held = win32.CreateFileW(LOCK, win32.GENERIC_WRITE, 0, nil, win32.OPEN_ALWAYS, win32.FILE_FLAG_DELETE_ON_CLOSE, nil)
		testing.expect(t, held != win32.INVALID_HANDLE_VALUE)
		start = time.tick_now()
		expect_state(t, &a, 2, 1, "")
		testing.expect(t, time.tick_since(start) < LONG, "the positions wait too long")
		win32.CloseHandle(held)
		testing.expect_value(t, a.session.lock_wait, LONG)
		testing.expect(t, a.session.layout != nil && a.session.layout_note != "")

		// Once they are saved there is nothing to say any more.
		layout_err = session.set_function_layout(a.session, 0x40, {{0x40, 1, 1}})
		testing.expect(t, layout_err.kind == .None && a.session.layout == nil && a.session.layout_note == "")
	}
}

// A session per reload, and the texts of errors in between: nothing may be left of them.
@(test)
web_reload_does_not_grow :: proc(t: ^testing.T) {
	PROJECT :: "build/web_reload_memory.holodec"
	defer os.remove(PROJECT)
	files: [3]string
	for list, i in ([?][]string{{}, {entry_at("0x0020")}}) {
		make_project(t, PROJECT, fibrec_with(..list))
		files[i] = file_text(t, PROJECT)
	}
	files[2] = files[1][:len(files[1]) - 30]
	put_file(t, PROJECT, files[0])

	track, caller: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	mem.tracking_allocator_init(&caller, context.allocator)
	defer mem.tracking_allocator_destroy(&caller)
	a, ok := open_app(t, {binary_path = PROJECT}, nil, mem.tracking_allocator(&track))
	if !ok do return
	hosts := [?]string{"127.0.0.1:8017"}
	count, state: int
	for round in 0 ..< 4 {
		for text in ([?]string{files[2], "", files[1], files[2], files[0]}) {
			if text == "" do os.remove(PROJECT)
			else do put_file(t, PROJECT, text)
			a.failed = nil
			context.allocator, context.temp_allocator = mem.tracking_allocator(&caller), mem.tracking_allocator(&caller)
			for _ in 0 ..< 2 do web.refresh(&a, {method = "GET", target = STATE, hosts = hosts[:]})
		}
		if round == 0 do count = len(track.allocation_map)
		testing.expect_value(t, len(track.allocation_map), count)
		state += 2
		testing.expect_value(t, a.state, 1 + state)
	}
	web.close_app(&a)
	web.close_app(&a)
	testing.expect_value(t, len(track.allocation_map), 0)
	testing.expect_value(t, len(track.bad_free_array), 0)
	testing.expect_value(t, caller.total_allocation_count, 0)
}

// The server itself asks for the reload, not only these tests.
@(test)
web_reload_over_a_socket :: proc(t: ^testing.T) {
	PROJECT :: "build/web_reload_socket.holodec"
	WAIT :: 5 * time.Second
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec_with())
	Running :: struct {
		server:       web.Server,
		ready, ended: sync.Sema,
		listening:    bool,
	}
	r := new(Running)
	th := thread.create_and_start_with_poly_data(r, proc(r: ^Running) {
		defer sync.sema_post(&r.ended)
		err: session.Error
		r.server.app, err = web.open_app({options = {binary_path = PROJECT}})
		session.error_destroy(&err)
		defer web.close_app(&r.server.app)
		defer web.destroy(&r.server)
		r.listening = r.server.app.session != nil && web.listen(&r.server, 0) == nil
		sync.sema_post(&r.ready)
		if r.listening do _ = web.serve(&r.server)
	}, context)
	if !testing.expect(t, sync.sema_wait_with_timeout(&r.ready, WAIT), "the server does not start") do return
	defer {
		if r.listening do web.shutdown(&r.server)
		// To wait for the thread without a limit could stop the whole test run.
		if testing.expect(t, sync.sema_wait_with_timeout(&r.ended, WAIT), "the server does not end") {
			thread.destroy(th)
			free(r)
		}
	}
	if !testing.expect(t, r.listening, "the server cannot listen") do return
	port, state := r.server.app.port, r.server.app.state

	fetch :: proc(t: ^testing.T, port: int, host: string) -> string {
		socket, err := net.dial_tcp(net.Endpoint{net.IP4_Loopback, port})
		if !testing.expect_value(t, err, nil) do return ""
		defer net.close(socket)
		testing.expect_value(t, net.set_option(socket, .Receive_Timeout, WAIT), nil)
		send_err := send_all(socket, transmute([]u8)fmt.tprintf("GET /api/state HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\n\r\n", host, port))
		testing.expect_value(t, send_err, nil)
		text := strings.builder_make(context.temp_allocator)
		buf: [4096]u8
		for {
			n, receive_err := receive_some(socket, buf[:])
			if receive_err != nil || n == 0 do return strings.to_string(text)
			strings.write_bytes(&text, buf[:n])
		}
	}
	testing.expect(t, strings.contains(fetch(t, port, "127.0.0.1"), fmt.tprintf(`"state":%d,`, state)))
	save_entry(t, {binary_path = PROJECT}, 0x20)
	testing.expect(t, strings.contains(fetch(t, port, "marker.example"), "403"))
	testing.expect(t, strings.contains(fetch(t, port, "127.0.0.1"), fmt.tprintf(`"state":%d,`, state + 1)))
}
