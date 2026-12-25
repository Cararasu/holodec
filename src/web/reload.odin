package web

import "core:fmt"
import "core:mem/virtual"
import "core:os"
import "core:strings"
import "core:time"
import "../facts"
import "../functions"
import "../project"
import "../session"

// Everything that decides what the website shows. The start and every reload use it, so that they give the
// same. The caller keeps all it points to until close_app.
Input :: struct {
	options: session.Open_Options, // without `forget` and `replace_binary`: they are for one time only
	flags:   []facts.Cli_Flag,     // applied in this order: the last one on an address wins
}

// Opens a session, applies the flags and updates it. That the facts contradict each other is no error, see
// analysis.outcome; without any results (functions.Update_Error_Kind.Fact) there is no session. The error is the
// one of session.open, or .Fact.
open_session :: proc(input: Input, allocator := context.allocator) -> (s: ^session.Session, err: session.Error) {
	s, err = session.open(input.options, allocator)
	if err.kind != .None do return
	for flag in input.flags {
		if fact := session.apply_flag(s, flag); fact != .None {
			session.close(s)
			return nil, {kind = .Fact, text = fmt.aprintf("cannot add a command-line fact: %v", fact, allocator = allocator), fact = fact, allocator = allocator}
		}
	}
	if update_err := session.update(s); update_err.kind == .Fact {
		session.close(s)
		text := strings.builder_make(allocator)
		functions.write_update_error(&text, update_err)
		return nil, {kind = .Fact, text = strings.to_string(text), fact = update_err.fact, allocator = allocator}
	}
	return s, {}
}

// An App with its first session. `allocator` must live until close_app, which frees all.
open_app :: proc(input: Input, allocator := context.allocator) -> (a: App, err: session.Error) {
	s: ^session.Session
	if s, err = open_session(input, allocator); err.kind != .None do return
	// In microseconds JavaScript still has this number exactly (2^53) in the year 2200.
	return {session = s, state = int(time.time_to_unix_nano(time.now()) / 1000), input = input}, {}
}

// For an App from open_app. A second call does nothing.
close_app :: proc(a: ^App) {
	if a.session == nil do return
	delete(a.reload_error, a.session.allocator)
	session.close(a.session)
	a^ = {}
}

// A reload that did not work. It is not tried again on every request, as opening costs much more than looking
// whether something has changed: only if one of these is different now, or after `wait`. That is for what
// they do not show, like a binary that another program was using.
Failed_Load :: struct {
	of:   Load_State,
	at:   time.Tick, // when it had failed
	wait: time.Duration,
}

Load_State :: struct {
	check:           session.State_Check,
	project, binary: File_Stamp,
}

// The zero value is also a file that is not there.
File_Stamp :: struct {
	size:     i64,
	modified: time.Time,
}

// Call it before respond, with the same request. If that is a GET of /api/state which respond will answer, and
// others have changed the project, it opens a new session and closes the old one. All other requests, above
// all refused ones and HEAD, change nothing.
//
// The new session replaces the old one only if it has results. Otherwise the old one stays, and reload_error says
// why, until the project is as it was or can be loaded. It is also set as long as the project is gone. While
// another program is using it nothing happens: the page will ask again.
refresh :: proc(a: ^App, r: Request) {
	input, reloads := a.input.?
	if !reloads || r.method != "GET" do return
	if _, refused := check(a, r); refused do return
	path, _, query := strings.partition(r.target, "?")
	if path != "/api/state" do return
	if _, ok := parse_query(query, {}, {}); !ok do return

	switch now := session.state_changed(a.session); now {
	case .Same: worked(a)
	case .Busy:
	case .Gone:
		a.failed = nil
		text := fmt.aprintf("%s is gone", a.session.state_path, allocator = a.session.allocator)
		set_reload_error(a, text)
	case .Changed, .Unreadable: // for the second one, opening tells the reason
		reload(a, input, now)
	}
}

// --- private ----------------------------------------------------------------------------

// The least time until a failed reload is tried again although nothing seems to have changed. If it takes
// long, it is tried more rarely, so that the server still has nearly all its time for requests.
@(private = "file")
RETRY_WAIT :: 10 * time.Second
@(private = "file")
RETRY_FACTOR :: 50
@(private = "file")
RETRY_WAIT_MAX :: 2 * time.Minute

// How long a reload waits for a program that uses the project. Meanwhile there are no answers, and the page
// asks again anyway.
@(private = "file")
LOCK_WAIT :: 100 * time.Millisecond

@(private = "file")
reload :: proc(a: ^App, input: Input, now: session.State_Check) {
	old := a.session
	of := Load_State{check = now, project = stamp(old.state_path)} // before opening: later changes count as new
	if input.options.binary == nil do of.binary = stamp(input.options.binary_path)
	if last, failed := a.failed.?; failed && last.of == of && time.tick_since(last.at) < last.wait do return

	again := input
	again.options.state_must_exist = true // it was there a moment ago
	lock_wait := old.lock_wait
	again.options.lock_wait = min(lock_wait, LOCK_WAIT)
	start := time.tick_now()
	new, err := open_session(again, old.allocator)
	if err.kind == .None {
		// The project has gone just now, and what was read is an old JSON file: the next request will see that.
		if !new.seen.exists {
			session.close(new)
			return
		}
		// It could not be read only for a moment.
		if project.seen_equal(&new.seen, &old.seen) {
			session.close(new)
			worked(a)
			return
		}
		old.lock_wait = min(lock_wait, LOCK_WAIT)
		err = session.hand_over_layouts(old, new)
		old.lock_wait = lock_wait
		if err.kind != .None do session.close(new)
	}
	if err.kind != .None {
		defer session.error_destroy(&err)
		if err.kind == .State_Locked && session.state_changed(old) == .Busy do return
		// A lock can end at any moment, and trying takes only LOCK_WAIT: so then again with the next request.
		// The wait begins now, not with the attempt: one that took longer than that would be repeated at once.
		end := time.tick_now()
		wait := err.kind == .State_Locked ? 0 : clamp(RETRY_FACTOR * time.tick_diff(start, end), RETRY_WAIT, RETRY_WAIT_MAX)
		a.failed = Failed_Load{of, end, wait}
		set_reload_error(a, strings.clone(err.text, old.allocator))
		return
	}

	new.lock_wait = lock_wait
	worked(a) // while the allocator of the old one is known
	a.session = new
	a.state += 1
	session.close(old)
}

@(private = "file")
worked :: proc(a: ^App) {
	a.failed = nil
	set_reload_error(a, "")
}

// Takes `text`, which is in the allocator of the session or "".
@(private = "file")
set_reload_error :: proc(a: ^App, text: string) {
	delete(a.reload_error, a.session.allocator)
	a.reload_error = text
}

@(private = "file")
stamp :: proc(path: string) -> File_Stamp {
	if path == "" do return {}
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)
	info, err := os.stat(project.full_path(path), context.temp_allocator)
	if err != nil do return {}
	return {info.size, info.modification_time}
}
