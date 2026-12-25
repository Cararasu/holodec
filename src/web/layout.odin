package web

import "core:mem"
import "core:mem/virtual"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:time"
import "../export"
import "../facts"
import "../session"
import "../strict_json"

// The positions of blocks in the graph of a function: the only thing that the website changes, and only in
// `layout.json` of a project that is there already. See session/layout.odin.

// Takes a POST, and nothing else:
//
//	{"state": 1735130000000000, "entry": "0x0610", "blocks": [{"start": "0x0610", "x": 40, "y": 120}]}
//
// The blocks are all of this function that were moved, not only the last one; none puts all of them back. Saved positions
// of blocks that the function does not have now stay, unless there are none here: a fact that is only being tried can
// have changed the blocks, and the sender does not know those positions.
// Fields, addresses and numbers are as in layout.json, read by the same reader.
LAYOUT_PATH :: "/api/layout"

// The largest body that is read. session.LAYOUT_BLOCKS_MAX blocks with the longest addresses and numbers take
// 57 bytes each without white space, 228 KiB together.
BODY_MAX :: 256 * mem.Kilobyte

// Whether this is a POST that nothing speaks against, as far as one can tell without its body: only then is
// that to be read and given to `post`. All others get their answer from respond at once.
takes_body :: proc(a: ^App, r: Request) -> bool {
	_, refused := check(a, r)
	return r.method == "POST" && !refused
}

// Carries out a POST and answers it; the only proc that writes something. It makes all checks itself, so it does
// not matter what has happened since takes_body, like a reload. Any other request is answered as by respond. The
// memory is as there.
//
// 400: the request is not valid, or there is no room for so many positions. 409: it is for another state, and the
// page must load that first. 503: another program is using the project, try again. 500: the positions cannot be saved.
// After all of them nothing has changed. The answer to a success says whether the positions are in the project.
post :: proc(a: ^App, r: Request, allocator: mem.Allocator) -> Response {
	answer, refused := check(a, r)
	if !refused {
		if r.method != "POST" do return respond(a, r, allocator)
		answer = move_blocks(a, r, allocator)
	}
	return response(answer)
}

// --- private ----------------------------------------------------------------------------

@(private = "file")
Move :: struct {
	state:  int,
	entry:  u64,
	blocks: []session.Block_Position,
}

@(private = "file")
Moved_Part :: struct {
	only_in_memory: bool, // as in Layout
}

// `layout` in the answer of /api/function. It is no part of the export.
@(private)
Layout :: struct {
	blocks:         Maybe([]Position), // of blocks that the function has now; null: not known, see error
	only_in_memory: bool,          // there is no project that has them (or those of another function)
	note:           Maybe(string), // why they could not be saved in the project that there is
	// Why they cannot be read. Whoever saves new ones would lose those, so a page must not do it.
	error:          Maybe(string),
	busy:           bool,          // the error is only that another program is using the project: ask again
}

@(private = "file")
Position :: struct {
	start: string,
	x, y:  i32,
}

// In `allocator`, or in the session. `entry` is that of a function.
@(private)
read_layout :: proc(a: ^App, entry: u64, allocator: mem.Allocator) -> (out: Layout) {
	s := a.session
	out.only_in_memory = s.layout != nil
	if s.layout_note != "" do out.note = s.layout_note

	lock_wait := wait_shortly(s)
	defer s.lock_wait = lock_wait
	blocks, err := session.function_layout(s, entry, allocator)
	if err.kind != .None {
		defer session.error_destroy(&err)
		out.error = strings.clone(err.text, allocator)
		out.busy = err.kind == .State_Locked
		return
	}
	// Without those of blocks that are gone: post would refuse them, and keeps them by itself.
	own := &s.analysis.fns.list[s.analysis.fns.index[entry]].block_at
	list := make([dynamic]Position, allocator)
	for b in blocks do if b.start in own do append(&list, Position{export.address(b.start, allocator), b.x, b.y})
	out.blocks = list[:]
	return
}

// All others wait meanwhile.
@(private = "file")
wait_shortly :: proc(s: ^session.Session) -> (before: time.Duration) {
	before = s.lock_wait
	s.lock_wait = min(before, LOCK_WAIT)
	return
}

@(private = "file")
move_blocks :: proc(a: ^App, r: Request, allocator: mem.Allocator) -> Answer {
	s := a.session
	if s.analysis.outcome.kind == .Fact do return no_results(a, allocator)
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)

	m, problem := parse_move(r.body)
	if len(r.body) != r.body_length.? do problem = "it has not the length it says"
	if problem != "" {
		return error_answer(a, 400, strings.concatenate({"the request is not valid: ", problem}, context.temp_allocator), allocator)
	}
	// Before looking for the function, which another state may not have.
	if m.state != a.state do return error_answer(a, 409, "the program was loaded again meanwhile", allocator)
	fn, found := s.analysis.fns.index[m.entry]
	if !found do return error_answer(a, 400, "there is no function at this entry", allocator)
	own := &s.analysis.fns.list[fn].block_at
	for b in m.blocks do if b.start not_in own do return error_answer(a, 400, "the function has no such block", allocator)

	lock_wait := wait_shortly(s)
	defer s.lock_wait = lock_wait
	saved, err := session.function_layout(s, m.entry, context.temp_allocator)
	defer session.error_destroy(&err)
	readable := err.kind == .None
	if readable {
		err = session.set_function_layout(s, m.entry, with_gone_blocks(m.blocks, saved, own))
		if err.kind == .None {
			return json_answer(200, Part_Answer(Moved_Part){export.VERSION, a.state, {s.layout != nil}}, allocator)
		}
	}
	status := 500
	if err.kind == .State_Locked do status = 503
	// Else what is there already is too large.
	if readable && err.container.kind == .Too_Large do status = 400
	return error_answer(a, status, err.text, allocator)
}

// `blocks` and those of `saved` that are not in `own`, if there is room for them. In context.temp_allocator.
@(private = "file")
with_gone_blocks :: proc(blocks, saved: []session.Block_Position, own: ^map[u64]int) -> []session.Block_Position {
	if len(blocks) == 0 do return nil
	all := slice.clone_to_dynamic(blocks, context.temp_allocator)
	for b in saved do if b.start not_in own do append(&all, b)
	return len(all) > session.LAYOUT_BLOCKS_MAX ? blocks : all[:]
}

// `problem` is a constant, "" if there is none. The blocks are in context.temp_allocator; none is there twice.
@(private = "file")
parse_move :: proc(body: []u8) -> (m: Move, problem: string) {
	if facts.too_many_values(body) do return {}, "too many values"
	r := strict_json.make_reader(body)
	has_state, has_entry, has_blocks: bool
	strict_json.take(&r, .Open_Brace)
	for first := true; strict_json.next_item(&r, &first, .Close_Brace); {
		switch strict_json.field_name(&r) {
		case `"state"`:
			strict_json.once(&r, &has_state)
			m.state = take_state(&r)
		case `"entry"`:
			strict_json.once(&r, &has_entry)
			m.entry = session.take_address(&r)
		case `"blocks"`:
			strict_json.once(&r, &has_blocks)
			m.blocks = session.take_positions(&r)
		case:
			strict_json.fail(&r, "unknown field")
		}
	}
	if !has_state || !has_entry || !has_blocks do strict_json.fail(&r, "missing field")
	strict_json.take(&r, .EOF)
	if r.problem.text != "" do return {}, r.problem.text
	return m, ""
}

@(private = "file")
take_state :: proc(r: ^strict_json.Reader) -> int {
	text := strict_json.take(r, .Integer)
	if text == "" do return 0 // has failed
	v, ok := strconv.parse_int(text, 10)
	if !ok {
		strict_json.fail(r, "bad state")
		return 0
	}
	return v
}
