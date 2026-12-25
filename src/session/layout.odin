package session

import "base:runtime"
import "core:encoding/json"
import "core:fmt"
import "core:mem/virtual"
import "core:os"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:time"
import "core:unicode/utf8"
import "../facts"
import "../project"

// Where the user has put the blocks of a drawn graph. That says nothing about the program: it changes no
// result and is no decision, so it is neither in decisions.json nor compared by a save. In the project it
// is the member layout.json (for package project only bytes):
//
//	{"holodec_layout": 1, "functions": [
//	{"entry": "0x0610", "blocks": [{"start": "0x0610", "x": 40, "y": 120}]}
//	]}
//
// Only blocks that were moved are listed. The blocks are those of the function, not of the listing.
// Addresses are written as in decisions.json. Both lists are sorted, and nothing may be there twice. All
// fields must be there, and no others; a document in another version is not looked at any further.

LAYOUT_VERSION :: 1

// Positions one function can have.
LAYOUT_BLOCKS_MAX :: 4096

// x and y go from -LAYOUT_COORD_MAX to LAYOUT_COORD_MAX.
LAYOUT_COORD_MAX :: 1_000_000

Block_Position :: struct {
	start: u64, // of the block
	x, y:  i32,
}

// The positions that were set for the function at `entry`, sorted by start; none if no block was moved.
// Free the slice with `allocator`. A position can be one of a block that does not exist any more: leave it
// out when drawing.
//
// It reads them from the project each time (the manifest and the positions only), as state_changed does not
// notice when others move blocks. Only what set_function_layout has kept in memory comes from there.
//
// After an error the positions are unknown, not empty. A graph can still be drawn, but if one of its blocks
// is moved then, setting only that one would lose the others. The kinds: .Layout, .State_Locked (after
// waiting for lock_wait) and .State_Changed (the project is gone).
function_layout :: proc(s: ^Session, entry: u64, allocator := context.allocator) -> (blocks: []Block_Position, err: Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)

	list, found := layout_of(kept_layouts(s), entry)
	if !found && has_project_file(s) {
		l, read_err := read_project_layout(s)
		if read_err.kind == .Not_Found && !s.seen.exists do return nil, {} // gone again: as if it had never been there
		if read_err.kind != .None do return nil, layout_error(s.state_path, read_err, saving = false)
		if l.sha256 != session_binary_sha256(s) do return nil, layout_error(s.state_path, {kind = .Other_Binary}, saving = false)
		if l.found {
			functions, problem := parse_layout(l.data)
			if problem.text != "" do return nil, layout_problem_error(s.state_path, problem, saving = false)
			list, _ = layout_of(functions, entry)
		}
	}
	if len(list) == 0 do return nil, {}
	alloc_err: runtime.Allocator_Error
	if blocks, alloc_err = slice.clone(list, allocator); alloc_err != nil {
		return nil, make_error(.Layout, "no memory for the positions of the blocks")
	}
	return blocks, {}
}

// Makes `blocks` the positions of the function at `entry`, in place of all it had, also those of blocks that
// do not exist any more. An empty list puts all its blocks back. The order does not matter.
//
// They are saved at once, and nothing else is: neither the decisions nor the revision change, so this never
// makes a save fail, here or in another program, and state_changed stays .Same. What others have done to the
// project meanwhile does not matter, except that it must still have this session's binary (.Layout; after
// replace_binary that is so only after a save). Positions of other functions stay as they are in the file at
// that moment. For the same function the last one wins.
//
// Without a project (no state_path, an old JSON file, or none was saved yet) no file is made: the positions
// stay in the memory of the session. They go into the project with the next save, set_function_layout or
// save_layouts after there is one, also if another program has made it, and replace what it has for the same
// functions. close forgets them.
//
// On an error nothing has changed. Refused with .Layout are more than LAYOUT_BLOCKS_MAX blocks, a block given
// twice, a coordinate out of range, more than project.LAYOUT_MAX bytes for all functions together, and saving
// over a layout.json that is damaged or from another version of holodec. The others are .State_Locked and
// .State_Changed (the project is gone). Whether there is such a function with such blocks is not checked.
set_function_layout :: proc(s: ^Session, entry: u64, blocks: []Block_Position) -> Error {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)

	if len(blocks) > LAYOUT_BLOCKS_MAX {
		return make_error(.Layout, "positions for %d blocks, but a function can have only %d", len(blocks), LAYOUT_BLOCKS_MAX)
	}
	sorted := slice.clone(blocks, context.temp_allocator)
	slice.sort_by(sorted, position_less)
	for b, i in sorted {
		if i > 0 && b.start == sorted[i - 1].start do return make_error(.Layout, "two positions for the block 0x%04x", b.start)
		if !coordinate_ok(b.x) || !coordinate_ok(b.y) {
			return make_error(.Layout, "the position of the block 0x%04x is out of range (%d to %d)", b.start, -LAYOUT_COORD_MAX, LAYOUT_COORD_MAX)
		}
	}

	new := Layout_Function{entry, sorted}
	if has_project_file(s) do return write_project_layout(s, slice.concatenate([][]Layout_Function{{new}, kept_layouts(s)}, context.temp_allocator))
	return keep_layouts(s, {new})
}

// Writes the positions that are only in the memory of this session into the project, if there is one now.
// For a program that is about to close the session. One that opens another in its place calls hand_over_layouts
// instead. Without such positions or without a project it does nothing. The errors are those of
// set_function_layout, and the positions stay in memory then.
save_layouts :: proc(s: ^Session) -> Error {
	if s.layout == nil do return {}
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)
	if !has_project_file(s) do return {}
	return write_project_layout(s, kept_layouts(s))
}

// For a program that replaces the session `from` by `to`, a new one of the same files, before it closes `from`:
// no position that is only in the memory of `from` gets lost. They are saved like with save_layouts, and if that
// is not possible, `to` keeps them in its memory from then on, and its layout_note says why. `from` stays as it
// is then. If `to` has another binary they are left out, as a save with replace_binary does it.
//
// On an error (.Layout, no memory) `to` has not got them, and only `from` still does.
hand_over_layouts :: proc(from, to: ^Session) -> Error {
	save_err := save_layouts(from)
	defer error_destroy(&save_err)
	if from.layout == nil do return {}
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(to.allocator, &scratch)
	if session_binary_sha256(from) != session_binary_sha256(to) do return {}
	if err := keep_layouts(to, kept_layouts(from)); err.kind != .None do return err
	if save_err.kind != .None do set_layout_note(to, save_err.text)
	return {}
}

// --- private ----------------------------------------------------------------------------

@(private = "file")
Layout_Function :: struct {
	entry:  u64,
	blocks: []Block_Position, // sorted
}

// What is wrong with a layout.json. Owns nothing.
@(private = "file")
Layout_Problem :: struct {
	text:    string, // static; "" if nothing is wrong
	line:    int,
	version: Maybe(i64), // set if it is one that we do not know; the rest does not count then
}

// For project.write_layout.
@(private = "file")
Layout_Edit :: struct {
	functions: []Layout_Function, // to put in; of two for the same function the first one counts
	problem:   Layout_Problem,    // why it has stopped
}

@(private = "file")
position_less :: proc(a, b: Block_Position) -> bool { return a.start < b.start }

@(private = "file")
function_less :: proc(a, b: Layout_Function) -> bool { return a.entry < b.entry }

@(private = "file")
coordinate_ok :: proc(v: i32) -> bool { return v >= -LAYOUT_COORD_MAX && v <= LAYOUT_COORD_MAX }

@(private = "file")
layout_of :: proc(functions: []Layout_Function, entry: u64) -> (blocks: []Block_Position, found: bool) {
	for f in functions do if f.entry == entry do return f.blocks, true
	return nil, false
}

// Whether positions belong into a file: there is a project that this session knows, or somebody else has made
// one since.
@(private = "file")
has_project_file :: proc(s: ^Session) -> bool {
	if s.state_path == "" || s.state_is_old do return false
	return s.seen.exists || os.exists(project.full_path(s.state_path))
}

@(private = "file")
session_binary_sha256 :: proc(s: ^Session) -> [32]u8 {
	if s.binary_sha256 == nil do s.binary_sha256 = project.sha256_of(s.binary_data)
	return s.binary_sha256.?
}

// In context.temp_allocator.
@(private = "file")
kept_layouts :: proc(s: ^Session) -> []Layout_Function {
	if s.layout == nil do return nil
	functions, _ := parse_layout(s.layout)
	return functions
}

// Adds `functions` to the positions in memory, in place of those that are there for the same functions.
@(private = "file")
keep_layouts :: proc(s: ^Session, functions: []Layout_Function) -> Error {
	e := Layout_Edit{functions = functions}
	text, _ := edit_layout(&e, s.layout, s.layout != nil) // our own text is always valid
	if len(text) > project.LAYOUT_MAX {
		return layout_error("the positions in memory", {kind = .Too_Large, member = .Layout, limit = project.LAYOUT_MAX}, saving = true)
	}
	kept, alloc_err := slice.clone(text)
	if alloc_err != nil do return make_error(.Layout, "no memory for the positions of the blocks")
	delete(s.layout)
	s.layout = len(kept) > 0 ? kept : nil
	if s.layout == nil do set_layout_note(s, "")
	return {}
}

// Waits for other programs like read_file. In context.temp_allocator.
@(private = "file")
read_project_layout :: proc(s: ^Session) -> (l: project.Layout, err: project.Error) {
	start := time.tick_now()
	was_denied := false
	for {
		l, err = project.read_layout(s.state_path, context.temp_allocator)
		// On Windows a file that is just being replaced looks like one that may not be read, and after that it
		// can be gone for a moment.
		denied := ODIN_OS == .Windows && err.kind == .Read_Failed
		was_denied ||= denied
		if err.kind != .Locked && !denied && !(was_denied && err.kind == .Not_Found) do return
		left := s.lock_wait - time.tick_since(start)
		if left <= 0 do return
		time.sleep(min(left, 10 * time.Millisecond))
	}
}

// Puts `functions`, which include all that are only in memory, into the project. Must not change s.seen
// or s.unchanged: a change of the decisions by others that nobody has noticed yet would be hidden.
@(private = "file")
write_project_layout :: proc(s: ^Session, functions: []Layout_Function) -> Error {
	e := Layout_Edit{functions = functions}
	err := project.write_layout(s.state_path, session_binary_sha256(s), {edit_layout, &e}, s.lock_wait)
	if err.kind == .Stopped do return layout_problem_error(s.state_path, e.problem, saving = true)
	if err.kind != .None do return layout_error(s.state_path, err, saving = true)
	delete(s.layout)
	s.layout = nil
	set_layout_note(s, "")
	return {}
}

// See project.Layout_Change. `data` is a ^Layout_Edit.
@(private = "file")
edit_layout :: proc(data: rawptr, old: []u8, found: bool) -> (new: []u8, ok: bool) {
	e := (^Layout_Edit)(data)
	old_functions: []Layout_Function
	if found {
		old_functions, e.problem = parse_layout(old)
		if e.problem.text != "" do return nil, false
	}
	all := slice.concatenate([][]Layout_Function{e.functions, old_functions}, context.temp_allocator)
	slice.stable_sort_by(all, function_less) // so the new one comes first

	sb := strings.builder_make(context.temp_allocator)
	for f, i in all {
		if i > 0 && f.entry == all[i - 1].entry || len(f.blocks) == 0 do continue
		if strings.builder_len(sb) == 0 do fmt.sbprintf(&sb, "{{\"holodec_layout\": %d, \"functions\": [\n", LAYOUT_VERSION)
		else do strings.write_string(&sb, ",\n")
		fmt.sbprintf(&sb, `{{"entry": "0x%04x", "blocks": [`, f.entry)
		for b, k in f.blocks {
			if k > 0 do strings.write_string(&sb, ", ")
			fmt.sbprintf(&sb, `{{"start": "0x%04x", "x": %d, "y": %d}}`, b.start, b.x, b.y)
		}
		strings.write_string(&sb, "]}")
	}
	if strings.builder_len(sb) > 0 do strings.write_string(&sb, "\n]}\n")
	return sb.buf[:], true
}

@(private = "file")
NOT_SAVED :: "; the positions of the blocks were not saved"
@(private = "file")
NOT_READ :: "; the positions of the blocks cannot be used"

@(private = "file")
layout_error :: proc(path: string, project_err: project.Error, saving: bool) -> Error {
	kind := Error_Kind.Layout
	#partial switch project_err.kind {
	case .Changed_On_Disk, .Not_Found: kind = .State_Changed
	case .Locked:                      kind = .State_Locked
	}
	sb := strings.builder_make(context.temp_allocator)
	project.write_error(&sb, project_err)
	err := make_error(kind, "%s: %s%s%s", path, strings.to_string(sb), saving ? NOT_SAVED : NOT_READ, kind == .State_Locked ? ", try again" : "")
	err.container = project_err
	return err
}

@(private = "file")
layout_problem_error :: proc(path: string, p: Layout_Problem, saving: bool) -> Error {
	what_now := saving ? NOT_SAVED : NOT_READ
	if v, other := p.version.?; other {
		return make_error(.Layout, "%s: %s: %s %d (expected %d)%s", path, project.LAYOUT_PATH, p.text, v, LAYOUT_VERSION, what_now)
	}
	return make_error(.Layout, "%s: %s: damaged in line %d: %s%s", path, project.LAYOUT_PATH, p.line, p.text, what_now)
}

// Reads the tokens of a layout.json. After the first problem nothing goes on.
@(private = "file")
Layout_Reader :: struct {
	t:       json.Tokenizer,
	tok:     json.Token, // the next one
	problem: Layout_Problem,
}

// The document is read token by token and not with the JSON parser, which takes double fields and numbers that
// do not fit, and recurses once per nesting level. No text in it needs an escape, so one with an escape is
// just a wrong name or address. The result is in context.temp_allocator and sorted; empty on a problem.
@(private = "file")
parse_layout :: proc(data: []u8) -> (functions: []Layout_Function, problem: Layout_Problem) {
	if facts.too_many_values(data) do return nil, {text = "too many values", line = 1}
	// The tokenizer takes a NUL byte for the end.
	if !utf8.valid_string(string(data)) || slice.contains(data, 0) do return nil, {text = "not valid JSON", line = 1}
	// First, as a newer one may look different.
	if v, found := layout_version(data); found && v != LAYOUT_VERSION {
		return nil, {text = "unsupported holodec_layout version", version = v}
	}

	r := Layout_Reader{t = json.make_tokenizer(string(data), .JSON, true)}
	advance(&r)
	has_version, has_functions: bool
	list := make([dynamic]Layout_Function, context.temp_allocator)
	take(&r, .Open_Brace)
	for first := true; next_item(&r, &first, .Close_Brace); {
		switch field_name(&r) {
		case `"holodec_layout"`:
			once(&r, &has_version)
			take(&r, .Integer) // its value was checked above
		case `"functions"`:
			once(&r, &has_functions)
			take(&r, .Open_Bracket)
			for first_function := true; next_item(&r, &first_function, .Close_Bracket); {
				append(&list, take_function(&r))
			}
		case:
			fail(&r, "unknown field")
		}
	}
	if !has_version || !has_functions do fail(&r, "missing field")
	take(&r, .EOF)
	slice.sort_by(list[:], function_less)
	for f, i in list do if i > 0 && f.entry == list[i - 1].entry do fail(&r, "a function is there twice")
	if r.problem.text != "" do return nil, r.problem
	return list[:], {}
}

// Of the first field with that name in the outermost object, if it is a whole number.
@(private = "file")
layout_version :: proc(data: []u8) -> (v: i64, found: bool) {
	t := json.make_tokenizer(string(data), .JSON, true)
	depth := 0
	before, last: json.Token
	for {
		tok, err := json.get_token(&t)
		if err != .None || tok.kind == .EOF do return 0, false
		if depth == 1 && last.kind == .Colon && before.text == `"holodec_layout"` {
			if tok.kind != .Integer do return 0, false
			if len(tok.text) > 18 do return max(i64), true // more digits than fit for sure
			return strconv.parse_i64_of_base(tok.text, 10)
		}
		#partial switch tok.kind {
		case .Open_Brace, .Open_Bracket:   depth += 1
		case .Close_Brace, .Close_Bracket: depth -= 1
		}
		before, last = last, tok
	}
}

@(private = "file")
take_function :: proc(r: ^Layout_Reader) -> (f: Layout_Function) {
	has_entry, has_blocks: bool
	list := make([dynamic]Block_Position, context.temp_allocator)
	take(r, .Open_Brace)
	for first := true; next_item(r, &first, .Close_Brace); {
		switch field_name(r) {
		case `"entry"`:
			once(r, &has_entry)
			f.entry = take_address(r)
		case `"blocks"`:
			once(r, &has_blocks)
			take(r, .Open_Bracket)
			for first_block := true; next_item(r, &first_block, .Close_Bracket); {
				if len(list) == LAYOUT_BLOCKS_MAX do fail(r, "too many blocks in a function")
				append(&list, take_block(r))
			}
		case:
			fail(r, "unknown field")
		}
	}
	if !has_entry || !has_blocks do fail(r, "missing field")
	slice.sort_by(list[:], position_less)
	for b, i in list do if i > 0 && b.start == list[i - 1].start do fail(r, "a block is there twice")
	f.blocks = list[:]
	return
}

@(private = "file")
take_block :: proc(r: ^Layout_Reader) -> (b: Block_Position) {
	has_start, has_x, has_y: bool
	take(r, .Open_Brace)
	for first := true; next_item(r, &first, .Close_Brace); {
		switch field_name(r) {
		case `"start"`:
			once(r, &has_start)
			b.start = take_address(r)
		case `"x"`:
			once(r, &has_x)
			b.x = take_coordinate(r)
		case `"y"`:
			once(r, &has_y)
			b.y = take_coordinate(r)
		case:
			fail(r, "unknown field")
		}
	}
	if !has_start || !has_x || !has_y do fail(r, "missing field")
	return
}

@(private = "file")
take_address :: proc(r: ^Layout_Reader) -> u64 {
	text := take(r, .String)
	if len(text) < 2 do return 0 // has failed
	v, ok := facts.parse_number(text[1:len(text) - 1])
	if !ok do fail(r, "bad address")
	return v
}

@(private = "file")
take_coordinate :: proc(r: ^Layout_Reader) -> i32 {
	text := take(r, .Integer)
	if text == "" do return 0 // has failed
	// Longer ones could be too large for the parser, which would wrap them. The tokenizer refuses leading zeros.
	v, ok := strconv.parse_i64_of_base(text, 10)
	if !ok || len(text) > len("-1000000") || !coordinate_ok(i32(v)) {
		fail(r, "position out of range")
		return 0
	}
	return i32(v)
}

// The next field of an object with its quotes, up to the value.
@(private = "file")
field_name :: proc(r: ^Layout_Reader) -> string {
	name := take(r, .String)
	take(r, .Colon)
	return name
}

// Whether there is another field or element. Takes the comma in front of it, or `close` behind the last one.
@(private = "file")
next_item :: proc(r: ^Layout_Reader, first: ^bool, close: json.Token_Kind) -> bool {
	if r.problem.text != "" do return false
	if r.tok.kind == close {
		advance(r)
		return false
	}
	if !first^ do take(r, .Comma)
	first^ = false
	return r.problem.text == ""
}

// "" if the next token is of another kind.
@(private = "file")
take :: proc(r: ^Layout_Reader, kind: json.Token_Kind) -> string {
	if r.problem.text != "" do return ""
	if r.tok.kind != kind {
		fail(r, "not the expected JSON")
		return ""
	}
	text := r.tok.text
	advance(r)
	return text
}

@(private = "file")
once :: proc(r: ^Layout_Reader, has: ^bool) {
	if has^ do fail(r, "field given twice")
	has^ = true
}

@(private = "file")
fail :: proc(r: ^Layout_Reader, text: string) {
	if r.problem.text == "" do r.problem = {text = text, line = r.tok.line}
}

@(private = "file")
advance :: proc(r: ^Layout_Reader) {
	line := r.t.line
	err: json.Error
	r.tok, err = json.get_token(&r.t)
	if err == .EOF do r.tok.kind = .EOF
	else if err != .None do r.tok.kind = .Invalid
	if r.tok.line == 0 do r.tok.line = line
}
