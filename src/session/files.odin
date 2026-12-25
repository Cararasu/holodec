package session

import "core:fmt"
import "core:os"
import "core:slice"
import "core:strings"
import "core:time"
import "../avr"
import "../facts"
import "../project"

// Which files open reads, and what each of them is.

@(private = "file")
File_Kind :: enum u8 {
	None,     // not asked for, or no file at the path: see os_err
	Unread,   // see err (.Locked, .Is_Folder) or os_err
	Project,  // see err, else contents and seen
	Old_Json, // the decisions alone, as saved before there were projects; see err (.Too_Large), else data
	Other,    // the same
}

// What is in it belongs to context.allocator.
@(private = "file")
File :: struct {
	kind:     File_Kind,
	data:     []u8,
	contents: project.Contents,
	seen:     project.Seen,
	err:      project.Error,
	os_err:   os.Error,
}

@(private = "file")
file_destroy :: proc(f: ^File) {
	delete(f.data)
	project.contents_destroy(&f.contents)
	project.seen_destroy(&f.seen)
}

// Moves a value out of a File that is destroyed later.
@(private = "file")
take :: proc(from: ^$T) -> T {
	value := from^
	from^ = {}
	return value
}

// Finds and reads the project and the binary, compares them, and puts the decisions into the still
// empty fact store. Sets all binary_ and state_ fields of `s`, revision and seen.
@(private)
load_files :: proc(s: ^Session, o: Open_Options) -> Error {
	binary, state: File
	defer file_destroy(&binary)
	defer file_destroy(&state)

	given, has_bytes := o.binary.? // not given != nil: an empty slice can be nil
	if has_bytes {
		binary.kind = .Other
		if len(given) > project.BINARY_MAX do binary.err = {kind = .Too_Large, limit = project.BINARY_MAX}
		else do binary.data = slice.clone(given)
	} else if o.binary_path != "" {
		binary = read_file(o.binary_path, s.lock_wait)
	}
	has_binary := has_bytes || o.binary_path != "" && binary.kind != .Project

	// Mistakes in what was asked for, before anything about the contents.
	if binary.kind == .Project && o.state_path != "" {
		return make_error(.Two_Projects, "%s is a project already, so %s cannot be used as well", o.binary_path, o.state_path)
	}
	if binary.kind == .Old_Json do return no_binary_in_old_file_error(o.binary_path)
	// Before anything is said about a state file: this may be a project itself. Only Windows does not let
	// us look at the first bytes of a file in use, so elsewhere .Project has this error.
	if binary.kind == .Unread && binary.err.kind == .Locked do return container_error(o.binary_path, binary.err)
	if o.replace_binary && !has_binary {
		return make_error(.No_Input, "no binary given to replace the one in the project")
	}

	if has_binary {
		s.binary_path = strings.clone(o.binary_path)
		if o.state_path != "" {
			s.state_path = strings.clone(o.state_path)
		} else if !has_bytes {
			// The only place that knows the default name.
			s.state_path = strings.concatenate({o.binary_path, PROJECT_SUFFIX})
		}
		if s.state_path != "" {
			state = read_file(s.state_path, s.lock_wait)
			from := s.state_path
			// With another name, P.json may have nothing to do with P.
			if state.kind == .None && strings.has_suffix(s.state_path, PROJECT_SUFFIX) {
				from = strings.concatenate({s.state_path, OLD_SUFFIX}, context.temp_allocator)
				old := read_file(from, s.lock_wait)
				if old.kind != .None do state = old // else keep the error about the project
			}
			if state.kind != .None do s.state_from = strings.clone(from)
		}
	} else {
		path := o.binary_path != "" ? o.binary_path : o.state_path
		s.state_path = strings.clone(path)
		if binary.kind == .Project do state = take(&binary)
		else if path != "" do state = read_file(path, s.lock_wait)
		if state.kind != .None do s.state_from = strings.clone(path)
		if state.kind == .Old_Json do return no_binary_in_old_file_error(path)
	}

	switch state.kind {
	case .None:
		if o.state_must_exist {
			if s.state_path == "" do return no_state_file_error()
			return state_error(s.state_path, {kind = .Not_Found, os_err = state.os_err})
		}
	case .Unread:
		if state.err.kind != .None do return container_error(s.state_from, state.err)
		return state_error(s.state_from, {kind = .Read_Failed, os_err = state.os_err})
	case .Other:
		return container_error(s.state_from, {kind = .Not_A_Project})
	case .Old_Json:
		if state.err.kind != .None do return container_error(s.state_from, state.err)
		s.state_is_old = s.state_path == s.state_from
		if err := facts.project_from_json(&s.fs, state.data, avr.architecture()); err.kind != .None {
			return state_error(s.state_from, err)
		}
	case .Project:
		if state.err.kind != .None do return container_error(s.state_from, state.err)
		c := &state.contents
		// This version neither uses these nor writes them, so going on would ignore them, and a save
		// would drop them.
		if c.device != "" || len(c.overrides) > 0 || len(c.options) > 0 {
			return make_error(.State, "%s: %s: has a device, overrides or options, which this version of holodec cannot use; a newer one can",
				s.state_from, project.MANIFEST_PATH)
		}
		if err := facts.project_from_json(&s.fs, c.decisions, avr.architecture()); err.kind != .None {
			return state_error(s.state_from, err, project.DECISIONS_PATH)
		}
		if s.state_path != s.state_from { // a project at the name of the old JSON file
			delete(s.state_path)
			s.state_path = strings.clone(s.state_from)
		}
		s.seen = take(&state.seen)
		s.revision = c.revision
	}
	s.state_facts = len(facts.user_facts(&s.fs, context.temp_allocator))
	if state.kind == .Project && strings.has_suffix(s.state_path, PROJECT_SUFFIX) {
		old_path := strings.concatenate({s.state_path, OLD_SUFFIX}, context.temp_allocator)
		if os.exists(project.full_path(old_path)) {
			s.state_note = fmt.aprintf("%s is no longer used, %s is", old_path, s.state_path)
		}
	}
	return choose_binary(s, &binary, &state, has_binary, o.replace_binary)
}

// The given binary, or the one in the project. Only one of the two is kept.
@(private = "file")
choose_binary :: proc(s: ^Session, binary, state: ^File, has_binary, replace: bool) -> Error {
	stored := &state.contents
	if !has_binary {
		if state.kind != .Project do return make_error(.No_Input, "no binary given")
		s.binary_data = take(&stored.binary)
		s.binary_name = take(&stored.binary_name)
		return {}
	}
	name := s.binary_path != "" ? s.binary_path : "the binary"
	if binary.err.kind != .None {
		err := container_error(name, binary.err)
		err.kind, err.os_err = .Binary_Unread, binary.os_err
		return err
	}
	if binary.os_err != nil {
		err := make_error(.Binary_Unread, "cannot read %s: %v", s.binary_path, binary.os_err)
		err.os_err = binary.os_err
		return err
	}
	// The stored binary matches the hash in the project, so this is the comparison of the hashes.
	if state.kind == .Project {
		if slice.equal(binary.data, stored.binary) {
			// It keeps its name in the project: another file name alone is no change to save.
			s.binary_data = take(&binary.data)
			s.binary_name = take(&stored.binary_name)
			return {}
		}
		if !replace {
			return make_error(.Binary_Changed, "%s is not the binary in %s, so the saved addresses may be wrong for it: use holodec %s for the one in the project, or -replace-binary for this one",
				name, s.state_from, quoted(s.state_from))
		}
	}
	s.binary_data = take(&binary.data)
	// os.base knows both separators on Windows.
	s.binary_name = strings.clone(project.safe_binary_name(os.base(s.binary_path)))
	return {}
}

@(private = "file")
no_binary_in_old_file_error :: proc(path: string) -> Error {
	return make_error(.No_Input, "%s: an old project file (JSON) has no binary in it; give the binary as well", path)
}

// For a file name in a command that the user may copy.
@(private = "file")
quoted :: proc(path: string) -> string {
	return strings.contains(path, " ") ? fmt.tprintf(`"%s"`, path) : path
}

// Says how to go on with the decisions: load_files takes them from P.holodec.json if there is no
// P.holodec.
@(private)
old_state_error :: proc(s: ^Session) -> Error {
	name := strings.trim_suffix(s.state_path, OLD_SUFFIX)
	way_out: string
	if name != s.state_path && strings.has_suffix(name, PROJECT_SUFFIX) && !os.exists(project.full_path(name)) {
		way_out = fmt.tprintf("name %s as the project file instead, then saving makes it with these decisions", name)
	} else {
		way_out = "copy it to NEW.holodec.json (any NEW without a file NEW.holodec beside it) and name NEW.holodec as the project file, then saving makes it with these decisions"
	}
	return make_error(.State_Old, "%s: an old project file (JSON) is only read, never changed; %s", s.state_path, way_out)
}

// Reads the file and finds out what it is. While another program is using it, tries again for up to
// `wait`. The only place that opens files for a session, with the same path as package project.
@(private = "file")
read_file :: proc(path: string, wait: time.Duration) -> (f: File) {
	full := project.full_path(path)
	start := time.tick_now()
	for {
		f = try_file(full)
		// On Windows a file that is just being replaced cannot be opened either, and that looks like
		// missing permissions. So a file that nobody may read is reported only when the time is up.
		denied := ODIN_OS == .Windows && (f.err.kind == .Read_Failed || f.kind == .Unread) && os.is_file(full)
		if f.err.kind != .Locked && !denied do return f
		left := wait - time.tick_since(start)
		if left <= 0 do return f
		file_destroy(&f)
		time.sleep(min(left, 10 * time.Millisecond))
	}
}

@(private = "file")
try_file :: proc(path: string) -> (f: File) {
	f.os_err = read_unless_project(path, &f)
	if f.os_err == os.General_Error.Not_Exist do return
	if f.os_err != nil {
		f.kind = .Unread
		if !os.is_file(path) && !os.is_dir(path) do return
		// Only package project tells a file in use from one that may not be read, and a folder.
		err: project.Error
		f.contents, f.seen, err = project.read(path)
		#partial switch err.kind {
		case .None:               f.kind, f.os_err = .Project, nil // free again
		case .Locked, .Is_Folder: f.err = err
		}
		return
	}
	if f.kind == .Project do f.contents, f.seen, f.err = project.read(path)
	return
}

// Sets the kind and the data, or err if there is more data than a project may hold. Of a project it sets
// only the kind: package project must read it, as that locks it and knows about saves that were
// interrupted. The file is opened once, as it may be a pipe.
@(private = "file")
read_unless_project :: proc(path: string, f: ^File) -> (err: os.Error) {
	file := os.open(path) or_return
	defer os.close(file)
	data := make([dynamic]u8, context.temp_allocator)
	read_up_to(file, &data, 4096) or_return
	if strings.has_prefix(string(data[:]), "PK\x03\x04") {
		f.kind = .Project
		return nil
	}

	limit: int
	f.kind, limit = kind_of(data[:])
	size, size_err := os.file_size(file)
	if size_err != nil do size = 0 // e.g. a pipe: reading stops behind the limit
	if size <= i64(limit) {
		reserve(&data, int(size) + 1) or_return // one more to see the end
		read_up_to(file, &data, limit + 1) or_return
		f.kind, limit = kind_of(data[:]) // again, as there may be a lot of white space in front
	}
	if max(int(size), len(data)) > limit {
		f.err = {kind = .Too_Large, limit = i64(limit)}
		return nil
	}
	f.data = slice.clone(data[:])
	return nil
}

// Of a file that is no project, by its start.
@(private = "file")
kind_of :: proc(start: []u8) -> (kind: File_Kind, limit: int) {
	if strings.has_prefix(strings.trim_left_space(string(start)), "{") do return .Old_Json, project.DECISIONS_MAX
	return .Other, project.BINARY_MAX
}

// Appends what comes next in the file, until it ends or `data` has `limit` bytes.
@(private = "file")
read_up_to :: proc(file: ^os.File, data: ^[dynamic]u8, limit: int) -> os.Error {
	for len(data) < limit {
		n := len(data)
		if n == cap(data) do reserve(data, max(2 * n, 4096)) or_return
		non_zero_resize(data, min(cap(data), limit)) or_return
		got, err := os.read(file, data[n:])
		non_zero_resize(data, n + got) or_return
		if err == .EOF do return nil
		if err != nil do return err
	}
	return nil
}
