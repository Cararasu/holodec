package session

import "core:fmt"
import "core:mem"
import "core:mem/virtual"
import "core:os"
import "core:strings"
import "core:unicode/utf8"
import "../avr"
import "../facts"
import "../project"

// Looking at decisions, forgetting saved ones, and carrying them from one project to another.

// What one -forget flag names.
Forget_Kind :: enum u8 {
	Address, // user facts and suppressions on addr, as code, function or call site
	Global,  // the same for the whole program, which has no address
	Device,  // the device and its overrides; a single override cannot be forgotten
	Option,
	Source,  // that this source is disabled
	All,
}

Forget :: struct {
	kind:   Forget_Kind,
	addr:   u64,          // Address
	option: Option,       // Option
	source: facts.Source, // Source
}

@(private = "file", rodata)
source_words := [facts.Source]string{
	.Heuristic          = "no-heuristic",
	.Calling_Convention = "no-calling-convention",
	.Binary_Metadata    = "no-binary-metadata",
	.Proven             = "no-proven",
	.User               = "no-user",
}

// Reads what stands behind -forget=: an address as in the other flags, or one of the names that
// write_forget_words lists.
forget_from_word :: proc(word: string) -> (f: Forget, ok: bool) {
	switch word {
	case "global": return {kind = .Global}, true
	case "device": return {kind = .Device}, true
	case "all":    return {kind = .All}, true
	}
	for row, o in option_names do if row.word == word do return {kind = .Option, option = o}, true
	for w, source in source_words do if w == word do return {kind = .Source, source = source}, true
	f.addr, ok = facts.parse_number(word)
	return
}

// The opposite of forget_from_word.
write_forget :: proc(sb: ^strings.Builder, f: Forget) {
	switch f.kind {
	case .Address: fmt.sbprintf(sb, "0x%04x", f.addr)
	case .Global:  strings.write_string(sb, "global")
	case .Device:  strings.write_string(sb, "device")
	case .Option:  strings.write_string(sb, option_names[f.option].word)
	case .Source:  strings.write_string(sb, source_words[f.source])
	case .All:     strings.write_string(sb, "all")
	}
}

// "an address, device, ...", for an error text.
write_forget_words :: proc(sb: ^strings.Builder) {
	strings.write_string(sb, "an address, global, device")
	for row in option_names do fmt.sbprintf(sb, ", %s", row.word)
	for word in source_words do fmt.sbprintf(sb, ", %s", word)
	strings.write_string(sb, ", all")
}

// The decisions in effect, one per line and nothing if there are none. Every line ends with the flag
// that forgets the decision once it is saved. Right after an open that was given only files these are
// the saved ones. Always in the same order, without paths and times, so that git can compare the text
// of two versions.
write_decisions :: proc(sb: ^strings.Builder, s: ^Session) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch) // as in write_listing

	if s.device != "" do write_decision(sb, fmt.tprintf("device %s", s.device), {kind = .Device})
	for on, i in avr.overrides_set(s.overrides) {
		if on do write_decision(sb, fmt.tprintf("override %s", avr.override_names[i].flag), {kind = .Device})
	}
	for row, o in option_names {
		if o in s.options do write_decision(sb, row.text, {kind = .Option, option = o})
	}
	for id in facts.user_facts(&s.fs, context.temp_allocator) {
		f, _ := facts.get(&s.fs, id)
		line := strings.builder_make(context.temp_allocator)
		fmt.sbprintf(&line, "%v ", f.key.kind)
		facts.write_subject(&line, f.key.subject, s.fe.arch)
		strings.write_string(&line, f.state == .Disabled ? ": disabled: " : ": ")
		facts.write_value(&line, f.value)
		if f.note != "" && f.note != facts.PROJECT_NOTE do fmt.sbprintf(&line, " (%s)", f.note)
		write_decision(sb, strings.to_string(line), forget_key(f.key))
	}
	for sup in facts.suppressions(&s.fs, context.temp_allocator) {
		line := strings.builder_make(context.temp_allocator)
		fmt.sbprintf(&line, "suppressed: %v ", sup.key.kind)
		facts.write_subject(&line, sup.key.subject, s.fe.arch)
		fmt.sbprintf(&line, " from %v", sup.source)
		write_decision(sb, strings.to_string(line), forget_key(sup.key))
	}
	for source in facts.Source {
		if source not_in s.fs.disabled_sources do continue
		write_decision(sb, fmt.tprintf("disabled source: %v", source), {kind = .Source, source = source})
	}
}

// Takes back all user facts and suppressions on `addr`, as open does for a .Address in
// Open_Options.forget, but in an open session. False if there are none.
forget_address :: proc(s: ^Session, addr: u64) -> bool {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)
	return forget_in_store(&s.fs, {kind = .Address, addr = addr})
}

// The user facts, suppressions and disabled sources in effect as JSON: byte for byte the
// decisions.json that save would write now. The device and the options are not in it. What save would
// refuse as too much is an error here, too. The caller owns `data`.
decisions_to_json :: proc(s: ^Session, allocator := context.allocator) -> (data: []u8, err: Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)
	return make_json(s, "the decisions", allocator)
}

// The error that export_decisions would give for `path` now, as far as that can be known without making
// the file: it exists, its folder does not, it has a name under which a later run would find it and use
// it as the project or a save would remove it, or it is a stream of another file (Windows). To be asked
// before a save that comes with an export: what was saved is not undone if the export fails.
check_export :: proc(s: ^Session, path: string) -> Error {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)

	// First, so that nobody is told to remove the project.
	if err := check_export_name(s, path); err.kind != .None do return err
	full := project.full_path(path)
	if os.exists(full) do return export_exists_error(path, .Exist)
	folder := os.dir(full)
	if !os.is_dir(folder != "" ? folder : ".") do return export_write_error(path, .Not_Exist)
	return {}
}

// The part of check_export that is about the name alone, for any other file that a program wants to write
// for this session. It does not look at what is there.
check_export_name :: proc(s: ^Session, path: string) -> Error {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)

	projects := [?]string{s.state_path, s.binary_path != "" ? default_project(s.binary_path) : ""}
	for name in projects {
		if name == "" do continue
		found := project.same_path(path, name)
		if !found && strings.has_suffix(name, PROJECT_SUFFIX) {
			found = project.same_path(path, strings.concatenate({name, OLD_SUFFIX}, context.temp_allocator))
		}
		if found do return make_error(.Export, "%s: a later run would use a file of this name as the project; give another name", path)
		if project.is_save_file(path, name) {
			return make_error(.Export, "%s: saving the project uses and removes a file of this name; give another name", path)
		}
	}
	// Making a stream also makes the file it belongs to, which may be the project.
	if names_stream(project.full_path(path)) {
		return make_error(.Export, "%s: a file name cannot have a colon in it; give another name", path)
	}
	return {}
}

// Writes decisions_to_json to a new file. A file that exists is never replaced: it may be a project,
// or decisions that are nowhere else. If writing fails, nothing is left behind. See check_export for
// names that are refused.
export_decisions :: proc(s: ^Session, path: string) -> Error {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)
	if err := check_export(s, path); err.kind != .None do return err
	data, json_err := make_json(s, path, context.temp_allocator)
	if json_err.kind != .None do return json_err

	full := project.full_path(path)
	f, os_err := os.open(full, {.Write, .Create, .Excl}, os.Permissions_Read_All + {.Write_User})
	// Somebody may have made it since the check.
	if os_err == .Exist || os_err != nil && os.exists(full) do return export_exists_error(path, os_err)
	if os_err == nil {
		_, os_err = os.write(f, data)
		close_err := os.close(f)
		if os_err == nil do os_err = close_err
		if os_err != nil do os.remove(full)
	}
	if os_err != nil do return export_write_error(path, os_err)
	return {}
}

// Replaces all user facts, suppressions and disabled sources by those of a JSON document, as
// decisions_to_json makes it; an old project file is one, too. Device, overrides and options stay. The
// document is checked first: on an error nothing has changed. `name` is for the error text. It is not
// known for which binary the document was made.
//
// The results are empty until the next update, and as in a rebuild (see update) everything that is
// known of the old store is invalid.
import_decisions :: proc(s: ^Session, data: []u8, name := "the decisions") -> Error {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)
	return replace_decisions(s, data, name)
}

// --- private ----------------------------------------------------------------------------

// For decisions_to_json and export_decisions: never more than import_decisions takes. `name` is for the
// error text. Call it with the context of enter.
@(private = "file")
make_json :: proc(s: ^Session, name: string, allocator: mem.Allocator) -> (data: []u8, err: Error) {
	json_err: facts.Project_Error
	data, json_err = facts.project_to_json(&s.fs, s.fe.arch, allocator)
	if json_err.kind != .None do return nil, state_error(name, json_err, kind = .Export)
	if len(data) > project.DECISIONS_MAX {
		delete(data, allocator)
		err = container_error(name, {kind = .Too_Large, limit = project.DECISIONS_MAX})
		err.kind = .Export
		return nil, err
	}
	return data, {}
}

// Whether a path from full_path has a colon that is not the one of a drive, as in C:\a or \\?\C:\a: on
// Windows that names an alternate data stream of a file or folder.
@(private = "file")
names_stream :: proc(full: string) -> bool {
	when ODIN_OS == .Windows {
		rest := full
		for part in strings.split_iterator(&rest, `\`) {
			if strings.contains(part, ":") && !(len(part) == 2 && part[1] == ':') do return true
		}
	}
	return false
}

@(private = "file")
export_exists_error :: proc(path: string, os_err: os.Error) -> Error {
	err := make_error(.Export, "%s: file exists already and is not replaced; remove it or give another name", path)
	err.os_err = os_err
	return err
}

@(private = "file")
export_write_error :: proc(path: string, os_err: os.Error) -> Error {
	err := make_error(.Export, "cannot write %s: %v", path, os_err)
	err.os_err = os_err
	return err
}

// `member` as in state_error. Call it with the context of enter.
@(private)
replace_decisions :: proc(s: ^Session, data: []u8, name: string, member := "") -> Error {
	if len(data) > project.DECISIONS_MAX { // reading them takes many times the memory
		err := container_error(name, {kind = .Too_Large, limit = project.DECISIONS_MAX})
		err.kind = .Import
		return err
	}
	imported: facts.Store
	facts.store_init(&imported)
	defer facts.store_destroy(&imported)
	if err := facts.project_from_json(&imported, data, s.fe.arch); err.kind != .None {
		return state_error(name, err, member, .Import)
	}
	if fact_err := rebuild_facts(s, &imported); fact_err != .None {
		err := make_error(.Fact, "internal error: cannot use the decisions of %s: %v", name, fact_err)
		err.fact = fact_err
		return err
	}
	s.imported = true
	return {}
}

// Whether `f`, or all, is in the list.
@(private)
is_forgotten :: proc(list: []Forget, f: Forget) -> bool {
	for g in list do if g == f || g.kind == .All do return true
	return false
}

// Checks that everything in `list` is saved, in `c` or in the still seedless store, and takes it out of
// the store. The rest is left out by add_saved_options. `unreadable`: there are decisions, but not in
// the store, as they are invalid.
@(private)
forget_saved :: proc(s: ^Session, list: []Forget, c: ^project.Contents, unreadable: bool) -> Error {
	has_device := c.device != "" || len(c.overrides) > 0
	for f in list {
		found := forget_in_store(&s.fs, f, only_look = true)
		#partial switch f.kind {
		case .Device: found = has_device
		case .Option: for name in c.options do found ||= name == option_names[f.option].name
		case .All:    found ||= has_device || len(c.options) > 0 || unreadable
		}
		if !found {
			word := strings.builder_make(context.temp_allocator)
			write_forget(&word, f)
			return make_error(.Not_Saved, "%s: nothing is saved that -forget=%s would remove", s.state_from, strings.to_string(word))
		}
	}
	for f in list do forget_in_store(&s.fs, f)
	return {}
}

// Whether the store has any of `f`. Takes it out, unless only_look.
@(private = "file")
forget_in_store :: proc(fs: ^facts.Store, f: Forget, only_look := false) -> (found: bool) {
	for id in facts.user_facts(fs, context.temp_allocator) {
		fact, _ := facts.get(fs, id)
		if f.kind != .All && forget_key(fact.key) != f do continue
		found = true
		if !only_look do facts.retract(fs, id)
	}
	for sup in facts.suppressions(fs, context.temp_allocator) {
		if f.kind != .All && forget_key(sup.key) != f do continue
		found = true
		if !only_look do facts.unsuppress(fs, sup.key, sup.source)
	}
	for source in fs.disabled_sources {
		if f.kind != .All && (f.kind != .Source || f.source != source) do continue
		found = true
		if !only_look do facts.set_source_enabled(fs, source, true)
	}
	return
}

// What forgets a user fact or a suppression on `key`.
@(private = "file")
forget_key :: proc(key: facts.Key) -> Forget {
	if key.subject.kind == .Global do return {kind = .Global}
	return {kind = .Address, addr = key.subject.addr}
}

// Names and notes can have anything in them, but a decision is one line and must look like what it is:
// control characters are escaped, also those that change the direction of the text, and so is the
// backslash, or a note with the text \x0a would look like one with a line end.
@(private = "file")
write_decision :: proc(sb: ^strings.Builder, text: string, f: Forget) {
	for rest := text; rest != ""; {
		c, size := utf8.decode_rune(rest)
		switch {
		case c == '\\':
			strings.write_string(sb, `\\`)
		case c < ' ', c == 0x7f, c == utf8.RUNE_ERROR && size == 1: // the last: not UTF-8, which cannot be saved
			fmt.sbprintf(sb, `\x%02x`, rest[0])
		case c > 0x7f && c < 0xa0, c == 0x061c, c == 0x200e, c == 0x200f, c >= 0x2028 && c <= 0x202e, c >= 0x2066 && c <= 0x2069:
			fmt.sbprintf(sb, `\u%04x`, int(c))
		case:
			strings.write_string(sb, rest[:size])
		}
		rest = rest[size:]
	}
	strings.write_string(sb, "  -forget=")
	write_forget(sb, f)
	strings.write_byte(sb, '\n')
}
