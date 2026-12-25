// The decisions as JSON: the user's facts, suppressions and disabled sources. In a project this is
// the member decisions.json (package project); before there were projects it was a file of its own
// next to the binary, which can still be read. Everything else (heuristics, binary metadata, proven
// facts) is recomputed on every run, so it is not saved.
//
// Format (version 1), one flat object per fact:
//
//	{
//		"holodec_project": 1,
//		"facts": [
//			{"kind": "Function_Entry", "subject": "code", "addr": "0x0028", "entry": true, "name": "fib", "size": "0x20"},
//			{"kind": "No_Return", "subject": "function", "addr": "0x0106", "no_return": true, "disabled": true},
//			{"kind": "Jump_Targets", "subject": "code", "addr": "0x0200", "targets": ["0x0210"], "complete": false},
//			{"kind": "Location_Value", "subject": "global", "reg": "r1", "value": "0x0", "note": "avr-gcc ABI"},
//			{"kind": "Location_Value", "subject": "code", "addr": "0x0040", "space": "dmem", "loc_addr": "0x0060", "loc_size": 2, "value": "0x1234"},
//			{"kind": "Stack_Delta", "subject": "call_site", "addr": "0x0100", "delta": 0}
//		],
//		"suppressed": [{"kind": "Function_Entry", "subject": "code", "addr": "0x0004", "source": "Heuristic"}],
//		"disabled_sources": ["Heuristic"]
//	}
//
// - "addr" is always the subject's address; a memory location has its own "space" (by name),
//   "loc_addr" and "loc_size", a register location "reg" (by name). Omitted for "global".
// - Every u64 quantity (addresses, targets, Location_Value values, function sizes) is a
//   string: "0x" hex or decimal, as on the command line. Writing uses hex. JSON numbers are
//   only used for small integers ("holodec_project", "loc_size", "delta"); they must be
//   integers that fit in i64, anything else is an error rather than a wrapped value.
// - "disabled": true marks a disabled user fact (omitted when active). Retracted facts are
//   not saved.
// - "note" is the fact's own note (e.g. "command line" for a fact saved from a flag). A fact
//   loaded without one gets PROJECT_NOTE, so -facts says where it came from; saving omits
//   PROJECT_NOTE again, so loading and saving a file gives the same bytes. (An explicit
//   "note": "project file" is therefore dropped on the next save; it means the same.)
// - Names (kind, subject, source, register, space) and fields are checked: an unknown name,
//   an unknown field, a field that does not belong to the fact kind or a missing one is an
//   error that names the entry, never a silent default.
// - The document must be valid UTF-8; saving refuses a name or note that is not, rather than
//   write a file that cannot be loaded.
// - Output is sorted by key, so saving the same store twice gives identical bytes.
package facts

import "core:encoding/json"
import "core:fmt"
import "core:mem"
import "core:mem/virtual"
import "core:os"
import "core:reflect"
import "core:slice"
import "core:strings"
import "core:unicode/utf8"
import "../arch"

PROJECT_VERSION :: 1
PROJECT_SUFFIX :: ".holodec.json"
// The note of a loaded user fact whose file entry has none; never written back.
PROJECT_NOTE :: "project file"

Project_Error_Kind :: enum u8 {
	None,
	Not_Found,        // project_load: no file at the path, i.e. "no project yet"
	Read_Failed,      // see Project_Error.os_err
	Write_Failed,     // see Project_Error.os_err
	Encode_Failed,    // the JSON writer failed, or a name or note is not valid UTF-8
	Not_Json,         // not valid JSON (also: a malformed number or string escape, nesting
	                  // deeper than PROJECT_DEPTH_MAX), or text after the document
	Duplicate_Field,  // one name twice in one JSON object
	Not_A_Project,    // the document is not a JSON object
	Bad_Version,      // holodec_project missing, not an i64 or not PROJECT_VERSION
	Wrong_Type,       // a section, entry or field has the wrong JSON type
	Unknown_Field,    // see project_error_name
	Unexpected_Field, // a known field that does not belong to this entry
	Missing_Field,
	Unknown_Kind,
	Unknown_Subject,
	Unknown_Source,
	Unknown_Register, // also: no architecture given
	Unknown_Space,
	Bad_Address,
	Bad_Number,       // a number or number string that does not parse or is out of range
	Duplicate_Fact,   // two facts on one key
	Bad_Fact,         // the store rejects the key; see Project_Error.fact
}

Project_Section :: enum u8 {
	Document,
	Facts,
	Suppressed,
	Disabled_Sources,
}

PROJECT_NAME_MAX :: 32

// Nesting levels a document may have (arrays and objects). The format needs 4; the parser
// recurses once per level, so a deeper document is refused before it is parsed.
PROJECT_DEPTH_MAX :: 16

// Errors are plain values that own no memory. `field` is a static string (never points into
// the document); "" for an unknown field or when no field is concerned. The name of an
// unknown field is copied into `name_buf` instead; read it with project_error_name.
Project_Error :: struct {
	kind:     Project_Error_Kind,
	section:  Project_Section,
	index:    int, // entry index within the section; 0 for Document
	field:    string,
	fact:     Error,    // for Bad_Fact
	os_err:   os.Error, // for Not_Found, Read_Failed, Write_Failed
	name_buf: [PROJECT_NAME_MAX]u8,
	name_len: u8,
}

// For Unknown_Field: the field name as written, cut to at most PROJECT_NAME_MAX bytes at a
// rune boundary; "" for an empty name.
// Points into `e`.
project_error_name :: proc(e: ^Project_Error) -> string {
	return string(e.name_buf[:e.name_len])
}

// The flat JSON form of one fact or suppression; see the format at the top. Field order is
// output order. Maybe and omitempty leave out what does not apply.
File_Fact :: struct {
	kind:      string           `json:"kind"`,
	subject:   string           `json:"subject"`,
	addr:      string           `json:"addr,omitempty"`,
	reg:       string           `json:"reg,omitempty"`,
	space:     string           `json:"space,omitempty"`,
	loc_addr:  string           `json:"loc_addr,omitempty"`,
	loc_size:  Maybe(u64)       `json:"loc_size,omitempty"`,
	source:    string           `json:"source,omitempty"`, // suppressions only
	entry:     Maybe(bool)      `json:"entry,omitempty"`,
	name:      string           `json:"name,omitempty"`,
	size:      string           `json:"size,omitempty"`,
	no_return: Maybe(bool)      `json:"no_return,omitempty"`,
	targets:   Maybe([]string)  `json:"targets,omitempty"`,
	complete:  Maybe(bool)      `json:"complete,omitempty"`,
	value:     string           `json:"value,omitempty"`,
	delta:     Maybe(i64)       `json:"delta,omitempty"`,
	disabled:  Maybe(bool)      `json:"disabled,omitempty"`,
	note:      string           `json:"note,omitempty"`,
}

Project_File :: struct {
	holodec_project:  int         `json:"holodec_project"`,
	facts:            []File_Fact `json:"facts"`,
	suppressed:       []File_Fact `json:"suppressed"`,
	disabled_sources: []string    `json:"disabled_sources"`,
}

// `<binary path>.holodec.json`, owned by the caller.
project_path :: proc(binary_path: string, allocator := context.allocator) -> string {
	return strings.concatenate({binary_path, PROJECT_SUFFIX}, allocator)
}

// The user facts (including disabled ones), suppressions and disabled sources of `fs` as a
// JSON document ending in a newline. `a` names registers and memory spaces. The bytes belong
// to the caller.
project_to_json :: proc(fs: ^Store, a: ^arch.Architecture, allocator := context.allocator) -> (data: []byte, err: Project_Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	sa := virtual.arena_allocator(&scratch)

	file := Project_File{holodec_project = PROJECT_VERSION}

	ids := user_facts(fs, sa)
	file.facts = make([]File_Fact, len(ids), sa)
	for id, i in ids {
		f := fs.facts[id - 1]
		ff := &file.facts[i]
		if e := key_to_file(ff, f.key, a, sa); e != .None {
			return nil, {kind = e, section = .Facts, index = i}
		}
		value_to_file(ff, f.value, sa)
		// The writer copies strings byte for byte, and the reader refuses invalid UTF-8.
		if !utf8.valid_string(ff.name) do return nil, {kind = .Encode_Failed, section = .Facts, index = i, field = "name"}
		if !utf8.valid_string(f.note) do return nil, {kind = .Encode_Failed, section = .Facts, index = i, field = "note"}
		if f.state == .Disabled do ff.disabled = true
		if f.note != PROJECT_NOTE do ff.note = f.note
	}

	sups := suppressions(fs, sa)
	file.suppressed = make([]File_Fact, len(sups), sa)
	for s, i in sups {
		ff := &file.suppressed[i]
		if e := key_to_file(ff, s.key, a, sa); e != .None {
			return nil, {kind = e, section = .Suppressed, index = i}
		}
		ff.source = source_name(s.source)
	}

	sources := make([dynamic]string, sa)
	for s in Source {
		if s in fs.disabled_sources do append(&sources, source_name(s))
	}
	file.disabled_sources = sources[:]

	b := strings.builder_make(allocator)
	opt := json.Marshal_Options{spec = .JSON, pretty = true}
	if json.marshal_to_builder(&b, file, opt) != nil {
		strings.builder_destroy(&b)
		return nil, {kind = .Encode_Failed}
	}
	strings.write_byte(&b, '\n')
	return b.buf[:], {}
}

// Adds the facts of a project document to `fs`: each fact becomes a user fact (replacing the
// user fact on its key, if any), suppressions are applied and sources disabled. The whole
// document is checked first; on any error nothing in `fs` changes. `a` resolves register and
// memory space names.
project_from_json :: proc(fs: ^Store, data: []byte, a: ^arch.Architecture) -> Project_Error {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	sa := virtual.arena_allocator(&scratch)

	doc, parsed, perr := parse_document(data, sa)
	if !parsed do return perr
	top, is_obj := doc.(json.Object)
	if !is_obj do return {kind = .Not_A_Project}

	// The version first, so a newer file with new fields reports its version (parse_document
	// does the same when a duplicate key leaves no document). A version that does not fit in
	// i64 has been wrapped by the parser, so perr is checked too.
	version, has_version := top["holodec_project"]
	bad_number := perr.kind == .Bad_Number && perr.section == .Document && perr.field == "holodec_project"
	if v, is_int := version.(json.Integer); !has_version || !is_int || v != PROJECT_VERSION || bad_number {
		return {kind = .Bad_Version, field = "holodec_project"}
	}
	if perr.kind != .None do return perr
	for name in sorted_names(top, sa) {
		switch name {
		case "holodec_project", "facts", "suppressed", "disabled_sources":
		case:
			return unknown_field(name)
		}
	}

	Pending :: struct {
		key:      Key,
		value:    Value,
		disabled: bool,
		note:     string,
	}
	pending := make([dynamic]Pending, sa)
	seen := make(map[Key]int, sa)
	entries, eerr := section_array(top, "facts")
	if eerr != .None do return {kind = eerr, field = "facts"}
	for entry, i in entries {
		ff, present, e := decode_entry(entry, sa)
		p: Pending
		if e.kind == .None do e = key_from_file(&ff, present, a, &p.key)
		if e.kind == .None do e = value_from_file(&ff, present, p.key.kind, &p.value, sa)
		if e.kind != .None {
			e.section, e.index = .Facts, i
			return e
		}
		if _, dup := seen[p.key]; dup do return {kind = .Duplicate_Fact, section = .Facts, index = i}
		seen[p.key] = i
		p.disabled = ff.disabled.? or_else false
		p.note = ff.note != "" ? ff.note : PROJECT_NOTE
		append(&pending, p)
	}

	sups := make([dynamic]Suppression, sa)
	entries, eerr = section_array(top, "suppressed")
	if eerr != .None do return {kind = eerr, field = "suppressed"}
	for entry, i in entries {
		ff, present, e := decode_entry(entry, sa)
		s: Suppression
		if e.kind == .None do e = key_from_file(&ff, present, a, &s.key)
		if e.kind == .None {
			if extra := present - KEY_FIELDS - {.Source}; extra != {} {
				e = {kind = .Unexpected_Field, field = first_field_name(extra)}
			} else if .Source not_in present {
				e = {kind = .Missing_Field, field = "source"}
			} else if src, ok := reflect.enum_from_name(Source, ff.source); !ok {
				e = {kind = .Unknown_Source, field = "source"}
			} else if src == .User {
				e = {kind = .Bad_Fact, field = "source", fact = .User_Suppression}
			} else {
				s.source = src
			}
		}
		if e.kind != .None {
			e.section, e.index = .Suppressed, i
			return e
		}
		append(&sups, s)
	}

	disabled: bit_set[Source]
	entries, eerr = section_array(top, "disabled_sources")
	if eerr != .None do return {kind = eerr, field = "disabled_sources"}
	for entry, i in entries {
		name, is_str := entry.(json.String)
		if !is_str do return {kind = .Wrong_Type, section = .Disabled_Sources, index = i}
		src, ok := reflect.enum_from_name(Source, name)
		if !ok do return {kind = .Unknown_Source, section = .Disabled_Sources, index = i}
		disabled += {src}
	}

	// Apply. Every key passed check_key and every value matches its kind above, so the store
	// cannot refuse any of this.
	for p in pending {
		id, err := set_user(fs, p.key, p.value, p.note)
		assert(err == .None)
		if p.disabled do disable(fs, id)
	}
	for s in sups {
		err := suppress(fs, s.key, s.source)
		assert(err == .None)
	}
	for s in disabled do set_source_enabled(fs, s, false)
	return {}
}

// Reads and applies a project file. A missing file gives .Not_Found, which callers treat as
// "no project yet"; nothing changes in `fs` then either.
project_load :: proc(fs: ^Store, path: string, a: ^arch.Architecture) -> Project_Error {
	data, rerr := os.read_entire_file(path, context.allocator)
	defer delete(data) // a read that fails halfway (a directory) returns memory, too
	if rerr != nil {
		kind := Project_Error_Kind.Read_Failed
		if rerr == os.General_Error.Not_Exist do kind = .Not_Found
		return {kind = kind, os_err = rerr}
	}
	return project_from_json(fs, data, a)
}

// Writes the project file for `fs`, replacing any file at `path`. The data goes to
// `path + ".tmp"` first and is then renamed over `path` (rename replaces an existing file on
// Windows and POSIX), so a failed write leaves the old file intact instead of a truncated one
// that every later run would refuse to load.
project_save :: proc(fs: ^Store, path: string, a: ^arch.Architecture) -> Project_Error {
	data, err := project_to_json(fs, a)
	if err.kind != .None do return err
	defer delete(data)
	tmp := strings.concatenate({path, ".tmp"})
	defer delete(tmp)
	if werr := os.write_entire_file(tmp, data); werr != nil {
		os.remove(tmp)
		return {kind = .Write_Failed, os_err = werr}
	}
	if rerr := os.rename(tmp, path); rerr != nil {
		os.remove(tmp)
		return {kind = .Write_Failed, os_err = rerr}
	}
	return {}
}

// One line for the user, e.g. "facts[2]: unknown register (field reg)".
write_project_error :: proc(sb: ^strings.Builder, e: Project_Error) {
	switch e.section {
	case .Document:
	case .Facts:
		fmt.sbprintf(sb, "facts[%d]: ", e.index)
	case .Suppressed:
		fmt.sbprintf(sb, "suppressed[%d]: ", e.index)
	case .Disabled_Sources:
		fmt.sbprintf(sb, "disabled_sources[%d]: ", e.index)
	}
	label: string
	switch e.kind {
	case .None:             label = "no error"
	case .Not_Found:        label = "file not found"
	case .Read_Failed:      label = "cannot read file"
	case .Write_Failed:     label = "cannot write file"
	case .Encode_Failed:    label = "cannot encode JSON"
	case .Not_Json:         label = "not valid JSON"
	case .Duplicate_Field:  label = "field given twice"
	case .Not_A_Project:    label = "not a holodec project (expected a JSON object)"
	case .Bad_Version:      label = "unsupported holodec_project version (expected 1)"
	case .Wrong_Type:       label = "wrong JSON type"
	case .Unknown_Field:    label = "unknown field"
	case .Unexpected_Field: label = "field does not belong here"
	case .Missing_Field:    label = "missing field"
	case .Unknown_Kind:     label = "unknown fact kind"
	case .Unknown_Subject:  label = "unknown subject (global, code, function or call_site)"
	case .Unknown_Source:   label = "unknown source"
	case .Unknown_Register: label = "unknown register"
	case .Unknown_Space:    label = "unknown memory space"
	case .Bad_Address:      label = "bad address"
	case .Bad_Number:       label = "bad number"
	case .Duplicate_Fact:   label = "second fact on the same key"
	case .Bad_Fact:         label = "rejected by the fact store"
	}
	strings.write_string(sb, label)
	if e.kind == .Unknown_Field {
		name := e.name_buf
		fmt.sbprintf(sb, " %q", string(name[:e.name_len]))
	}
	if e.field != "" do fmt.sbprintf(sb, " (field %s)", e.field)
	if e.kind == .Bad_Fact do fmt.sbprintf(sb, ": %v", e.fact)
	if e.os_err != nil do fmt.sbprintf(sb, ": %v", e.os_err)
}

// --- private ----------------------------------------------------------------------------

@(private = "file")
Field :: enum u8 {
	Kind,
	Subject,
	Addr,
	Reg,
	Space,
	Loc_Addr,
	Loc_Size,
	Source,
	Entry,
	Name,
	Size,
	No_Return,
	Targets,
	Complete,
	Value,
	Delta,
	Disabled,
	Note,
}

@(private = "file")
Fields :: bit_set[Field]

// Must match the json tags of File_Fact (project_round_trip uses every field).
@(private = "file")
field_names := [Field]string {
	.Kind      = "kind",
	.Subject   = "subject",
	.Addr      = "addr",
	.Reg       = "reg",
	.Space     = "space",
	.Loc_Addr  = "loc_addr",
	.Loc_Size  = "loc_size",
	.Source    = "source",
	.Entry     = "entry",
	.Name      = "name",
	.Size      = "size",
	.No_Return = "no_return",
	.Targets   = "targets",
	.Complete  = "complete",
	.Value     = "value",
	.Delta     = "delta",
	.Disabled  = "disabled",
	.Note      = "note",
}

@(private = "file")
KEY_FIELDS :: Fields{.Kind, .Subject, .Addr, .Reg, .Space, .Loc_Addr, .Loc_Size}
@(private = "file")
MEMORY_FIELDS :: Fields{.Space, .Loc_Addr, .Loc_Size}

@(private = "file")
subject_names := [Subject_Kind]string {
	.Global    = "global",
	.Code      = "code",
	.Function  = "function",
	.Call_Site = "call_site",
}

@(private = "file")
source_name :: proc(s: Source) -> string {
	name, _ := reflect.enum_name_from_value(s)
	return name
}

@(private = "file")
first_field_name :: proc(set: Fields) -> string {
	for f in Field {
		if f in set do return field_names[f]
	}
	return ""
}

// Strict JSON, one value, nothing after it. `parsed` is false when there is no document to
// look at; `err` can also be set for a parsed document (see scan_document).
@(private = "file")
parse_document :: proc(data: []byte, allocator: mem.Allocator) -> (v: json.Value, parsed: bool, err: Project_Error) {
	// On a syntax error the parser frees what it has built through context.allocator, so that
	// must be the allocator it builds with.
	context.allocator = allocator
	// JSON text is UTF-8. Older parsers (dev-2026-03) assert on an invalid byte in a string
	// instead of returning an error, so check before parsing.
	if !utf8.valid_string(string(data)) do return nil, false, {kind = .Not_Json}
	// Also before parsing: the parser recurses once per nesting level and trusts escapes.
	scan := scan_document(data, allocator)
	if !scan.valid do return nil, false, {kind = .Not_Json}
	p := json.make_parser(data, .JSON, true, allocator)
	jerr: json.Error
	v, jerr = json.parse_value(&p)
	if jerr == .Duplicate_Object_Key {
		// No document comes back, so the checks project_from_json makes first come from the
		// scan here.
		switch {
		case !scan.top_object:        err = {kind = .Not_A_Project}
		case !scan.version_ok:        err = {kind = .Bad_Version, field = "holodec_project"}
		case scan.err.kind != .None:  err = scan.err
		case:                         err = {kind = .Duplicate_Field}
		}
		return nil, false, err
	}
	if jerr != .None || p.curr_token.kind != .EOF do return nil, false, {kind = .Not_Json}
	return v, true, scan.err
}

@(private = "file")
Scan :: struct {
	valid:      bool,          // false: not JSON, do not parse
	err:        Project_Error, // the first problem with a place
	top_object: bool,          // the document is an object
	version_ok: bool,          // its first "holodec_project" is the integer PROJECT_VERSION
}

// A token pass before the parser. It refuses what the parser would crash on or accept
// silently: nesting deeper than PROJECT_DEPTH_MAX, tokenizer errors (the parser reads "01"
// as 1) and bad string escapes (see valid_string_token). It also finds what the parser
// handles badly and reports it with its section, entry index and field, like the checks
// that follow: integers that do not fit in i64 (strconv.parse_i64 wraps them), empty keys
// (the parser drops them) and duplicate keys (the parser does not say where). Duplicate
// keys are only located in the top-level object and in entries; parse_document reports the
// others without a place.
@(private = "file")
scan_document :: proc(data: []byte, allocator: mem.Allocator) -> (scan: Scan) {
	// The tokenizer stops at a NUL byte as if the text ended there.
	if slice.contains(data, 0) do return

	t := json.make_tokenizer(string(data), .JSON, true)
	depth := 0
	index := -1 // of the entry being read in the current section
	top_key, entry_key: string // the last key at depth 1 and in an entry (depth 3), unquoted
	top_keys := make(map[string]struct{}, allocator)
	entry_keys := make(map[string]struct{}, allocator)
	prev: json.Token
	first := true
	version_next := false // the next token is the value of the first "holodec_project"

	// Where the scan is: the section and entry, and the field when it has a static name.
	here :: proc(kind: Project_Error_Kind, depth, index: int, top_key, entry_key: string) -> Project_Error {
		e := Project_Error{kind = kind}
		if depth <= 1 {
			e.field = static_name(top_key)
			return e
		}
		switch static_name(top_key) {
		case "facts":            e.section = .Facts
		case "suppressed":       e.section = .Suppressed
		case "disabled_sources": e.section = .Disabled_Sources
		case:                    return e
		}
		e.index = max(index, 0)
		if depth >= 3 do e.field = static_name(entry_key)
		return e
	}
	// The first problem wins, but the scan goes on to the end for the ones that stop parsing.
	found :: proc(scan: ^Scan, e: Project_Error) {
		if scan.err.kind == .None do scan.err = e
	}

	for {
		tok, terr := json.get_token(&t)
		if terr == .EOF || tok.kind == .EOF do break
		if terr != .None do return
		if tok.kind == .String && !valid_string_token(tok.text) do return
		if first do scan.top_object = tok.kind == .Open_Brace
		first = false
		if version_next {
			v, ok := parse_number(tok.text)
			scan.version_ok = tok.kind == .Integer && ok && v == PROJECT_VERSION
			version_next = false
		}
		#partial switch tok.kind {
		case .Comma:
		case .Colon:
			// The token before a colon is a key.
			if depth == 1 || depth == 3 {
				name := key_name(prev, allocator)
				// The parser drops an empty key with its value, which would hide it from the
				// field checks. Only where fields are checked: elsewhere the object is already
				// a wrong type or inside an unknown section.
				if name == "" {
					if depth == 1 {
						found(&scan, here(.Unknown_Field, depth, index, name, ""))
					} else {
						switch static_name(top_key) {
						case "facts", "suppressed":
							found(&scan, here(.Unknown_Field, depth, index, top_key, name))
						}
					}
				}
				keys := depth == 1 ? &top_keys : &entry_keys
				if name in keys^ {
					if depth == 1 do found(&scan, here(.Duplicate_Field, depth, index, name, ""))
					else do found(&scan, here(.Duplicate_Field, depth, index, top_key, name))
				} else {
					keys^[name] = {}
					if depth == 1 && name == "holodec_project" do version_next = true
				}
				if depth == 1 do top_key = name
				else do entry_key = name
			}
		case .Close_Brace, .Close_Bracket:
			depth -= 1
		case:
			// A value (or a key, when a section is an object by mistake) starts.
			if depth == 2 do index += 1
			#partial switch tok.kind {
			case .Open_Brace, .Open_Bracket:
				depth += 1
				if depth > PROJECT_DEPTH_MAX do return
				if depth == 2 do index = -1
				if depth == 3 {
					// A new map after a big entry, so clearing stays cheap for the ones after it.
					if len(entry_keys) > 64 do entry_keys = make(map[string]struct{}, allocator)
					else do clear(&entry_keys)
				}
			case .Integer:
				if !fits_i64(tok.text) do found(&scan, here(.Bad_Number, depth, index, top_key, entry_key))
			}
		}
		prev = tok
	}
	scan.valid = true
	return
}

// The text of a String token as the parser unquotes it; other tokens as they are (the
// parser refuses them as keys).
@(private = "file")
key_name :: proc(tok: json.Token, allocator: mem.Allocator) -> string {
	if tok.kind != .String || len(tok.text) < 2 do return tok.text
	if strings.index_byte(tok.text, '\\') < 0 do return tok.text[1:len(tok.text) - 1]
	name, _ := json.unquote_string(tok, .JSON, allocator)
	return name
}

// The tokenizer accepts any letters after \u and other escapes JSON does not have, and the
// parser stops unquoting at a bad one without an error, which cuts the string short. A lone
// UTF-16 surrogate would become U+FFFD. So every escape is checked here: one of \" \\ \/ \b
// \f \n \r \t, or \u with four hex digits, a high surrogate only directly before a low one.
@(private = "file")
valid_string_token :: proc(text: string) -> bool {
	if len(text) < 2 do return false
	s := text[1:len(text) - 1]
	want_low := false // the last escape was a high surrogate
	i := 0
	for i < len(s) {
		c := s[i]
		if c < ' ' do return false
		if c != '\\' {
			if want_low do return false
			i += 1
			continue
		}
		if i + 1 == len(s) do return false
		if e := s[i + 1]; e != 'u' {
			if want_low do return false
			switch e {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				i += 2
				continue
			}
			return false
		}
		if len(s) - i < 6 do return false
		r: u32
		for h in transmute([]byte)s[i + 2:i + 6] {
			d: u32
			switch h {
			case '0' ..= '9': d = u32(h - '0')
			case 'a' ..= 'f': d = u32(h - 'a' + 10)
			case 'A' ..= 'F': d = u32(h - 'A' + 10)
			case: return false
			}
			r = r * 16 + d
		}
		is_low := r >= 0xDC00 && r <= 0xDFFF
		if is_low != want_low do return false
		want_low = r >= 0xD800 && r <= 0xDBFF
		i += 6
	}
	return !want_low
}

// `text` is an Integer token, whose syntax the tokenizer has checked: an optional '-', then
// digits without a leading zero.
@(private = "file")
fits_i64 :: proc(text: string) -> bool {
	digits, limit := text, "9223372036854775807"
	if len(digits) > 0 && digits[0] == '-' {
		digits, limit = digits[1:], "9223372036854775808"
	}
	return len(digits) < len(limit) || (len(digits) == len(limit) && digits <= limit)
}

// The static spelling of a field or section name, "" if it is none of them.
@(private = "file")
static_name :: proc(name: string) -> string {
	for n in field_names do if n == name do return n
	for n in ([?]string{"holodec_project", "facts", "suppressed", "disabled_sources"}) {
		if n == name do return n
	}
	return ""
}

@(private = "file")
unknown_field :: proc(name: string) -> Project_Error {
	e := Project_Error{kind = .Unknown_Field}
	n := len(name)
	if n > PROJECT_NAME_MAX {
		// Cut at a rune boundary, so the name stays valid UTF-8.
		n = PROJECT_NAME_MAX
		for n > 0 && !utf8.rune_start(name[n]) do n -= 1
	}
	e.name_len = u8(copy(e.name_buf[:], name[:n]))
	return e
}

// Object keys in sorted order, so the first error reported does not depend on map order.
@(private = "file")
sorted_names :: proc(obj: json.Object, allocator: mem.Allocator) -> []string {
	names := make([]string, len(obj), allocator)
	i := 0
	for name in obj {
		names[i] = name
		i += 1
	}
	slice.sort(names)
	return names
}

// A missing section is empty.
@(private = "file")
section_array :: proc(top: json.Object, name: string) -> ([]json.Value, Project_Error_Kind) {
	v, found := top[name]
	if !found do return nil, .None
	arr, is_arr := v.(json.Array)
	if !is_arr do return nil, .Wrong_Type
	return arr[:], .None
}

// Moves one JSON object into a File_Fact, checking field names and JSON types only.
@(private = "file")
decode_entry :: proc(v: json.Value, allocator: mem.Allocator) -> (ff: File_Fact, present: Fields, err: Project_Error) {
	obj, is_obj := v.(json.Object)
	if !is_obj do return {}, {}, {kind = .Wrong_Type}
	for name in sorted_names(obj, allocator) {
		f: Field
		known := false
		for n, i in field_names {
			if n == name {
				f, known = i, true
				break
			}
		}
		if !known do return {}, {}, unknown_field(name)
		present += {f}
		x := obj[name]
		ok := true
		switch f {
		case .Kind:     ff.kind, ok = x.(json.String)
		case .Subject:  ff.subject, ok = x.(json.String)
		case .Addr:     ff.addr, ok = x.(json.String)
		case .Reg:      ff.reg, ok = x.(json.String)
		case .Space:    ff.space, ok = x.(json.String)
		case .Loc_Addr: ff.loc_addr, ok = x.(json.String)
		case .Source:   ff.source, ok = x.(json.String)
		case .Name:     ff.name, ok = x.(json.String)
		case .Value:    ff.value, ok = x.(json.String)
		case .Size:     ff.size, ok = x.(json.String)
		case .Note:     ff.note, ok = x.(json.String)
		case .Entry, .No_Return, .Complete, .Disabled:
			b, is_bool := x.(json.Boolean)
			if !is_bool do return {}, {}, {kind = .Wrong_Type, field = field_names[f]}
			#partial switch f {
			case .Entry:     ff.entry = b
			case .No_Return: ff.no_return = b
			case .Complete:  ff.complete = b
			case .Disabled:  ff.disabled = b
			}
		case .Delta, .Loc_Size:
			n, is_int := x.(json.Integer)
			if !is_int do return {}, {}, {kind = .Wrong_Type, field = field_names[f]}
			if f == .Delta {
				ff.delta = n
			} else {
				if n < 0 do return {}, {}, {kind = .Bad_Number, field = field_names[f]}
				ff.loc_size = u64(n)
			}
		case .Targets:
			arr, is_arr := x.(json.Array)
			if !is_arr do return {}, {}, {kind = .Wrong_Type, field = field_names[f]}
			list := make([]string, len(arr), allocator)
			for t, i in arr {
				list[i], ok = t.(json.String)
				if !ok do break
			}
			ff.targets = list
		}
		if !ok do return {}, {}, {kind = .Wrong_Type, field = field_names[f]}
	}
	return ff, present, {}
}

@(private = "file")
key_from_file :: proc(ff: ^File_Fact, present: Fields, a: ^arch.Architecture, key: ^Key) -> Project_Error {
	if .Kind not_in present do return {kind = .Missing_Field, field = "kind"}
	kind, kind_ok := reflect.enum_from_name(Kind, ff.kind)
	if !kind_ok do return {kind = .Unknown_Kind, field = "kind"}

	if .Subject not_in present do return {kind = .Missing_Field, field = "subject"}
	s: Subject
	subject_ok := false
	for n, k in subject_names {
		if n == ff.subject {
			s.kind, subject_ok = k, true
			break
		}
	}
	if !subject_ok do return {kind = .Unknown_Subject, field = "subject"}

	if s.kind == .Global {
		if .Addr in present do return {kind = .Unexpected_Field, field = "addr"}
	} else {
		if .Addr not_in present do return {kind = .Missing_Field, field = "addr"}
		addr, ok := parse_number(ff.addr)
		if !ok do return {kind = .Bad_Address, field = "addr"}
		s.addr = addr
	}

	mem_fields := present & MEMORY_FIELDS
	has_loc := .Reg in present || mem_fields != {}
	if kind == .Location_Value && !has_loc do return {kind = .Missing_Field, field = "reg"}
	if kind != .Location_Value && has_loc {
		return {kind = .Unexpected_Field, field = first_field_name(present & (MEMORY_FIELDS + {.Reg}))}
	}
	if .Reg in present {
		if mem_fields != {} do return {kind = .Unexpected_Field, field = first_field_name(mem_fields)}
		if a == nil do return {kind = .Unknown_Register, field = "reg"}
		reg, ok := arch.find_register(a, ff.reg)
		if !ok do return {kind = .Unknown_Register, field = "reg"}
		s.loc = register_loc(reg)
	} else if mem_fields != {} {
		if missing := MEMORY_FIELDS - mem_fields; missing != {} {
			return {kind = .Missing_Field, field = first_field_name(missing)}
		}
		space_ok := false
		space: arch.Space_Id
		if a != nil {
			for sp, i in a.spaces {
				if sp.name == ff.space {
					space, space_ok = arch.Space_Id(i), true
					break
				}
			}
		}
		if !space_ok do return {kind = .Unknown_Space, field = "space"}
		addr, ok := parse_number(ff.loc_addr)
		if !ok do return {kind = .Bad_Address, field = "loc_addr"}
		size := ff.loc_size.? or_else 0
		if size < 1 || size > 255 do return {kind = .Bad_Number, field = "loc_size"}
		s.loc = memory_loc(space, addr, u8(size))
	}

	key^ = make_key(kind, s)
	if e := check_key(key^); e != .None do return {kind = .Bad_Fact, fact = e}
	return {}
}

@(private = "file")
value_from_file :: proc(ff: ^File_Fact, present: Fields, kind: Kind, value: ^Value, allocator: mem.Allocator) -> Project_Error {
	required, optional: Fields
	switch kind {
	case .Function_Entry:
		required, optional = {.Entry}, {.Name, .Size}
	case .No_Return:
		required = {.No_Return}
	case .Jump_Targets, .Call_Target:
		required = {.Targets, .Complete}
	case .Location_Value:
		required = {.Value}
	case .Stack_Delta:
		required = {.Delta}
	case .Call_Contract:
		// check_key already refused it.
	}
	if missing := required - present; missing != {} {
		return {kind = .Missing_Field, field = first_field_name(missing)}
	}
	if extra := present - KEY_FIELDS - {.Disabled, .Note} - required - optional; extra != {} {
		return {kind = .Unexpected_Field, field = first_field_name(extra)}
	}

	switch kind {
	case .Function_Entry:
		size: u64
		if .Size in present {
			ok: bool
			size, ok = parse_number(ff.size)
			if !ok do return {kind = .Bad_Number, field = "size"}
		}
		value^ = Entry_Info{is_entry = ff.entry.?, name = ff.name, size = size}
	case .No_Return:
		value^ = No_Return_Info{no_return = ff.no_return.?}
	case .Jump_Targets, .Call_Target:
		strs := ff.targets.?
		addrs := make([]u64, len(strs), allocator)
		for t, i in strs {
			addr, ok := parse_number(t)
			if !ok do return {kind = .Bad_Address, field = "targets"}
			addrs[i] = addr
		}
		value^ = Targets{addrs = addrs, complete = ff.complete.?}
	case .Location_Value:
		v, ok := parse_number(ff.value)
		if !ok do return {kind = .Bad_Number, field = "value"}
		value^ = Const_Value{value = v}
	case .Stack_Delta:
		value^ = Stack_Delta_Info{delta = ff.delta.?}
	case .Call_Contract:
	}
	return {}
}

// "0x" followed by hex digits, or decimal digits; at most 64 bits. Stricter than
// strconv.parse_u64_maybe_prefixed, which wraps on overflow and accepts '_'. Also used for
// command-line addresses (cli.odin), so both accept the same syntax.
@(private)
parse_number :: proc(s: string) -> (v: u64, ok: bool) {
	digits := s
	base: u64 = 10
	if len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		digits, base = s[2:], 16
	}
	if digits == "" do return 0, false
	for c in transmute([]byte)digits {
		d: u64
		switch c {
		case '0' ..= '9': d = u64(c - '0')
		case 'a' ..= 'f': d = u64(c - 'a' + 10)
		case 'A' ..= 'F': d = u64(c - 'A' + 10)
		case: return 0, false
		}
		if d >= base do return 0, false
		if v > (max(u64) - d) / base do return 0, false
		v = v * base + d
	}
	return v, true
}

@(private = "file")
key_to_file :: proc(ff: ^File_Fact, key: Key, a: ^arch.Architecture, allocator: mem.Allocator) -> Project_Error_Kind {
	s := key.subject
	ff.kind, _ = reflect.enum_name_from_value(key.kind)
	ff.subject = subject_names[s.kind]
	if s.kind != .Global do ff.addr = hex(s.addr, allocator)
	switch s.loc.kind {
	case .None:
	case .Register:
		if a == nil || int(s.loc.reg) >= len(a.registers) do return .Unknown_Register
		ff.reg = a.registers[s.loc.reg].name
	case .Memory:
		if a == nil || int(s.loc.space) >= len(a.spaces) do return .Unknown_Space
		ff.space = a.spaces[s.loc.space].name
		ff.loc_addr = hex(s.loc.addr, allocator)
		ff.loc_size = u64(s.loc.size)
	}
	return .None
}

@(private = "file")
value_to_file :: proc(ff: ^File_Fact, v: Value, allocator: mem.Allocator) {
	switch x in v {
	case Entry_Info:
		ff.entry = x.is_entry
		ff.name = x.name
		if x.size != 0 do ff.size = fmt.aprintf("0x%x", x.size, allocator = allocator)
	case No_Return_Info:
		ff.no_return = x.no_return
	case Targets:
		list := make([]string, len(x.addrs), allocator)
		for t, i in x.addrs do list[i] = hex(t, allocator)
		ff.targets = list
		ff.complete = x.complete
	case Const_Value:
		ff.value = fmt.aprintf("0x%x", x.value, allocator = allocator)
	case Stack_Delta_Info:
		ff.delta = x.delta
	case Contract_Placeholder:
	}
}

@(private = "file")
hex :: proc(addr: u64, allocator: mem.Allocator) -> string {
	return fmt.aprintf("0x%04x", addr, allocator = allocator)
}
