package project

import "core:archive"
import "core:encoding/hex"
import "core:encoding/json"
import "core:strings"
import "core:unicode/utf8"

// The version of the project file. Version 1 was the JSON file next to the binary, which
// decisions.json still is (facts.PROJECT_VERSION).
VERSION :: 2

// JSON numbers above that are not exact in every program that reads them.
REVISION_MAX :: i64(1) << 53 - 1

// Used by safe_binary_name for a name that is not allowed.
DEFAULT_BINARY_NAME :: "firmware"

@(private)
Manifest :: struct {
	revision:    i64,
	binary_name: string, // without BINARY_DIR
	sha256:      [32]byte,
	device:      string,
	overrides:   []string,
	options:     []string,
}

// Whether a file may have this name inside a project. The same on every system: the name must work
// on all of them, and the zip package itself changes `\` and `C:` only on Windows.
binary_name_ok :: proc(name: string) -> bool {
	if name == "" || name == "." || !utf8.valid_string(name) do return false
	if strings.contains_any(name, `/\`) do return false
	return archive.check_member_path(name, windows = true) == nil
}

// `name` if it is allowed, else DEFAULT_BINARY_NAME. `name` is a file name without folders.
safe_binary_name :: proc(name: string) -> string {
	return binary_name_ok(name) ? name : DEFAULT_BINARY_NAME
}

// The field order is the output order.
@(private = "file")
Manifest_File :: struct {
	holodec_project: i64      `json:"holodec_project"`,
	revision:        i64      `json:"revision"`,
	binary:          string   `json:"binary"`,
	binary_sha256:   string   `json:"binary_sha256"`,
	device:          string   `json:"device,omitempty"`,
	overrides:       []string `json:"overrides,omitempty"`,
	options:         []string `json:"options,omitempty"`,
}

// The same with the JSON types still visible. json.unmarshal takes "7", 7.0 and null for a number
// and does not report a missing field; here it is nil.
@(private = "file")
Manifest_Values :: struct {
	holodec_project: json.Value `json:"holodec_project"`,
	revision:        json.Value `json:"revision"`,
	binary:          json.Value `json:"binary"`,
	binary_sha256:   json.Value `json:"binary_sha256"`,
	device:          json.Value `json:"device"`,
	overrides:       json.Value `json:"overrides"`,
	options:         json.Value `json:"options"`,
}

// The JSON document for `m`, in context.temp_allocator. Checks all that parse_manifest does.
@(private)
manifest_to_json :: proc(m: ^Manifest) -> (data: []byte, err: Error) {
	if m.revision < 1 || m.revision > REVISION_MAX do return nil, bad_value("revision")
	if !binary_name_ok(m.binary_name) do return nil, bad_value("binary")
	// The JSON writer replaces invalid UTF-8.
	if !utf8.valid_string(m.device) do return nil, bad_value("device")
	for s in m.overrides do if !utf8.valid_string(s) do return nil, bad_value("overrides")
	for s in m.options do if !utf8.valid_string(s) do return nil, bad_value("options")

	file := Manifest_File{
		holodec_project = VERSION,
		revision        = m.revision,
		binary          = strings.concatenate({BINARY_DIR, m.binary_name}, context.temp_allocator),
		binary_sha256   = string(hex.encode(m.sha256[:], context.temp_allocator)),
		device          = m.device,
		overrides       = m.overrides,
		options         = m.options,
	}
	b := strings.builder_make(context.temp_allocator)
	if json.marshal_to_builder(&b, file, {spec = .JSON, pretty = true}) != nil {
		return nil, {kind = .Write_Failed, member = .Manifest}
	}
	strings.write_byte(&b, '\n')
	if len(b.buf) > MANIFEST_MAX do return nil, {kind = .Too_Large, member = .Manifest, limit = MANIFEST_MAX}
	return b.buf[:], {}
}

// The strings and slices of the result are in context.temp_allocator.
@(private)
parse_manifest :: proc(data: []byte) -> (m: Manifest, err: Error) {
	if !utf8.valid_string(string(data)) do return {}, {kind = .Bad_Json, member = .Manifest}

	// The version first, so that a newer file with new fields reports its version. (Double fields are
	// allowed only here; the strict pass below refuses them.)
	loose: Manifest_Values
	if err = unmarshal(data, &loose, {.Allow_Duplicate_Fields}); err.kind != .None do return
	version_only: struct { holodec_project: i64 `json:"holodec_project"` }
	if err = check_integer(loose.holodec_project, "holodec_project"); err.kind != .None do return
	if err = unmarshal(data, &version_only, {.Allow_Duplicate_Fields, .Disallow_Integer_Wrap}); err.kind != .None do return
	if version_only.holodec_project != VERSION {
		return {}, {kind = .Version, member = .Manifest, version = version_only.holodec_project}
	}

	v: Manifest_Values
	if err = unmarshal(data, &v, {.Disallow_Unknown_Fields}); err.kind != .None do return

	// json.Value wraps a number that is too large, so the number itself comes from a typed field.
	if err = check_integer(v.revision, "revision"); err.kind != .None do return
	revision_only: struct { revision: i64 `json:"revision"` }
	if err = unmarshal(data, &revision_only, {.Disallow_Integer_Wrap}); err.kind != .None do return
	m.revision = revision_only.revision
	if m.revision < 1 || m.revision > REVISION_MAX do return {}, bad_value("revision")

	path: string
	if path, err = string_value(v.binary, "binary"); err.kind != .None do return
	if !strings.has_prefix(path, BINARY_DIR) do return {}, bad_value("binary")
	m.binary_name = path[len(BINARY_DIR):]
	if !binary_name_ok(m.binary_name) do return {}, bad_value("binary")

	digits: string
	if digits, err = string_value(v.binary_sha256, "binary_sha256"); err.kind != .None do return
	if len(digits) != 2 * len(m.sha256) do return {}, bad_value("binary_sha256")
	for i in 0 ..< len(digits) {
		nibble: u8
		switch c := digits[i]; c {
		case '0' ..= '9': nibble = c - '0'
		case 'a' ..= 'f': nibble = c - 'a' + 10
		case:             return {}, bad_value("binary_sha256")
		}
		m.sha256[i / 2] = m.sha256[i / 2] << 4 | nibble
	}

	if v.device != nil {
		if m.device, err = string_value(v.device, "device"); err.kind != .None do return
		if m.device == "" do return {}, bad_value("device") // no device: no field
	}
	if m.overrides, err = strings_value(v.overrides, "overrides"); err.kind != .None do return
	if m.options, err = strings_value(v.options, "options"); err.kind != .None do return
	return m, {}
}

// --- private ----------------------------------------------------------------------------

@(private = "file")
bad_value :: proc(field: string) -> Error {
	return {kind = .Bad_Value, member = .Manifest, field = field}
}

// .JSON has to be named: the default of the package is JSON5.
@(private = "file")
unmarshal :: proc(data: []byte, dst: ^$T, flags: json.Unmarshal_Flags) -> (err: Error) {
	switch e in json.unmarshal(data, dst, .JSON, context.temp_allocator, flags) {
	case json.Error:
		return {kind = .Bad_Json, member = .Manifest}
	case json.Unmarshal_Data_Error:
		return {kind = e == .Multiple_Use_Field ? .Double_Field : .Bad_Json, member = .Manifest}
	case json.Unsupported_Type_Error:
		// The types were checked before, so in a field it is a number that does not fit.
		switch e.field {
		case "holodec_project": return bad_value("holodec_project")
		case "revision":        return bad_value("revision")
		}
		return {kind = .Wrong_Type, member = .Manifest}
	case json.Unknown_Field_Error:
		err = {kind = .Unknown_Field, member = .Manifest}
		name := e.field
		if len(name) > FIELD_NAME_MAX {
			n := FIELD_NAME_MAX
			for n > 0 && !utf8.rune_start(name[n]) do n -= 1
			name = name[:n]
		}
		err.name_len = u8(copy(err.name_buf[:], name))
		return err
	}
	return {}
}

@(private = "file")
wrong_or_missing :: proc(v: json.Value, field: string) -> Error {
	return {kind = v == nil ? .Missing_Field : .Wrong_Type, member = .Manifest, field = field}
}

@(private = "file")
check_integer :: proc(v: json.Value, field: string) -> (err: Error) {
	if _, ok := v.(json.Integer); !ok do return wrong_or_missing(v, field)
	return {}
}

@(private = "file")
string_value :: proc(v: json.Value, field: string) -> (s: string, err: Error) {
	ok: bool
	if s, ok = v.(json.String); !ok do return "", wrong_or_missing(v, field)
	return s, {}
}

// nil for a missing field.
@(private = "file")
strings_value :: proc(v: json.Value, field: string) -> (list: []string, err: Error) {
	if v == nil do return nil, {}
	array, ok := v.(json.Array)
	if !ok do return nil, wrong_or_missing(v, field)
	list = make([]string, len(array), context.temp_allocator)
	for elem, i in array {
		// A null in the list is a wrong type as well, not a missing field.
		if list[i], ok = elem.(json.String); !ok do return nil, {kind = .Wrong_Type, member = .Manifest, field = field}
	}
	return list, {}
}
