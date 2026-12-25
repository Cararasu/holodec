package project

import "core:archive"
import "core:fmt"
import "core:strings"

Error_Kind :: enum u8 {
	None,
	Not_Found,      // read: no file at the path
	Read_Failed,    // the file cannot be opened or read, or is no regular file; see cause
	Is_Folder,
	Write_Failed,   // write; see cause, and member if it was about one
	Exists,         // write: there is something at the path, and `seen` says that there was not
	Changed_On_Disk, // write: the file is not what `seen` says, or is gone; see revision
	Locked,         // another program is using the file; see cause
	Not_A_Project,  // no zip file, or a damaged one; see cause
	Missing_Member, // see member, as for the next three
	Double_Member,
	Bad_Member,     // it cannot be unpacked, or is encrypted or no regular file; see cause
	Too_Large,      // more than limit bytes; member .None: the whole file
	Too_Many_Members, // more than limit members of any kind in the zip
	Wrong_Hash,     // the binary is not the one the manifest names
	Other_Binary,   // write_layout: the file has another binary than the caller; see revision
	Stopped,        // write_layout: the caller's own proc did not want to go on
	// The manifest. The last four name the field.
	Bad_Json,
	Version,        // written by another version of holodec; see version
	Unknown_Field,  // see error_field_name
	Double_Field,   // the JSON package does not say which
	Missing_Field,
	Wrong_Type,     // field "": the document is no object
	Bad_Value,      // also write: a string is not valid UTF-8, or the name of the binary is not allowed
}

// The parts of a project that are ours.
Member :: enum u8 {
	None,
	Manifest,
	Decisions,
	Binary,
	Layout,
}

FIELD_NAME_MAX :: 32

// A plain value that owns no memory and points only to static strings. The zero Error means
// success.
Error :: struct {
	kind:     Error_Kind,
	member:   Member,
	field:    string,        // a field of the manifest, "" if none or unknown
	cause:    archive.Error, // of the package or the system, nil if there is none
	version:  i64,           // Version
	limit:    i64,           // Too_Large, Too_Many_Members
	revision:      i64,      // Changed_On_Disk, Other_Binary: what the file has now, 0 if it is gone
	seen_revision: i64,      // Changed_On_Disk: what `seen` has, 0 for no file
	name_buf: [FIELD_NAME_MAX]u8,
	name_len: u8,
}

// For Unknown_Field: the name as written, cut to at most FIELD_NAME_MAX bytes at a rune boundary.
// Points into `e`.
error_field_name :: proc(e: ^Error) -> string {
	return string(e.name_buf[:e.name_len])
}

// One line for the user, without the path and without a newline.
write_error :: proc(sb: ^strings.Builder, e: Error) {
	switch e.member {
	case .None:
	case .Manifest:  strings.write_string(sb, MANIFEST_PATH + ": ")
	case .Decisions: strings.write_string(sb, DECISIONS_PATH + ": ")
	case .Binary:    strings.write_string(sb, "binary: ")
	case .Layout:    strings.write_string(sb, LAYOUT_PATH + ": ")
	}
	switch e.kind {
	case .None:           strings.write_string(sb, "no error")
	case .Not_Found:      strings.write_string(sb, "file not found")
	case .Read_Failed:    strings.write_string(sb, "cannot read file")
	case .Is_Folder:      strings.write_string(sb, "is a folder, not a file")
	case .Write_Failed:   strings.write_string(sb, "cannot write file")
	case .Exists:         strings.write_string(sb, "file exists already")
	case .Changed_On_Disk:
		if e.revision == 0 {
			strings.write_string(sb, "the file is gone since it was last read or saved here")
			break
		}
		strings.write_string(sb, "changed by another program since it was last read or saved here")
		if e.seen_revision == 0 {
			fmt.sbprintf(sb, " (revision %d now)", e.revision)
		} else {
			fmt.sbprintf(sb, " (revision %d now, %d before)", e.revision, e.seen_revision)
		}
	case .Locked:         strings.write_string(sb, "another program is using the file")
	case .Not_A_Project:  strings.write_string(sb, "not a holodec project, or damaged")
	case .Missing_Member: strings.write_string(sb, "missing in the project")
	case .Double_Member:  strings.write_string(sb, "more than once in the project")
	case .Bad_Member:     strings.write_string(sb, "cannot be unpacked")
	case .Too_Large:      fmt.sbprintf(sb, "too large (more than %d bytes)", e.limit)
	case .Too_Many_Members: fmt.sbprintf(sb, "too many files in the project (more than %d)", e.limit)
	case .Wrong_Hash:     strings.write_string(sb, "does not match the hash in " + MANIFEST_PATH)
	case .Other_Binary:   strings.write_string(sb, "the file has another binary")
	case .Stopped:        strings.write_string(sb, "stopped by the caller")
	case .Bad_Json:       strings.write_string(sb, "not valid JSON")
	case .Version:        fmt.sbprintf(sb, "unsupported holodec_project version %d (expected %d)", e.version, VERSION)
	case .Unknown_Field:
		e := e
		fmt.sbprintf(sb, "unknown field %q", error_field_name(&e))
	case .Double_Field:   strings.write_string(sb, "field given twice")
	case .Missing_Field:  strings.write_string(sb, "missing field")
	case .Wrong_Type:     strings.write_string(sb, e.field == "" ? "not a JSON object" : "wrong JSON type")
	case .Bad_Value:      strings.write_string(sb, "bad value")
	}
	if e.field != "" do fmt.sbprintf(sb, " (field %s)", e.field)
	if e.cause != nil do fmt.sbprintf(sb, ": %v", e.cause)
}
