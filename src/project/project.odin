// The project file: one zip file with the binary and the decisions about it.
//
//	project.json      the manifest: version, revision, binary, device, options (manifest.odin)
//	decisions.json    facts, suppressions, disabled sources (facts/project.odin)
//	binary/fw.hex     the binary, byte for byte
//	cache/...         reserved: data that can be computed again
//	anything else     not ours, ignored
//
// This package knows the container only. The decisions are bytes to it, and device, overrides and
// options are strings that the caller checks. It imports no other package of holodec.
//
// Every proc uses `allocator` for what it returns and an arena of its own for the rest, so nothing
// is left in the caller's context.temp_allocator.
package project

import "base:runtime"
import "core:archive"
import "core:archive/zip"
import "core:compress"
import "core:crypto/sha2"
import "core:mem"
import "core:mem/virtual"
import "core:os"
import "core:slice"
import "core:strings"

MANIFEST_PATH  :: "project.json"
DECISIONS_PATH :: "decisions.json"
BINARY_DIR     :: "binary/"

// Limits in bytes. Reading checks them before it unpacks or allocates, and writing refuses what
// reading would refuse.
FILE_MAX      :: 256 * mem.Megabyte
MANIFEST_MAX  :: 64 * mem.Kilobyte
DECISIONS_MAX :: 16 * mem.Megabyte
BINARY_MAX    :: 64 * mem.Megabyte
DECODER_MAX   :: 64 * mem.Megabyte // working memory for unpacking one member

// Members of any kind in one project, also those that are not ours: each is looked at several times.
MEMBERS_MAX :: 4096

// For every zip.open, create and update of a project.
@(private)
ZIP_OPTIONS :: compress.Options{max_memory = DECODER_MAX}

// What a project holds. What read returns is owned by the caller, see contents_destroy; write only
// reads the strings and slices and keeps none of them.
Contents :: struct {
	revision:    i64,      // counts the saves that changed something, from 1; set by write
	binary_name: string,   // a file name without folders, see safe_binary_name
	binary:      []byte,
	sha256:      [32]byte, // of binary; set by write
	device:      string,   // "" if none is saved
	overrides:   []string,
	options:     []string,
	decisions:   []byte,
}

// What the file held when the caller last read or wrote it, byte for byte. The zero value is "no
// file". Free it with seen_destroy.
Seen :: struct {
	exists:    bool,
	manifest:  []byte,
	decisions: []byte,
}

// `allocator` is the one given to read. Leaves the zero value.
contents_destroy :: proc(c: ^Contents, allocator := context.allocator) {
	delete(c.binary_name, allocator)
	delete(c.binary, allocator)
	delete(c.device, allocator)
	delete_strings(c.overrides, allocator)
	delete_strings(c.options, allocator)
	delete(c.decisions, allocator)
	c^ = {}
}

// `allocator` is the one given to read or write. Leaves the zero value.
seen_destroy :: proc(s: ^Seen, allocator := context.allocator) {
	delete(s.manifest, allocator)
	delete(s.decisions, allocator)
	s^ = {}
}

// Reads and checks a project. The file is open, and locked against writers, only during the call. On
// an error there is nothing to free.
read :: proc(path: string, allocator := context.allocator) -> (c: Contents, seen: Seen, err: Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)

	// Opening reads the directory of the zip, which can be nearly as large as the file. The type is
	// checked because Linux opens a directory like a file, and waits for the other end of a pipe.
	info, stat_err := os.stat(path, context.temp_allocator)
	if stat_err != nil do return {}, {}, open_error(stat_err)
	if info.type != .Regular {
		return {}, {}, {kind = .Read_Failed, cause = archive.General_Error.Unsupported_Entry}
	}
	if info.size > FILE_MAX do return {}, {}, {kind = .Too_Large, limit = FILE_MAX}

	r: zip.Reader
	if open_err := zip.open(&r, path, ZIP_OPTIONS, context.temp_allocator); open_err != nil {
		return {}, {}, open_error(open_err)
	}
	defer zip.close(&r)
	return read_archive(&r, allocator)
}

// The same for an archive that is open already, and stays open. It should have been opened with
// DECODER_MAX as max_memory.
read_archive :: proc(r: ^zip.Reader, allocator := context.allocator) -> (c: Contents, seen: Seen, err: Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)
	if err = read_into(r, &c, &seen, allocator); err.kind != .None {
		contents_destroy(&c, allocator)
		seen_destroy(&seen, allocator)
		return {}, {}, err
	}
	return c, seen, {}
}

// Writes a new project with revision 1, and sets c.revision, c.sha256 and `seen` to what the file
// holds then. The same contents give the same bytes. On an error there is no new project at `path`,
// and `c` and `seen` are unchanged.
//
// For now it only creates files: if there is anything at `path`, also a directory or a file that
// somebody holds, or `seen` says that there was a file, the error is .Exists. If another holodec is
// creating the same file right now, it is .Write_Failed with the cause Busy.
//
// The file is written as `path` + archive.TEMP_SUFFIX and renamed. That name is ours: a file that is
// there is written over.
write :: proc(path: string, c: ^Contents, seen: ^Seen, allocator := context.allocator) -> (err: Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)
	// Asked again before the commit. Here it saves the work, and zip.create would report a directory
	// or a file that somebody holds in other ways.
	if seen.exists || os.exists(path) do return {kind = .Exists}

	if len(c.decisions) > DECISIONS_MAX do return {kind = .Too_Large, member = .Decisions, limit = DECISIONS_MAX}
	if len(c.binary) > BINARY_MAX do return {kind = .Too_Large, member = .Binary, limit = BINARY_MAX}
	m := Manifest{
		revision    = 1,
		binary_name = c.binary_name,
		sha256      = sha256_of(c.binary),
		device      = c.device,
		overrides   = c.overrides,
		options     = c.options,
	}
	manifest: []byte
	if manifest, err = manifest_to_json(&m); err.kind != .None do return

	zw: zip.Writer
	options := zip.Writer_Options{deterministic = true, options = ZIP_OPTIONS}
	if zip_err := zip.create(&zw, path, options, context.temp_allocator); zip_err != nil {
		return {kind = .Write_Failed, cause = zip_err}
	}
	defer zip.close(&zw) // without a commit this removes the temporary file

	if err = write_member(&zw, .Manifest, MANIFEST_PATH, manifest); err.kind != .None do return
	if err = write_member(&zw, .Decisions, DECISIONS_PATH, c.decisions); err.kind != .None do return
	binary_path := strings.concatenate({BINARY_DIR, c.binary_name}, context.temp_allocator)
	if err = write_member(&zw, .Binary, binary_path, c.binary); err.kind != .None do return

	// Before the commit, as nothing may fail after it.
	written := Seen{exists = true}
	defer if err.kind != .None do seen_destroy(&written, allocator)
	alloc_err: runtime.Allocator_Error
	if written.manifest, alloc_err = slice.clone(manifest, allocator); alloc_err != nil {
		return {kind = .Write_Failed, cause = alloc_err}
	}
	if written.decisions, alloc_err = slice.clone(c.decisions, allocator); alloc_err != nil {
		return {kind = .Write_Failed, cause = alloc_err}
	}

	// commit replaces a file without a word. We hold the lock on the temporary file since create, so
	// until now no other holodec could add one. On Linux the lock lasts until after the rename. On
	// Windows commit closes the temporary file first, and another writer can still come in between, as
	// a program that ignores the lock can on both.
	if os.exists(path) do return {kind = .Exists}
	if zip_err := commit_and_close(&zw, path); zip_err != nil do return {kind = .Write_Failed, cause = zip_err}

	c.revision, c.sha256 = m.revision, m.sha256
	seen^ = written
	return {}
}

// --- private ----------------------------------------------------------------------------

// Commits `zw`, which writes to `path`, and closes it in any case; closing it again does nothing.
//
// On Windows commit has to close the temporary file before it renames it, and then forgets it, so
// after a refused rename it would stay. Another writer may have started since then: it has its
// temporary file open without sharing, so removing that fails. Only between its own close and rename
// can we take it away; then its commit fails with Not_Exist and the old file stays.
@(private = "file")
commit_and_close :: proc(zw: ^zip.Writer, path: string) -> (err: archive.Error) {
	err = zip.commit(zw)
	zip.close(zw)
	when ODIN_OS == .Windows {
		if err != nil do os.remove(strings.concatenate({path, archive.TEMP_SUFFIX}, context.temp_allocator))
	}
	return err
}

@(private = "file")
open_error :: proc(cause: archive.Error) -> Error {
	if cause == archive.Error(os.Error(os.General_Error.Not_Exist)) do return {kind = .Not_Found, cause = cause}
	if _, is_zip := cause.(archive.Zip_Error); is_zip do return {kind = .Not_A_Project, cause = cause}
	return {kind = .Read_Failed, cause = cause}
}

// On an error `c` and `seen` are left as far as it got.
@(private = "file")
read_into :: proc(r: ^zip.Reader, c: ^Contents, seen: ^Seen, allocator: runtime.Allocator) -> (err: Error) {
	if zip.info(r).member_count > MEMBERS_MAX do return {kind = .Too_Many_Members, limit = MEMBERS_MAX}
	seen.exists = true
	if seen.manifest, err = read_member(r, .Manifest, MANIFEST_PATH, MANIFEST_MAX, allocator); err.kind != .None do return
	m: Manifest
	if m, err = parse_manifest(seen.manifest); err.kind != .None do return

	if c.decisions, err = read_member(r, .Decisions, DECISIONS_PATH, DECISIONS_MAX, allocator); err.kind != .None do return
	alloc_err: runtime.Allocator_Error
	if seen.decisions, alloc_err = slice.clone(c.decisions, allocator); alloc_err != nil {
		return bad_member(.Decisions, alloc_err)
	}

	path := strings.concatenate({BINARY_DIR, m.binary_name}, context.temp_allocator)
	if c.binary, err = read_member(r, .Binary, path, BINARY_MAX, allocator); err.kind != .None do return
	c.sha256 = sha256_of(c.binary)
	if c.sha256 != m.sha256 {
		return {kind = .Wrong_Hash, member = .Binary}
	}

	c.revision = m.revision
	if alloc_err = clone_manifest(c, &m, allocator); alloc_err != nil do return bad_member(.Manifest, alloc_err)
	return {}
}

// On an error `c` is left as far as it got.
@(private = "file")
clone_manifest :: proc(c: ^Contents, m: ^Manifest, allocator: runtime.Allocator) -> (err: runtime.Allocator_Error) {
	c.binary_name = strings.clone(m.binary_name, allocator) or_return
	c.device = strings.clone(m.device, allocator) or_return
	c.overrides = clone_strings(m.overrides, allocator) or_return
	c.options = clone_strings(m.options, allocator) or_return
	return nil
}

// Unpacks the only member at `path`, if it has at most `limit` bytes.
@(private = "file")
read_member :: proc(r: ^zip.Reader, member: Member, path: string, limit: i64, allocator: runtime.Allocator) -> (data: []byte, err: Error) {
	// zip.find would return the first of several.
	found: archive.File_Info
	count := 0
	it := zip.iterator_create(r)
	defer zip.iterator_destroy(&it)
	for fi in zip.iterate(&it) {
		if fi.path != path do continue
		found = fi
		count += 1
	}
	if count == 0 do return nil, {kind = .Missing_Member, member = member}
	if count > 1 do return nil, {kind = .Double_Member, member = member}
	if found.type != .Regular do return nil, bad_member(member, archive.General_Error.Unsupported_Entry)
	if found.encrypted do return nil, bad_member(member, archive.General_Error.Encrypted)
	if found.size > limit do return nil, {kind = .Too_Large, member = member, limit = limit}

	alloc_err: runtime.Allocator_Error
	data, alloc_err = make([]byte, int(found.size), allocator)
	if alloc_err != nil do return nil, bad_member(member, alloc_err)
	// The size may be a lie. The builder cannot grow, so more bytes than that are an error of the
	// writer, and extract reports fewer.
	b := strings.builder_from_bytes(data)
	zip_err := zip.extract(r, found.handle, strings.to_writer(&b))
	if zip_err == nil && len(b.buf) != len(data) do zip_err = archive.Zip_Error.Size_Mismatch
	if zip_err != nil {
		delete(data, allocator)
		return nil, bad_member(member, zip_err)
	}
	return data, {}
}

@(private = "file")
bad_member :: proc(member: Member, cause: archive.Error) -> Error {
	return {kind = .Bad_Member, member = member, cause = cause}
}

@(private = "file")
write_member :: proc(zw: ^zip.Writer, member: Member, path: string, data: []byte) -> (err: Error) {
	if zip_err := zip.write_entry(zw, path, data); zip_err != nil {
		return {kind = .Write_Failed, member = member, cause = zip_err}
	}
	return {}
}

@(private = "file")
sha256_of :: proc(data: []byte) -> (sum: [32]byte) {
	ctx: sha2.Context_256
	sha2.init_256(&ctx)
	sha2.update(&ctx, data)
	sha2.final(&ctx, sum[:])
	return
}

@(private = "file")
clone_strings :: proc(list: []string, allocator: runtime.Allocator) -> (out: []string, err: runtime.Allocator_Error) {
	if len(list) == 0 do return nil, nil
	out = make([]string, len(list), allocator) or_return
	for s, i in list {
		if out[i], err = strings.clone(s, allocator); err != nil {
			delete_strings(out, allocator)
			return nil, err
		}
	}
	return out, nil
}

@(private = "file")
delete_strings :: proc(list: []string, allocator: runtime.Allocator) {
	for s in list do delete(s, allocator)
	delete(list, allocator)
}
