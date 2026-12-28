// The project file: one zip file with the binary and the decisions about it.
//
//	project.json      the manifest: version, revision, binary, device, options (manifest.odin)
//	decisions.json    facts, suppressions, disabled sources (facts/project.odin)
//	binary/fw.hex     the binary, byte for byte
//	layout.json       where the blocks of a drawn graph were moved to (session/layout.odin); not always there
//	cache/...         reserved: data that can be computed again; dropped when something has changed
//	anything else     not ours; ignored, and kept by a save
//
// This package knows the container only. The decisions are bytes to it, and device, overrides and
// options are strings that the caller checks. It imports no other package of holodec.
//
// Every proc but full_path uses `allocator` for what it returns and an arena of its own for the rest,
// so nothing is left in the caller's context.temp_allocator.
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
import "core:time"
import "core:unicode"

_ :: unicode // used on Windows only

MANIFEST_PATH  :: "project.json"
DECISIONS_PATH :: "decisions.json"
LAYOUT_PATH    :: "layout.json"
BINARY_DIR     :: "binary/"
CACHE_DIR      :: "cache/"

// `path` + LOCK_SUFFIX exists during a save on Windows, see save_lock_windows.odin.
LOCK_SUFFIX :: "-lock"

// What stands behind the path of a project in the names of the files that a save uses, see write.
@(private = "file", rodata)
save_suffixes := [?]string{archive.TEMP_SUFFIX, archive.JOURNAL_SUFFIX, LOCK_SUFFIX}

// Limits in bytes. Reading checks them before it unpacks or allocates, and writing refuses what
// reading would refuse.
FILE_MAX      :: 256 * mem.Megabyte
MANIFEST_MAX  :: 64 * mem.Kilobyte
DECISIONS_MAX :: 16 * mem.Megabyte
BINARY_MAX    :: 64 * mem.Megabyte
LAYOUT_MAX    :: 1 * mem.Megabyte
DECODER_MAX   :: 64 * mem.Megabyte // working memory for unpacking one member

// Members of any kind in one project, also those that are not ours: each is looked at several times.
MEMBERS_MAX :: 4096

// How long write tries again if another program uses the file.
WAIT_MAX :: 1 * time.Second

// Between two tries. It varies, so that several writers do not meet again and again.
@(private = "file")
RETRY_DELAY_MIN :: 5 * time.Millisecond
@(private = "file")
RETRY_DELAY_MAX :: 15 * time.Millisecond

// At most what a save puts behind the old file before the commit, with room for the headers.
@(private = "file")
APPENDED_MAX :: MANIFEST_MAX + DECISIONS_MAX + BINARY_MAX + 1 * mem.Megabyte

// For every zip.open, create and update of a project.
@(private)
ZIP_OPTIONS :: compress.Options{max_memory = DECODER_MAX}

@(private = "file")
WRITER_OPTIONS :: zip.Writer_Options{deterministic = true, options = ZIP_OPTIONS}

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
// an error there is nothing to free. It does not wait for another program: the error is .Locked then.
read :: proc(path: string, allocator := context.allocator) -> (c: Contents, seen: Seen, err: Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)

	full := full_path(path)
	if err = check_file(full); err.kind != .None do return
	r: zip.Reader
	if open_err := zip.open(&r, full, ZIP_OPTIONS, context.temp_allocator); open_err != nil {
		return {}, {}, open_error(open_err)
	}
	defer zip.close(&r)
	return read_archive(&r, allocator)
}

// Reads only what a save compares, to see whether others have changed the file: seen_equal says so. It
// is as strict as read about the manifest, but does not look at the binary or the text of the decisions.
// Like read, it holds the file only during the call, does not wait, and leaves nothing to free on an error.
read_seen :: proc(path: string, allocator := context.allocator) -> (seen: Seen, err: Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)

	full := full_path(path)
	if err = check_file(full); err.kind != .None do return
	r: zip.Reader
	if open_err := zip.open(&r, full, ZIP_OPTIONS, context.temp_allocator); open_err != nil {
		return {}, open_error(open_err)
	}
	defer zip.close(&r)
	if _, err = read_seen_into(&r, &seen, allocator); err.kind != .None {
		seen_destroy(&seen, allocator)
		return {}, err
	}
	return seen, {}
}

// Whether the file held the same manifest and decisions, byte for byte, or was not there both times.
seen_equal :: proc(a, b: ^Seen) -> bool {
	return a.exists == b.exists && slice.equal(a.manifest, b.manifest) && slice.equal(a.decisions, b.decisions)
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

// Saves `c` to `path` and sets c.revision, c.sha256 and `seen` to what the file holds then. The same
// contents on top of the same file give the same bytes. On an error the file, `c` and `seen` are
// unchanged by this call.
//
// `seen` says what the caller knows of the file:
//   - no file: a new one with revision 1 is made. If there is anything at `path`: .Exists.
//   - a file: it must still hold the same manifest and decisions, byte for byte, else the error is
//     .Changed_On_Disk, also if the file is gone. If it holds the contents of `c` already, nothing is
//     written. Else the revision goes up by one, cache/ is dropped, and members that are not ours are
//     kept. So is layout.json as it is, also a damaged one, but not if the bytes of the binary change:
//     its addresses were those of the old one.
//
// `overwrite` saves whatever `seen` says, with a revision above that of the file, that of `seen` and
// c.revision. If the file holds the contents of `c` already, it is not written then either, and
// c.revision becomes its revision, which can be a lower one. A file that is there must still be a
// project that can be read. One that is gone is made again from `c`, so without what others have put
// into it.
//
// If another program uses the file, write tries again for up to `wait` in all, then the error is
// .Locked. The time for the tries themselves (15 to 30 ms for a small project) comes on top. On Windows
// "access denied" can mean the same, so a file or folder that may not be written to also takes `wait`,
// until its .Write_Failed.
//
// These names are ours. They exist during a save, and what is there is written over or removed:
//   - `path` + archive.TEMP_SUFFIX: the new file, before it is renamed
//   - `path` + archive.JOURNAL_SUFFIX: how to get back to the old state after a killed save
//   - `path` + LOCK_SUFFIX: on Windows only, keeps other writers out
write :: proc(path: string, c: ^Contents, seen: ^Seen, allocator := context.allocator, overwrite := false, wait := WAIT_MAX) -> (err: Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)

	s := Save{path = full_path(path), c = c, seen = seen, allocator = allocator, overwrite = overwrite}
	defer seen_destroy(&s.written, allocator)
	// Only here is this check about saving work and a clear error: zip.create would report a directory
	// or a file that somebody holds in other ways. What counts is the one in save_new.
	exists := os.exists(s.path)
	if exists && !seen.exists && !overwrite do return {kind = .Exists}
	s.replace = exists || seen.exists && !overwrite

	if len(c.decisions) > DECISIONS_MAX do return {kind = .Too_Large, member = .Decisions, limit = DECISIONS_MAX}
	if len(c.binary) > BINARY_MAX do return {kind = .Too_Large, member = .Binary, limit = BINARY_MAX}
	s.sha256 = sha256_of(c.binary)
	// Refuses bad contents before any file is touched.
	if _, err = make_manifest(&s, 1); err.kind != .None do return

	return save_until(&s, wait)
}

// layout.json as it is in the file, and the hash of the binary that it belongs to.
Layout :: struct {
	data:   []byte, // owned by the caller of read_layout
	found:  bool,   // false: there is no such member, which is no error
	sha256: [32]byte,
}

// Reads layout.json. An error with .Layout as its member is about nothing else: the project itself is
// fine. Neither the decisions nor the binary are looked at. Like read, it holds the file only during
// the call, does not wait, and leaves nothing to free on an error.
read_layout :: proc(path: string, allocator := context.allocator) -> (l: Layout, err: Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)

	full := full_path(path)
	if err = check_file(full); err.kind != .None do return
	r: zip.Reader
	if open_err := zip.open(&r, full, ZIP_OPTIONS, context.temp_allocator); open_err != nil {
		return {}, open_error(open_err)
	}
	defer zip.close(&r)
	m: Manifest
	if _, m, err = read_manifest(&r, context.temp_allocator); err.kind != .None do return
	l.sha256 = m.sha256
	if l.data, l.found, err = read_layout_member(&r, allocator); err.kind != .None do return {}, err
	return l, {}
}

// Gets the bytes of layout.json (`found` is false if there is none) and gives those to put in its place;
// none: the file is to have no such member. `ok` false: give up, the error is .Stopped then.
//
// It is called while the file is locked, and once more for each new try. `old` and what it allocates in
// context.temp_allocator are valid until the end of that try. It must not use the file.
Layout_Change :: struct {
	procedure: proc(data: rawptr, old: []byte, found: bool) -> (new: []byte, ok: bool),
	data:      rawptr,
}

// Changes layout.json and nothing else: read, change and write under one lock, so that no change of
// another program is lost. The manifest with its revision, the decisions, the binary, cache/ and the
// members that are not ours keep their bytes, so a Seen from before is still right. If the bytes are
// the same as before, nothing is written.
//
// The file must be a project with a binary that has this hash (.Other_Binary), whatever else others have
// changed. A file that is gone is not made again (.Changed_On_Disk). A layout.json that cannot be read
// is never written over: the error is the one of read_layout. On any error the file is unchanged.
//
// `wait`, the locks and the files beside the project are as for write.
write_layout :: proc(path: string, sha256: [32]byte, change: Layout_Change, wait := WAIT_MAX) -> Error {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)

	nothing: Seen // for the errors
	s := Save{path = full_path(path), seen = &nothing, replace = true, sha256 = sha256, change = change}
	return save_until(&s, wait)
}

// The path to use for a file instead of `path`, which stays the one to show to the user. On Windows
// core:os and core:archive do not take the same long paths: a relative one of 260 characters and more
// (counted from the root) is written by the package, but os.exists and os.stat do not see it. So this
// makes it absolute, with the prefix that lifts the limit if it is long, and both take that. It also
// drops dots and spaces at the end, as Windows does. Elsewhere, and on an error, it is `path` itself.
//
// The result is `path` or in context.temp_allocator.
full_path :: proc(path: string) -> string {
	when ODIN_OS == .Windows {
		if path == "" do return path // would be the current folder
		full, err := os.get_absolute_path(path, context.temp_allocator)
		if err != nil do return path
		// 248 is the limit of core:os and core:archive. There must be room for our suffixes.
		LONGEST_SUFFIX :: max(len(archive.TEMP_SUFFIX), len(archive.JOURNAL_SUFFIX), len(LOCK_SUFFIX))
		if len(full) + LONGEST_SUFFIX < 248 do return full
		if strings.has_prefix(full, `\\?\`) || strings.has_prefix(full, `\\.\`) do return full
		if strings.has_prefix(full, `\\`) do return strings.concatenate({`\\?\UNC\`, full[2:]}, context.temp_allocator)
		return strings.concatenate({`\\?\`, full}, context.temp_allocator)
	} else {
		return path
	}
}

// Whether two paths, however they are written, name the same file. It need not exist. Links and short 8.3
// names are not followed on Windows, elsewhere only those in the folder are.
same_path :: proc(a, b: string) -> bool {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)
	when ODIN_OS == .Windows {
		return strings.equal_fold(strings.trim_prefix(full_path(a), `\\?\`), strings.trim_prefix(full_path(b), `\\?\`))
	} else {
		if a == b do return true
		if os.base(a) != os.base(b) do return false
		folder_a, err_a := os.get_absolute_path(os.dir(a), context.temp_allocator) // "" is the current folder
		folder_b, err_b := os.get_absolute_path(os.dir(b), context.temp_allocator)
		return err_a == nil && err_b == nil && folder_a == folder_b
	}
}

// The same for all paths for which same_path is true, and tells nobody the path. Not ok if the folder is gone (not
// noticed on Windows).
path_hash :: proc(path: string) -> (hash: [32]byte, ok: bool) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)
	when ODIN_OS == .Windows {
		// Not to_lower: that leaves some letters apart which are the same for equal_fold, like both small sigmas.
		sb := strings.builder_make(context.temp_allocator)
		for letter in strings.trim_prefix(full_path(path), `\\?\`) {
			least := letter
			for other := unicode.simple_fold(letter); other != letter; other = unicode.simple_fold(other) do least = min(least, other)
			strings.write_rune(&sb, least)
		}
		return sha256_of(sb.buf[:]), true
	} else {
		full, err := os.get_absolute_path(os.dir(path), context.temp_allocator)
		full = strings.concatenate({full, "/", os.base(path)}, context.temp_allocator)
		return sha256_of(transmute([]byte)full), err == nil
	}
}

// Whether `path` names a file that saving the project at `project_path` replaces or removes. The name
// of the lock counts everywhere, so that it does not depend on the system which names are free.
is_save_file :: proc(path, project_path: string) -> bool {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)
	full := full_path(project_path) // first, as in write: this drops a dot at the end
	for suffix in save_suffixes {
		if same_path(path, strings.concatenate({full, suffix}, context.temp_allocator)) do return true
	}
	return false
}

// --- private ----------------------------------------------------------------------------

// One call of write, or of write_layout: then `change` is set, and c, allocator and written are not used.
@(private = "file")
Save :: struct {
	path:      string, // see full_path
	c:         ^Contents,
	seen:      ^Seen,
	allocator: runtime.Allocator, // of seen and written
	overwrite: bool,
	replace:   bool,     // there is a file to save over
	sha256:    [32]byte, // of c.binary; for write_layout: that the file must have
	written:   Seen,     // what this try writes, or has found to be there already
	revision:  i64,      // the same
	change:    Layout_Change,
}

// Tries for up to `wait`. With `overwrite`, a try can also find that a file has appeared, or that the one to save over is gone. Nobody
// has to be waited for then, so the next try comes at once, whatever time is left. That happens once: if the file comes
// and goes, it is like one that is in use.
@(private = "file")
save_until :: proc(s: ^Save, wait: time.Duration) -> (err: Error) {
	start := time.tick_now()
	locked: Error
	changed_over := false
	for {
		retry: bool
		replace := s.replace
		if retry, err = try_save(s); !retry do return err
		if s.replace != replace && !changed_over {
			changed_over = true
			continue
		}
		// Once somebody was seen to use the file, a "denied" at the end is about that as well.
		if err.kind == .Locked do locked = err
		if !pause(start, wait) do return locked.kind != .None ? locked : err
	}
}

// If `retry` is set, `err` is the one to report when the time is up.
@(private = "file")
try_save :: proc(s: ^Save) -> (retry: bool, err: Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)

	lock, lock_err := save_lock(s.path)
	if lock_err != nil {
		if !s.overwrite && s.replace && is_not_exist(lock_err) do return false, changed(s, 0) // the folder is gone
		return refused(lock_err)
	}
	defer save_unlock(lock) // the last thing: until then the temporary file is ours
	if s.change.procedure != nil do return save_layout(s)
	if s.replace do return save_over(s)
	return save_new(s)
}

// One try to create the file.
@(private = "file")
save_new :: proc(s: ^Save) -> (retry: bool, err: Error) {
	zw: zip.Writer
	if zip_err := zip.create(&zw, s.path, WRITER_OPTIONS, context.temp_allocator); zip_err != nil do return refused(zip_err)
	defer zip.close(&zw) // without a commit this removes the temporary file

	revision := i64(1)
	if s.overwrite do revision = revision_known(s) + 1 // the file may have been there before
	manifest: []byte
	if manifest, err = make_manifest(s, revision); err.kind != .None do return
	if err = write_member(&zw, .Manifest, MANIFEST_PATH, manifest); err.kind != .None do return
	if err = write_member(&zw, .Decisions, DECISIONS_PATH, s.c.decisions); err.kind != .None do return
	if err = write_member(&zw, .Binary, binary_path(s.c.binary_name), s.c.binary); err.kind != .None do return
	if err = remember(s, revision, manifest, s.c.decisions); err.kind != .None do return // nothing may fail after the commit

	// commit replaces a file without a word. We hold a lock since before this look (on Linux the one on
	// the temporary file), so no other holodec can add one now. A program that ignores the locks can.
	if os.exists(s.path) {
		s.replace = s.overwrite
		return s.overwrite, {kind = .Exists}
	}
	return commit_save(s, &zw)
}

// One try to save over the file that is there. It is locked from before the comparison until after
// the rename, on Windows by save_lock.
@(private = "file")
save_over :: proc(s: ^Save) -> (retry: bool, err: Error) {
	context.allocator = context.temp_allocator // zip.update does not use the one it is given for all

	zw: zip.Writer
	if retry, err = open_old(s, &zw); err.kind != .None do return
	defer zip.close(&zw) // without a commit this puts everything back

	// The only use of `old`, a field without documentation. zip.to_file(&zw) is the documented way.
	old := &zw.old
	file: Contents
	file_seen: Seen
	if err = read_into(old, &file, &file_seen, context.temp_allocator); err.kind != .None do return
	if !s.overwrite && !seen_equal(&file_seen, s.seen) do return false, changed(s, file.revision)
	if holds_ours(s, &file) {
		if err = remember(s, file.revision, file_seen.manifest, file_seen.decisions); err.kind != .None do return
		accept(s)
		return false, {}
	}

	revision := file.revision + 1
	if s.overwrite do revision = max(revision, revision_known(s) + 1)
	manifest: []byte
	if manifest, err = make_manifest(s, revision); err.kind != .None do return
	new_decisions := !slice.equal(file.decisions, s.c.decisions)
	other_bytes := file.sha256 != s.sha256
	new_binary := other_bytes || file.binary_name != s.c.binary_name
	old_path, new_path := binary_path(file.binary_name), binary_path(s.c.binary_name)

	// The names are free again at once; the members go with the commit.
	removed: i64
	it := zip.iterator_create(old)
	defer zip.iterator_destroy(&it)
	for fi in zip.iterate(&it) {
		gone := fi.path == MANIFEST_PATH
		gone ||= new_decisions && fi.path == DECISIONS_PATH
		gone ||= new_binary && (fi.path == old_path || fi.path == new_path)
		gone ||= other_bytes && fi.path == LAYOUT_PATH
		gone ||= strings.has_prefix(fi.path, CACHE_DIR) || fi.path == CACHE_DIR[:len(CACHE_DIR) - 1] && fi.type == .Directory
		if !gone do continue
		if err = remove_member(&zw, fi, &removed); err.kind != .None do return
	}
	if err = write_member(&zw, .Manifest, MANIFEST_PATH, manifest); err.kind != .None do return
	if new_decisions {
		if err = write_member(&zw, .Decisions, DECISIONS_PATH, s.c.decisions); err.kind != .None do return
	}
	if new_binary {
		if err = write_member(&zw, .Binary, new_path, s.c.binary); err.kind != .None do return
	}

	// The new file must be one that read accepts. It has no more members than the old one, as each of
	// ours takes the place of an old one.
	if err = check_new_size(&zw, removed); err.kind != .None do return
	if err = remember(s, revision, manifest, s.c.decisions); err.kind != .None do return
	return commit_save(s, &zw)
}

// One try to change layout.json. The file is locked as in save_over.
@(private = "file")
save_layout :: proc(s: ^Save) -> (retry: bool, err: Error) {
	context.allocator = context.temp_allocator // as in save_over

	zw: zip.Writer
	if retry, err = open_old(s, &zw); err.kind != .None do return
	defer zip.close(&zw) // without a commit this puts everything back

	old := &zw.old
	seen: Seen
	m: Manifest
	if m, err = read_seen_into(old, &seen, context.temp_allocator); err.kind != .None do return
	if m.sha256 != s.sha256 do return false, {kind = .Other_Binary, revision = m.revision}
	layout: []byte
	found: bool
	if layout, found, err = read_layout_member(old, context.temp_allocator); err.kind != .None do return

	new, ok := s.change.procedure(s.change.data, layout, found)
	if !ok do return false, {kind = .Stopped, member = .Layout}
	if len(new) > LAYOUT_MAX do return false, {kind = .Too_Large, member = .Layout, limit = LAYOUT_MAX}
	if len(new) == 0 && !found || len(new) > 0 && slice.equal(new, layout) do return false, {}
	if !found && zip.info(old).member_count >= MEMBERS_MAX do return false, {kind = .Too_Many_Members, limit = MEMBERS_MAX}

	// The manifest is put in again with the same bytes. If nothing were removed, the package would leave
	// the old directory as garbage in the file and append to it in place. This way there is only one kind
	// of commit, the one of save_over, and check_new_size is right.
	removed: i64
	it := zip.iterator_create(old)
	defer zip.iterator_destroy(&it)
	for fi in zip.iterate(&it) {
		if fi.path != MANIFEST_PATH && fi.path != LAYOUT_PATH do continue
		if err = remove_member(&zw, fi, &removed); err.kind != .None do return
	}
	if err = write_member(&zw, .Manifest, MANIFEST_PATH, seen.manifest); err.kind != .None do return
	if len(new) > 0 {
		if err = write_member(&zw, .Layout, LAYOUT_PATH, new); err.kind != .None do return
	}
	if err = check_new_size(&zw, removed); err.kind != .None do return
	return commit_file(s.path, &zw)
}

// Opens the file to save over, and with it locks it. On an error `zw` is closed.
@(private = "file")
open_old :: proc(s: ^Save, zw: ^zip.Writer) -> (retry: bool, err: Error) {
	if err = check_file(s.path); err.kind != .None {
		if err.kind == .Not_Found do return gone(s)
		return can_wait(err.cause), err
	}
	if zip_err := zip.update(zw, s.path, WRITER_OPTIONS, context.temp_allocator); zip_err != nil {
		err = open_error(zip_err)
		#partial switch err.kind {
		case .Not_Found:     return gone(s)
		case .Not_A_Project: return false, err
		}
		return refused(zip_err)
	}
	return false, {}
}

// The member goes with the commit. `removed` counts the bytes.
@(private = "file")
remove_member :: proc(zw: ^zip.Writer, fi: archive.File_Info, removed: ^i64) -> Error {
	removed^ += fi.compressed_size
	// Removes all members with that name, so for the second one there is nothing left.
	zip_err := zip.remove_entry(zw, fi.path)
	if zip_err != nil && zip_err != archive.Error(archive.General_Error.Not_Found) {
		return {kind = .Write_Failed, cause = zip_err}
	}
	return {}
}

// Whether read will accept the size of the new file, which is known only when all members are packed:
// until the commit the new ones stand behind the old file. The headers of removed ones are not
// subtracted, so this is a little too high (about 100 bytes for each member that goes).
@(private = "file")
check_new_size :: proc(zw: ^zip.Writer, removed: i64) -> Error {
	if zw.offset + i64(len(zw.central)) - removed > FILE_MAX do return {kind = .Too_Large, limit = FILE_MAX}
	return {}
}

// `s.written` must be set: nothing of ours may fail after the commit.
@(private = "file")
commit_save :: proc(s: ^Save, zw: ^zip.Writer) -> (retry: bool, err: Error) {
	if retry, err = commit_file(s.path, zw); err.kind == .None do accept(s)
	return
}

@(private = "file")
commit_file :: proc(path: string, zw: ^zip.Writer) -> (retry: bool, err: Error) {
	zip_err := zip.commit(zw)
	zip.close(zw) // closing it again does nothing
	if zip_err != nil {
		// After a refused rename the package leaves its temporary file on Windows.
		when ODIN_OS == .Windows do os.remove(strings.concatenate({path, archive.TEMP_SUFFIX}, context.temp_allocator))
		retry, err = refused(zip_err)
		// We had the file open for writing, or there was none: somebody has opened it since.
		if retry do err.kind = .Locked
	}
	return
}

// Sleeps a little if there is time left.
@(private = "file")
pause :: proc(start: time.Tick, wait: time.Duration) -> bool {
	left := wait - time.tick_since(start)
	if left <= 0 do return false
	// The clock is random enough, and the caller's random generator is not ours to use.
	delay := RETRY_DELAY_MIN + time.Duration(time.tick_now()._nsec) % (RETRY_DELAY_MAX - RETRY_DELAY_MIN)
	time.sleep(min(left, delay))
	return true
}

// Whether the reason may be gone in a moment. On Windows "denied" can also mean that another program
// has the file open during our rename, or that a file is just being removed.
@(private = "file")
can_wait :: proc(cause: archive.Error) -> bool {
	if cause == archive.Error(archive.General_Error.Busy) do return true
	denied: os.Error = .Permission_Denied
	return ODIN_OS == .Windows && cause == archive.Error(denied)
}

// What to do about an error of the package when it opens a file for writing or commits, or of
// save_lock.
@(private = "file")
refused :: proc(cause: archive.Error) -> (retry: bool, err: Error) {
	kind := Error_Kind.Write_Failed
	if cause == archive.Error(archive.General_Error.Busy) do kind = .Locked
	return can_wait(cause), {kind = kind, cause = cause}
}

// The file is not what `seen` says. `revision` is what it has now, 0 if it is gone.
@(private = "file")
changed :: proc(s: ^Save, revision: i64) -> Error {
	return {kind = .Changed_On_Disk, revision = revision, seen_revision = seen_revision(s)}
}

// There is no file to save over. With `overwrite` the next try makes a new one.
@(private = "file")
gone :: proc(s: ^Save) -> (retry: bool, err: Error) {
	if s.overwrite do s.replace = false
	return s.overwrite, changed(s, 0)
}

// 0 if the caller has not seen a file.
@(private = "file")
seen_revision :: proc(s: ^Save) -> i64 {
	seen, _ := parse_manifest(s.seen.manifest)
	return seen.revision
}

// The highest revision that the caller knows of.
@(private = "file")
revision_known :: proc(s: ^Save) -> i64 {
	return max(s.c.revision, seen_revision(s))
}

// All but the revision.
@(private = "file")
holds_ours :: proc(s: ^Save, file: ^Contents) -> bool {
	c := s.c
	return file.binary_name == c.binary_name && file.sha256 == s.sha256 && file.device == c.device &&
	       slice.equal(file.overrides, c.overrides) && slice.equal(file.options, c.options) &&
	       slice.equal(file.decisions, c.decisions)
}

@(private = "file")
remember :: proc(s: ^Save, revision: i64, manifest, decisions: []byte) -> Error {
	seen_destroy(&s.written, s.allocator)
	s.written.exists = true
	s.revision = revision
	alloc_err: runtime.Allocator_Error
	if s.written.manifest, alloc_err = slice.clone(manifest, s.allocator); alloc_err != nil {
		return {kind = .Write_Failed, cause = alloc_err}
	}
	if s.written.decisions, alloc_err = slice.clone(decisions, s.allocator); alloc_err != nil {
		return {kind = .Write_Failed, cause = alloc_err}
	}
	return {}
}

// Tells the caller what the file holds.
@(private = "file")
accept :: proc(s: ^Save) {
	seen_destroy(s.seen, s.allocator)
	s.seen^, s.written = s.written, {}
	s.c.revision, s.c.sha256 = s.revision, s.sha256
}

// In context.temp_allocator.
@(private = "file")
make_manifest :: proc(s: ^Save, revision: i64) -> (data: []byte, err: Error) {
	m := Manifest{
		revision    = revision,
		binary_name = s.c.binary_name,
		sha256      = s.sha256,
		device      = s.c.device,
		overrides   = s.c.overrides,
		options     = s.c.options,
	}
	return manifest_to_json(&m)
}

// In context.temp_allocator.
@(private = "file")
binary_path :: proc(name: string) -> string {
	return strings.concatenate({BINARY_DIR, name}, context.temp_allocator)
}

// Before a project is opened. Opening reads the directory of the zip, which can be nearly as large as
// the file. The type is checked because Linux opens a directory like a file, and waits for the other
// end of a pipe.
@(private = "file")
check_file :: proc(path: string) -> Error {
	info, stat_err := os.stat(path, context.temp_allocator)
	if stat_err != nil do return open_error(stat_err)
	if info.type == .Directory do return {kind = .Is_Folder}
	if info.type != .Regular do return {kind = .Read_Failed, cause = archive.General_Error.Unsupported_Entry}
	limit := i64(FILE_MAX)
	// After a killed save the new members still stand behind the old file.
	if info.size > limit && os.exists(strings.concatenate({path, archive.JOURNAL_SUFFIX}, context.temp_allocator)) {
		limit += APPENDED_MAX
	}
	if info.size > limit do return {kind = .Too_Large, limit = FILE_MAX}
	return {}
}

@(private = "file")
is_not_exist :: proc(cause: archive.Error) -> bool {
	return cause == archive.Error(os.Error(os.General_Error.Not_Exist))
}

@(private = "file")
open_error :: proc(cause: archive.Error) -> Error {
	if is_not_exist(cause) do return {kind = .Not_Found, cause = cause}
	if cause == archive.Error(archive.General_Error.Busy) do return {kind = .Locked, cause = cause}
	if _, is_zip := cause.(archive.Zip_Error); is_zip do return {kind = .Not_A_Project, cause = cause}
	return {kind = .Read_Failed, cause = cause}
}

// On an error `c` and `seen` are left as far as it got.
@(private = "file")
read_into :: proc(r: ^zip.Reader, c: ^Contents, seen: ^Seen, allocator: runtime.Allocator) -> (err: Error) {
	m: Manifest
	if m, err = read_seen_into(r, seen, allocator); err.kind != .None do return
	alloc_err: runtime.Allocator_Error
	if c.decisions, alloc_err = slice.clone(seen.decisions, allocator); alloc_err != nil {
		return bad_member(.Decisions, alloc_err)
	}

	if c.binary, err = read_member(r, .Binary, binary_path(m.binary_name), BINARY_MAX, allocator); err.kind != .None do return
	c.sha256 = sha256_of(c.binary)
	if c.sha256 != m.sha256 {
		return {kind = .Wrong_Hash, member = .Binary}
	}

	c.revision = m.revision
	if alloc_err = clone_manifest(c, &m, allocator); alloc_err != nil do return bad_member(.Manifest, alloc_err)
	return {}
}

// On an error `seen` is left as far as it got. The strings of `m` are in context.temp_allocator.
@(private = "file")
read_seen_into :: proc(r: ^zip.Reader, seen: ^Seen, allocator: runtime.Allocator) -> (m: Manifest, err: Error) {
	seen.manifest, m, err = read_manifest(r, allocator)
	if err.kind != .None do return
	seen.exists = true
	seen.decisions, err = read_member(r, .Decisions, DECISIONS_PATH, DECISIONS_MAX, allocator)
	return
}

// On an error `data` may still be there. The strings of `m` are in context.temp_allocator.
@(private = "file")
read_manifest :: proc(r: ^zip.Reader, allocator: runtime.Allocator) -> (data: []byte, m: Manifest, err: Error) {
	if zip.info(r).member_count > MEMBERS_MAX do return nil, {}, {kind = .Too_Many_Members, limit = MEMBERS_MAX}
	if data, err = read_member(r, .Manifest, MANIFEST_PATH, MANIFEST_MAX, allocator); err.kind != .None do return
	m, err = parse_manifest(data)
	return
}

@(private = "file")
read_layout_member :: proc(r: ^zip.Reader, allocator: runtime.Allocator) -> (data: []byte, found: bool, err: Error) {
	data, err = read_member(r, .Layout, LAYOUT_PATH, LAYOUT_MAX, allocator)
	if err.kind == .Missing_Member do return nil, false, {}
	return data, err.kind == .None, err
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

// As in Contents.sha256.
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
