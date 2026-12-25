package export

import "core:fmt"
import "core:mem/virtual"
import "core:os"
import "core:strings"
import "core:time"
import "../project"
import "../session"

// A document in a file. The results can be made again, so an older export is replaced, but nothing else.

// How every document starts, and how check_file knows one.
@(private)
FILE_START :: `{"holodec_export":`

// The error that write_file would give for `path` now, as far as that can be known without writing. The
// kind is always .Export. To be asked before a save that comes with an export: what was saved is not
// undone if the export fails. Refused are
// - the empty name;
// - names that a later run would use as the project, or that a save uses, see session.check_export_name;
// - the binary, also if it is not there any more;
// - what exists, unless it is a file that starts as a document does and may be written to. A link is
//   not followed.
check_file :: proc(s: ^session.Session, path: string) -> session.Error {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.allocator = s.allocator
	context.temp_allocator = virtual.arena_allocator(&scratch)

	start := time.tick_now()
	for {
		_, err := look(s, path)
		if !may_retry(err.os_err, start, s.lock_wait) do return err
		session.error_destroy(&err)
	}
}

// Writes the whole document to `path`, see check_file for what is refused. It goes to a new file beside
// it, holodec-<number>.tmp, which is then renamed: so `path` has the old document or the new one, never a
// part, and on an error it is as before. Only a killed process leaves the .tmp file. Call session.update
// first, as for document.
//
// On Windows a file that another program has open cannot be replaced: it tries again for up to
// s.lock_wait, also if the file may not be written to at all, which looks the same.
// The file gets the permissions of its folder there; elsewhere it keeps those of the old one.
write_file :: proc(s: ^session.Session, path: string, o: Options) -> session.Error {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.allocator = s.allocator
	context.temp_allocator = virtual.arena_allocator(&scratch)

	if err := check_file(s, path); err.kind != .None do return err
	data, json_err := to_json(s, o, context.temp_allocator)
	if json_err != nil do return file_error("cannot write %s: %v", path, json_err)

	full := project.full_path(path)
	temp, os_err := os.create_temp_file(folder_of(full), "holodec-*.tmp")
	if os_err != nil do return write_error(path, os_err)
	temp_path := strings.clone(os.name(temp), context.temp_allocator)
	when ODIN_OS != .Windows {
		// Whoever has restricted the old file meant it, so before there is anything in the new one.
		before, before_err := look(s, path)
		session.error_destroy(&before_err) // the look below finds it, too
		if before.exists do os_err = os.chmod(temp_path, before.mode)
	}
	if os_err == nil do _, os_err = os.write(temp, data)
	if os_err == nil do os_err = os.sync(temp) // or a power failure could leave an empty file behind the new name
	close_err := os.close(temp)
	if os_err == nil do os_err = close_err
	if os_err != nil {
		os.remove(temp_path)
		return write_error(path, os_err)
	}

	start := time.tick_now()
	for {
		// Again, as the file may be another one by now. A program that makes one between this look and
		// the rename still loses it.
		old, err := look(s, path)
		if err.kind == .None {
			// Again, as the old file may be another one by now.
			if ODIN_OS != .Windows && old.exists do os_err = os.chmod(temp_path, old.mode)
			if os_err == nil do os_err = os.rename(temp_path, full)
			if os_err == nil do return {}
			err = write_error(path, os_err)
		}
		if !may_retry(err.os_err, start, s.lock_wait) {
			os.remove(temp_path)
			return err
		}
		session.error_destroy(&err)
		os_err = nil
	}
}

// --- private ----------------------------------------------------------------------------

@(private = "file")
Old_File :: struct {
	exists: bool,
	mode:   os.Permissions,
}

// One look at what is at `path`; an error if it must stay.
@(private = "file")
look :: proc(s: ^session.Session, path: string) -> (old: Old_File, err: session.Error) {
	if path == "" do return {}, file_error("cannot write the JSON export: no file name")
	if err = session.check_export_name(s, path); err.kind != .None do return
	if s.binary_path != "" && project.same_path(path, s.binary_path) {
		return {}, file_error("%s: this is the input file; give another name", path)
	}
	full := project.full_path(path)
	info, os_err := os.lstat(full, context.temp_allocator)
	if os_err == .Not_Exist {
		// A name with a separator at the end can only be a folder.
		if os.is_dir(folder_of(full)) && !os.is_path_separator(path[len(path) - 1]) do return {}, {}
		return {}, write_error(path, os_err)
	}
	if os_err != nil do return {}, write_error(path, os_err)
	#partial switch info.type {
	case .Regular:
	case .Directory: return {}, file_error("%s: is a folder, not a file", path)
	case .Symlink:   return {}, file_error("%s: is a link, which is not followed; name the file itself", path)
	case:            return {}, file_error("%s: is not a regular file", path)
	}

	// Also for writing, though nothing is written: a file that is write-protected must stay, and on
	// Windows this finds a program that has it open.
	f: ^os.File
	if f, os_err = os.open(full, {.Read, .Write}); os_err != nil do return {}, write_error(path, os_err)
	defer os.close(f)
	buf: [len(FILE_START)]u8
	n := 0
	for n < len(buf) {
		count, read_err := os.read(f, buf[n:])
		if read_err != nil && read_err != .EOF do return {}, write_error(path, read_err)
		if count <= 0 do break
		n += count
	}
	if string(buf[:n]) != FILE_START {
		return {}, file_error("%s: file exists already and is no JSON export, so it is not replaced; remove it or give another name", path)
	}
	return {true, info.mode & os.Permissions_All}, {}
}

// Sleeps a little if the reason may be gone in a moment and there is time left. On Windows "denied" can
// also mean that another program has the file open.
@(private = "file")
may_retry :: proc(os_err: os.Error, start: time.Tick, wait: time.Duration) -> bool {
	if ODIN_OS != .Windows || os_err != .Permission_Denied do return false
	left := wait - time.tick_since(start)
	if left <= 0 do return false
	time.sleep(min(left, 10 * time.Millisecond))
	return true
}

@(private = "file")
folder_of :: proc(full: string) -> string {
	folder := os.dir(full)
	return folder != "" ? folder : "."
}

@(private = "file")
write_error :: proc(path: string, os_err: os.Error) -> session.Error {
	err := file_error("cannot write %s: %v", path, os_err)
	err.os_err = os_err
	return err
}

// The text belongs to context.allocator, the one of the session.
@(private = "file")
file_error :: proc(format: string, args: ..any) -> session.Error {
	return {kind = .Export, text = strings.clone(fmt.tprintf(format, ..args)), allocator = context.allocator}
}
