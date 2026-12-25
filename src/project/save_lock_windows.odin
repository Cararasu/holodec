package project

import "core:archive"
import "core:os"
import "core:strings"
import win32 "core:sys/windows"

// Held by write for a whole try, from before zip.create or zip.update until the temporary file is
// renamed or removed. The package has to close its files, and with them give up its locks, just before
// the rename. Without this lock another writer could come in between, and the rename could put a
// half-written file in place.
@(private)
Save_Lock :: distinct win32.HANDLE

// Does not wait. While somebody else has the lock the error is Busy, or for a moment
// Permission_Denied, as the file is just being removed. A folder that may not be written to also gives
// Permission_Denied.
//
// Windows removes the file when its handle is closed, also if the process is killed. One that is left
// after a power failure is taken over.
//
// `path` comes from full_path, so different ways to write a path share the lock. Short 8.3 names and
// links do not.
@(private)
save_lock :: proc(path: string) -> (lock: Save_Lock, err: archive.Error) {
	name := strings.concatenate({path, LOCK_SUFFIX}, context.temp_allocator)
	h := win32.CreateFileW(win32.utf8_to_wstring(name, context.temp_allocator), win32.GENERIC_WRITE, 0, nil, win32.OPEN_ALWAYS, win32.FILE_FLAG_DELETE_ON_CLOSE, nil)
	if h != win32.INVALID_HANDLE_VALUE do return Save_Lock(h), nil
	os_err: os.Error
	switch code := win32.GetLastError(); code {
	case win32.ERROR_SHARING_VIOLATION:
		return nil, archive.General_Error.Busy
	case win32.ERROR_FILE_NOT_FOUND, win32.ERROR_PATH_NOT_FOUND:
		os_err = .Not_Exist
	case win32.ERROR_ACCESS_DENIED:
		os_err = .Permission_Denied
	case:
		os_err = os.Platform_Error(code)
	}
	return nil, os_err
}

@(private)
save_unlock :: proc(lock: Save_Lock) {
	win32.CloseHandle(win32.HANDLE(lock))
}
