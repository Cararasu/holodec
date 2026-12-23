#+build windows
package tests

import "core:os"
import win32 "core:sys/windows"

// Windows has no SIGPIPE: a write to a pipe whose reader is gone fails with an error.
oracle_ignore_sigpipe :: proc() {}

// os.pipe makes both ends inheritable, and CreateProcessW passes every inheritable
// handle to the child. Our own ends must not be passed on: a harness holding the
// write end of its own stdin never sees EOF, and every later child would hold the
// ends of earlier clients.
oracle_keep_private :: proc(f: ^os.File) -> os.Error {
	if !win32.SetHandleInformation(win32.HANDLE(os.fd(f)), win32.HANDLE_FLAG_INHERIT, 0) {
		return os.Platform_Error(win32.GetLastError())
	}
	return nil
}
