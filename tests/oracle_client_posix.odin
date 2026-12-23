#+build !windows
package tests

import "core:os"
import "core:sys/posix"

// A write to a pipe whose reader has exited raises SIGPIPE, whose default action
// kills the whole test runner. Ignored, the write fails with EPIPE instead, which
// the client reports as an error value. Children inherit the ignored disposition,
// so a harness writing to a dead client gets EPIPE too.
oracle_ignore_sigpipe :: proc() {
	posix.signal(.SIGPIPE, auto_cast posix.SIG_IGN)
}

// os.pipe already creates both ends close-on-exec here.
oracle_keep_private :: proc(f: ^os.File) -> os.Error {
	return nil
}
