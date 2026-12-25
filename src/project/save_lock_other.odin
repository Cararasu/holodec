#+build !windows
package project

import "core:archive"

// Not needed here: the locks of the package last until after the rename. See save_lock_windows.odin.
@(private)
Save_Lock :: struct {}

@(private)
save_lock :: proc(path: string) -> (lock: Save_Lock, err: archive.Error) {
	return {}, nil
}

@(private)
save_unlock :: proc(lock: Save_Lock) {}
