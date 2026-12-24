package session

import "core:fmt"
import "core:mem"
import "core:os"
import "core:strings"
import "../facts"
import "../loader"

// For decisions: an exit code, an HTTP status, what to offer the user. The text says the rest.
Error_Kind :: enum u8 {
	None,
	No_Input,       // open: no binary given
	Binary_Unread,  // open: see os_err
	Binary_Invalid, // open: see load
	Device,         // open: the device is unknown, or the core of the binary is not supported
	State,          // the state file cannot be read or written, or is invalid; see project
	No_State_File,  // a state file is needed, but no name for one is known
	Fact,           // open: a bug in holodec, the store refused an entry of the file; see fact
}

// `text` is owned: free it with error_destroy. The zero Error means success and owns nothing.
// The error does not depend on the session it came from, which may be closed before it is freed.
Error :: struct {
	kind:      Error_Kind,
	text:      string, // one line for the user, without a newline at the end
	os_err:    os.Error,            // Binary_Unread
	load:      loader.Load_Error,   // Binary_Invalid
	project:   facts.Project_Error, // State; has an os_err of its own
	fact:      facts.Error,         // Fact
	allocator: mem.Allocator,       // of text: the one given to open
}

// Leaves the zero Error, so a second call does nothing.
error_destroy :: proc(e: ^Error) {
	delete(e.text, e.allocator)
	e^ = {}
}

// Call it with the context of enter: the text is made in the scratch arena and then copied.
@(private)
make_error :: proc(kind: Error_Kind, format: string, args: ..any) -> Error {
	return Error{
		kind      = kind,
		text      = strings.clone(fmt.tprintf(format, ..args)),
		allocator = context.allocator,
	}
}

@(private)
load_error :: proc(name: string, load_err: loader.Load_Error, bin: ^loader.Binary) -> (err: Error) {
	switch e in load_err {
	case loader.Ihex_Error:
		err = make_error(.Binary_Invalid, "%s:%d: %v", name, e.line, e.kind)
	case loader.Elf_Error:
		if e.kind == .Wrong_Machine {
			err = make_error(.Binary_Invalid, "%s: ELF: %v (e_machine %d)", name, e.kind, bin.elf.machine)
		} else if e.index >= 0 {
			err = make_error(.Binary_Invalid, "%s: ELF: %v (index %d)", name, e.kind, e.index)
		} else {
			err = make_error(.Binary_Invalid, "%s: ELF: %v", name, e.kind)
		}
	case loader.Unknown_Format:
		err = make_error(.Binary_Invalid, "%s: unknown format (neither Intel HEX nor ELF)", name)
	}
	err.load = load_err
	return
}

@(private)
state_error :: proc(path: string, project_err: facts.Project_Error) -> Error {
	sb := strings.builder_make(context.temp_allocator)
	facts.write_project_error(&sb, project_err)
	err := make_error(.State, "%s: %s", path, strings.to_string(sb))
	err.project = project_err
	return err
}

@(private)
no_state_file_error :: proc() -> Error {
	return make_error(.No_State_File, "no state file: neither its name nor the name of the binary is given")
}
