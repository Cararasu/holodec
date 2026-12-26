package session

import "core:fmt"
import "core:mem"
import "core:os"
import "core:strings"
import "../facts"
import "../loader"
import "../project"
import "../ssa"

// For decisions: an exit code, an HTTP status, what to offer the user. The text says the rest.
Error_Kind :: enum u8 {
	None,
	No_Input,       // open: no binary given, neither by itself nor in a project
	Two_Projects,   // open: binary_path is a project file, and state_path names another one
	Binary_Unread,  // open: see os_err, or container if it is too large (also as bytes) or a folder
	Binary_Invalid, // open: see load
	Device,         // open: the given device is unknown, or the core of the binary is not supported
	Binary_Changed, // open: the binary is not the one in the project; import: it is not the session's
	State,          // the state file cannot be read or written, or is invalid; see container, project.
	                // Also a saved device, override or option of an unknown name
	State_Changed,  // save: another program has changed, made or removed the file; nothing was saved.
	                // Positions of blocks: only if the file is gone
	State_Locked,   // another program is using the file (import: that one); a save has done nothing. See container
	State_Old,      // save: the state file is an old JSON file, which is never written
	No_State_File,  // a state file is needed, but no name for one is known
	Not_Saved,      // open: the state file has nothing of what is to be forgotten
	Import,         // import: the file cannot be read or is invalid; see container, project
	Export,         // export: the file exists or cannot be written, see os_err; or see container, project
	Layout,         // the positions of blocks cannot be read or saved, or the given ones are not valid. See
	                // container; without an error there the text says whether the given positions, the contents
	                // of layout.json or a lack of memory are the reason
	Fact,           // open: a bug in holodec, the store refused an entry of the file; see fact
	No_Function,    // function_ssa: no function starts at the address
	Ssa,            // function_ssa, write_ssa: a function has no SSA form, which is a bug in holodec or a lack
	                // of memory; see ssa
}

// `text` is owned: free it with error_destroy. The zero Error means success and owns nothing.
// The error does not depend on the session it came from, which may be closed before it is freed.
Error :: struct {
	kind:      Error_Kind,
	text:      string, // one line for the user, without a newline at the end
	os_err:    os.Error,            // Binary_Unread, Export
	load:      loader.Load_Error,   // Binary_Invalid
	container: project.Error,       // State_Changed, _Locked, Layout; Binary_Unread: this one or os_err; State, Import, Export: or `project`
	project:   facts.Project_Error, // State, Import: the decisions, or an old JSON file; Export; has an os_err of its own
	fact:      facts.Error,         // Fact
	ssa:       ssa.Build_Error,     // Ssa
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

// `member` is DECISIONS_PATH for the decisions in a project, "" for a file that holds nothing else.
@(private)
state_error :: proc(path: string, project_err: facts.Project_Error, member := "", kind := Error_Kind.State) -> Error {
	sb := strings.builder_make(context.temp_allocator)
	if member != "" do fmt.sbprintf(&sb, "%s: ", member)
	facts.write_project_error(&sb, project_err)
	err := make_error(kind, "%s: %s", path, strings.to_string(sb))
	err.project = project_err
	return err
}

// The text ends with what to do about the kinds that are no fault of the file.
@(private)
container_error :: proc(path: string, container_err: project.Error, saving := false) -> Error {
	kind := Error_Kind.State
	way_out := ""
	#partial switch container_err.kind {
	case .Exists, .Changed_On_Disk:
		kind, way_out = .State_Changed, "; nothing was saved, open the file again to see what it has now"
		if is_gone(container_err) do way_out = "; nothing was saved, put it back or overwrite, which makes it again"
	case .Locked:
		kind, way_out = .State_Locked, saving ? "; nothing was saved, try again" : "; try again"
	}
	sb := strings.builder_make(context.temp_allocator)
	project.write_error(&sb, container_err)
	err := make_error(kind, "%s: %s%s", path, strings.to_string(sb), way_out)
	err.container = container_err
	return err
}

// Whether a save was refused because the file is not there any more.
is_gone :: proc(container_err: project.Error) -> bool {
	return container_err.kind == .Changed_On_Disk && container_err.revision == 0
}

@(private)
no_state_file_error :: proc() -> Error {
	return make_error(.No_State_File, "no state file: its name is not given")
}
