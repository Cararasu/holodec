package session

import "core:fmt"
import "core:mem/virtual"
import "core:slice"
import "core:strings"
import "../functions"
import "../ssa"

// SSA forms of the functions in Session.analysis. They are made when somebody asks for them, so an update
// takes no longer, and kept in Session.ssa_forms. A form depends on nothing but its function and the
// lifted instructions, which never change. So it stays right until update builds the function again,
// which Analysis.built says.

// The SSA form of the function at `entry`. It belongs to the session and is only to be read. It is valid
// until the next update that builds the function again or drops it, the next import, or close; ask again
// after an update. Like all results it does not know about facts changed since the last update.
//
// `f` is nil if and only if there is an error: .No_Function, or .Ssa, which is not remembered, so the next
// call tries again. Without the memory to keep the form it is .Ssa with .Out_Of_Memory, too.
function_ssa :: proc(s: ^Session, entry: u64) -> (f: ^ssa.Function, err: Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context = enter(s.allocator, &scratch)
	if known, found := s.ssa_forms[entry]; found do return known, {}
	fn, found := s.analysis.fns.index[entry]
	if !found do return nil, make_error(.No_Function, "there is no function at 0x%04x", entry)

	build_err: ssa.Build_Error
	f, build_err = ssa.build(&s.code, &s.analysis.fns.list[fn])
	if build_err.kind == .None {
		if _, map_err := map_insert(&s.ssa_forms, entry, f); map_err != nil {
			ssa.destroy(f) // nobody else would
			build_err = {kind = .Out_Of_Memory}
		}
	}
	if build_err.kind != .None {
		sb := strings.builder_make(context.temp_allocator)
		ssa.write_build_error(&sb, build_err, s.fe.arch)
		err = make_error(.Ssa, "no SSA form of the function at 0x%04x: %s", entry, strings.to_string(sb))
		err.ssa = build_err
		return nil, err
	}
	return f, {}
}

// What -ssa prints: every function by entry, after an empty line and its line from
// functions.write_functions. A function without an SSA form has a line with the reason instead, the others
// follow all the same, and the first such error is returned. The session keeps all the forms.
// Call update first, as for the texts in print.odin.
write_ssa :: proc(sb: ^strings.Builder, s: ^Session, detail := ssa.Detail.Short) -> (first: Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch) // as in write_listing

	guessed := functions.guessed_entries(&s.analysis, &s.fs, context.temp_allocator)
	for fn, i in s.analysis.fns.list {
		strings.write_byte(sb, '\n')
		functions.write_function(sb, &s.analysis, &s.code, &s.fs, s.names, guessed, i)
		f, err := function_ssa(s, fn.entry)
		if err.kind == .None {
			ssa.write_function(sb, f, detail)
			continue
		}
		fmt.sbprintfln(sb, "; %s", err.text)
		if first.kind == .None do first = err
		else do error_destroy(&err)
	}
	return
}

// Frees the forms of functions that the last update has built again or dropped.
@(private)
drop_old_ssa_forms :: proc(s: ^Session) {
	old := make([dynamic]u64, context.temp_allocator)
	for entry in s.ssa_forms {
		_, built := slice.binary_search(s.analysis.built[:], entry)
		if built || entry not_in s.analysis.fns.index do append(&old, entry)
	}
	for entry in old {
		ssa.destroy(s.ssa_forms[entry])
		delete_key(&s.ssa_forms, entry)
	}
}

@(private)
drop_ssa_forms :: proc(s: ^Session) {
	for _, f in s.ssa_forms do ssa.destroy(f)
	clear(&s.ssa_forms)
}
