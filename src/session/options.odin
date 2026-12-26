package session

import "core:fmt"
import "core:strings"
import "../avr"
import "../project"
import "../ssa"

// The decisions that are no facts, as a project has them: the device, its overrides and the options.

// Decisions of the user that are no facts and not about the device.
Option :: enum u8 {
	No_Default_Entry, // do not assume an entry at 0 when the file gives none
	No_Guesses,       // do not guess entries from tail calls, see functions.Analysis.no_guesses
}

Options :: bit_set[Option; u8]

Option_Name :: struct {
	name: string, // in project files, so it must stay as it is
	text: string, // in the listing
	word: string, // the flag without its "-", also behind -forget=
}

@(rodata)
option_names := [Option]Option_Name{
	.No_Default_Entry = {"no_default_entry", "no default entry", "no-default-entry"},
	.No_Guesses       = {"no_guess",         "no guesses",       "no-guess"},
}

// The option that a project file calls `name`.
option_from_name :: proc(name: string) -> (option: Option, ok: bool) {
	for row, o in option_names {
		if row.name == name do return o, true
	}
	return {}, false
}

// What an argument of a command line was. For everything but .Handled nothing has changed, and
// write_flag_error has the text for the last three.
Flag_Result :: enum u8 {
	Handled,
	Not_Ours,      // another flag: the caller goes on with facts.fact_from_flag and its own flags
	Missing_Value, // nothing behind the "="
	Given_Twice,   // a file that can be given only once
	Unknown_Word,  // behind the "=", only parse_ssa_flag
}

// Puts one argument into `o`. This is for all programs that open what their command line names, so
// that the same flags mean the same in all of them: the input file (all that does not start with
// "-"), -device=NAME (the last one counts), -project=FILE, and the flags of avr.override_names and
// option_names. The rest of Open_Options is not for every program, so its flags are .Not_Ours.
//
// The caller sets o.state_must_exist afterwards if there is a state_path that it is not about to
// create, or a mistyped -project= would open without the saved facts and without an error.
//
// `o` gets parts of `arg`, no copies. `earlier` is what write_flag_error needs: with .Given_Twice the
// file that was there already.
parse_open_flag :: proc(o: ^Open_Options, arg: string) -> (result: Flag_Result, earlier: string) {
	if !strings.has_prefix(arg, "-") {
		// Never let one win: with a binary and a project that would leave out one of them unseen.
		if o.binary_path != "" do return .Given_Twice, o.binary_path
		o.binary_path = arg
		return .Handled, ""
	}
	if strings.has_prefix(arg, DEVICE_FLAG) {
		if len(arg) == len(DEVICE_FLAG) do return .Missing_Value, ""
		o.device = arg[len(DEVICE_FLAG):]
		return .Handled, ""
	}
	for row in avr.override_names {
		if row.flag != arg do continue
		override, _ := avr.override_from_name(row.name)
		o.overrides = avr.overrides_union(o.overrides, override)
		return .Handled, ""
	}
	for row, option in option_names {
		if row.word != arg[1:] do continue
		o.options += {option}
		return .Handled, ""
	}
	return parse_file_flag(&o.state_path, arg, "-project=")
}

// Sets `name` to what is behind `prefix` in `arg`, for a file that can be given only once. For
// -project= and for flags like it that only one program has. See parse_open_flag.
parse_file_flag :: proc(name: ^string, arg, prefix: string) -> (result: Flag_Result, earlier: string) {
	if !strings.has_prefix(arg, prefix) do return .Not_Ours, ""
	if len(arg) == len(prefix) do return .Missing_Value, ""
	if name^ != "" do return .Given_Twice, name^
	name^ = arg[len(prefix):]
	return .Handled, ""
}

// Reads -ssa and -ssa=all into `show`, what to give write_ssa. The last one counts. Not every program
// prints SSA, so parse_open_flag leaves it out.
parse_ssa_flag :: proc(show: ^Maybe(ssa.Detail), arg: string) -> Flag_Result {
	switch arg {
	case "-ssa":     show^ = .Short
	case "-ssa=all": show^ = .Complete
	case:            return strings.has_prefix(arg, "-ssa=") ? .Unknown_Word : .Not_Ours
	}
	return .Handled
}

// One line for the user, without a newline at the end, about what the procs above say of `arg`.
write_flag_error :: proc(sb: ^strings.Builder, result: Flag_Result, arg, earlier: string) {
	switch result {
	case .Handled, .Not_Ours: // no error
	case .Missing_Value:
		fmt.sbprintf(sb, "missing %s in %s", arg == DEVICE_FLAG ? "name" : "file name", arg)
	case .Given_Twice:
		if !strings.has_prefix(arg, "-") {
			fmt.sbprintf(sb, "two input files, %s and %s: only one can be given; the project for it is named with -project=FILE", earlier, arg)
			return
		}
		value := strings.index_byte(arg, '=') + 1
		fmt.sbprintf(sb, "%s given twice, with %s and %s: only one can be used", arg[:value], earlier, arg[value:])
	case .Unknown_Word:
		fmt.sbprintf(sb, "unknown name in %s; known: all", arg)
	}
}

@(private = "file")
DEVICE_FLAG :: "-device="

// Adds what the project says to what open was given, which is in `s` already. A given device replaces
// the saved one and the saved overrides, which correct that one profile. These are not even checked
// then, so giving a device also helps if this version does not know a name among them. The same goes for
// what is in `forget`.
@(private)
add_saved_options :: proc(s: ^Session, c: ^project.Contents, forget: []Forget) -> Error {
	for name in c.options {
		option, known := option_from_name(name)
		if !known {
			if is_forgotten(forget, {kind = .All}) do continue
			sb := strings.builder_make(context.temp_allocator)
			strings.write_string(&sb, "options: ")
			for row, o in option_names {
				if o != min(Option) do strings.write_string(&sb, ", ")
				strings.write_string(&sb, row.name)
			}
			return unknown_name_error(s.state_from, "options", "option", name, strings.to_string(sb),
				"only -forget=all removes it, with everything else that is saved")
		}
		if !is_forgotten(forget, {kind = .Option, option = option}) do s.state_options += {option}
	}
	s.options += s.state_options
	if s.device != "" || is_forgotten(forget, {kind = .Device}) do return {}

	WAY_OUT :: "-forget=device removes the saved device and overrides"
	if c.device != "" {
		if _, known := avr.find_profile(c.device); !known {
			sb := strings.builder_make(context.temp_allocator)
			avr.write_known_profiles(&sb)
			return unknown_name_error(s.state_from, "device", "device", c.device, strings.to_string(sb), WAY_OUT)
		}
		delete(s.device)
		s.device = strings.clone(c.device)
		s.state_device = true
	}
	for name in c.overrides {
		o, known := avr.override_from_name(name)
		if !known {
			sb := strings.builder_make(context.temp_allocator)
			strings.write_string(&sb, "overrides: ")
			for row, i in avr.override_names {
				if i > 0 do strings.write_string(&sb, ", ")
				strings.write_string(&sb, row.name)
			}
			return unknown_name_error(s.state_from, "overrides", "override", name, strings.to_string(sb), WAY_OUT)
		}
		s.state_overrides = avr.overrides_union(s.state_overrides, o)
	}
	s.overrides = avr.overrides_union(s.overrides, s.state_overrides)
	return {}
}

// Puts what is in effect into `c`. The lists are in context.temp_allocator, their order is always the
// same.
@(private)
put_options :: proc(s: ^Session, c: ^project.Contents) {
	c.device = s.device // not the core of an ELF: that is found again
	overrides := make([dynamic]string, context.temp_allocator)
	for on, i in avr.overrides_set(s.overrides) {
		if on do append(&overrides, avr.override_names[i].name)
	}
	options := make([dynamic]string, context.temp_allocator)
	for row, o in option_names {
		if o in s.options do append(&options, row.name)
	}
	c.overrides, c.options = overrides[:], options[:]
}

// A name in the manifest that this version does not know. Ignoring it would change the results.
// `known` starts with what it lists, `way_out` says how to open the project all the same.
@(private = "file")
unknown_name_error :: proc(path, field, what, name, known, way_out: string) -> Error {
	err := make_error(.State, "%s: %s: unknown %s %q; known %s; %s", path, project.MANIFEST_PATH, what, name, known, way_out)
	err.container = {kind = .Bad_Value, member = .Manifest, field = field}
	return err
}
