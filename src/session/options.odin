package session

import "core:strings"
import "../avr"
import "../project"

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
