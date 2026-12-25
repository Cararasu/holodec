package avr

import "core:fmt"
import "core:strings"

// Corrections applied on top of the chosen profile. All fields are bools, see override_names.
Overrides :: struct {
	pc3:          bool, // 3-byte return addresses
	rampz:        bool, // add RAMPZ (I/O 0x3B) if the profile lacks it
	eind:         bool, // add EIND (I/O 0x3C) if the profile lacks it
	no_isa_check: bool, // lift instructions the core lacks
}

OVERRIDE_COUNT :: size_of(Overrides)

Override_Name :: struct {
	name: string, // in project files, so it must stay as it is
	flag: string, // on the command line
}

// In the order of the fields of Overrides.
@(rodata)
override_names := [OVERRIDE_COUNT]Override_Name{
	{"pc3",          "-pc3"},
	{"rampz",        "-rampz"},
	{"eind",         "-eind"},
	{"no_isa_check", "-no-isa-check"},
}

// Which of override_names are set.
overrides_set :: proc(o: Overrides) -> [OVERRIDE_COUNT]bool {
	return transmute([OVERRIDE_COUNT]bool)o
}

// The one override that a project file calls `name`.
override_from_name :: proc(name: string) -> (o: Overrides, ok: bool) {
	for row, i in override_names {
		if row.name != name do continue
		set: [OVERRIDE_COUNT]bool
		set[i] = true
		return transmute(Overrides)set, true
	}
	return {}, false
}

// All that are set in `a` or `b`.
overrides_union :: proc(a, b: Overrides) -> Overrides {
	set, more := overrides_set(a), overrides_set(b)
	for on, i in more do set[i] ||= on
	return transmute(Overrides)set
}

// Picks the profile: `device` (the name of a device or core, "" if none) wins over the core in the ELF
// `elf_flags` (raw e_flags, nil without an ELF), and with neither the config has no device
// data. Then the overrides apply. The core check is on only when a device or an ELF core
// is known, unless no_isa_check.
//
// `device_source` is what the notes call the place that `device` comes from.
//
// `note` is for the user (warnings, or the reason when ok is false) and is allocated with
// context.temp_allocator; "" when there is nothing to say. ok is false for an unknown
// device name, for an avrtiny ELF (even with a device), and when the embedded device table
// failed to parse.
resolve_config :: proc(device: string, elf_flags: Maybe(u32), o: Overrides, device_source := "-device") -> (cfg: Config, note: string, ok: bool) {
	sb := strings.builder_make(context.temp_allocator)
	cfg = DEFAULT_CONFIG

	flags, have_elf := elf_flags.?
	if _, table_err := embedded_profiles(); table_err != "" && (device != "" || have_elf) {
		return cfg, strings.clone(table_err, context.temp_allocator), false
	}
	// The classic decoder misreads avrtiny code (its 16-bit lds/sts share encodings with
	// ldd/std), and a device does not change the code in the file.
	if have_elf && elf_mach_name(flags) == "avrtiny" {
		strings.write_string(&sb, "avrtiny (reduced core) is not supported")
		if device != "" do fmt.sbprintf(&sb, "; %s does not change the code in the file", device_source)
		return cfg, strings.to_string(sb), false
	}

	elf_profile: Profile
	elf_known := false
	if have_elf {
		elf_profile, elf_known = profile_for_elf_flags(flags)
	}

	if device != "" {
		p, found := find_profile(device)
		if !found {
			fmt.sbprintf(&sb, "unknown device %q; known ", device)
			write_known_profiles(&sb)
			return cfg, strings.to_string(sb), false
		}
		cfg = config_for(p, true)
		switch {
		case elf_known && elf_profile.core != p.core:
			fmt.sbprintf(&sb, "%s %s (%s) overrides the ELF core %s", device_source, p.name, core_name(p.core), core_name(elf_profile.core))
		case have_elf && !elf_known:
			// xmega1 or a number binutils does not define: the user's device wins.
			fmt.sbprintf(&sb, "%s %s (%s) overrides the ELF e_flags 0x%X (%s)", device_source, p.name, core_name(p.core), flags, elf_mach_label(flags))
		}
	} else if elf_known {
		cfg = config_for(elf_profile, true)
	} else if have_elf {
		fmt.sbprintf(&sb, "ELF e_flags 0x%X (%s): no profile for this core; assuming no device data", flags, elf_mach_label(flags))
	}

	if o.pc3 do cfg.profile.pc_bytes = 3
	if o.rampz do config_add_rampz(&cfg)
	if o.eind do config_add_eind(&cfg)
	if o.no_isa_check do cfg.check_isa = false
	return cfg, strings.to_string(sb), true
}

@(private = "file")
elf_mach_label :: proc(flags: u32) -> string {
	name := elf_mach_name(flags)
	if name != "" do return name
	return fmt.tprintf("unknown architecture %d", flags & EF_AVR_MACH)
}
