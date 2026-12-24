package avr

import "core:fmt"
import "core:strings"

// Command-line switches applied on top of the chosen profile.
Overrides :: struct {
	pc3:          bool, // 3-byte return addresses
	rampz:        bool, // add RAMPZ (I/O 0x3B) if the profile lacks it
	eind:         bool, // add EIND (I/O 0x3C) if the profile lacks it
	no_isa_check: bool, // lift instructions the core lacks
}

// Picks the profile: `device` (a -device name, "" if none) wins over the core in the ELF
// `elf_flags` (raw e_flags, nil without an ELF), and with neither the config has no device
// data. Then the overrides apply. The core check is on only when a device or an ELF core
// is known, unless no_isa_check.
//
// `note` is for the user (warnings, or the reason when ok is false) and is allocated with
// context.temp_allocator; "" when there is nothing to say. ok is false for an unknown
// device name, for an avrtiny ELF (even with -device), and when the embedded device table
// failed to parse.
resolve_config :: proc(device: string, elf_flags: Maybe(u32), o: Overrides) -> (cfg: Config, note: string, ok: bool) {
	sb := strings.builder_make(context.temp_allocator)
	cfg = DEFAULT_CONFIG

	flags, have_elf := elf_flags.?
	if _, table_err := embedded_profiles(); table_err != "" && (device != "" || have_elf) {
		return cfg, strings.clone(table_err, context.temp_allocator), false
	}
	// The classic decoder misreads avrtiny code (its 16-bit lds/sts share encodings with
	// ldd/std), and -device does not change the code in the file.
	if have_elf && elf_mach_name(flags) == "avrtiny" {
		strings.write_string(&sb, "avrtiny (reduced core) is not supported")
		if device != "" do strings.write_string(&sb, "; -device does not change the code in the file")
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
			fmt.sbprintf(&sb, "-device %s (%s) overrides the ELF core %s", p.name, core_name(p.core), core_name(elf_profile.core))
		case have_elf && !elf_known:
			// xmega1 or a number binutils does not define: the user's device wins.
			fmt.sbprintf(&sb, "-device %s (%s) overrides the ELF e_flags 0x%X (%s)", p.name, core_name(p.core), flags, elf_mach_label(flags))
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
