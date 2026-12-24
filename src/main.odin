package main

import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "avr"
import "blocks"
import "facts"
import "ir"
import "loader"

USAGE :: `usage: holodec <file> [options]

Decodes an AVR image (Intel HEX or AVR ELF, detected by content), lifts every reachable
instruction and prints basic blocks.

options:
  -ir           print the lifted IR under each instruction
  -device=NAME  device or generic core (atmega328p, avr5, ...): memory layout, vectors, and
                rejection of instructions the core lacks
  -no-isa-check lift instructions the device's core lacks
  -pc3          override: 3-byte return addresses (devices with more than 128 KiB flash)
  -rampz        override: device has RAMPZ (I/O 0x3B)
  -eind         override: device has EIND (I/O 0x3C)
  -entry=ADDR   add a function entry (byte address, hex with 0x or decimal); repeatable
  -no-default-entry  do not assume an entry at 0 when the file gives none
`

main :: proc() {
	if len(os.args) < 2 {
		fmt.eprint(USAGE)
		os.exit(2)
	}

	path := ""
	show_ir := false
	no_default_entry := false
	device := ""
	overrides: avr.Overrides
	extra_entries := make([dynamic]blocks.Entry)
	defer delete(extra_entries)

	for arg in os.args[1:] {
		switch {
		case arg == "-ir":    show_ir = true
		case arg == "-pc3":   overrides.pc3 = true
		case arg == "-rampz": overrides.rampz = true
		case arg == "-eind":  overrides.eind = true
		case arg == "-no-isa-check": overrides.no_isa_check = true
		case arg == "-no-default-entry": no_default_entry = true
		case strings.has_prefix(arg, "-device="):
			device = arg[len("-device="):]
			if device == "" {
				fmt.eprintln("missing name in -device=")
				os.exit(2)
			}
		case strings.has_prefix(arg, "-entry="):
			v, ok := strconv.parse_u64_maybe_prefixed(arg[len("-entry="):])
			if !ok {
				fmt.eprintfln("bad address in %s", arg)
				os.exit(2)
			}
			append(&extra_entries, blocks.Entry{v, .User})
		case strings.has_prefix(arg, "-"):
			fmt.eprintfln("unknown option %s\n", arg)
			fmt.eprint(USAGE)
			os.exit(2)
		case:
			path = arg
		}
	}

	data, read_err := os.read_entire_file(path, context.allocator)
	if read_err != nil {
		fmt.eprintfln("cannot read %s: %v", path, read_err)
		os.exit(1)
	}
	defer delete(data)

	bin, load_err := loader.load(data, avr.PMEM, {.Read, .Exec}, avr.elf_config())
	defer loader.binary_destroy(&bin)
	if load_err != nil {
		switch e in load_err {
		case loader.Ihex_Error:
			fmt.eprintfln("%s:%d: %v", path, e.line, e.kind)
		case loader.Elf_Error:
			if e.kind == .Wrong_Machine {
				fmt.eprintfln("%s: ELF: %v (e_machine %d)", path, e.kind, bin.elf.machine)
			} else if e.index >= 0 {
				fmt.eprintfln("%s: ELF: %v (index %d)", path, e.kind, e.index)
			} else {
				fmt.eprintfln("%s: ELF: %v", path, e.kind)
			}
		case loader.Unknown_Format:
			fmt.eprintfln("%s: unknown format (neither Intel HEX nor ELF)", path)
		}
		os.exit(1)
	}

	// Only an ELF says which core it was built for; a HEX file passes nil. (A plain u32
	// would convert silently to Maybe(u32), and a zero would warn on every HEX file.)
	elf_flags: Maybe(u32)
	if bin.format == .Elf do elf_flags = bin.elf.flags
	cfg, note, cfg_ok := avr.resolve_config(device, elf_flags, overrides)
	if note != "" do fmt.eprintln(note)
	if !cfg_ok do os.exit(2)
	device_line := format_device_line(device, cfg, overrides)

	fe := avr.make_frontend(&cfg, &bin.memory)
	store: blocks.Store
	blocks.store_init(&store, &fe)
	defer blocks.store_destroy(&store)

	// Function entries are facts: binary metadata (symbols, the file's entry points), the
	// reset vector 0 when the file gives no entry, then the vector table and -entry (User).
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	if _, ferr := facts.add_binary(&fs, &bin, avr.PMEM); ferr != .None {
		fmt.eprintfln("%s: cannot convert binary metadata to facts: %v", path, ferr)
		os.exit(1)
	}
	if len(bin.entry_points) == 0 && !no_default_entry {
		if _, ferr := facts.add_reset_vector(&fs, 0); ferr != .None {
			fmt.eprintfln("%s: cannot add the reset vector fact: %v", path, ferr)
			os.exit(1)
		}
	}
	entries := make([dynamic]blocks.Entry)
	defer delete(entries)
	vectors := avr.vector_table_entries(&bin.memory, &cfg)
	defer delete(vectors)
	append(&entries, ..vectors[:])
	append(&entries, ..extra_entries[:])
	if eerr := blocks.add_entry_facts(&fs, entries[:]); eerr.kind != .None {
		fmt.eprintfln("cannot add entry 0x%04x as a fact: %v %v", entries[eerr.index].addr, eerr.kind, eerr.fact)
		os.exit(1)
	}

	d := blocks.discover(&store, &fs)
	defer blocks.discovery_destroy(&d)
	if len(d.functions) == 0 {
		fmt.eprintln("no entry points; give -entry=ADDR")
		os.exit(2)
	}

	print_discovery(&bin, &store, &fs, &d, show_ir, device_line)
}

// "; device NAME (CORE, from -device; overrides -pc3 ...)", or "" without device data, so
// the default output stays as it was.
format_device_line :: proc(device: string, cfg: avr.Config, o: avr.Overrides) -> string {
	if device == "" && cfg.profile.core == .Unknown do return ""
	sb := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(&sb, "; device %s (%s, from %s", cfg.profile.name, avr.core_name(cfg.profile.core), "-device" if device != "" else "ELF")
	sep := "; overrides"
	switches := [?]struct {set: bool, name: string}{
		{o.pc3, "-pc3"}, {o.rampz, "-rampz"}, {o.eind, "-eind"}, {o.no_isa_check, "-no-isa-check"},
	}
	for sw in switches {
		if !sw.set do continue
		fmt.sbprintf(&sb, "%s %s", sep, sw.name)
		sep = ""
	}
	strings.write_byte(&sb, ')')
	return strings.to_string(sb)
}

// The label printed after "; entry". Integration decision: these are the Entry_Source
// names the output used before facts existed, kept so existing output stays unchanged;
// whether to print facts.Source names instead is decided at the merge.
entry_label :: proc(fs: ^facts.Store, f: blocks.Function_Start) -> string {
	fact, ok := facts.get(fs, f.fact)
	if !ok do return "Call_Target"
	#partial switch fact.source {
	case .Binary_Metadata: return "Binary_Entry"
	case .Heuristic:       return "Heuristic"
	case .User:            return "User"
	}
	return fmt.tprint(fact.source)
}

print_discovery :: proc(bin: ^loader.Binary, s: ^blocks.Store, fs: ^facts.Store, d: ^blocks.Discovery, show_ir: bool, device_line: string) {
	a := s.fe.arch
	is_function := make(map[u64]string, context.temp_allocator)
	for f in d.functions do is_function[f.addr] = entry_label(fs, f)

	fmt.printfln("; %d blocks, %d function entries, %d instructions lifted", len(d.blocks), len(d.functions), len(s.instrs))
	if device_line != "" do fmt.println(device_line)
	for addr in d.failed do fmt.printfln("; could not lift 0x%04x: %s", addr, blocks.instr(s, s.by_addr[addr]).text)
	if bin.format == .Elf {
		fmt.printfln("; ELF e_machine %d, e_flags 0x%x", bin.elf.machine, bin.elf.flags)
		for sk in bin.elf.skipped {
			if sk.physical {
				fmt.printfln("; skipped load copy at physical 0x%x (%d bytes): no memory space there", sk.addr, sk.size)
			} else {
				fmt.printfln("; skipped segment at 0x%x (%d bytes): no memory space there", sk.addr, sk.size)
			}
		}
	}

	// Symbols only label the output; they are not discovery entries (that comes as facts).
	names := loader.symbol_names(bin, avr.PMEM)
	defer delete(names)
	if len(bin.symbols) > 0 {
		n_functions, n_found := 0, 0
		for sym in bin.symbols {
			if sym.space != avr.PMEM || sym.kind != .Function do continue
			n_functions += 1
			if sym.addr in is_function do n_found += 1
		}
		fmt.printfln("; symbols: %d functions, %d found as entries", n_functions, n_found)
	}
	for pair in d.overlaps {
		outer := blocks.instr(s, s.by_addr[pair[0]])
		fmt.printfln("; overlapping instructions at 0x%04x (%d bytes) and 0x%04x", pair[0], outer.size, pair[1])
	}

	sb := strings.builder_make(context.temp_allocator)
	for &blk in d.blocks {
		fmt.println()
		name, named := names[blk.start]
		if src, ok := is_function[blk.start]; ok {
			if named {
				fmt.printfln("%s:    ; function entry 0x%04x (%s)", name, blk.start, src)
			} else {
				fmt.printfln("function_%04x:    ; entry (%s)", blk.start, src)
			}
		} else if named {
			fmt.printfln("%s:", name)
		}
		fmt.printfln("block_%04x:", blk.start)
		for idx in blk.instrs {
			i := blocks.instr(s, idx)
			fmt.printfln("  %04x  %s", i.addr, i.text)
			if show_ir {
				for op in blocks.instr_ops(s, idx) {
					strings.builder_reset(&sb)
					ir.write_op(&sb, a, op)
					fmt.printfln("            %s", strings.to_string(sb))
				}
			}
		}
		strings.builder_reset(&sb)
		for e, n in blk.edges {
			if n > 0 do strings.write_string(&sb, ", ")
			fmt.sbprintf(&sb, "%v 0x%04x", e.kind, e.target)
		}
		if target, ok := blk.call.?; ok do fmt.sbprintf(&sb, "%scall 0x%04x", len(blk.edges) > 0 ? ", " : "", target)
		if blk.is_return do strings.write_string(&sb, "return")
		if blk.indirect do strings.write_string(&sb, " (indirect target unresolved)")
		if blk.lift_failed do strings.write_string(&sb, " (runs into unliftable code)")
		fmt.printfln("  -> %s", strings.to_string(sb))
	}
}
