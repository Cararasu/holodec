package main

import "core:fmt"
import "core:os"
import "core:strings"
import "avr"
import "blocks"
import "facts"
import "functions"
import "ir"
import "loader"

USAGE :: `usage: holodec <file> [options]

Decodes an AVR image (Intel HEX or AVR ELF, detected by content), lifts every reachable
instruction and prints basic blocks, with the functions they belong to.

options:
  -ir           print the lifted IR under each instruction
  -functions    print one line per function after the blocks: byte ranges (end exclusive),
                calls, recursion and whether it returns
  -device=NAME  device or generic core (atmega328p, avr5, ...): memory layout, vectors, and
                rejection of instructions the core lacks
  -no-isa-check lift instructions the device's core lacks
  -pc3          override: 3-byte return addresses (devices with more than 128 KiB flash)
  -rampz        override: device has RAMPZ (I/O 0x3B)
  -eind         override: device has EIND (I/O 0x3C)
  -no-default-entry  do not assume an entry at 0 when the file gives none

facts (ADDR is a byte address, hex with 0x or decimal; repeatable: the last of
-entry/-noentry on an address wins, likewise -noreturn, and replaces a fact from the
project file):
  -entry=ADDR     ADDR is a function entry
  -noentry=ADDR   ADDR is not a function entry: removes it from the discovery seeds
                  (an address that is called still becomes a function)
  -noreturn=ADDR  the function at ADDR never returns; also makes ADDR an entry, unless
                  -noentry says otherwise
  -no-heuristic   ignore heuristic facts (vector-table guesses, entries guessed from tail
                  calls)
  -facts          print every fact with its source and state after the blocks
  -project=FILE   project file with saved facts (default: <file>.holodec.json,
                  read if it exists)
  -save           write the user facts, suppressions and disabled sources to the project
                  file; nothing is written without it. To undo a saved fact, edit or
                  delete the file.
`

main :: proc() {
	if len(os.args) < 2 {
		fmt.eprint(USAGE)
		os.exit(2)
	}

	path := ""
	show_ir := false
	show_functions := false
	device := ""
	overrides: avr.Overrides
	opts: Session_Options
	defer delete(opts.flags)

	for arg in os.args[1:] {
		switch {
		case arg == "-ir":    show_ir = true
		case arg == "-functions": show_functions = true
		case arg == "-pc3":   overrides.pc3 = true
		case arg == "-rampz": overrides.rampz = true
		case arg == "-eind":  overrides.eind = true
		case arg == "-no-isa-check": overrides.no_isa_check = true
		case arg == "-no-default-entry": opts.no_default_entry = true
		case strings.has_prefix(arg, "-device="):
			device = arg[len("-device="):]
			if device == "" {
				fmt.eprintln("missing name in -device=")
				os.exit(2)
			}
		case strings.has_prefix(arg, "-"):
			if session_option(&opts, arg) do continue // project file and fact flags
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

	// Function entries and No_Return are facts (session.odin): project file, binary
	// metadata, reset vector, vector table, command-line flags.
	sess: Session
	session_setup(&sess, &opts, &bin, path, fe.arch, &cfg)
	defer session_destroy(&sess)

	// Discovery, functions, No_Return claims and guessed entries.
	a: functions.Analysis
	functions.analysis_init(&a, &sess.fs)
	defer functions.analysis_destroy(&a)
	if err := functions.update(&a, &store, &sess.fs); err.kind != .None {
		sb := strings.builder_make(context.temp_allocator)
		functions.write_update_error(&sb, err)
		fmt.eprintln(strings.to_string(sb))
		// .Not_Converged is only a warning, its results are valid. After .Fact there are none.
		if err.kind == .Fact do os.exit(1)
	}
	// Refused before -save writes anything: a run that ends in this error must not leave a
	// project file (e.g. -no-default-entry -no-heuristic -save) that makes every later run fail.
	if len(a.discovery.functions) == 0 {
		if opts.show_facts do print_facts(&sess, fe.arch) // shows which fact removed the entries
		fmt.eprintln("no entry points; give -entry=ADDR")
		os.exit(2)
	}
	session_save(&sess, &opts, fe.arch)

	// Symbol names label the output; function symbols also seeded discovery as facts.
	names := loader.symbol_names(&bin, avr.PMEM)
	defer delete(names)
	print_discovery(&bin, &store, &sess.fs, &a, names, show_ir, device_line, session_project_line(&sess))
	if show_functions {
		sb := strings.builder_make(context.temp_allocator)
		functions.write_functions(&sb, &a, &store, &sess.fs, names)
		fmt.println()
		fmt.print(strings.to_string(sb))
	}
	if opts.show_facts do print_facts(&sess, fe.arch)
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

print_discovery :: proc(bin: ^loader.Binary, s: ^blocks.Store, fs: ^facts.Store, a: ^functions.Analysis, names: map[u64]string, show_ir: bool, device_line: string, project_line := "") {
	d := &a.discovery
	is_function := make(map[u64]string, context.temp_allocator) // addr -> entry reasons, no-return note
	for f in d.functions {
		reasons := strings.builder_make(context.temp_allocator)
		blocks.write_entry_reasons(&reasons, fs, f)
		functions.write_no_return_note(&reasons, fs, f.addr)
		is_function[f.addr] = strings.to_string(reasons)
	}

	fmt.printfln("; %d blocks, %d function entries, %d instructions lifted", len(d.blocks), len(d.functions), len(s.instrs))
	if device_line != "" do fmt.println(device_line) // scripts expect it on line 2
	sb := strings.builder_make(context.temp_allocator)
	functions.write_summary(&sb, a, fs)
	fmt.println(strings.to_string(sb))
	for addr in d.failed do fmt.printfln("; could not lift 0x%04x: %s", addr, blocks.instr(s, s.by_addr[addr]).text)
	if project_line != "" do fmt.println(project_line)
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

	for &blk in d.blocks {
		fmt.println()
		name, named := names[blk.start]
		if reasons, ok := is_function[blk.start]; ok {
			if named {
				fmt.printfln("%s:    ; function entry 0x%04x%s", name, blk.start, reasons)
			} else {
				fmt.printfln("function_%04x:    ; entry%s", blk.start, reasons)
			}
		} else if named {
			fmt.printfln("%s:", name)
		}
		strings.builder_reset(&sb)
		functions.write_shared_by(&sb, a, blk.start)
		fmt.printfln("block_%04x:%s", blk.start, strings.to_string(sb))
		for idx in blk.instrs {
			i := blocks.instr(s, idx)
			fmt.printfln("  %04x  %s", i.addr, i.text)
			if show_ir {
				for op in blocks.instr_ops(s, idx) {
					strings.builder_reset(&sb)
					ir.write_op(&sb, s.fe.arch, op)
					fmt.printfln("            %s", strings.to_string(sb))
				}
			}
		}
		strings.builder_reset(&sb)
		site := blocks.instr(s, blk.instrs[len(blk.instrs) - 1]).addr
		for e, n in blk.edges {
			if n > 0 do strings.write_string(&sb, ", ")
			fmt.sbprintf(&sb, "%v 0x%04x", e.kind, e.target)
			if e.kind == .Jump do functions.write_tail_call_note(&sb, a, site, e.target)
		}
		if target, ok := blk.call.?; ok do fmt.sbprintf(&sb, "%scall 0x%04x", len(blk.edges) > 0 ? ", " : "", target)
		for target in blk.call_targets do fmt.sbprintf(&sb, "%scall 0x%04x", strings.builder_len(sb) > 0 ? ", " : "", target)
		if blk.is_return do strings.write_string(&sb, "return")
		if blk.indirect do strings.write_string(&sb, " (indirect target unresolved)")
		if blk.lift_failed do strings.write_string(&sb, " (runs into unliftable code)")
		fmt.printfln("  -> %s", strings.to_string(sb))
	}
}
