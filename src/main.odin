package main

import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "avr"
import "blocks"
import "ir"
import "loader"

USAGE :: `usage: holodec <file.hex> [options]

Decodes an AVR Intel HEX image, lifts every reachable instruction and prints basic blocks.

options:
  -ir           print the lifted IR under each instruction
  -pc3          3-byte return addresses (devices with more than 128 KiB flash)
  -rampz        device has RAMPZ (I/O 0x3B)
  -eind         device has EIND (I/O 0x3C)
  -entry=ADDR   add a function entry (byte address, hex with 0x or decimal); repeatable
`

main :: proc() {
	if len(os.args) < 2 {
		fmt.eprint(USAGE)
		os.exit(2)
	}

	path := ""
	show_ir := false
	cfg := avr.DEFAULT_CONFIG
	extra_entries := make([dynamic]blocks.Entry)
	defer delete(extra_entries)

	for arg in os.args[1:] {
		switch {
		case arg == "-ir":    show_ir = true
		case arg == "-pc3":   cfg.pc_bytes = 3
		case arg == "-rampz": cfg.has_rampz = true
		case arg == "-eind":  cfg.has_eind = true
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

	bin, err := loader.load_ihex(string(data), avr.PMEM, {.Read, .Exec})
	defer loader.binary_destroy(&bin)
	if err.kind != .None {
		fmt.eprintfln("%s:%d: %v", path, err.line, err.kind)
		os.exit(1)
	}

	fe := avr.make_frontend(&cfg, &bin.memory)
	store: blocks.Store
	blocks.store_init(&store, &fe)
	defer blocks.store_destroy(&store)

	entries := make([dynamic]blocks.Entry)
	defer delete(entries)
	append(&entries, blocks.Entry{0, .Binary_Entry})
	for e in bin.entry_points do append(&entries, blocks.Entry{e, .Binary_Entry})
	vectors := avr.vector_table_entries(&bin.memory)
	defer delete(vectors)
	append(&entries, ..vectors[:])
	append(&entries, ..extra_entries[:])

	d := blocks.discover(&store, entries[:])
	defer blocks.discovery_destroy(&d)

	print_discovery(&store, &d, show_ir)
}

print_discovery :: proc(s: ^blocks.Store, d: ^blocks.Discovery, show_ir: bool) {
	a := s.fe.arch
	is_function := make(map[u64]blocks.Entry_Source, context.temp_allocator)
	for f in d.functions do is_function[f.addr] = f.source

	fmt.printfln("; %d blocks, %d function entries, %d instructions lifted", len(d.blocks), len(d.functions), len(s.instrs))
	for addr in d.failed do fmt.printfln("; could not lift 0x%04x: %s", addr, blocks.instr(s, s.by_addr[addr]).text)

	sb := strings.builder_make(context.temp_allocator)
	for &blk in d.blocks {
		fmt.println()
		if src, ok := is_function[blk.start]; ok {
			fmt.printfln("function_%04x:    ; entry (%v)", blk.start, src)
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
