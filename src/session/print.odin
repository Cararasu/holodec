package session

import "core:fmt"
import "core:mem/virtual"
import "core:strings"
import "../avr"
import "../blocks"
import "../facts"
import "../functions"
import "../ir"
import "../loader"
import "../tables"

// The texts the command line shows, written to the end of the caller's builder, which also decides
// where that memory comes from. They only read the session. Everything is sorted, so the text is
// the same on every run. Call update first: before it the listing says that there is nothing, and
// after a change of the facts it would mix the old results with the new facts.

// The listing: summary lines that start with ';', then every block after an empty line, with the
// function it starts, its instructions and where it goes. With `show_ir` the lifted operations
// follow each instruction. The "; project:" line and the sources in the "; device" line say what open
// read, also after a save.
write_listing :: proc(sb: ^strings.Builder, s: ^Session, show_ir := false) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	// Not `enter`: a builder without an allocator takes context.allocator, the caller's.
	context.temp_allocator = virtual.arena_allocator(&scratch)

	d := &s.analysis.discovery
	entries := make(map[u64]blocks.Function_Start, context.temp_allocator)
	for f in d.functions do entries[f.addr] = f

	fmt.sbprintfln(sb, "; %d blocks, %d function entries, %d instructions lifted", len(d.blocks), len(d.functions), len(s.code.instrs))
	write_device_line(sb, s) // scripts expect it on line 2
	functions.write_summary(sb, &s.analysis, &s.fs)
	strings.write_byte(sb, '\n')
	if s.tables.too_much_shared do fmt.sbprintfln(sb, "; %s", tables.SHARED_WARNING)
	for addr in d.failed {
		fmt.sbprintfln(sb, "; could not lift 0x%04x: %s", addr, blocks.instr(&s.code, s.code.by_addr[addr]).text)
	}
	if s.state_from != "" {
		fmt.sbprintf(sb, "; project: %s (", s.state_from)
		if s.imported do strings.write_string(sb, "facts replaced by an import")
		else do fmt.sbprintf(sb, "%d user fact%s", s.state_facts, s.state_facts == 1 ? "" : "s")
		for row, o in option_names {
			if o in s.state_options do fmt.sbprintf(sb, ", %s", row.text)
		}
		strings.write_string(sb, ")\n")
	}
	if s.bin.format == .Elf do write_elf_lines(sb, &s.bin)
	if len(s.bin.symbols) > 0 {
		n_functions, n_found := 0, 0
		for sym in s.bin.symbols {
			if sym.space != avr.PMEM || sym.kind != .Function do continue
			n_functions += 1
			if sym.addr in entries do n_found += 1
		}
		fmt.sbprintfln(sb, "; symbols: %d functions, %d found as entries", n_functions, n_found)
	}
	for pair in d.overlaps {
		outer := blocks.instr(&s.code, s.code.by_addr[pair[0]])
		fmt.sbprintfln(sb, "; overlapping instructions at 0x%04x (%d bytes) and 0x%04x", pair[0], outer.size, pair[1])
	}

	for &blk in d.blocks {
		strings.write_byte(sb, '\n')
		name, named := s.names[blk.start]
		if f, is_entry := entries[blk.start]; is_entry {
			if named do fmt.sbprintf(sb, "%s:    ; function entry 0x%04x", name, blk.start)
			else do fmt.sbprintf(sb, "function_%04x:    ; entry", blk.start)
			blocks.write_entry_reasons(sb, &s.fs, f)
			functions.write_no_return_note(sb, &s.fs, f.addr)
			strings.write_byte(sb, '\n')
		} else if named {
			fmt.sbprintfln(sb, "%s:", name)
		}
		write_block(sb, s, &blk, show_ir)
	}
}

// All facts: an empty line, then for every key its winner and the other facts with their states,
// then the suppressions and the disabled sources. Keys that only have discarded facts are left
// out, see facts.is_discarded.
write_facts :: proc(sb: ^strings.Builder, s: ^Session) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch) // as in write_listing

	fs := &s.fs
	keys := make([dynamic]facts.Key, context.temp_allocator)
	for k in facts.keys(fs, context.temp_allocator) {
		for id in facts.facts_of(fs, k) {
			f, _ := facts.get(fs, id)
			if facts.is_discarded(f) do continue
			append(&keys, k)
			break
		}
	}
	fmt.sbprintfln(sb, "\n; facts: %d key%s", len(keys), len(keys) == 1 ? "" : "s")
	for k in keys {
		strings.write_string(sb, "; ")
		facts.explain(fs, k, sb, s.fe.arch)
		strings.write_byte(sb, '\n')
	}
	for sup in facts.suppressions(fs, context.temp_allocator) {
		fmt.sbprintf(sb, "; suppressed: %v ", sup.key.kind)
		facts.write_subject(sb, sup.key.subject, s.fe.arch)
		fmt.sbprintfln(sb, " from %v", sup.source)
	}
	if fs.disabled_sources != {} {
		strings.write_string(sb, "; disabled sources: ")
		n := 0
		for source in facts.Source {
			if source not_in fs.disabled_sources do continue
			fmt.sbprintf(sb, "%s%v", n > 0 ? ", " : "", source)
			n += 1
		}
		strings.write_byte(sb, '\n')
	}
}

// "; device NAME (CORE, from SOURCE; overrides -pc3 ...)", where SOURCE is -device, project file or
// ELF. Overrides that come from elsewhere follow in a list of their own that says so: what only the
// project says must be visible. Nothing if there is no device data and the project has no overrides,
// so that the listing of a plain HEX file does not talk about devices.
@(private = "file")
write_device_line :: proc(sb: ^strings.Builder, s: ^Session) {
	core := s.cfg.profile.core
	saved := avr.overrides_set(s.state_overrides)
	any_saved := s.state_overrides != {}
	if core == .Unknown && !any_saved do return

	from_project := s.state_device || core == .Unknown
	source := from_project ? "project file" : s.device != "" ? "-device" : "ELF"
	core_text := core == .Unknown ? s.cfg.profile.source : avr.core_name(core)
	fmt.sbprintf(sb, "; device %s (%s, from %s", s.cfg.profile.name, core_text, source)

	// First the overrides from the same place, or from the command line beside an ELF.
	for listed_saved in ([2]bool{from_project, !from_project}) {
		sep := "; overrides"
		if listed_saved != from_project do sep = listed_saved ? "; overrides from project file" : "; overrides from command line"
		for on, i in avr.overrides_set(s.overrides) {
			if !on || saved[i] != listed_saved do continue
			fmt.sbprintf(sb, "%s %s", sep, avr.override_names[i].flag)
			sep = ""
		}
	}
	strings.write_string(sb, ")\n")
}

@(private = "file")
write_elf_lines :: proc(sb: ^strings.Builder, bin: ^loader.Binary) {
	fmt.sbprintfln(sb, "; ELF e_machine %d, e_flags 0x%x", bin.elf.machine, bin.elf.flags)
	for sk in bin.elf.skipped {
		if sk.physical {
			fmt.sbprintfln(sb, "; skipped load copy at physical 0x%x (%d bytes): no memory space there", sk.addr, sk.size)
		} else {
			fmt.sbprintfln(sb, "; skipped segment at 0x%x (%d bytes): no memory space there", sk.addr, sk.size)
		}
	}
}

// The block's own label, its instructions, and a last line with its edges, calls and problems.
@(private = "file")
write_block :: proc(sb: ^strings.Builder, s: ^Session, blk: ^blocks.Block, show_ir: bool) {
	fmt.sbprintf(sb, "block_%04x:", blk.start)
	functions.write_shared_by(sb, &s.analysis, blk.start)
	strings.write_byte(sb, '\n')
	for idx in blk.instrs {
		i := blocks.instr(&s.code, idx)
		fmt.sbprintfln(sb, "  %04x  %s", i.addr, i.text)
		if !show_ir do continue
		for op in blocks.instr_ops(&s.code, idx) {
			strings.write_string(sb, "            ")
			ir.write_op(sb, s.fe.arch, op)
			strings.write_byte(sb, '\n')
		}
	}

	strings.write_string(sb, "  -> ")
	if len(blk.through) > 0 do fmt.sbprintf(sb, "through 0x%04x: ", blocks.instr(&s.code, blk.through[0]).addr)
	site := blocks.instr(&s.code, blk.instrs[len(blk.instrs) - 1]).addr
	n := 0
	for e in blk.edges {
		fmt.sbprintf(sb, "%s%v 0x%04x", n > 0 ? ", " : "", e.kind, e.target)
		if e.kind == .Jump do functions.write_tail_call_note(sb, &s.analysis, site, e.target)
		n += 1
	}
	if target, ok := blk.call.?; ok {
		fmt.sbprintf(sb, "%scall 0x%04x", n > 0 ? ", " : "", target)
		n += 1
	}
	for target in blk.call_targets {
		fmt.sbprintf(sb, "%scall 0x%04x", n > 0 ? ", " : "", target)
		n += 1
	}
	if blk.is_return do strings.write_string(sb, "return")
	else if n == 0 && !blk.indirect && !blk.lift_failed do strings.write_string(sb, "no targets") // a fact says so
	if blk.indirect do strings.write_string(sb, functions.only_run_through(&s.analysis, blk) ? " (indirect, each jump through here has its own targets)" : " (indirect target unresolved)")
	if blk.lift_failed do strings.write_string(sb, " (runs into unliftable code)")
	strings.write_byte(sb, '\n')
}
