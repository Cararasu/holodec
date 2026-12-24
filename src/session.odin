package main

import "core:fmt"
import "core:os"
import "core:strings"
import "arch"
import "avr"
import "facts"
import "loader"

// The options that build the fact store; see USAGE in main.odin.
Session_Options :: struct {
	project:    string, // -project=FILE; "" means the default path next to the binary
	save:       bool,   // -save
	show_facts: bool,   // -facts
	no_default_entry: bool, // -no-default-entry
	flags:      [dynamic]facts.Cli_Flag, // fact flags and -no-heuristic, in command-line order
}

// The fact store of one run and where its project file is.
Session :: struct {
	fs:           facts.Store,
	project_path: string, // owned
	loaded:       bool,   // a project file was read
	loaded_facts: int,    // user facts after reading it, before the command-line facts
}

// Takes `arg` if it is a session option or a fact flag; false if it is neither. A bad value
// is a usage error (exit 2), like other bad options.
session_option :: proc(opts: ^Session_Options, arg: string) -> bool {
	switch {
	case arg == "-save":
		opts.save = true
	case arg == "-facts":
		opts.show_facts = true
	case strings.has_prefix(arg, "-project="):
		opts.project = arg[len("-project="):]
		if opts.project == "" {
			fmt.eprintfln("missing file name in %s", arg)
			os.exit(2)
		}
	case:
		f, err := facts.fact_from_flag(arg)
		switch err {
		case .None:
			append(&opts.flags, f)
		case .Bad_Address:
			fmt.eprintfln("bad address in %s", arg)
			os.exit(2)
		case .Not_A_Fact_Flag:
			return false
		}
	}
	return true
}

// Builds the fact store in this order: the project file, binary metadata, the reset vector
// (only when the file gives no entry point and without -no-default-entry), the vector
// table, then the command-line flags. Suppressions and disabled sources from the file
// therefore apply to the recomputed facts, and command-line facts replace the file's user
// facts on the same key. Saving is a separate step (session_save), so main can still refuse
// the run first. Exits on any error.
session_setup :: proc(sess: ^Session, opts: ^Session_Options, bin: ^loader.Binary, binary_path: string, a: ^arch.Architecture, cfg: ^avr.Config) {
	fs := &sess.fs
	facts.store_init(fs)

	// The default file is optional; a file named with -project must exist unless -save is
	// about to create it.
	explicit := opts.project != ""
	sess.project_path = explicit ? strings.clone(opts.project) : facts.project_path(binary_path)
	perr := facts.project_load(fs, sess.project_path, a)
	switch {
	case perr.kind == .None:
		sess.loaded = true
		ids := facts.user_facts(fs)
		sess.loaded_facts = len(ids)
		delete(ids)
	case perr.kind == .Not_Found && (!explicit || opts.save):
	case:
		project_error_exit(sess.project_path, perr)
	}

	if _, ferr := facts.add_binary(fs, bin, avr.PMEM); ferr != .None {
		fmt.eprintfln("%s: cannot convert binary metadata to facts: %v", binary_path, ferr)
		os.exit(1)
	}
	// 0 is the AVR reset vector.
	if !opts.no_default_entry {
		if _, ferr := facts.add_default_entry(fs, bin, 0); ferr != .None {
			fmt.eprintfln("%s: cannot add the reset vector fact: %v", binary_path, ferr)
			os.exit(1)
		}
	}
	vectors, source := avr.vector_table_entries(&bin.memory, cfg)
	defer delete(vectors)
	if n, ferr := facts.add_entries(fs, vectors[:], source, "vector table"); ferr != .None {
		fmt.eprintfln("cannot add entry 0x%04x as a fact: %v", vectors[n], ferr)
		os.exit(1)
	}
	for f in opts.flags {
		if _, ferr := facts.apply_flag(fs, f); ferr != .None {
			fmt.eprintfln("cannot add a command-line fact: %v", ferr)
			os.exit(1)
		}
	}
}

// With -save, writes the user facts, suppressions and disabled sources to the project file;
// nothing is written without it. Call it only once nothing after it can fail and exit, or a
// run that reports an error would still have changed the project file. Undoing a saved
// -noentry, -no-heuristic, ... means editing or deleting the file.
session_save :: proc(sess: ^Session, opts: ^Session_Options, a: ^arch.Architecture) {
	if !opts.save do return
	if serr := facts.project_save(&sess.fs, sess.project_path, a); serr.kind != .None {
		project_error_exit(sess.project_path, serr)
	}
}

session_destroy :: proc(sess: ^Session) {
	facts.store_destroy(&sess.fs)
	delete(sess.project_path)
}

// The line printed after the summary and the "could not lift" lines when a project file
// was read; "" otherwise.
session_project_line :: proc(sess: ^Session) -> string {
	if !sess.loaded do return ""
	return fmt.tprintf("; project: %s (%d user fact%s)", sess.project_path, sess.loaded_facts, sess.loaded_facts == 1 ? "" : "s")
}

// -facts: every key with its winner and the other facts with their states, sorted by key,
// then the suppressions and disabled sources. Keys with nothing but discarded facts are left out.
print_facts :: proc(sess: ^Session, a: ^arch.Architecture) {
	fs := &sess.fs
	keys := make([dynamic]facts.Key, context.temp_allocator)
	for k in facts.keys(fs, context.temp_allocator) {
		for id in facts.facts_of(fs, k) {
			f, _ := facts.get(fs, id)
			if facts.is_discarded(f) do continue
			append(&keys, k)
			break
		}
	}
	fmt.println()
	fmt.printfln("; facts: %d key%s", len(keys), len(keys) == 1 ? "" : "s")
	sb := strings.builder_make(context.temp_allocator)
	for k in keys {
		strings.builder_reset(&sb)
		facts.explain(fs, k, &sb, a)
		fmt.printfln("; %s", strings.to_string(sb))
	}
	for s in facts.suppressions(fs, context.temp_allocator) {
		strings.builder_reset(&sb)
		facts.write_subject(&sb, s.key.subject, a)
		fmt.printfln("; suppressed: %v %s from %v", s.key.kind, strings.to_string(sb), s.source)
	}
	if fs.disabled_sources != {} {
		strings.builder_reset(&sb)
		for s in facts.Source {
			if s not_in fs.disabled_sources do continue
			if len(sb.buf) > 0 do strings.write_string(&sb, ", ")
			fmt.sbprint(&sb, s)
		}
		fmt.printfln("; disabled sources: %s", strings.to_string(sb))
	}
}

@(private = "file")
project_error_exit :: proc(path: string, e: facts.Project_Error) {
	sb := strings.builder_make(context.temp_allocator)
	facts.write_project_error(&sb, e)
	fmt.eprintfln("%s: %s", path, strings.to_string(sb))
	os.exit(1)
}
