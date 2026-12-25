package main

import "core:fmt"
import "core:os"
import "core:strings"
import "export"
import "facts"
import "functions"
import "project"
import "session"

// The command line tool: it parses arguments, calls the session library, prints and picks the exit
// code. Everything else belongs in the library, where other programs can use it too.

USAGE :: `usage: holodec <file> [options]
       holodec <project> [options]

Decodes an AVR image (Intel HEX or AVR ELF, detected by content), lifts every reachable
instruction and prints basic blocks, with the functions they belong to. A project is a file
written by -save: it has the image in it, so it is enough on its own.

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

  -json=FILE    also write the results as JSON (functions, blocks, calls, instructions, facts,
                symbols), with -ir the lifted IR, too. If FILE exists, it is replaced only if it
                is such an export. -json=- prints the JSON instead of the listing, and cannot be
                combined with -functions or -facts. It has nothing to do with -export

facts (ADDR is a byte address, hex with 0x or decimal; repeatable: the last of
-entry/-noentry on an address wins, likewise -noreturn/-returns, and replaces a fact
from the project file):
  -entry=ADDR     ADDR is a function entry
  -noentry=ADDR   ADDR is not a function entry: removes it from the discovery seeds
                  (an address that is called still becomes a function)
  -noreturn=ADDR  the function at ADDR never returns; also makes ADDR an entry, unless
                  -noentry says otherwise
  -returns=ADDR   the function at ADDR returns, whatever the analysis has proven; also
                  makes ADDR an entry, unless -noentry says otherwise
  -no-heuristic   ignore both kinds of guessed entries: from the vector table and from
                  tail calls
  -no-guess       ignore only the entries guessed from tail calls
  -no-proven      ignore what the analysis has proven, namely that functions never return.
                  More code is reached then, so entries may be guessed differently
  -facts          print every fact with its source and state after the blocks
  -project=FILE   project file with saved facts (default: <file>.holodec, read if it
                  exists). If FILE ends in .holodec and is missing, but there is an old
                  FILE.json, that one is read. One of them must exist, unless -save makes
                  FILE. Without <file>, FILE must exist, and the image in it is used
  -save           write the project file: the image, the user facts, suppressions, disabled
                  sources (-no-heuristic, -no-proven), and -device, -no-isa-check, -pc3,
                  -rampz, -eind, -no-default-entry and -no-guess; only -export writes
                  without it. Whoever gets the project gets the firmware, too. Later runs
                  use all that and add their own options, but -device replaces the saved
                  device together with the saved -no-isa-check, -pc3, -rampz and -eind. An
                  old <file>.holodec.json stays as it is and is not used any more
  -replace-binary  use <file> although the project has another image, with all saved facts
                  (their addresses may be wrong now). With -save it goes into the project
                  and the old image is gone: copy the project first

saved decisions:
  -decisions      print what the project has saved, each line with the flag that removes it,
                  and stop. Only <file> and -project can be given with it
  -forget=WHAT    leave out something saved, before all other flags count; with -save it is
                  also gone from the project. Repeatable. It is an error if nothing like that
                  is saved. WHAT is one of
                    ADDR    all saved facts and suppressions on this address
                    global  the same for the whole program, without an address
                    device  the saved device with the saved -no-isa-check, -pc3, -rampz and
                            -eind (not one of these alone), also if holodec does not know them
                    no-default-entry, no-guess, no-heuristic, no-proven,
                    no-calling-convention, no-binary-metadata, no-user
                            the saved flag of this name; the last three have no flag
                    all     everything, also if the saved decisions are invalid
  -import=FILE    replace all facts, suppressions and disabled sources, before the fact flags
                  count, by those in FILE: from -export, an old .holodec.json, or a project
                  with the same image. Device and options stay. Only -save keeps it
  -export=FILE    write the facts, suppressions and disabled sources as JSON, without the
                  image: those in effect, so exactly what -save saves. FILE must not exist,
                  nor have a name that a later run would take for the project or a save uses
`

main :: proc() {
	if len(os.args) < 2 {
		fmt.eprint(USAGE)
		os.exit(2)
	}

	input: session.Open_Options
	flags: [dynamic]facts.Cli_Flag // in command-line order: the last one on an address wins
	defer delete(flags)
	forget: [dynamic]session.Forget
	defer delete(forget)
	import_path, export_path, json_path: string
	show_ir, show_functions, show_facts, show_decisions, save: bool

	for arg in os.args[1:] {
		switch {
		case arg == "-ir":               show_ir = true
		case arg == "-functions":        show_functions = true
		case arg == "-facts":            show_facts = true
		case arg == "-save":             save = true
		case arg == "-decisions":        show_decisions = true
		case arg == "-pc3":              input.overrides.pc3 = true
		case arg == "-rampz":            input.overrides.rampz = true
		case arg == "-eind":             input.overrides.eind = true
		case arg == "-no-isa-check":     input.overrides.no_isa_check = true
		case arg == "-no-default-entry": input.options += {.No_Default_Entry}
		case arg == "-no-guess":         input.options += {.No_Guesses}
		case arg == "-replace-binary":   input.replace_binary = true
		case strings.has_prefix(arg, "-device="):
			input.device = arg[len("-device="):]
			if input.device == "" {
				fmt.eprintln("missing name in -device=")
				os.exit(2)
			}
		case strings.has_prefix(arg, "-project="): set_file_name(&input.state_path, arg, "-project=")
		case strings.has_prefix(arg, "-import="):  set_file_name(&import_path, arg, "-import=")
		case strings.has_prefix(arg, "-export="):  set_file_name(&export_path, arg, "-export=")
		case strings.has_prefix(arg, "-json="):    set_file_name(&json_path, arg, "-json=")
		case strings.has_prefix(arg, "-forget="):
			what, known := session.forget_from_word(arg[len("-forget="):])
			if !known {
				words := strings.builder_make(context.temp_allocator)
				session.write_forget_words(&words)
				fmt.eprintfln("unknown name in %s; known: %s", arg, strings.to_string(words))
				os.exit(2)
			}
			append(&forget, what)
		case strings.has_prefix(arg, "-"):
			flag, err := facts.fact_from_flag(arg)
			switch err {
			case .None:
				append(&flags, flag)
			case .Bad_Address:
				fmt.eprintfln("bad address in %s", arg)
				os.exit(2)
			case .Not_A_Fact_Flag:
				fmt.eprintfln("unknown option %s\n", arg)
				fmt.eprint(USAGE)
				os.exit(2)
			}
		case:
			// Never let one win: with a binary and a project that would leave out one of them unseen.
			if input.binary_path != "" {
				fmt.eprintfln("two input files, %s and %s: only one can be given; the project for it is named with -project=FILE", input.binary_path, arg)
				os.exit(2)
			}
			input.binary_path = arg
		}
	}
	// With other flags it would not be clear whether they are saved already.
	if show_decisions do for arg in os.args[1:] {
		if arg == "-decisions" || strings.has_prefix(arg, "-project=") || !strings.has_prefix(arg, "-") do continue
		fmt.eprintfln("-decisions only shows what is saved, so %s cannot be used with it", arg)
		os.exit(2)
	}
	json_to_stdout := json_path == "-"
	if json_to_stdout && (show_functions || show_facts) {
		fmt.eprintfln("%s adds to the listing, but -json=- prints only the JSON, which has that already", show_functions ? "-functions" : "-facts")
		os.exit(2)
	}
	if json_path != "" && !json_to_stdout && export_path != "" && project.same_path(json_path, export_path) {
		fmt.eprintfln("-json=%s and -export=%s name the same file", json_path, export_path)
		os.exit(2)
	}
	input.forget = forget[:]
	// The default project file is optional; one named with -project must exist, unless -save is
	// about to create it, for which it needs a binary.
	input.state_must_exist = show_decisions || input.state_path != "" && (!save || input.binary_path == "")

	s, open_err := session.open(input)
	if open_err.kind != .None do exit_with(open_err)
	defer session.close(s)
	if s.device_note != "" do fmt.eprintln(s.device_note)
	if s.state_note != "" do fmt.eprintln(s.state_note)

	out: strings.Builder // everything for stdout
	defer strings.builder_destroy(&out)

	if show_decisions {
		session.write_decisions(&out, s)
		if strings.builder_len(out) == 0 do fmt.eprintfln("%s: no saved decisions", s.state_from)
		fmt.print(strings.to_string(out))
		return
	}
	if import_path != "" {
		if err := session.import_file(s, import_path); err.kind != .None do exit_with(err)
	}
	for flag in flags {
		if err := session.apply_flag(s, flag); err != .None {
			fmt.eprintfln("cannot add a command-line fact: %v", err)
			os.exit(1)
		}
	}

	if err := session.update(s); err.kind != .None {
		text: strings.Builder
		defer strings.builder_destroy(&text)
		functions.write_update_error(&text, err)
		fmt.eprintln(strings.to_string(text))
		// .Not_Converged is only a warning, its results are valid. After .Fact there are none.
		if err.kind == .Fact do os.exit(1)
	}
	// Refused before -save writes anything: a run that ends in this error must not leave a
	// project file (e.g. -no-default-entry -no-heuristic -save) that makes every later run fail.
	if len(s.analysis.discovery.functions) == 0 {
		if show_facts { // shows which fact removed the entries
			session.write_facts(&out, s)
			fmt.print(strings.to_string(out))
		}
		fmt.eprintln("no entry points; give -entry=ADDR")
		os.exit(2)
	}
	// A run that is refused must leave the project as it was, or the same command would not work again:
	// what -forget names is gone after the save.
	if export_path != "" {
		if err := session.check_export(s, export_path); err.kind != .None do exit_with(err)
	}
	if json_path != "" && !json_to_stdout {
		if err := export.check_file(s, json_path); err.kind != .None do exit_with(err)
	}
	// Saved before anything is printed: a run that cannot save prints only the error.
	if save {
		if err := session.save(s); err.kind != .None do exit_with(err)
		if s.state_note != "" do fmt.eprintln(s.state_note)
	}
	SAVED_WITHOUT_JSON :: "%s was saved, only the JSON was not written: try again without -save and -forget"
	// Before -export, whose file would be in the way of a second try. This one is replaced.
	if json_path != "" && !json_to_stdout {
		if err := export.write_file(s, json_path, {ir = show_ir}); err.kind != .None {
			if save do fmt.eprintfln(SAVED_WITHOUT_JSON, s.state_path)
			exit_with(err)
		}
	}
	// After the save: if that is refused, there must be no file yet, or it would be in the way next time.
	if export_path != "" {
		if err := session.export_decisions(s, export_path); err.kind != .None {
			if save do fmt.eprintfln("%s was saved, only the export failed: export again without -save and -forget", s.state_path)
			exit_with(err)
		}
	}

	if json_to_stdout {
		// The file of -export is there by now, and would be in the way of a second try.
		saved := export_path == "" ? SAVED_WITHOUT_JSON : SAVED_WITHOUT_JSON + ", and without -export, whose file is written"
		data, json_err := export.to_json(s, {ir = show_ir})
		defer delete(data)
		if json_err != nil {
			if save do fmt.eprintfln(saved, s.state_path)
			fmt.eprintfln("cannot write the JSON: %v", json_err)
			os.exit(1)
		}
		// Half a document must not look like a success.
		if _, err := os.write(os.stdout, data); err != nil {
			if save do fmt.eprintfln(saved, s.state_path)
			fmt.eprintfln("cannot write the JSON to stdout: %v", err)
			os.exit(1)
		}
		return
	}
	session.write_listing(&out, s, show_ir)
	if show_functions {
		strings.write_byte(&out, '\n')
		functions.write_functions(&out, &s.analysis, &s.code, &s.fs, s.names)
	}
	if show_facts do session.write_facts(&out, s)
	fmt.print(strings.to_string(out))
}

// Sets `name` to what is behind `prefix` in `arg`. The flag can be given only once.
set_file_name :: proc(name: ^string, arg, prefix: string) {
	if len(arg) == len(prefix) {
		fmt.eprintfln("missing file name in %s", arg)
		os.exit(2)
	}
	if name^ != "" {
		fmt.eprintfln("%s given twice, with %s and %s: only one can be used", prefix, name^, arg[len(prefix):])
		os.exit(2)
	}
	name^ = arg[len(prefix):]
}

// Ends the process, which also frees everything that main holds.
exit_with :: proc(err: session.Error) -> ! {
	fmt.eprintln(err.text)
	if session.is_gone(err.container) {
		fmt.eprintln("the command line cannot overwrite: put the file back and run the same command again")
	} else if err.kind == .State_Changed {
		// For a person at the command line that is all it takes to "open the file again".
		fmt.eprintln("run the same command again: it reads the file as it is now and applies the options to it")
	}
	os.exit(exit_code(err.kind))
}

// 2 when no input file or one project too many is given, or the device cannot be used, like the usage
// errors above; 1 for everything else. Not every 2 can be mended with other arguments: an ELF for
// avrtiny gives .Device whatever -device says.
exit_code :: proc(kind: session.Error_Kind) -> int {
	#partial switch kind {
	case .No_Input, .Two_Projects, .Device:
		return 2
	}
	return 1
}
