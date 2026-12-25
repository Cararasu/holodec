package main

import "core:fmt"
import "core:os"
import "core:strings"
import "facts"
import "functions"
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
                  -rampz, -eind, -no-default-entry and -no-guess; nothing is written without
                  it. Whoever gets the project gets the firmware, too. Later runs use all
                  that and add their own options, but -device replaces the saved device
                  together with the saved -no-isa-check, -pc3, -rampz and -eind. To undo
                  anything else, edit project.json (device and options) or decisions.json
                  (facts and sources) in the project, a zip file, or delete the project. An
                  old <file>.holodec.json stays as it is and is not used any more
  -replace-binary  use <file> although the project has another image, with all saved facts
                  (their addresses may be wrong now). With -save it goes into the project
                  and the old image is gone: copy the project first
`

main :: proc() {
	if len(os.args) < 2 {
		fmt.eprint(USAGE)
		os.exit(2)
	}

	input: session.Open_Options
	flags: [dynamic]facts.Cli_Flag // in command-line order: the last one on an address wins
	defer delete(flags)
	show_ir, show_functions, show_facts, save: bool

	for arg in os.args[1:] {
		switch {
		case arg == "-ir":               show_ir = true
		case arg == "-functions":        show_functions = true
		case arg == "-facts":            show_facts = true
		case arg == "-save":             save = true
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
		case strings.has_prefix(arg, "-project="):
			input.state_path = arg[len("-project="):]
			if input.state_path == "" {
				fmt.eprintfln("missing file name in %s", arg)
				os.exit(2)
			}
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
			input.binary_path = arg
		}
	}
	// The default project file is optional; one named with -project must exist, unless -save is
	// about to create it, for which it needs a binary.
	input.state_must_exist = input.state_path != "" && (!save || input.binary_path == "")

	s, open_err := session.open(input)
	if open_err.kind != .None do exit_with(open_err)
	defer session.close(s)
	if s.device_note != "" do fmt.eprintln(s.device_note)
	if s.state_note != "" do fmt.eprintln(s.state_note)

	for flag in flags {
		if err := session.apply_flag(s, flag); err != .None {
			fmt.eprintfln("cannot add a command-line fact: %v", err)
			os.exit(1)
		}
	}

	out: strings.Builder // everything for stdout
	defer strings.builder_destroy(&out)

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
	// Saved before anything is printed: a run that cannot save prints only the error.
	if save {
		if err := session.save(s); err.kind != .None do exit_with(err)
		if s.state_note != "" do fmt.eprintln(s.state_note)
	}

	session.write_listing(&out, s, show_ir)
	if show_functions {
		strings.write_byte(&out, '\n')
		functions.write_functions(&out, &s.analysis, &s.code, &s.fs, s.names)
	}
	if show_facts do session.write_facts(&out, s)
	fmt.print(strings.to_string(out))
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
