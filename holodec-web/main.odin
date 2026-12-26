package main

import "core:fmt"
import "core:os"
import "core:strings"
import "core:terminal"
import "../src/facts"
import "../src/functions"
import "../src/session"
import "../src/web"

// The website: opens one binary or project like the command line tool does, and shows the results in the
// browser. Everything but the arguments, the texts and Ctrl-C is in the library, see package web.

USAGE :: `usage: holodec-web <file> [options]
       holodec-web <project> [options]

Shows what holodec finds in an AVR image (Intel HEX or AVR ELF) or in a project in the browser. Prints
the address to open, and runs until Ctrl-C. Only programs on this computer can reach it. The only thing
it ever writes is where you have put the blocks of a graph, and only into a project that exists. To make
one, or to save facts, use holodec.

options:
  -port=N       listen on port N, and fail if that is not free. 0 is any free port. Without it, port
                8017, or any free one if that is not
  -project=FILE project file with saved facts (default: <file>.holodec, read if it exists)

These mean the same as in holodec, which describes them:
  -device=NAME -no-isa-check -pc3 -rampz -eind -no-default-entry
  -entry=ADDR -noentry=ADDR -noreturn=ADDR -returns=ADDR -no-heuristic -no-guess -no-proven
`

DEFAULT_PORT :: 8017

// Flags of holodec that write something or choose what it prints.
@(rodata)
CLI_ONLY := [?]string{
	"-save", "-export", "-import", "-forget", "-decisions", "-replace-binary", "-json", "-ir", "-functions", "-facts", "-ssa",
}

main :: proc() {
	// os.exit would leave out what run has deferred.
	if code := run(); code != 0 do os.exit(code)
}

run :: proc() -> (exit_code: int) {
	if len(os.args) < 2 {
		fmt.eprint(USAGE)
		return 2
	}
	text: strings.Builder // of an error
	defer strings.builder_destroy(&text)

	input: session.Open_Options
	flags: [dynamic]facts.Cli_Flag // in command-line order: the last one on an address wins
	defer delete(flags)
	port: Maybe(int)
	for arg in os.args[1:] {
		result, earlier := session.parse_open_flag(&input, arg)
		switch result {
		case .Handled:
			continue
		case .Missing_Value, .Given_Twice, .Unknown_Word:
			session.write_flag_error(&text, result, arg, earlier)
			fmt.eprintln(strings.to_string(text))
			return 2
		case .Not_Ours:
		}
		if strings.has_prefix(arg, "-port=") {
			number, ok := parse_port(arg[len("-port="):])
			if !ok {
				fmt.eprintfln("bad port in %s: it must be a number from 0 to 65535", arg)
				return 2
			}
			port = number
			continue
		}
		name, _, _ := strings.partition(arg, "=")
		for known in CLI_ONLY do if name == known {
			fmt.eprintfln("holodec-web only shows the results and has no %s: use holodec for that", name)
			return 2
		}
		flag, err := facts.fact_from_flag(arg)
		if err != .None {
			facts.write_cli_error(&text, err, arg)
			fmt.eprintln(strings.to_string(text))
			if err == .Not_A_Fact_Flag do fmt.eprint("\n" + USAGE)
			return 2
		}
		append(&flags, flag)
	}
	// A mistyped name must not open the binary without its saved facts. This program never makes the file.
	input.state_must_exist = input.state_path != ""

	app, open_err := web.open_app({input, flags[:]})
	defer session.error_destroy(&open_err)
	if open_err.kind != .None {
		fmt.eprint(open_err.text)
		if open_err.kind == .Binary_Changed do fmt.eprint(" (with holodec and -save)") // its text offers -replace-binary
		fmt.eprintln()
		#partial switch open_err.kind {
		case .No_Input, .Two_Projects, .Device: return 2 // as in holodec
		}
		return 1
	}
	server := web.Server{app = app}
	defer web.close_app(&server.app)
	s := app.session // only until the server runs: a changed project replaces it
	if s.device_note != "" do fmt.eprintln(s.device_note)
	if s.state_note != "" do fmt.eprintln(s.state_note)
	if s.analysis.outcome.kind != .None { // .Not_Converged or .Tables_Not_Converged, both warnings
		functions.write_update_error(&text, s.analysis.outcome)
		fmt.eprintln(strings.to_string(text))
		strings.builder_reset(&text)
	}
	// No error: the page can still show the facts and the program.
	if len(s.analysis.discovery.functions) == 0 do fmt.eprintln("no entry points; give -entry=ADDR")

	defer web.destroy(&server)
	wanted, fixed := port.?
	if !fixed do wanted = DEFAULT_PORT
	listen_err := web.listen(&server, wanted)
	if listen_err != nil && !fixed {
		// Whatever is wrong with it: Windows keeps whole ranges of ports for itself, for example.
		web.write_listen_error(&text, listen_err, wanted)
		fmt.eprintfln("%s; taking another one", strings.to_string(text))
		strings.builder_reset(&text)
		wanted = 0
		listen_err = web.listen(&server, wanted)
	}
	if listen_err != nil {
		web.write_listen_error(&text, listen_err, wanted)
		fmt.eprintln(strings.to_string(text))
		return 1
	}

	// Before the address is printed, as whoever reads that may end us right away. For a second Ctrl-C
	// shutdown gives false, and the system ends the process at once.
	terminal.set_termination_handler(proc "contextless" (server: rawptr) -> bool {
		return web.shutdown((^web.Server)(server))
	}, &server)
	defer terminal.set_termination_handler(nil, nil)

	// Without the address nobody could use the server.
	fmt.sbprintfln(&text, "http://127.0.0.1:%d/", server.app.port)
	if _, err := os.write_string(os.stdout, strings.to_string(text)); err != nil {
		fmt.eprintfln("cannot print the address: %v", err)
		return 1
	}
	if err := web.serve(&server); err != nil {
		fmt.eprintfln("the server has stopped: %v", err)
		exit_code = 1
	}
	// Blocks that were moved when there was no project yet: there may be one now.
	save_err := session.save_layouts(server.app.session)
	defer session.error_destroy(&save_err)
	if save_err.kind != .None {
		fmt.eprintln(save_err.text)
		exit_code = 1
	}
	return
}

// Only digits, not all that strconv takes ("0x50", "8_0", "+80").
parse_port :: proc(text: string) -> (port: int, ok: bool) {
	if len(text) == 0 || len(text) > 5 do return
	for c in transmute([]u8)text {
		if c < '0' || c > '9' do return
		port = port * 10 + int(c - '0')
	}
	return port, port <= 65535
}
