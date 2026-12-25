package facts

import "core:fmt"
import "core:strings"

// Command-line flags that state facts. They are parsed here, not in package main, so tests
// can reach them. Every fact flag gives a User fact with note CLI_NOTE; a later flag on the
// same key replaces an earlier one (add keeps one user fact per key), and CLI facts are
// added after the project file, so they replace its facts too.
//
//	-entry=ADDR    Function_Entry Code(ADDR): is an entry
//	-noentry=ADDR  Function_Entry Code(ADDR): not an entry
//	-noreturn=ADDR No_Return Function(ADDR): does not return
//	-returns=ADDR  No_Return Function(ADDR): returns, whatever a Proven claim says
//	               (a User No_Return fact also makes ADDR an entry, see blocks.discover_facts)
//	-no-heuristic  disables the Heuristic source (not a fact; see Cli_Flag_Kind)
//	-no-proven     disables the Proven source, the same way
//
// ADDR is a byte address, "0x" hex or decimal (parse_number).

CLI_NOTE :: "command line"

Cli_Flag_Kind :: enum u8 {
	Fact,           // key and value
	Disable_Source, // source
}

Cli_Flag :: struct {
	kind:   Cli_Flag_Kind,
	key:    Key,
	value:  Value, // owns no memory
	source: Source,
}

Cli_Error :: enum u8 {
	None,
	Not_A_Fact_Flag, // not one of the flags above; the caller tries its other options
	Bad_Address,     // a fact flag whose address is missing or does not parse
}

// Parses one command-line argument.
fact_from_flag :: proc(flag: string) -> (f: Cli_Flag, err: Cli_Error) {
	switch flag {
	case "-no-heuristic": return Cli_Flag{kind = .Disable_Source, source = .Heuristic}, .None
	case "-no-proven":    return Cli_Flag{kind = .Disable_Source, source = .Proven}, .None
	}

	Fact_Flag :: struct {
		prefix: string,
		kind:   Kind,
		value:  Value,
	}
	table := [?]Fact_Flag{
		{"-entry=", .Function_Entry, Entry_Info{is_entry = true}},
		{"-noentry=", .Function_Entry, Entry_Info{is_entry = false}},
		{"-noreturn=", .No_Return, No_Return_Info{no_return = true}},
		{"-returns=", .No_Return, No_Return_Info{no_return = false}},
	}
	for t in table {
		if !strings.has_prefix(flag, t.prefix) do continue
		addr, ok := parse_number(flag[len(t.prefix):])
		if !ok do return {}, .Bad_Address
		subject := t.kind == .No_Return ? function(addr) : code(addr)
		return Cli_Flag{kind = .Fact, key = make_key(t.kind, subject), value = t.value}, .None
	}
	return {}, .Not_A_Fact_Flag
}

// One line for the user, without a newline at the end. .Not_A_Fact_Flag is an error only if the caller
// does not know `flag` either.
write_cli_error :: proc(sb: ^strings.Builder, err: Cli_Error, flag: string) {
	switch err {
	case .None:
	case .Not_A_Fact_Flag: fmt.sbprintf(sb, "unknown option %s", flag)
	case .Bad_Address:     fmt.sbprintf(sb, "bad address in %s", flag)
	}
}

// Applies a parsed flag: a User fact (its id is returned) or a disabled source (id 0).
apply_flag :: proc(fs: ^Store, f: Cli_Flag) -> (Fact_Id, Error) {
	switch f.kind {
	case .Fact:
		return set_user(fs, f.key, f.value, CLI_NOTE)
	case .Disable_Source:
		set_source_enabled(fs, f.source, false)
	}
	return 0, .None
}
