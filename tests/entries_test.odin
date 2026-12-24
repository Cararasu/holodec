package tests

import "core:testing"
import "../src/avr"
import "../src/facts"
import "../src/loader"

// Adds the file's entry points and then the default entry 0, like session.add_seeds, and checks
// `added` and that the store holds exactly one entry fact, at `addr` with `note`.
@(private = "file")
expect_only_entry :: proc(t: ^testing.T, bin: ^loader.Binary, want_added: bool, addr: u64, note: string, loc := #caller_location) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	_, err := facts.add_entry_points(&fs, bin)
	testing.expect_value(t, err, facts.Error.None, loc = loc)
	added: bool
	added, err = facts.add_default_entry(&fs, bin, 0)
	testing.expect_value(t, err, facts.Error.None, loc = loc)
	testing.expect_value(t, added, want_added, loc = loc)

	if !testing.expect_value(t, len(fs.facts), 1, loc = loc) do return
	f := fs.facts[0]
	testing.expect_value(t, f.key, facts.make_key(.Function_Entry, facts.code(addr)), loc = loc)
	testing.expect_value(t, f.source, facts.Source.Binary_Metadata, loc = loc)
	testing.expect_value(t, f.note, note, loc = loc)
	info, is_info := f.value.(facts.Entry_Info)
	testing.expect(t, is_info && info.is_entry, "the fact does not say \"is an entry\"", loc = loc)
}

@(test)
default_entry_only_without_format_entry :: proc(t: ^testing.T) {
	none: loader.Binary
	expect_only_entry(t, &none, true, 0, "reset vector")

	// A function symbol is no entry point: it does not say where execution starts.
	named: loader.Binary
	append(&named.symbols, loader.Symbol{name = "main", space = avr.PMEM, addr = 0x100, kind = .Function})
	defer loader.binary_destroy(&named)
	expect_only_entry(t, &named, true, 0, "reset vector")

	// Like an ELF whose e_entry maps to code.
	boot: loader.Binary
	append(&boot.entry_points, 0x7000)
	defer loader.binary_destroy(&boot)
	expect_only_entry(t, &boot, false, 0x7000, "entry point")

	// fibrec.hex has no start record, so the reset address is the only entry.
	hex, err := loader.load_ihex(FIBREC_HEX, avr.PMEM, {.Read, .Exec})
	defer loader.binary_destroy(&hex)
	testing.expect_value(t, err.kind, loader.Ihex_Error_Kind.None)
	expect_only_entry(t, &hex, true, 0, "reset vector")

	// A type 05 start record replaces the default, like an ELF e_entry.
	START_HEX :: ":02000000089561\n:040000050000700087\n:00000001FF\n"
	started, start_err := loader.load_ihex(START_HEX, avr.PMEM, {.Read, .Exec})
	defer loader.binary_destroy(&started)
	testing.expect_value(t, start_err.kind, loader.Ihex_Error_Kind.None)
	expect_only_entry(t, &started, false, 0x7000, "entry point")
}
