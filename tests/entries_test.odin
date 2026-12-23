package tests

import "core:testing"
import "../src/avr"
import "../src/blocks"
import "../src/loader"

@(private = "file")
expect_entries :: proc(t: ^testing.T, got: [dynamic]blocks.Entry, want: []u64, loc := #caller_location) {
	defer delete(got)
	if !testing.expectf(t, len(got) == len(want), "got %v, want %v", got[:], want, loc = loc) do return
	for e, i in got {
		testing.expectf(t, e.addr == want[i] && e.source == .Binary_Entry, "entry %d: got %v, want 0x%x", i, e, want[i], loc = loc)
	}
}

@(test)
default_entry_only_without_format_entry :: proc(t: ^testing.T) {
	none: loader.Binary
	expect_entries(t, blocks.initial_entries(&none, 0), {0})
	expect_entries(t, blocks.initial_entries(&none, nil), {})

	boot: loader.Binary
	append(&boot.entry_points, 0x7000)
	defer loader.binary_destroy(&boot)
	expect_entries(t, blocks.initial_entries(&boot, 0), {0x7000})
	expect_entries(t, blocks.initial_entries(&boot, nil), {0x7000})

	// fibrec.hex has no start record, so the reset address is the only entry.
	hex, err := loader.load_ihex(FIBREC_HEX, avr.PMEM, {.Read, .Exec})
	defer loader.binary_destroy(&hex)
	testing.expect_value(t, err.kind, loader.Ihex_Error_Kind.None)
	expect_entries(t, blocks.initial_entries(&hex, 0), {0})

	// A type 05 start record replaces the default, like an ELF e_entry.
	START_HEX :: ":02000000089561\n:040000050000700087\n:00000001FF\n"
	started, start_err := loader.load_ihex(START_HEX, avr.PMEM, {.Read, .Exec})
	defer loader.binary_destroy(&started)
	testing.expect_value(t, start_err.kind, loader.Ihex_Error_Kind.None)
	expect_entries(t, blocks.initial_entries(&started, 0), {0x7000})
}
