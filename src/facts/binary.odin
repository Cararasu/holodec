package facts

import "../arch"
import "../loader"

// Function entries claimed by the file format, all with source Binary_Metadata:
// - every entry point (note "entry point", add_entry_points);
// - every function symbol (ELF STT_FUNC) in `code_space`, named and sized (note "symbol",
//   add_symbols). Symbols in other spaces are data and are ignored, and so are Object symbols
//   (PROGMEM tables) and untyped labels (Other: loop labels such as .do_clear_bss_loop,
//   avr-libc's assembler routines); called routines are found as call targets anyway.
//
// They are separate calls for the discovery-recall eval, which measures discovery against
// the symbols: it must not call add_symbols, and keeps add_entry_points and add_reset_vector.
// It does not disable Binary_Metadata, which would remove those seeds too. Everything else
// (the CLI) uses add_binary, so symbols seed discovery by default.
//
// add_binary is the convenience: symbols first, then entry points, each in file order. One
// address may get several facts (a symbol and an entry point, or the reset vector too); they
// all stay as evidence, and the tie rule (first added wins) makes the named symbol fact the
// winner, so the name is not lost. Call add_reset_vector after this for the same reason.
//
// Each returns the number of facts added. These keys and values always pass add's checks,
// so the error is for the convention; if it ever fired, the facts added before it would stay
// and n counts them.
add_binary :: proc(fs: ^Store, bin: ^loader.Binary, code_space: arch.Space_Id) -> (n: int, err: Error) {
	n, err = add_symbols(fs, bin, code_space)
	if err != .None do return
	m: int
	m, err = add_entry_points(fs, bin)
	n += m
	return
}

add_symbols :: proc(fs: ^Store, bin: ^loader.Binary, code_space: arch.Space_Id) -> (n: int, err: Error) {
	for sym in bin.symbols {
		if sym.space != code_space || sym.kind != .Function do continue
		add(fs, make_key(.Function_Entry, code(sym.addr)), Entry_Info{is_entry = true, name = sym.name, size = sym.size}, .Binary_Metadata, "symbol") or_return
		n += 1
	}
	return n, .None
}

add_entry_points :: proc(fs: ^Store, bin: ^loader.Binary) -> (n: int, err: Error) {
	for addr in bin.entry_points {
		add(fs, make_key(.Function_Entry, code(addr)), Entry_Info{is_entry = true}, .Binary_Metadata, "entry point") or_return
		n += 1
	}
	return n, .None
}

// The address execution starts at after reset (0 on AVR), which the file format may not
// state. Add it after add_binary, so a symbol or entry point at the same address wins the
// tie (see add_binary); the reset vector fact stays as a loser with the same value.
add_reset_vector :: proc(fs: ^Store, addr: u64 = 0) -> (Fact_Id, Error) {
	return add(fs, make_key(.Function_Entry, code(addr)), Entry_Info{is_entry = true}, .Binary_Metadata, "reset vector")
}
