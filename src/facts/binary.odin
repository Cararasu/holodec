package facts

import "../arch"
import "../loader"

// Function entries. Those the file format claims have source Binary_Metadata, and so does the
// reset vector; add_entries takes lists from elsewhere, with the source the caller gives.
// The file format claims:
// - every entry point (note "entry point", add_entry_points);
// - every function symbol (ELF STT_FUNC) in `code_space`, named and sized (note "symbol",
//   add_symbols). Symbols in other spaces are data and are ignored, and so are Object symbols
//   (PROGMEM tables) and untyped labels (Other: loop labels such as .do_clear_bss_loop,
//   avr-libc's assembler routines); called routines are found as call targets anyway.
//
// They are separate calls for the discovery-recall eval, which measures discovery against
// the symbols: it must not call add_symbols, and keeps add_entry_points and the reset vector
// (add_default_entry or add_reset_vector). It does not disable Binary_Metadata, which would
// remove those seeds too. session.add_seeds makes these calls for both the eval and the CLI,
// where symbols seed discovery by default.
//
// add_binary is the convenience: symbols first, then entry points, each in file order. One
// address may get several facts (a symbol and an entry point, or the reset vector too); they
// all stay as evidence, and the tie rule (first added wins) makes the named symbol fact the
// winner, so the name is not lost. Call add_default_entry or add_reset_vector after this for the
// same reason.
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

// Adds "is an entry" facts for a list of addresses that is not in the file format, e.g. the
// interrupt vectors a frontend finds; `note` says where the list comes from ("vector table").
// Facts are added in list order: for one address listed twice the first wins the tie, except
// that a second User fact retracts the first (see add). On an error `addrs[n]` is the refused
// address and the ones before it stay added.
add_entries :: proc(fs: ^Store, addrs: []u64, source: Source, note := "") -> (n: int, err: Error) {
	for addr in addrs {
		add(fs, make_key(.Function_Entry, code(addr)), Entry_Info{is_entry = true}, source, note) or_return
		n += 1
	}
	return n, .None
}

// The default entry rule: adds the reset vector at `addr` only when the file gives no entry
// point of its own. An ELF's e_entry (when it maps to code) and a HEX start record replace it,
// since the image need not start at the default address, e.g. a bootloader linked at 0x7000 has
// nothing at 0. Symbols do not count: they do not say where execution starts. `added` says
// whether the fact was added. Call it after the symbols and entry points (see add_binary).
add_default_entry :: proc(fs: ^Store, bin: ^loader.Binary, addr: u64) -> (added: bool, err: Error) {
	if len(bin.entry_points) > 0 do return false, .None
	add_reset_vector(fs, addr) or_return
	return true, .None
}

// The address execution starts at after reset (0 on AVR), which the file format may not
// state. Add it after the symbols and entry points, so one of them at the same address wins
// the tie (see add_binary); the reset vector fact stays as a loser with the same value.
add_reset_vector :: proc(fs: ^Store, addr: u64 = 0) -> (Fact_Id, Error) {
	return add(fs, make_key(.Function_Entry, code(addr)), Entry_Info{is_entry = true}, .Binary_Metadata, "reset vector")
}
