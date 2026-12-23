package blocks

import "../loader"

// Entries the file format gives, as `.Binary_Entry`, in file order. `default_entry` (the
// architecture's reset address) is added only when the format gives none: an ELF's `e_entry`
// (when it maps to code) and a HEX start record replace it, since the image need not start at
// the default address, e.g. a bootloader linked at 0x7000 has nothing at 0. Pass nil to never
// add it.
initial_entries :: proc(bin: ^loader.Binary, default_entry: Maybe(u64), allocator := context.allocator) -> [dynamic]Entry {
	entries := make([dynamic]Entry, allocator)
	for addr in bin.entry_points do append(&entries, Entry{addr, .Binary_Entry})
	if len(entries) == 0 {
		if addr, ok := default_entry.?; ok do append(&entries, Entry{addr, .Binary_Entry})
	}
	return entries
}
