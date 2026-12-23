package loader

import "../arch"

// One name per address in `space`, for labelling output. Where several symbols share an
// address, a Function wins over an Object over Other, then a sized symbol over an unsized one,
// then a global over a local, then the one earlier in bin.symbols (file order for ELF). For
// avr-gcc this picks __do_copy_data at 0 over the linker markers __trampolines_start and
// friends. Symbols without a name are ignored. The strings are not copied: they live as long
// as the Binary. Free the map with delete.
symbol_names :: proc(bin: ^Binary, space: arch.Space_Id, allocator := context.allocator) -> map[u64]string {
	names := make(map[u64]string, allocator)
	best := make(map[u64]int, allocator)
	defer delete(best)
	for sym, i in bin.symbols {
		if sym.space != space || sym.name == "" do continue
		if prev, found := best[sym.addr]; found && !symbol_better(sym, bin.symbols[prev]) do continue
		best[sym.addr] = i
		names[sym.addr] = sym.name
	}
	return names
}

// Strictly better, so ties keep the earlier symbol.
@(private = "file")
symbol_better :: proc(a, b: Symbol) -> bool {
	kind_rank :: proc(k: Symbol_Kind) -> int {
		switch k {
		case .Function: return 2
		case .Object:   return 1
		case .Other:    return 0
		}
		return 0
	}
	if kind_rank(a.kind) != kind_rank(b.kind) do return kind_rank(a.kind) > kind_rank(b.kind)
	if (a.size > 0) != (b.size > 0) do return a.size > 0
	if a.global != b.global do return a.global
	return false
}
