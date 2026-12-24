// Function-discovery evaluation against the ELF symbols of the corpus (recall
// plan). This file holds the harness, no tests. The ground truth of a build comes
// from its own .elf (bin.symbols, the only source of symbol types and sizes),
// cross-checked against avr-nm's .sym, and from the direct calls and jumps of its
// objdump listing, which decide which functions are reachable without a pointer.
package tests

import "core:fmt"
import "core:slice"
import "../src/avr"
import "../src/loader"

// Which kind of truth an address is (decision 2.1).
Recall_Tier :: enum u8 {
	Function, // STT_FUNC with a size: scored, and the 95% applies to it
	Runtime,  // untyped, global, sized: avr-libc and libgcc assembler routines, reported apart
}

Recall_Truth_Function :: struct {
	addr, size: u64, // size is the largest of the aliases of the tier at addr
	name:       string, // as loader.symbol_names names addr; lives as long as the Binary
	tier:       Recall_Tier,
	// Function tier only: a direct call or jump reaches it from code that is itself
	// reachable that way (decision 2.2). False means indirect-only.
	direct:     bool,
	// The target of a call or rcall from outside its own range.
	called:     bool,
}

Recall_Truth :: struct {
	functions:         []Recall_Truth_Function, // sorted by address, one per address
	// [lo, hi) from __trampolines_start/_end: jmp stubs for pointers, reached only
	// through eicall/eijmp, so their branches are no direct reference. Empty if the
	// symbols are missing (has_trampolines false).
	trampolines:       [2]u64,
	has_trampolines:   bool,
	unsized_functions: int, // STT_FUNC symbols in code with size 0: no truth, only counted
	// The device's real vector table, from its profile; 0 when the profile has none.
	vector_bytes:      u64,
	vector_count:      u64,
}

recall_truth_destroy :: proc(truth: ^Recall_Truth, allocator := context.allocator) {
	delete(truth.functions, allocator)
	truth^ = {}
}

// The truth of one build (decisions 2.1 and 2.2): Function and Runtime tiers from
// the code-space symbols of `bin`, the trampoline range, the direct/indirect-only
// fixed point over `branches` (lst_direct_branches of the build's listing), and the
// vector table of `profile` (avr.find_profile of the build's device).
recall_truth :: proc(bin: ^loader.Binary, branches: []Lst_Branch, profile: avr.Profile, allocator := context.allocator) -> (truth: Recall_Truth) {
	truth.vector_bytes = u64(profile.vector_bytes)
	truth.vector_count = u64(profile.vector_count)

	Candidate :: struct {
		addr, size: u64,
		tier:       Recall_Tier,
	}
	cands := make([dynamic]Candidate, context.temp_allocator)
	lo, hi: Maybe(u64)
	for sym in bin.symbols {
		if sym.space != avr.PMEM do continue
		switch sym.name {
		case "__trampolines_start": if lo == nil do lo = sym.addr
		case "__trampolines_end":   if hi == nil do hi = sym.addr
		}
		switch {
		case sym.kind == .Function && sym.size == 0:
			truth.unsized_functions += 1
		case sym.kind == .Function:
			append(&cands, Candidate{sym.addr, sym.size, .Function})
		case sym.kind == .Other && sym.global && sym.size > 0:
			append(&cands, Candidate{sym.addr, sym.size, .Runtime})
		}
	}
	if l, l_ok := lo.?; l_ok {
		if h, h_ok := hi.?; h_ok && l <= h {
			truth.trampolines = {l, h}
			truth.has_trampolines = true
		}
	}

	// One entry per address: a Function symbol makes the address Function tier, and
	// only the aliases of that tier give the size.
	slice.sort_by(cands[:], proc(a, b: Candidate) -> bool {
		if a.addr != b.addr do return a.addr < b.addr
		return a.tier < b.tier
	})
	names := loader.symbol_names(bin, avr.PMEM)
	defer delete(names)
	fns := make([dynamic]Recall_Truth_Function, allocator)
	for c in cands {
		if n := len(fns); n > 0 && fns[n - 1].addr == c.addr {
			if fns[n - 1].tier == c.tier do fns[n - 1].size = max(fns[n - 1].size, c.size)
			continue
		}
		append(&fns, Recall_Truth_Function{addr = c.addr, size = c.size, name = names[c.addr], tier = c.tier})
	}
	truth.functions = fns[:]

	// The branches into each truth address, grouped by function.
	Hit :: struct {
		fn: int,
		at: u64,
	}
	hits := make([dynamic]Hit, context.temp_allocator)
	for b in branches {
		i, found := recall_truth_find(&truth, b.target)
		if !found do continue
		f := &truth.functions[i]
		if (b.mnemonic == .Call || b.mnemonic == .Rcall) && !recall_in_function(f^, b.at) do f.called = true
		append(&hits, Hit{i, b.at})
	}
	slice.sort_by(hits[:], proc(a, b: Hit) -> bool {return a.fn < b.fn})

	// Least fixed point: `direct` only ever turns on, and a branch only counts once
	// every function around it is direct, starting from code outside them all.
	for changed := true; changed; {
		changed = false
		start := 0
		for start < len(hits) {
			end := start
			for end < len(hits) && hits[end].fn == hits[start].fn do end += 1
			f := &truth.functions[hits[start].fn]
			if f.tier == .Function && !f.direct {
				for h in hits[start:end] {
					if !recall_in_function(f^, h.at) && recall_reachable_from(&truth, h.at) {
						f.direct = true
						changed = true
						break
					}
				}
			}
			start = end
		}
	}
	return truth
}

// The truth entry at `addr`.
recall_truth_find :: proc(truth: ^Recall_Truth, addr: u64) -> (index: int, found: bool) {
	return slice.binary_search_by(truth.functions, addr, proc(f: Recall_Truth_Function, addr: u64) -> slice.Ordering {
		return slice.cmp(f.addr, addr)
	})
}

recall_in_function :: proc(f: Recall_Truth_Function, addr: u64) -> bool {
	return f.addr <= addr && addr - f.addr < f.size
}

recall_in_trampolines :: proc(truth: ^Recall_Truth, addr: u64) -> bool {
	return truth.trampolines[0] <= addr && addr < truth.trampolines[1]
}

// A branch at `at` is a direct reference unless it is a trampoline stub or lies in
// a Function-tier range that is not (yet) direct. Runtime ranges do not matter:
// libgcc and startup code count as reached, like all code outside the functions.
@(private = "file")
recall_reachable_from :: proc(truth: ^Recall_Truth, at: u64) -> bool {
	if recall_in_trampolines(truth, at) do return false
	for g in truth.functions {
		if g.tier == .Function && !g.direct && recall_in_function(g, at) do return false
	}
	return true
}

// A slot of the device's real vector table (decision 2.6, bucket 3).
recall_is_vector_slot :: proc(truth: ^Recall_Truth, addr: u64) -> bool {
	return truth.vector_bytes > 0 && addr % truth.vector_bytes == 0 && addr < truth.vector_count * truth.vector_bytes
}

// The loader's code symbols against avr-nm's (decision 2.1): every T/t symbol of
// the .sym below the data window 0x800000 must be in bin.symbols with the same
// name and address, and every code-space bin.symbols entry must be in the .sym as
// T, t, W or V. W symbols are not required the other way: avr-nm shows weak
// absolute symbols (__stack) as W too, and the loader drops absolute symbols.
// Returns one message per problem, in symbol order; nil when they agree.
recall_check_symbols :: proc(bin: ^loader.Binary, syms: []Corpus_Symbol, allocator := context.allocator) -> []string {
	problems := make([dynamic]string, allocator)
	for s in syms {
		if (s.kind != 'T' && s.kind != 't') || s.addr >= 0x800000 do continue
		found := false
		for b in bin.symbols {
			if b.space == avr.PMEM && b.addr == s.addr && b.name == s.name {
				found = true
				break
			}
		}
		if !found do append(&problems, fmt.aprintf("%s (%c) at 0x%x is not a code symbol of the ELF", s.name, s.kind, s.addr, allocator = allocator))
	}
	for b in bin.symbols {
		if b.space != avr.PMEM do continue
		found := false
		for s in syms {
			if s.addr == b.addr && s.name == b.name && (s.kind == 'T' || s.kind == 't' || s.kind == 'W' || s.kind == 'V') {
				found = true
				break
			}
		}
		if !found do append(&problems, fmt.aprintf("code symbol %s at 0x%x is not in the .sym", b.name, b.addr, allocator = allocator))
	}
	if len(problems) == 0 {
		delete(problems)
		return nil
	}
	return problems[:]
}
