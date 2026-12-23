// Package loader is layer 0: it turns a file into a memory map plus entry points and symbols.
package loader

import "../arch"

Perm :: enum u8 {
	Read,
	Write,
	Exec,
}

// A segment in data memory (an ELF .data/.bss image) holds the initial contents of RAM as the
// C runtime leaves them after copying .data and clearing .bss. It is not constant: no pass may
// fold reads from it. Its perms come from the ELF p_flags, which for avr-gcc include .Write.
Segment :: struct {
	space: arch.Space_Id,
	base:  u64,
	data:  []u8,
	perms: bit_set[Perm],
}

Memory_Map :: struct {
	segments: [dynamic]Segment,
}

// What a symbol names, from the ELF symbol type. Code labels without a type (avr-libc's asm
// routines, linker markers like _etext) are Other, which is also the zero value.
Symbol_Kind :: enum u8 {
	Other, // STT_NOTYPE
	Function, // STT_FUNC
	Object, // STT_OBJECT
}

// size, kind and global come from the ELF symbol table. Their zero values (unsized, Other,
// local) suit hand-built symbols that leave them out of a named literal.
Symbol :: struct {
	name:   string, // points into Binary.owned or is a literal; never freed by itself
	space:  arch.Space_Id,
	addr:   u64,
	size:   u64, // 0 if unknown
	kind:   Symbol_Kind,
	// ELF binding GLOBAL or WEAK. Not visibility: __do_copy_data is GLOBAL HIDDEN, so global.
	global: bool,
}

Binary :: struct {
	memory:       Memory_Map,
	entry_points: [dynamic]u64,
	symbols:      [dynamic]Symbol,
	format:       Format,
	elf:          Elf_Info, // zero unless format == .Elf
	// Copies of string tables (.shstrtab, .strtab) that section and symbol names point into.
	// Names themselves are never freed, so hand-built binaries may use literal names.
	owned:        [dynamic][]u8,
}

// `allocator` must be the one the segment data was made with (the loaders' `allocator`).
// The dynamic arrays remember their own allocator.
memory_destroy :: proc(mm: ^Memory_Map, allocator := context.allocator) {
	for s in mm.segments do delete(s.data, allocator)
	delete(mm.segments)
}

binary_destroy :: proc(b: ^Binary, allocator := context.allocator) {
	memory_destroy(&b.memory, allocator)
	delete(b.entry_points)
	delete(b.symbols)
	delete(b.elf.sections)
	delete(b.elf.skipped)
	for blob in b.owned do delete(blob, allocator)
	delete(b.owned)
}

// Takes ownership of `data`. Keeps segments sorted by (space, base). Inserts from the end, so
// adding segments in ascending order (as load_ihex does) costs O(1) each.
add_segment :: proc(mm: ^Memory_Map, seg: Segment) {
	append(&mm.segments, seg)
	segs := mm.segments[:]
	for i := len(segs) - 1; i > 0 && segment_less(segs[i], segs[i - 1]); i -= 1 {
		segs[i], segs[i - 1] = segs[i - 1], segs[i]
	}
}

@(private = "file")
segment_less :: proc(x, y: Segment) -> bool {
	if x.space != y.space do return x.space < y.space
	return x.base < y.base
}

// True if [base, base + size) shares a byte with a segment in `space`. Adjacent is fine.
overlaps :: proc(mm: ^Memory_Map, space: arch.Space_Id, base, size: u64) -> bool {
	if size == 0 do return false
	for s in mm.segments {
		if s.space != space || len(s.data) == 0 do continue
		if base >= s.base ? base - s.base < u64(len(s.data)) : s.base - base < size do return true
	}
	return false
}

find_segment :: proc(mm: ^Memory_Map, space: arch.Space_Id, addr: u64) -> ^Segment {
	for &s in mm.segments {
		if s.space == space && addr >= s.base && addr - s.base < u64(len(s.data)) do return &s
	}
	return nil
}

read_u8 :: proc(mm: ^Memory_Map, space: arch.Space_Id, addr: u64) -> (u8, bool) {
	s := find_segment(mm, space, addr)
	if s == nil do return 0, false
	return s.data[addr - s.base], true
}

read_u16le :: proc(mm: ^Memory_Map, space: arch.Space_Id, addr: u64) -> (value: u16, ok: bool) {
	lo := read_u8(mm, space, addr) or_return
	hi := read_u8(mm, space, addr + 1) or_return
	return u16(lo) | u16(hi) << 8, true
}

// Adapter so the IR interpreter can read the loaded binary.
memory_reader :: proc(user: rawptr, space: arch.Space_Id, addr: u64) -> (u8, bool) {
	return read_u8((^Memory_Map)(user), space, addr)
}
