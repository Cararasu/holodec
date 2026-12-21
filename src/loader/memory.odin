// Package loader is layer 0: it turns a file into a memory map plus entry points and symbols.
package loader

import "core:slice"
import "../arch"

Perm :: enum u8 {
	Read,
	Write,
	Exec,
}

Segment :: struct {
	space: arch.Space_Id,
	base:  u64,
	data:  []u8,
	perms: bit_set[Perm],
}

Memory_Map :: struct {
	segments: [dynamic]Segment,
}

Symbol :: struct {
	name:  string,
	space: arch.Space_Id,
	addr:  u64,
}

Binary :: struct {
	memory:       Memory_Map,
	entry_points: [dynamic]u64,
	symbols:      [dynamic]Symbol,
}

memory_destroy :: proc(mm: ^Memory_Map) {
	for s in mm.segments do delete(s.data)
	delete(mm.segments)
}

binary_destroy :: proc(b: ^Binary) {
	memory_destroy(&b.memory)
	delete(b.entry_points)
	delete(b.symbols)
}

// Takes ownership of `data`. Keeps segments sorted by (space, base).
add_segment :: proc(mm: ^Memory_Map, seg: Segment) {
	append(&mm.segments, seg)
	slice.sort_by(mm.segments[:], proc(x, y: Segment) -> bool {
		if x.space != y.space do return x.space < y.space
		return x.base < y.base
	})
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
