// Package blocks is layer 1: it decodes and lifts instructions once, caches their flat IR by
// address, and groups reachable instructions into basic blocks.
//
// Instructions are stored per address, not per block. Blocks are a cheap view over them, so
// later layers can regroup (split blocks, add jump-table targets) without lifting again.
package blocks

import "core:mem"
import "core:strings"
import "../arch"
import "../ir"
import "../loader"

// Decodes and lifts the instruction at `addr`, appending its ops to `b` and its disassembly to
// `text`. Returns the instruction size in bytes; ok == false if it could not be decoded or
// lifted (size should still be the best guess, at least 1).
Lift_Proc :: #type proc(fe: ^Frontend, addr: u64, b: ^ir.Builder, text: ^strings.Builder) -> (size: u32, ok: bool)

Frontend :: struct {
	arch: ^arch.Architecture,
	mem:  ^loader.Memory_Map,
	lift: Lift_Proc,
	user: rawptr, // frontend configuration
}

Instr :: struct {
	addr:     u64,
	size:     u32,
	text:     string,
	first_op: u32,
	op_count: u32,
	ok:       bool,
}

Store :: struct {
	fe:        ^Frontend,
	ops:       [dynamic]ir.Op,
	instrs:    [dynamic]Instr,
	by_addr:   map[u64]u32,
	ways:      map[u64][]u32, // by the target of a constant jump, see way_of
	allocator: mem.Allocator,
}

store_init :: proc(s: ^Store, fe: ^Frontend, allocator := context.allocator) {
	s.fe = fe
	s.allocator = allocator
	s.ops = make([dynamic]ir.Op, allocator)
	s.instrs = make([dynamic]Instr, allocator)
	s.by_addr = make(map[u64]u32, allocator)
	s.ways = make(map[u64][]u32, allocator)
}

store_destroy :: proc(s: ^Store) {
	for i in s.instrs do delete(i.text, s.allocator)
	delete(s.ops)
	delete(s.instrs)
	delete(s.by_addr)
	for _, way in s.ways do delete(way, s.allocator)
	delete(s.ways)
}

// Returns the index of the instruction at `addr`, lifting it on first use.
get :: proc(s: ^Store, addr: u64) -> (idx: u32, ok: bool) {
	if i, found := s.by_addr[addr]; found do return i, s.instrs[i].ok

	first := u32(len(s.ops))
	b := ir.Builder{ops = &s.ops}
	sb := strings.builder_make(s.allocator)
	size, lifted := s.fe.lift(s.fe, addr, &b, &sb)
	if lifted {
		if valid, msg := ir.validate(s.fe.arch, s.ops[first:]); !valid {
			// A frontend bug: keep the instruction, but mark it unusable and say why.
			strings.write_string(&sb, "    ; INVALID IR: ")
			strings.write_string(&sb, msg)
			lifted = false
		}
	}
	if lifted do ir.renumber(s.ops[first:])
	else do resize(&s.ops, int(first))

	idx = u32(len(s.instrs))
	append(&s.instrs, Instr{
		addr     = addr,
		size     = max(size, 1),
		text     = strings.to_string(sb),
		first_op = first,
		op_count = u32(len(s.ops)) - first,
		ok       = lifted,
	})
	s.by_addr[addr] = idx
	return idx, lifted
}

instr :: proc(s: ^Store, idx: u32) -> ^Instr {
	return &s.instrs[idx]
}

instr_ops :: proc(s: ^Store, idx: u32) -> []ir.Op {
	i := s.instrs[idx]
	return s.ops[i.first_op:][:i.op_count]
}
