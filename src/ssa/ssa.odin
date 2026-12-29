// Package ssa is layer 3: one function in SSA form, built from the flat IR of layer 1 along the
// blocks of layer 2. Neither of them is changed.
//
// Variables are the root registers, flags included, and one memory value per space. Everything a
// function has lives in its own arena: it is built whole and freed whole. Errors are returned.
package ssa

import "core:mem/virtual"
import "../arch"
import "../facts"
import "../ir"

// Index in Function.values. 0 is no value, so a zeroed struct refers to nothing.
Value_Id :: distinct u32
Block_Id :: distinct u32

NO_VALUE :: Value_Id(0)
NO_BLOCK :: max(Block_Id)
// The variable of a phi that is of none: a pass has put it into the place of phis of several, each of which has some of its bits.
NO_VAR :: max(u64)

@(private)
REG_NONE :: arch.REG_NONE

Kind :: enum u8 {
	None,      // only values[0]
	Removed,   // args[0] says what has replaced it, see `resolve`, or is NO_VALUE if nothing uses it any more
	Const,     // imm; one per (value, width) in a function, in no block
	Entry,     // what variable `imm` holds when the function is entered; in the first block
	Phi,       // of variable `imm`, or NO_VAR, one argument per edge into the block
	Op,        // what the ir operation `code` makes
	Call,      // no value of its own. args: the target, then every variable
	Intrinsic, // no value of its own. imm: the id, args: every space
	// A register write that memory accesses must not be moved over, see arch.Register. No value of its
	// own. imm: the variable, args: what it is set to, then every space
	Ordered_Write,
	Result,    // what variable `imm` holds after the Call, Intrinsic or Ordered_Write args[0]
}

Type :: enum u8 {
	None,   // a Call, Intrinsic or Ordered_Write
	Bits,
	Memory, // the contents of a whole space
}

// Arguments of an Op are the operands a, b, c of the ir operation, but constant positions are in
// `imm`: the offset of an Extract, the bit count of a Carry. A Load has the memory it reads as first
// argument (memory, address), a Store the one it changes (memory, address, value), and its value is
// the new memory.
Value :: struct {
	imm:       u64,
	addr:      u64,         // of the instruction that made it; 0 is one like any other, see `no_addr`
	// The function's own instruction for which that one runs. The same address, except for the shared
	// code that a jump runs through, see Terminator.through: it has a copy for each such jump, and this is
	// the jump. So (addr, site) is one instruction of the form, and `addr` alone is not.
	site:      u64,
	list:      []Value_Id,  // the arguments if there are more than fit in `args`
	args:      [3]Value_Id, // use the proc `args`
	n_args:    u32,
	first_use: u32,         // Function.uses[first_use + i] is the use that is argument i
	users:     u32,         // the first use of this value, 0 if there is none
	block:     Block_Id,    // NO_BLOCK for a constant
	reg:       arch.Reg_Id, // the register it was first written to, for its name; or REG_NONE
	kind:      Kind,
	code:      ir.Op_Code,  // kind == .Op
	type:      Type,
	bits:      u8,          // 0 unless type == .Bits
	space:     arch.Space_Id, // type == .Memory, and for a Load
	// No instruction made it, and `addr` and `site` are 0: a constant, an entry value, a phi, the Extract that `replace`
	// puts in the place of one of the last two or of such an Extract, and what is Removed. The origins do
	// not tell: they move with `replace`.
	no_addr:   bool,
}

// Who uses a value: a value, or the terminator of a block.
User :: distinct u32

@(private)
TERMINATOR :: User(1 << 31)

// One use of a value as an argument. The uses of a value are a doubly linked list. Which argument it
// is follows from the index, see Value.first_use.
Use :: struct {
	next, prev: u32,
	user:       User,
	// What it rests on that the argument is this value, in Function.bases. It is about this use: elsewhere
	// the same value can be one without any assumption.
	basis:      facts.Basis_Id,
}

Var :: struct {
	reg:   arch.Reg_Id, // a root register, or REG_NONE for memory
	space: arch.Space_Id,
}

Block_Kind :: enum u8 {
	Code,
	Entry, // the first block, if it cannot be the code at the entry: something jumps there, or it cannot be lifted
	Rest,  // goes on inside the instruction at `addr` after a branch that is not its last operation
	Exit,  // only an exit, for one side of a branch or one target of a switch
}

// One edge into a block: the terminator of `block`, its succs[slot]. A block can be a predecessor twice.
Pred :: struct {
	block: Block_Id,
	slot:  u32,
}

Block :: struct {
	kind:   Block_Kind,
	addr:   u64, // first instruction; for Exit the instruction that leaves
	preds:  [dynamic]Pred,
	phis:   [dynamic]Value_Id, // in the order of the variables, registers first, then those of no variable
	values: [dynamic]Value_Id, // in the order they are computed. Loads, stores and ordered writes must stay in it
	term:   Terminator,
}

Terminator_Kind :: enum u8 {
	None,
	Goto,
	Branch,    // args: the condition. succs: if it is not 0, else
	Switch,    // args: the target address. succs: one per `cases`, then maybe one for any other
	Exit,      // args: the target address, then every variable
	No_Return, // after a call that does not return
}

Exit_Kind :: enum u8 {
	None,
	Return,
	Tail_Call,
	Unknown_Jump,
	Not_Lifted, // the target is known, but there is no code that could be lifted
}

Terminator :: struct {
	kind:      Terminator_Kind,
	exit:      Exit_Kind,
	addr:      u64, // of the last instruction
	// Switch, or Exit with an Unknown_Jump: `addr` is a constant jump into code that ends in the computed
	// jump, see blocks.way_of, and this is where that code starts. It runs at the end of this block, as a
	// copy only for this jump. The function has blocks of its own for that code only if it also comes there
	// in another way. The Exit for any other target of such a Switch has none: the code has run before it.
	through:   Maybe(u64),
	args:      []Value_Id,
	first_use: u32,
	succs:     [dynamic]Block_Id,
	cases:     []u64,
}

// An instruction that a value comes from, and what it made: `bits` bits of the value from `offset`
// on. `reg` is where it wrote them, or REG_NONE for an intermediate result.
Origin :: struct {
	addr:   u64,
	site:   u64, // see Value.site
	reg:    arch.Reg_Id,
	offset: u8,
	bits:   u8,
	next:   u32, // in Function.origins, 0 ends the list
}

// Several places can have one address and register: a loop can start at the function's entry with an
// instruction that writes the register.
Place_Kind :: enum u8 {
	Entry,       // (function entry, register): the value it comes in with
	Phi,         // (block start, register): there is a phi for it, or one of no variable, where it has these bits
	Write,       // (instruction, register), the only one whose site can be another address
	Call_Result, // (call instruction, register): the value after the call
}

// The pass that made a place go away.
Pass :: enum u8 {
	None,
	Trivial_Phis,
	Unused, // nothing needs the value, see `remove_unused`
}

// A definition in the program, and the value it is now. The register had bits [offset, offset + bits)
// of the value. That is all of it, unless the instruction wrote another part of the same root register
// too, or a pass has joined values.
Place :: struct {
	addr:   u64,
	site:   u64, // see Value.site
	value:  Value_Id, // NO_VALUE if it is gone
	next:   u32,      // the next place of the same value, 0 ends the list
	reg:    arch.Reg_Id,
	kind:   Place_Kind,
	offset: u8,
	bits:   u8,
	gone:   Pass,     // the pass that removed the definition
	basis:  facts.Basis_Id, // what it rests on that the definition is this value; 0 if it is gone, as it is none then
}

// The side tables of one value.
Meta :: struct {
	origins: u32, // first in Function.origins. Those of values[0] are what is left of the instructions whose values were `Unused`
	places:  u32, // first in Function.places
	basis:   facts.Basis_Id, // of a Removed value with an args[0]: what it rests on that it is that; else 0
}

@(private)
Const_Key :: struct {
	value: u64,
	bits:  u8,
}

Function :: struct {
	arena:        virtual.Arena, // holds everything, this struct too
	arch:         ^arch.Architecture,
	entry:        u64,
	// Control can go somewhere unknown: there is an Unknown_Jump or Not_Lifted exit.
	unknown_exit: bool,
	vars:         []Var,       // root registers in the order of their ids, then the spaces
	var_of:       []u32,       // per register, the index of its root in `vars`
	blocks:       [dynamic]Block, // [0] is entered first and has no predecessors
	values:       [dynamic]Value,
	meta:         [dynamic]Meta, // per value
	uses:         [dynamic]Use,    // [0] is not used
	origins:      [dynamic]Origin, // [0] is not used
	places:       [dynamic]Place,  // [0] is not used, the others sorted by (addr, site, kind, reg)
	consts:       map[Const_Key]Value_Id,
	bases:        facts.Basis_Table, // for the uses, the places and what is Removed
	edit:         ^Edit, // nil if none is open, see `edit_begin`
}

// How many functions this thread has built and not destroyed. Only counted in test builds: the memory
// comes from the system, so their report of leaks does not see it.
@(thread_local)
live_functions: int

destroy :: proc(f: ^Function) {
	if f == nil do return
	when ODIN_TEST do live_functions -= 1
	edit_free(f)
	arena := f.arena // `f` is in it
	virtual.arena_destroy(&arena)
}

// The index of the variable that is the memory of `space`.
space_var :: proc(f: ^Function, space: arch.Space_Id) -> int {
	return len(f.vars) - len(f.arch.spaces) + int(space)
}

// The slice is valid until a value is added.
args :: proc(f: ^Function, id: Value_Id) -> []Value_Id {
	v := &f.values[id]
	return v.n_args <= len(v.args) ? v.args[:v.n_args] : v.list
}

// The variable that result number `nth` of a Call, Intrinsic or Ordered_Write is for.
@(private)
result_var :: proc(f: ^Function, of: ^Value, nth: int) -> int {
	#partial switch of.kind {
	case .Call:          return nth
	case .Ordered_Write: return nth == 0 ? int(of.imm) : space_var(f, 0) + nth - 1
	}
	return space_var(f, 0) + nth
}

// What the argument number `nth` of a value rests on. Who draws a conclusion from an argument passes this on,
// together with that of all others it has looked at (facts.basis_union), to `replace`.
arg_basis :: proc(f: ^Function, id: Value_Id, nth: int) -> facts.Basis_Id {
	v := &f.values[id]
	assert(nth >= 0 && nth < int(v.n_args)) // the next use is that of another value
	return f.uses[v.first_use + u32(nth)].basis
}

@(private)
all_args_basis :: proc(f: ^Function, id: Value_Id) -> (basis: facts.Basis_Id) {
	for i in 0 ..< int(f.values[id].n_args) do basis = facts.basis_union(&f.bases, basis, arg_basis(f, id, i))
	return
}

// The value that `id` was replaced by, or `id` itself. NO_VALUE if that is gone, as nothing uses it.
// Who goes on with it in the place of `id` must take
// what that rests on along, see `resolve_with_basis`, unless nothing has been replaced with a basis yet.
resolve :: proc(f: ^Function, id: Value_Id) -> Value_Id {
	last, _ := resolve_with_basis(f, id)
	return last
}

// The same, and what it rests on that the one can stand for the other: the bases of all replacements on the way.
// With NO_VALUE there is no such basis: that nothing uses a value says nothing about what it is.
resolve_with_basis :: proc(f: ^Function, id: Value_Id) -> (last: Value_Id, basis: facts.Basis_Id) {
	// On the way there each value gets the one before it as `args[0]`, and on the way back the last one, to
	// shorten the way for the next time.
	before := NO_VALUE
	for last = id; f.values[last].kind == .Removed; {
		next := f.values[last].args[0]
		f.values[last].args[0] = before
		before, last = last, next
	}
	for at := before; at != NO_VALUE; {
		before = f.values[at].args[0]
		if last != NO_VALUE do basis = facts.basis_union(&f.bases, basis, f.meta[at].basis)
		f.values[at].args[0], f.meta[at].basis = last, basis
		at = before
	}
	return
}

// ok == false: `u` is the terminator of `block`.
user_value :: proc(u: User) -> (id: Value_Id, block: Block_Id, ok: bool) {
	if u & TERMINATOR != 0 do return NO_VALUE, Block_Id(u &~ TERMINATOR), false
	return Value_Id(u), NO_BLOCK, true
}

// A value without an effect can go when nothing uses it. A load has one: it may read I/O. An
// ordered write has one, too: its place among the memory accesses. `remove_unused` also keeps a division that
// can be one by 0.
is_pure :: proc(v: ^Value) -> bool {
	return v.kind == .Phi || (v.kind == .Op && v.code != .Load && v.code != .Store)
}

// `site` as in Value.site, needed only for shared code that a jump of the function runs through.
find_place :: proc(f: ^Function, kind: Place_Kind, addr: u64, reg: arch.Reg_Id, site: Maybe(u64) = nil) -> (^Place, bool) {
	want := Place{addr = addr, site = site.? or_else addr, kind = kind, reg = reg}
	lo, hi := 1, len(f.places)
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if place_less(f.places[mid], want) do lo = mid + 1
		else do hi = mid
	}
	if lo >= len(f.places) do return nil, false
	p := &f.places[lo]
	return p, p.addr == addr && p.site == want.site && p.kind == kind && p.reg == reg
}

@(private)
place_less :: proc(a, b: Place) -> bool {
	if a.addr != b.addr do return a.addr < b.addr
	if a.site != b.site do return a.site < b.site
	if a.kind != b.kind do return a.kind < b.kind
	return a.reg < b.reg
}
