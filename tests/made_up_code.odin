package tests

import "core:slice"
import "core:strings"
import "core:testing"
import "../src/arch"
import "../src/blocks"
import "../src/facts"
import "../src/functions"
import "../src/ir"
import "../src/ssa"

// A function of a made-up architecture: any registers, and instructions that are any IR.

MADE_UP_START :: u64(0x10)

@(private = "file")
made_up_spaces := [?]arch.Memory_Space{{name = "code", addr_bits = 16}, {name = "data", addr_bits = 16}}

Made_Up :: struct {
	code: [][]ir.Op, // the instructions from MADE_UP_START on, one per address
	arch: arch.Architecture,
	fe:   blocks.Frontend,
	s:    blocks.Store,
	fs:   facts.Store,
	fn:   functions.Function,
	f:    ^ssa.Function,
}

@(private = "file")
made_up_lift :: proc(fe: ^blocks.Frontend, addr: u64, b: ^ir.Builder, text: ^strings.Builder) -> (size: u32, ok: bool) {
	code := (^Made_Up)(fe.user).code
	if addr < MADE_UP_START || addr >= MADE_UP_START + u64(len(code)) do return 1, false
	for op in code[addr - MADE_UP_START] {
		ir.emit(b, op)
		if op.dst.kind == .Temp do b.next_temp = max(b.next_temp, op.dst.index + 1)
	}
	return 1, true
}

// Builds the form of the function at MADE_UP_START. `c` must not move afterwards, and `registers` and `code` must live as
// long. `sp` has 16 bits.
made_up_init :: proc(t: ^testing.T, c: ^Made_Up, registers: []arch.Register, sp: arch.Reg_Id, code: [][]ir.Op, loc := #caller_location) -> bool {
	c.code = code
	c.arch = {name = "fake", registers = registers, spaces = made_up_spaces[:], code_bits = 16, stack_pointer = sp}
	c.fe = {arch = &c.arch, lift = made_up_lift, user = c}
	blocks.store_init(&c.s, &c.fe)
	facts.store_init(&c.fs)
	entries := make(map[u64]bool, context.temp_allocator)
	entries[MADE_UP_START] = true
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	c.fn = functions.build(&c.s, &c.fs, MADE_UP_START, entries, &rs)
	c.fn.reads = rs
	err: ssa.Build_Error
	c.f, err = ssa.build(&c.s, &c.fn)
	return testing.expectf(t, err.kind == .None, "%v", err, loc = loc) && made_up_valid(t, c, loc)
}

made_up_destroy :: proc(c: ^Made_Up) {
	ssa.destroy(c.f)
	functions.function_destroy(&c.fn)
	blocks.store_destroy(&c.s)
	facts.store_destroy(&c.fs)
}

made_up_valid :: proc(t: ^testing.T, c: ^Made_Up, loc := #caller_location) -> bool {
	invalid := ssa.validate(c.f)
	if invalid.kind == .None do invalid = ssa.validate_places(c.f, &c.s, &c.fn)
	return testing.expectf(t, invalid.kind == .None, "%v", invalid, loc = loc)
}

// Cuts the edge number `slot` of a block that ends in a branch, so that it always goes the other way, as a pass can do. What was
// behind the edge stays, also if no way leads there any more, and in reachable blocks the phis that are trivial then go. All
// uses are listed anew, without a basis.
made_up_cut :: proc(f: ^ssa.Function, from: ssa.Block_Id, slot: int) {
	term := &f.blocks[from].term
	assert(term.kind == .Branch)
	to := &f.blocks[term.succs[slot]]
	at, _ := slice.linear_search(to.preds[:], ssa.Pred{from, u32(slot)})
	ordered_remove(&to.preds, at)
	for phi in to.phis {
		v := &f.values[phi]
		list := ssa.args(f, phi)
		copy(list[at:], list[at + 1:])
		v.n_args -= 1
		if int(v.n_args) == len(v.args) do copy(v.args[:], list) // it was too long for them
		else if int(v.n_args) > len(v.args) do v.list = list[:v.n_args]
	}
	ordered_remove(&term.succs, slot)
	for &p in f.blocks[term.succs[0]].preds do if p.block == from do p.slot = 0
	term.kind, term.args = .Goto, nil

	list_uses :: proc(f: ^ssa.Function, user: ssa.User, args: []ssa.Value_Id) -> (first: u32) {
		first = u32(len(f.uses))
		for arg in args {
			at, head := u32(len(f.uses)), f.values[arg].users
			append(&f.uses, ssa.Use{user = user, next = head})
			if head != 0 do f.uses[head].prev = at
			f.values[arg].users = at
		}
		return
	}
	resize(&f.uses, 1)
	for &v in f.values do v.users = 0
	for &v, i in f.values do if v.kind != .Removed do v.first_use = list_uses(f, ssa.User(i), ssa.args(f, ssa.Value_Id(i)))
	for &b, i in f.blocks do b.term.first_use = list_uses(f, ssa.User(i) | ssa.User(1 << 31), b.term.args)

	doms := ssa.find_dominators(f)
	defer ssa.dominators_destroy(&doms)
	work := make([dynamic]ssa.Value_Id)
	defer delete(work)
	for b, i in f.blocks do if ssa.is_reachable(&doms, ssa.Block_Id(i)) do append(&work, ..b.phis[:])
	ssa.remove_trivial_phis(f, &work)
}
