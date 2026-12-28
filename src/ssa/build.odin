package ssa

import "core:mem"
import "core:mem/virtual"
import "core:slice"
import "../arch"
import "../blocks"
import "../facts"
import "../functions"
import "../ir"

// Construction after Braun et al. 2013, "Simple and Efficient Construction of Static Single
// Assignment Form". The blocks and all edges are made first, then the blocks are filled in reverse
// postorder. A block is sealed once all its predecessors are filled; until then a variable read in it
// gets a phi without arguments. Trivial phis are removed, copies make no value, and nothing else is
// simplified.
//
// A redundant group of several phis that only refer to each other and one other value can stay. That
// needs an irreducible loop, and is correct.
//
// Nothing here recurses: a function can have a chain of thousands of blocks.

Build_Error_Kind :: enum u8 {
	None,
	Out_Of_Memory, // only for the first allocations; later ones are not checked
	Bad_Register, // `reg` is wider than 64 bits, empty, not inside its root, or its root has a parent
	// The instruction at `addr` has an invalid operation, one without an operand it needs, one with a
	// register, temporary or space out of range, or one that uses a temporary before its definition.
	// The rest of what ir.validate refuses, like widths that differ, is not looked for: the builder
	// relies on the lifted instructions having passed it.
	Bad_Op,
	Bad_Function, // the blocks of the function do not fit together at `addr`
}

Build_Error :: struct {
	kind: Build_Error_Kind,
	addr: u64,
	reg:  arch.Reg_Id,
}

// Part of a block of the function. A block is cut where another one joins it without a jump, which
// happens with overlapping instructions. So every instruction of the function is in the SSA form once, and
// a place has one value. Shared code that jumps of the function run through is in no chunk; the block that
// ends with such a jump has a copy.
@(private = "file")
Chunk :: struct {
	start:  u64,
	instrs: []u32,
	block:  int, // in functions.Function.blocks
	last:   bool, // the end of that block; else it goes on in the next chunk
}

@(private = "file")
Block_State :: struct {
	chunk:        int, // -1 if it has none of its own
	filled:       bool,
	sealed:       bool,
	filled_preds: int,
	incomplete:   [dynamic]Value_Id, // phis without arguments
	leaves_to:    u64,  // the target of an exit, if the instruction does not compute it
	computed:     bool,
}

@(private = "file")
Written :: struct {
	reg:   arch.Reg_Id,
	value: Value_Id,
}

@(private = "file")
Builder :: struct {
	f:         ^Function,
	s:         ^blocks.Store,
	fn:        ^functions.Function,
	scratch:   mem.Allocator,
	chunks:    [dynamic]Chunk,
	block_at:  map[u64]Block_Id, // by start of the chunk
	state:     [dynamic]Block_State,
	// Per block and variable, the value it has at the end of what is filled. A value can have been
	// replaced since, so every reader calls `resolve`.
	defs:      []Value_Id,
	pending:   [dynamic]Value_Id, // phis whose arguments must be looked up
	completed: [dynamic]Value_Id,
	work:      [dynamic]Value_Id,
	path:      [dynamic]Block_Id,
	list:      [dynamic]Value_Id, // arguments of a call or exit
	orders:    []bool, // per register, whether a write to it orders memory accesses
	written:   [dynamic]Written,  // by the current instruction, one entry per register
	temps:     [ir.MAX_TEMPS]Value_Id, // of the current instruction, NO_VALUE if not defined yet
	n_temps:   int, // those from here on are not defined
	current:   Block_Id,
	addr:      u64, // of the current instruction
	site:      u64, // the function's own instruction for which it runs, see Value.site
	err:       Build_Error,
}

// Most functions need less than this. The default of 1 MiB would be committed for each of them.
@(private = "file")
ARENA_BLOCK :: 64 * mem.Kilobyte

// The SSA form of `fn`, whose instructions are in `s`. Nothing is lifted. On an error `f` is nil and
// nothing is left to free, else it is freed with `destroy`.
// The result depends only on the function and its instructions, not on their order in the store.
build :: proc(s: ^blocks.Store, fn: ^functions.Function) -> (f: ^Function, err: Build_Error) {
	if err = check_registers(s.fe.arch); err.kind != .None do return nil, err

	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	// For the builder's own tables. Nothing of the caller's grows in here: `s` and `fn` are only read.
	context.allocator = virtual.arena_allocator(&scratch)

	alloc_err: mem.Allocator_Error
	f, alloc_err = virtual.arena_growing_bootstrap_new_by_name(Function, "arena", ARENA_BLOCK)
	if alloc_err != nil do return nil, {kind = .Out_Of_Memory}
	when ODIN_TEST do live_functions += 1
	b, builder_err := new(Builder)
	if builder_err != nil {
		destroy(f)
		return nil, {kind = .Out_Of_Memory}
	}
	b.f, b.s, b.fn = f, s, fn
	b.scratch = context.allocator
	init_function(f, s.fe.arch, fn.entry)
	b.orders = make([]bool, len(f.arch.registers))
	for r, i in f.arch.registers {
		if !r.write_orders_memory do continue
		for &o, id in b.orders do o ||= arch.write_changes(f.arch, arch.Reg_Id(id), arch.Reg_Id(i))
	}

	make_blocks(b)
	if b.err.kind == .None do fill_blocks(b)
	if b.err.kind != .None {
		destroy(f)
		return nil, b.err
	}
	finish(b)
	return f, {}
}

@(private = "file")
check_registers :: proc(a: ^arch.Architecture) -> Build_Error {
	for r, i in a.registers {
		bad := r.bits == 0 || r.bits > 64
		if r.parent != REG_NONE {
			if int(r.parent) >= len(a.registers) do bad = true
			else {
				root := a.registers[r.parent]
				bad ||= root.parent != REG_NONE || int(r.offset) + int(r.bits) > int(root.bits)
			}
		}
		if bad do return {kind = .Bad_Register, reg = arch.Reg_Id(i)}
	}
	return {}
}

@(private = "file")
init_function :: proc(f: ^Function, a: ^arch.Architecture, entry: u64) {
	alloc := virtual.arena_allocator(&f.arena)
	f.arch = a
	f.entry = entry
	f.blocks = make([dynamic]Block, alloc)
	f.values = make([dynamic]Value, 1, 64, alloc)
	f.values[0] = {reg = REG_NONE, block = NO_BLOCK}
	f.meta = make([dynamic]Meta, 1, 64, alloc)
	f.uses = make([dynamic]Use, 1, 128, alloc)
	f.origins = make([dynamic]Origin, 1, 64, alloc)
	f.places = make([dynamic]Place, 1, 64, alloc)
	f.consts = make(map[Const_Key]Value_Id, alloc)
	facts.basis_init(&f.bases, alloc)

	vars := make([dynamic]Var, 0, len(a.registers) + len(a.spaces), alloc)
	f.var_of = make([]u32, len(a.registers), alloc)
	for r, i in a.registers {
		if r.parent != REG_NONE do continue
		f.var_of[i] = u32(len(vars))
		append(&vars, Var{reg = arch.Reg_Id(i)})
	}
	for r, i in a.registers do if r.parent != REG_NONE do f.var_of[i] = f.var_of[r.parent]
	for _, i in a.spaces do append(&vars, Var{reg = REG_NONE, space = arch.Space_Id(i)})
	f.vars = vars[:]
}

@(private = "file")
fail :: proc(b: ^Builder, kind: Build_Error_Kind, addr: u64) {
	if b.err.kind == .None do b.err = {kind = kind, addr = addr}
}

// --- blocks and edges ---------------------------------------------------------------------------

@(private = "file")
make_blocks :: proc(b: ^Builder) {
	f, fn := b.f, b.fn
	cut_chunks(b)
	if b.err.kind != .None do return

	// The code at the entry can only be the first block if nothing jumps to it: the values at the
	// function's entry are defined there, and it would need phis.
	entry_is_target := false
	for blk in fn.blocks {
		for e in blk.edges do if e.target == fn.entry do entry_is_target = true
	}
	entry_chunk := -1
	for c, i in b.chunks do if c.start == fn.entry do entry_chunk = i
	if entry_chunk < 0 && len(b.chunks) > 0 {
		fail(b, .Bad_Function, fn.entry)
		return
	}
	if entry_chunk >= 0 && !entry_is_target do add_chunk(b, entry_chunk)
	else do add_block(b, .Entry, fn.entry)
	for _, i in b.chunks {
		if i != entry_chunk || entry_is_target do add_chunk(b, i)
	}

	n := len(f.blocks) // exits are added after them
	if f.blocks[0].kind == .Entry {
		f.blocks[0].term.addr = fn.entry
		go_to(b, 0, fn.entry)
	}
	for i in 0 ..< n do if b.state[i].chunk >= 0 do make_edges(b, Block_Id(i))
}

@(private = "file")
cut_chunks :: proc(b: ^Builder) {
	fn := b.fn
	total := 0
	for blk in fn.blocks do total += len(blk.instrs)
	shared := total != len(fn.instrs)
	in_blocks: map[u32]int // how many blocks have the instruction
	if shared {
		in_blocks = make(map[u32]int)
		for blk in fn.blocks do for idx in blk.instrs do in_blocks[idx] += 1
	}
	seen := make(map[u64]bool)
	add :: proc(b: ^Builder, seen: ^map[u64]bool, c: Chunk) {
		if seen[c.start] do return
		seen[c.start] = true
		append(&b.chunks, c)
	}
	for blk, i in fn.blocks {
		if len(blk.instrs) == 0 {
			fail(b, .Bad_Function, blk.start)
			return
		}
		from := 0
		// Blocks that have joined stay together, so the count only rises, where another one joins.
		if shared do for k in 1 ..< len(blk.instrs) {
			if in_blocks[blk.instrs[k]] == in_blocks[blk.instrs[k - 1]] do continue
			add(b, &seen, Chunk{start = b.s.instrs[blk.instrs[from]].addr, instrs = blk.instrs[from:k], block = i})
			from = k
		}
		add(b, &seen, Chunk{start = b.s.instrs[blk.instrs[from]].addr, instrs = blk.instrs[from:], block = i, last = true})
	}
	slice.sort_by(b.chunks[:], proc(x, y: Chunk) -> bool { return x.start < y.start })
}

@(private = "file")
add_block :: proc(b: ^Builder, kind: Block_Kind, addr: u64, chunk := -1) -> Block_Id {
	alloc := virtual.arena_allocator(&b.f.arena)
	id := Block_Id(len(b.f.blocks))
	append(&b.f.blocks, Block{
		kind   = kind,
		addr   = addr,
		preds  = make([dynamic]Pred, alloc),
		phis   = make([dynamic]Value_Id, alloc),
		values = make([dynamic]Value_Id, alloc),
		term   = {succs = make([dynamic]Block_Id, alloc)},
	})
	append(&b.state, Block_State{chunk = chunk, incomplete = make([dynamic]Value_Id, b.scratch)})
	return id
}

// The block of a chunk, and one after it for each branch in its last instruction that is not the
// last operation.
@(private = "file")
add_chunk :: proc(b: ^Builder, chunk: int) {
	c := b.chunks[chunk]
	b.block_at[c.start] = add_block(b, .Code, c.start, chunk)
	last := c.instrs[len(c.instrs) - 1]
	ops := blocks.instr_ops(b.s, last)
	for op, i in ops do if op.code == .Branch && i != len(ops) - 1 do add_block(b, .Rest, b.s.instrs[last].addr)
}

@(private = "file")
add_edge :: proc(b: ^Builder, from, to: Block_Id) {
	succs := &b.f.blocks[from].term.succs
	append(&b.f.blocks[to].preds, Pred{from, u32(len(succs))})
	append(succs, to)
}

@(private = "file")
set_exit :: proc(b: ^Builder, block: Block_Id, kind: Exit_Kind, addr: u64, to: u64 = 0, computed := false) {
	t := &b.f.blocks[block].term
	t.kind, t.exit, t.addr = .Exit, kind, addr
	b.state[block].leaves_to = to
	b.state[block].computed = computed
	if kind == .Unknown_Jump || kind == .Not_Lifted do b.f.unknown_exit = true
}

@(private = "file")
exit_block :: proc(b: ^Builder, kind: Exit_Kind, addr: u64, to: u64 = 0, computed := false) -> Block_Id {
	id := add_block(b, .Exit, addr)
	set_exit(b, id, kind, addr, to, computed)
	return id
}

// Where one side of a branch goes: a block, or an exit if there is no code.
@(private = "file")
side :: proc(b: ^Builder, addr, to: u64) -> Block_Id {
	if id, ok := b.block_at[to]; ok do return id
	return exit_block(b, .Not_Lifted, addr, to)
}

// Ends `block` by going to `to`, or leaves the function there.
@(private = "file")
go_to :: proc(b: ^Builder, block: Block_Id, to: u64) {
	t := &b.f.blocks[block].term
	if id, ok := b.block_at[to]; ok {
		t.kind = .Goto
		add_edge(b, block, id)
	} else {
		set_exit(b, block, .Not_Lifted, t.addr, to)
	}
}

// Whether a jump at `site` to `to` is a tail call. This has to be asked before looking for a block:
// a branch elsewhere can have made the target a part of this function, too.
@(private = "file")
is_tail_call :: proc(b: ^Builder, site, to: u64) -> bool {
	for c in functions.calls_at(b.fn, site) do if c.tail && c.target == to do return true
	return false
}

// A constant call to the next instruction that is no call but reserves stack, see blocks.flow_in.
@(private = "file")
is_straight_call :: proc(b: ^Builder, c: Chunk, last: bool, op: ir.Op) -> bool {
	if op.code != .Jump || op.hint != .Call || !ir.is_const(op.a) do return false
	return !last || !c.last || b.fn.blocks[c.block].call == nil
}

// The terminators of a chunk's blocks and the edges from them, still without values.
@(private = "file")
make_edges :: proc(b: ^Builder, block: Block_Id) {
	f := b.f
	c := b.chunks[b.state[block].chunk]
	blk := &b.fn.blocks[c.block]
	last := c.instrs[len(c.instrs) - 1]
	instr := b.s.instrs[last]
	addr, next := instr.addr, instr.addr + u64(instr.size)
	at := block
	f.blocks[at].term.addr = addr

	ops := blocks.instr_ops(b.s, last)
	for op, i in ops {
		#partial switch op.code {
		case .Branch:
			taken := ir.is_const(op.b) ? side(b, addr, op.b.value) : exit_block(b, .Unknown_Jump, addr, computed = true)
			// A block may be made for the other side, so the terminator is looked up after that.
			other := i == len(ops) - 1 ? side(b, addr, next) : at + 1
			f.blocks[at].term.kind = .Branch
			add_edge(b, at, taken)
			add_edge(b, at, other)
			if i == len(ops) - 1 do return
			at = other
			f.blocks[at].term.addr = addr
		case .Jump:
			if is_straight_call(b, c, true, op) do continue
			switch op.hint {
			case .Return:
				set_exit(b, at, .Return, addr, computed = true)
			case .Call:
				f.blocks[at].term.kind = .No_Return
				for e in blk.edges do if e.kind == .Call_Return do go_to(b, at, e.target)
			case .None:
				if len(blk.through) > 0 && c.last {
					make_switch(b, at, blk, addr)
					f.blocks[at].term.through = b.s.instrs[blk.through[0]].addr
				} else if ir.is_const(op.a) {
					if is_tail_call(b, addr, op.a.value) do set_exit(b, at, .Tail_Call, addr, op.a.value)
					else do go_to(b, at, op.a.value)
				} else {
					make_switch(b, at, blk, addr)
				}
			}
			return
		}
	}
	go_to(b, at, next)
}

// A computed jump with the targets that facts give.
@(private = "file")
make_switch :: proc(b: ^Builder, at: Block_Id, blk: ^blocks.Block, addr: u64) {
	cases := make([dynamic]u64, virtual.arena_allocator(&b.f.arena))
	for e in blk.edges do if e.kind == .Jump do append(&cases, e.target)
	if len(cases) == 0 {
		set_exit(b, at, .Unknown_Jump, addr, computed = true)
		return
	}
	b.f.blocks[at].term.kind = .Switch
	b.f.blocks[at].term.cases = cases[:]
	for to in cases {
		target := is_tail_call(b, addr, to) ? exit_block(b, .Tail_Call, addr, to) : side(b, addr, to)
		add_edge(b, at, target)
	}
	if .Jump in blk.unresolved do add_edge(b, at, exit_block(b, .Unknown_Jump, addr, computed = true))
}

// --- values -------------------------------------------------------------------------------------

@(private = "file")
fill_blocks :: proc(b: ^Builder) {
	f := b.f
	b.defs = make([]Value_Id, len(f.blocks) * len(f.vars))
	b.state[0].sealed = true
	b.addr, b.site = f.entry, f.entry
	for v, i in f.vars {
		id := NO_VALUE
		if v.reg != REG_NONE {
			bits := f.arch.registers[v.reg].bits
			id = add_value(f, Value{kind = .Entry, type = .Bits, bits = bits, reg = v.reg, imm = u64(i), block = 0, no_addr = true}, nil)
			add_origin(f, id, Origin{addr = f.entry, site = f.entry, reg = v.reg, bits = bits})
			append(&f.places, Place{addr = f.entry, site = f.entry, kind = .Entry, reg = v.reg, value = id, bits = bits})
		} else {
			id = add_value(f, Value{kind = .Entry, type = .Memory, space = v.space, reg = REG_NONE, imm = u64(i), block = 0, no_addr = true}, nil)
		}
		b.defs[i] = id
	}

	for block in reverse_postorder(b.f) {
		// The rest of an instruction and exits are filled together with the block before them.
		if b.state[block].filled do continue
		switch f.blocks[block].kind {
		case .Code:
			fill_chunk(b, block)
		case .Entry:
			if f.blocks[block].term.kind == .Exit do fill_exit(b, block)
			else do filled(b, block)
		case .Rest, .Exit:
			fail(b, .Bad_Function, f.blocks[block].addr)
		}
		if b.err.kind != .None do return
	}
	for s, i in b.state do if !s.filled || !s.sealed do fail(b, .Bad_Function, f.blocks[i].addr)
}

@(private = "file")
def :: proc(b: ^Builder, block: Block_Id, var: int) -> ^Value_Id {
	return &b.defs[int(block) * len(b.f.vars) + var]
}

@(private = "file")
write_var :: proc(b: ^Builder, var: int, v: Value_Id) {
	def(b, b.current, var)^ = v
}

// The value of a variable at this point of the current block. Only phis that were made for this read
// are removed by it, so values from earlier reads stay valid. Sealing a block, which `filled` does, can
// replace any value.
@(private = "file")
read_var :: proc(b: ^Builder, var: int) -> Value_Id {
	v := look_up(b, b.current, var)
	complete_phis(b)
	return resolve(b.f, v)
}

// The value at the end of `block`. A phi that it needs is made without arguments and put on
// b.pending. So the caller has to call complete_phis, and to `resolve` the value after that.
@(private = "file")
look_up :: proc(b: ^Builder, block: Block_Id, var: int) -> (v: Value_Id) {
	clear(&b.path)
	at := block
	for {
		v = def(b, at, var)^
		if v != NO_VALUE {
			v = resolve(b.f, v)
			break
		}
		append(&b.path, at)
		preds := b.f.blocks[at].preds[:]
		if b.state[at].sealed && len(preds) == 1 {
			at = preds[0].block
			continue
		}
		v = add_phi(b, at, var)
		append(b.state[at].sealed ? &b.pending : &b.state[at].incomplete, v)
		break
	}
	for p in b.path do def(b, p, var)^ = v
	return
}

@(private = "file")
add_phi :: proc(b: ^Builder, block: Block_Id, var: int) -> Value_Id {
	v := b.f.vars[var]
	phi := Value{kind = .Phi, type = .Memory, space = v.space, reg = v.reg, imm = u64(var), block = block, no_addr = true}
	if v.reg != REG_NONE {
		phi.type = .Bits
		phi.bits = b.f.arch.registers[v.reg].bits
	}
	return add_value(b.f, phi, nil)
}

// Gives the phis on b.pending their arguments, which can need more phis, and then removes the
// trivial ones. Afterwards any Value_Id from before may have been replaced.
@(private = "file")
complete_phis :: proc(b: ^Builder) {
	if len(b.pending) == 0 do return
	for len(b.pending) > 0 {
		phi := pop(&b.pending)
		block := b.f.values[phi].block
		var := int(b.f.values[phi].imm)
		clear(&b.list)
		for p in b.f.blocks[block].preds do append(&b.list, look_up(b, p.block, var))
		set_args(b.f, phi, b.list[:])
		append(&b.completed, phi)
	}
	for phi in b.completed {
		append(&b.work, phi)
		remove_trivial_phis(b.f, &b.work)
	}
	clear(&b.completed)
}

@(private = "file")
seal :: proc(b: ^Builder, block: Block_Id) {
	s := &b.state[block]
	s.sealed = true
	for phi in s.incomplete do append(&b.pending, phi)
	clear(&s.incomplete)
	complete_phis(b)
}

// `block` has its terminator and all its values.
@(private = "file")
filled :: proc(b: ^Builder, block: Block_Id) {
	b.state[block].filled = true
	for i in 0 ..< len(b.f.blocks[block].term.succs) {
		to := b.f.blocks[block].term.succs[i]
		b.state[to].filled_preds += 1
		if b.state[to].filled_preds == len(b.f.blocks[to].preds) do seal(b, to)
	}
}

// Fills b.list with the arguments of a call or exit: the target, then the value of every variable.
// For an exit, `target` can have been replaced when the block before it was filled.
@(private = "file")
list_state :: proc(b: ^Builder, target: Value_Id) {
	// read_var uses b.list itself, so all are looked up before it is filled.
	for _, i in b.f.vars do read_var(b, i)
	clear(&b.list)
	append(&b.list, resolve(b.f, target))
	for _, i in b.f.vars do append(&b.list, resolve(b.f, def(b, b.current, i)^))
}

// `computed` is the target if the instruction computes it.
@(private = "file")
fill_exit :: proc(b: ^Builder, block: Block_Id, computed := NO_VALUE) {
	b.current = block
	target := b.state[block].computed ? computed : constant(b.f, b.state[block].leaves_to, b.f.arch.code_bits)
	list_state(b, target)
	set_terminator_args(b.f, block, b.list[:])
	filled(b, block)
}

@(private = "file")
fill_chunk :: proc(b: ^Builder, block: Block_Id) {
	c := b.chunks[b.state[block].chunk]
	b.current = block
	for idx, k in c.instrs {
		begin_instr(b, idx)
		b.site = b.addr
		last := k == len(c.instrs) - 1
		ops := blocks.instr_ops(b.s, idx)
		for op, i in ops {
			#partial switch op.code {
			case .Branch:
				if !last {
					fail(b, .Bad_Function, b.addr)
					return
				}
				fill_branch(b, op)
				if i == len(ops) - 1 {
					record_places(b)
					return
				}
				// The rest of the instruction. The temporaries stay valid, this is its only way in.
				b.current += 1
			case .Jump:
				if is_straight_call(b, c, last, op) do continue
				if !last || !c.last {
					fail(b, .Bad_Function, b.addr)
					return
				}
				record_places(b)
				if through := b.fn.blocks[c.block].through; len(through) > 0 do fill_through(b, through)
				else do fill_jump(b, op)
				return
			case:
				fill_op(b, op)
			}
			if b.err.kind != .None do return
		}
		record_places(b)
	}
	// Runs into the next block.
	if b.f.blocks[b.current].term.kind == .Exit do fill_exit(b, b.current)
	else do filled(b, b.current)
}

@(private = "file")
begin_instr :: proc(b: ^Builder, idx: u32) {
	b.addr = b.s.instrs[idx].addr
	clear(&b.written)
	slice.zero(b.temps[:b.n_temps])
	b.n_temps = 0
}

// The code that the constant jump at b.site runs through, up to its computed jump, which ends the current
// block. Each instruction there has one way on, see blocks.way_of, so its jumps but the last say nothing new.
@(private = "file")
fill_through :: proc(b: ^Builder, through: []u32) {
	for idx, k in through {
		begin_instr(b, idx)
		for op in blocks.instr_ops(b.s, idx) {
			#partial switch op.code {
			case .Branch:
				fail(b, .Bad_Function, b.addr)
			case .Jump:
				if k < len(through) - 1 do continue
				record_places(b)
				fill_jump(b, op)
				return
			case:
				fill_op(b, op)
			}
			if b.err.kind != .None do return
		}
		record_places(b)
	}
	fail(b, .Bad_Function, b.site)
}

@(private = "file")
fill_branch :: proc(b: ^Builder, op: ir.Op) {
	at := b.current
	target := ir.is_const(op.b) ? NO_VALUE : operand(b, op.b)
	set_terminator_args(b.f, at, {operand(b, op.a)})
	filled(b, at)
	fill_exits(b, at, target)
	b.current = at
}

// The blocks after `at` that are only exits.
@(private = "file")
fill_exits :: proc(b: ^Builder, at: Block_Id, target: Value_Id) {
	for i in 0 ..< len(b.f.blocks[at].term.succs) {
		to := b.f.blocks[at].term.succs[i]
		if b.f.blocks[to].kind == .Exit do fill_exit(b, to, target)
	}
}

@(private = "file")
fill_jump :: proc(b: ^Builder, op: ir.Op) {
	at := b.current
	target := operand(b, op.a)
	if op.hint == .Call do fill_call(b, target)
	#partial switch b.f.blocks[at].term.kind {
	case .Exit:
		fill_exit(b, at, target)
	case .Switch:
		set_terminator_args(b.f, at, {target})
		filled(b, at)
		fill_exits(b, at, target)
	case:
		filled(b, at)
	}
}

@(private = "file")
fill_call :: proc(b: ^Builder, target: Value_Id) {
	list_state(b, target)
	call := add_value(b.f, Value{kind = .Call, addr = b.addr, site = b.site, reg = REG_NONE, block = b.current}, b.list[:])
	for v, i in b.f.vars {
		id := add_result(b, call, i)
		if v.reg == REG_NONE do continue
		append(&b.f.places, Place{addr = b.addr, site = b.site, kind = .Call_Result, reg = v.reg, value = id, bits = b.f.values[id].bits})
	}
}

// Something that no memory access may be moved over: it takes every space, after `first` if that is
// given, and leaves a new value in each.
@(private = "file")
add_barrier :: proc(b: ^Builder, v: Value, first := NO_VALUE) {
	f := b.f
	spaces := space_var(f, 0)
	// read_var uses b.list itself, and can replace values from before it.
	for i in spaces ..< len(f.vars) do read_var(b, i)
	clear(&b.list)
	if first != NO_VALUE do append(&b.list, resolve(f, first))
	for i in spaces ..< len(f.vars) do append(&b.list, resolve(f, def(b, b.current, i)^))
	v := v
	v.addr, v.site, v.reg, v.block = b.addr, b.site, REG_NONE, b.current
	id := add_value(f, v, b.list[:])
	if v.kind == .Ordered_Write do add_result(b, id, int(v.imm))
	for i in spaces ..< len(f.vars) do add_result(b, id, i)
}

@(private = "file")
add_result :: proc(b: ^Builder, of: Value_Id, var: int) -> Value_Id {
	f, v := b.f, b.f.vars[var]
	r := Value{kind = .Result, type = .Memory, space = v.space, reg = v.reg, imm = u64(var), addr = b.addr, site = b.site, block = b.current}
	if v.reg != REG_NONE {
		r.type = .Bits
		r.bits = f.arch.registers[v.reg].bits
	}
	id := add_value(f, r, {of})
	if v.reg != REG_NONE do add_origin(f, id, Origin{addr = b.addr, site = b.site, reg = v.reg, bits = r.bits})
	write_var(b, var, id)
	return id
}

// The value of an operand now.
@(private = "file")
operand :: proc(b: ^Builder, o: ir.Operand) -> Value_Id {
	switch o.kind {
	case .None:
	case .Const: return constant(b.f, o.value, o.bits)
	case .Reg:   if int(o.reg) < len(b.f.arch.registers) do return read_reg(b, o.reg)
	case .Temp:  if int(o.index) < len(b.temps) && b.temps[o.index] != NO_VALUE do return resolve(b.f, b.temps[o.index])
	}
	fail(b, .Bad_Op, b.addr)
	return NO_VALUE
}

// Adds what an operation makes, with the current instruction as its origin.
@(private = "file")
make_op :: proc(b: ^Builder, code: ir.Op_Code, bits: u8, arguments: []Value_Id, imm: u64 = 0, space := arch.Space_Id(0)) -> Value_Id {
	id := add_value(b.f, Value{
		kind = .Op, code = code, type = .Bits, bits = bits, imm = imm, space = space,
		reg = REG_NONE, addr = b.addr, site = b.site, block = b.current,
	}, arguments)
	add_origin(b.f, id, Origin{addr = b.addr, site = b.site, reg = REG_NONE, bits = bits})
	return id
}

@(private = "file")
fill_op :: proc(b: ^Builder, op: ir.Op) {
	f := b.f
	v: Value_Id
	if (op.code == .Load || op.code == .Store) && int(op.space) >= len(f.arch.spaces) {
		fail(b, .Bad_Op, b.addr)
		return
	}
	#partial switch op.code {
	case .Copy:
		v = operand(b, op.a)
	case .Undefined:
		v = make_op(b, .Undefined, op.dst.bits, nil)
	case .Load:
		addr := operand(b, op.a)
		memory := read_var(b, space_var(f, op.space))
		v = make_op(b, .Load, op.dst.bits, {memory, addr}, space = op.space)
	case .Store:
		var := space_var(f, op.space)
		read_var(b, var)
		addr := operand(b, op.a)
		value := operand(b, op.b)
		memory := resolve(f, def(b, b.current, var)^)
		id := add_value(f, Value{
			kind = .Op, code = .Store, type = .Memory, space = op.space, reg = REG_NONE, addr = b.addr, site = b.site, block = b.current,
		}, {memory, addr, value})
		add_origin(f, id, Origin{addr = b.addr, site = b.site, reg = REG_NONE})
		write_var(b, var, id)
		return
	case .Intrinsic:
		add_barrier(b, Value{kind = .Intrinsic, imm = op.a.value})
		return
	case .Extract, .Carry:
		v = make_op(b, op.code, op.dst.bits, {operand(b, op.a)}, imm = op.b.value)
	case .Overflow, .Not, .Neg, .ZExt, .SExt:
		v = make_op(b, op.code, op.dst.bits, {operand(b, op.a)})
	case .Invalid:
		fail(b, .Bad_Op, b.addr)
		return
	case:
		list: [3]Value_Id
		n := op.c.kind == .None ? 2 : 3
		for o, i in ([3]ir.Operand{op.a, op.b, op.c}) do if i < n do list[i] = operand(b, o)
		v = make_op(b, op.code, op.dst.bits, list[:n])
	}
	if b.err.kind != .None do return
	switch {
	case op.dst.kind == .Temp && int(op.dst.index) < len(b.temps):
		b.temps[op.dst.index] = v
		b.n_temps = max(b.n_temps, int(op.dst.index) + 1)
	case op.dst.kind == .Reg && int(op.dst.reg) < len(f.arch.registers):
		write_reg(b, op.dst.reg, v)
	case:
		fail(b, .Bad_Op, b.addr)
	}
}

@(private = "file")
read_reg :: proc(b: ^Builder, reg: arch.Reg_Id) -> Value_Id {
	r := b.f.arch.registers[reg]
	root := read_var(b, int(b.f.var_of[reg]))
	if r.bits == b.f.values[root].bits do return root
	return make_op(b, .Extract, r.bits, {root}, imm = u64(r.offset))
}

// The same as ir.write_reg does. A write that orders memory accesses is a step of its own; the register
// then holds the result of that.
@(private = "file")
write_reg :: proc(b: ^Builder, reg: arch.Reg_Id, v: Value_Id) {
	f := b.f
	name_after(f, v, reg)
	// The place has the value of the last write, if the instruction writes the register twice.
	for i := 0; i < len(b.written); i += 1 {
		if b.written[i].reg == reg do ordered_remove(&b.written, i)
	}
	append(&b.written, Written{reg, v})

	r := f.arch.registers[reg]
	var := int(f.var_of[reg])
	root := f.vars[var].reg
	bits := f.arch.registers[root].bits
	whole := v
	if r.bits != bits {
		end := r.offset + r.bits
		if r.zero_extends_parent {
			if r.offset > 0 do whole = make_op(b, .Concat, end, {constant(f, 0, r.offset), whole})
			if end < bits do whole = make_op(b, .ZExt, bits, {whole})
		} else {
			old := read_var(b, var)
			if r.offset > 0 do whole = make_op(b, .Concat, end, {make_op(b, .Extract, r.offset, {old}), whole})
			if end < bits do whole = make_op(b, .Concat, bits, {whole, make_op(b, .Extract, bits - end, {old}, imm = u64(end))})
		}
	}
	if reg != root do name_after(f, whole, root)
	if b.orders[reg] do add_barrier(b, Value{kind = .Ordered_Write, imm = u64(var)}, whole)
	else do write_var(b, var, whole)
}

// Gives a value that has no name yet the one of the register it is written to.
@(private = "file")
name_after :: proc(f: ^Function, id: Value_Id, reg: arch.Reg_Id) {
	v := &f.values[id]
	if v.kind != .Op || v.reg != REG_NONE do return
	v.reg = reg
	f.origins[f.meta[id].origins].reg = reg
}

// The places of the registers that the current instruction has written. A write to a part of a root
// register also writes the root, and the other way round for a part written before it: that part is
// then a piece of the root's value. So is one whose write orders memory, as its step gives the root.
@(private = "file")
record_places :: proc(b: ^Builder) {
	f := b.f
	add :: proc(b: ^Builder, p: Place) {
		p := p
		p.addr, p.site, p.kind = b.addr, b.site, .Write
		append(&b.f.places, p)
	}
	for w, i in b.written {
		r := f.arch.registers[w.reg]
		var := f.var_of[w.reg]
		later, root_too := false, false
		for other, k in b.written {
			if f.var_of[other.reg] != var do continue
			if k > i do later = true
			if other.reg == f.vars[var].reg do root_too = true
		}
		// After a branch inside the instruction, the current block may have no definition of its own.
		whole := read_var(b, int(var))
		if later || b.orders[w.reg] do add(b, Place{reg = w.reg, value = whole, offset = r.parent == REG_NONE ? 0 : r.offset, bits = r.bits})
		else do add(b, Place{reg = w.reg, value = resolve(f, w.value), bits = r.bits})
		if !later && !root_too {
			root := f.vars[var].reg
			add(b, Place{reg = root, value = whole, bits = f.arch.registers[root].bits})
		}
	}
	clear(&b.written)
}

// --- the end ------------------------------------------------------------------------------------

@(private = "file")
finish :: proc(b: ^Builder) {
	f := b.f
	for &block in f.blocks {
		slice.sort_by_with_data(block.phis[:], proc(x, y: Value_Id, data: rawptr) -> bool {
			f := (^Function)(data)
			return f.values[x].imm < f.values[y].imm
		}, f)
		for phi in block.phis {
			v := f.values[phi]
			if v.type == .Bits do append(&f.places, Place{addr = block.addr, site = block.addr, kind = .Phi, reg = v.reg, value = phi, bits = v.bits})
		}
	}
	for &p in f.places[1:] {
		value, basis := resolve_with_basis(f, p.value)
		p.value, p.basis = value, facts.basis_union(&f.bases, p.basis, basis)
	}
	slice.sort_by(f.places[1:], place_less)
	// From the last to the first, so that the lists are in the order of the table.
	for i := len(f.places) - 1; i > 0; i -= 1 {
		p := &f.places[i]
		p.next = f.meta[p.value].places
		f.meta[p.value].places = u32(i)
	}
}
