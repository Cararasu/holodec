package blocks

import "core:slice"
import "../ir"

Edge_Kind :: enum u8 {
	Fallthrough, // sequential execution into the next instruction
	Branch,      // conditional branch, taken
	Not_Taken,   // conditional branch, not taken
	Jump,        // unconditional jump to a constant target
	Call_Return, // ASSUMPTION: the call returns to the next instruction
}

Edge :: struct {
	kind:   Edge_Kind,
	target: u64,
}

// Control flow of one instruction, derived from its lifted IR (not from the decoder).
Flow :: struct {
	edges:      [3]Edge,
	n_edges:    int,
	call:       Maybe(u64), // constant call target
	indirect:   bool,       // has a computed jump or call target
	is_return:  bool,
	terminates: bool,       // ends a basic block
}

flow_of :: proc(s: ^Store, idx: u32) -> (f: Flow) {
	i := s.instrs[idx]
	if !i.ok {
		f.terminates = true
		return
	}
	next := i.addr + u64(i.size)
	add :: proc(f: ^Flow, kind: Edge_Kind, target: u64) {
		f.edges[f.n_edges] = Edge{kind, target}
		f.n_edges += 1
	}
	unconditional := false
	has_branch := false
	for op in instr_ops(s, idx) {
		#partial switch op.code {
		case .Branch:
			f.terminates = true
			has_branch = true
			if ir.is_const(op.b) do add(&f, .Branch, op.b.value)
			else do f.indirect = true
		case .Jump:
			f.terminates = true
			unconditional = true
			switch op.hint {
			case .Call:
				if ir.is_const(op.a) do f.call = op.a.value
				else do f.indirect = true
				add(&f, .Call_Return, next)
			case .Return:
				f.is_return = true
			case .None:
				if ir.is_const(op.a) do add(&f, .Jump, op.a.value)
				else do f.indirect = true
			}
		}
	}
	if !unconditional do add(&f, has_branch ? .Not_Taken : .Fallthrough, next)
	return
}

Entry_Source :: enum u8 {
	Binary_Entry, // from the file format (reset vector, ELF entry, ...)
	Call_Target,  // target of a reachable call
	Heuristic,    // guessed, e.g. from an interrupt vector table
	User,
}

Entry :: struct {
	addr:   u64,
	source: Entry_Source,
}

Block :: struct {
	start:       u64,
	instrs:      [dynamic]u32,
	edges:       [dynamic]Edge,
	call:        Maybe(u64),
	indirect:    bool,
	is_return:   bool,
	lift_failed: bool, // runs into an address that could not be lifted
}

Discovery :: struct {
	blocks:    [dynamic]Block,
	block_at:  map[u64]int,
	functions: [dynamic]Entry, // candidate function entries; the first source seen is kept
	failed:    [dynamic]u64,   // reachable addresses that could not be lifted
	// Reached instructions whose bytes overlap: {outer start, inner start}, sorted. L1 keeps
	// both; later layers that assume one instruction per byte must check this.
	overlaps:  [dynamic][2]u64,
}

discovery_destroy :: proc(d: ^Discovery) {
	for &b in d.blocks {
		delete(b.instrs)
		delete(b.edges)
	}
	delete(d.blocks)
	delete(d.block_at)
	delete(d.functions)
	delete(d.failed)
	delete(d.overlaps)
}

// Recursive traversal from `entries`, following the control flow found in the lifted IR.
discover :: proc(s: ^Store, entries: []Entry, allocator := context.allocator) -> (d: Discovery) {
	d.blocks = make([dynamic]Block, allocator)
	d.block_at = make(map[u64]int, allocator)
	d.functions = make([dynamic]Entry, allocator)
	d.failed = make([dynamic]u64, allocator)
	d.overlaps = make([dynamic][2]u64, allocator)

	leaders := make(map[u64]bool, context.temp_allocator)
	visited := make(map[u64]bool, context.temp_allocator) // value: lifted ok
	is_function := make(map[u64]bool, context.temp_allocator)
	work := make([dynamic]u64, context.temp_allocator)
	reached := make([dynamic]u32, context.temp_allocator)

	add_function :: proc(d: ^Discovery, is_function: ^map[u64]bool, e: Entry) {
		if e.addr in is_function do return
		is_function[e.addr] = true
		append(&d.functions, e)
	}

	for e in entries {
		add_function(&d, &is_function, e)
		leaders[e.addr] = true
		append(&work, e.addr)
	}

	for len(work) > 0 {
		addr := pop(&work)
		if addr in visited do continue
		idx, ok := get(s, addr)
		visited[addr] = ok
		if !ok {
			append(&d.failed, addr)
			continue
		}
		append(&reached, idx)
		f := flow_of(s, idx)
		if target, has := f.call.?; has {
			add_function(&d, &is_function, Entry{target, .Call_Target})
			leaders[target] = true
			append(&work, target)
		}
		for e in f.edges[:f.n_edges] {
			if f.terminates do leaders[e.target] = true
			append(&work, e.target)
		}
	}

	starts := make([dynamic]u64, context.temp_allocator)
	for addr in leaders do append(&starts, addr)
	slice.sort(starts[:])

	for start in starts {
		if _, ok := get(s, start); !ok do continue
		blk := Block{
			start  = start,
			instrs = make([dynamic]u32, allocator),
			edges  = make([dynamic]Edge, allocator),
		}
		cur := start
		for {
			idx, ok := get(s, cur)
			if !ok {
				blk.lift_failed = true
				break
			}
			append(&blk.instrs, idx)
			f := flow_of(s, idx)
			if f.terminates {
				for e in f.edges[:f.n_edges] do append(&blk.edges, e)
				blk.call = f.call
				blk.indirect = f.indirect
				blk.is_return = f.is_return
				break
			}
			next := f.edges[0].target
			if next in leaders {
				append(&blk.edges, Edge{.Fallthrough, next})
				break
			}
			cur = next
		}
		d.block_at[start] = len(d.blocks)
		append(&d.blocks, blk)
	}

	// Look up the bytes inside each reached instruction instead of sorting all of them (the
	// sort cost a fifth of lift and discovery time on a 7000-instruction firmware). Each address is visited
	// once, so each pair is found once; there are usually none to sort.
	for idx in reached {
		i := s.instrs[idx]
		for off in 1 ..< u64(i.size) {
			if visited[i.addr + off] do append(&d.overlaps, [2]u64{i.addr, i.addr + off})
		}
	}
	slice.sort_by(d.overlaps[:], proc(a, b: [2]u64) -> bool {
		return a[0] < b[0] || (a[0] == b[0] && a[1] < b[1])
	})
	return
}

Run_Result :: enum u8 {
	Reached_Stop,
	Step_Limit,
	Lift_Failed,
	Exec_Error,
}

// Interprets lifted instructions starting at `pc` until `stop` is reached.
run :: proc(s: ^Store, m: ^ir.Machine, pc: u64, stop: u64, max_steps: int) -> (end_pc: u64, steps: int, result: Run_Result) {
	pc := pc
	for steps < max_steps {
		if pc == stop do return pc, steps, .Reached_Stop
		idx, ok := get(s, pc)
		if !ok do return pc, steps, .Lift_Failed
		i := s.instrs[idx]
		next, err := ir.execute(m, instr_ops(s, idx), i.addr + u64(i.size))
		if err != .None do return pc, steps, .Exec_Error
		pc = next
		steps += 1
	}
	return pc, steps, .Step_Limit
}
