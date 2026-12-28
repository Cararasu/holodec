// Package functions is the first part of layer 2: it groups the instructions of layer 1 into
// functions. A function is an entry plus everything reachable from it without following a
// call. Facts are read through recorded read sets, and the block store is only used to look
// up (and on first use lift) instructions, never changed otherwise.
package functions

import "core:slice"
import "../blocks"
import "../facts"

Call :: struct {
	site:   u64,  // address of the call or jump instruction
	target: u64,
	tail:   bool, // a Jump to another function's entry
}

// One function with its own control-flow graph. Its blocks are formed from its own leaders,
// so they can be larger than the blocks discovery has for the same code, and code reached
// from two entries is a member of both functions.
Function :: struct {
	entry:        u64,
	// Sorted by start. An edge that leaves the function (a tail call) is still listed on its
	// block; `calls` says which jumps those are. Not every edge target has a block.
	blocks:       [dynamic]blocks.Block,
	block_at:     map[u64]int,
	instrs:       [dynamic]u32,  // member instructions (store indices), sorted by address
	calls:        [dynamic]Call, // sorted by (site, target, tail), unique
	// Every address whose being an entry decides something, sorted and unique: all Jump targets,
	// constant or from Jump_Targets facts, followed or not (is the jump a tail call?), and the
	// targets of constant calls to the next instruction (is it a call?). The function is out of
	// date when that changes for any of them. The read set cannot tell: `entries` is not a fact.
	jumps:        [dynamic]u64,
	returns:      bool,           // a member instruction returns (ret, reti)
	// Control can go somewhere unknown: a computed jump or branch that facts do not fully
	// give or give no target for, or a followed address that could not be lifted. Unresolved
	// calls do not count, they are assumed to return.
	unknown_exit: bool,
	reads:        facts.Read_Set, // every fact the build read; set by recompose, see build
	// Times recompose has built the function at this entry; starts again when it is dropped.
	builds:       int,
}

function_destroy :: proc(f: ^Function) {
	for &b in f.blocks do blocks.block_destroy(&b)
	delete(f.blocks)
	delete(f.block_at)
	delete(f.instrs)
	delete(f.calls)
	delete(f.jumps)
	facts.read_set_destroy(&f.reads)
	f^ = {}
}

// The function at `entry`. The keys of `entries` are the known function entries. The result
// depends only on the lifted instructions, on the facts recorded in `rs`, on `assumed` and
// `copied`, and on which of f.jumps are in `entries`.
// - Calls are recorded in f.calls and not followed. A constant call to the next instruction is
//   one only if that is a known entry, also if it is `entry`; else it is straight-line code (see
//   blocks.flow_in).
// - A jump to a known entry other than `entry` is a tail call: recorded, not followed. A jump
//   to `entry` itself is a loop.
// - Everything else is followed, also a branch, skip or fall-through into another entry.
// - A constant jump into shared code that ends in a computed jump goes where its own Jump_Targets
//   fact says, if it has one (see blocks.flow_in). It is no tail call to that code then, and the
//   code is no member because of it: Block.through has it.
// - `assumed` answers No_Return for the entries in it, for calls and tail calls: no fact is
//   read for them, so their No_Return keys do not get into `rs` (see blocks.callee_no_return).
// - `copied` has jumps to take like that with unknown targets, whatever a fact says, see blocks.flow_in.
//
// An `entry` that cannot be lifted gives a function without blocks and with unknown_exit.
// f.reads stays empty: the caller owns `rs` and stores it there if it keeps the function.
// Facts are only read by key, never enumerated, so a change elsewhere does not dirty `rs`.
// Scratch goes to context.temp_allocator and is not freed here: the caller frees it.
build :: proc(s: ^blocks.Store, fs: ^facts.Store, entry: u64, entries: map[u64]bool, rs: ^facts.Read_Set, assumed: map[u64]bool = nil, copied: map[u64]bool = nil, allocator := context.allocator) -> (f: Function) {
	leaders: map[u64]bool
	f, leaders = walk(s, fs, entry, entries, rs, assumed, copied, allocator)
	f.blocks = make([dynamic]blocks.Block, allocator)
	f.block_at = make(map[u64]int, allocator)

	// The walk order means nothing, and a fact may list a target twice.
	sort_unique(&f.calls, call_less)
	sort_unique(&f.jumps, proc(a, b: u64) -> bool { return a < b })
	slice.sort_by_with_data(f.instrs[:], proc(a, b: u32, data: rawptr) -> bool {
		s := (^blocks.Store)(data)
		return s.instrs[a].addr < s.instrs[b].addr
	}, s)

	starts := make([dynamic]u64, context.temp_allocator)
	for addr in leaders do append(&starts, addr)
	slice.sort(starts[:])
	for start in starts {
		b, ok := blocks.form_block(s, fs, rs, start, &leaders, entries, assumed, copied, allocator)
		if !ok do continue
		f.block_at[start] = len(f.blocks)
		append(&f.blocks, b)
	}
	return
}

// The walk of build, by the rules given there: fills everything but the blocks, with instrs,
// calls and jumps in no useful order. `leaders` is what blocks.form_block needs and lives in
// context.temp_allocator, like all scratch.
@(private)
walk :: proc(s: ^blocks.Store, fs: ^facts.Store, entry: u64, entries: map[u64]bool, rs: ^facts.Read_Set, assumed: map[u64]bool = nil, copied: map[u64]bool = nil, allocator := context.allocator) -> (f: Function, leaders: map[u64]bool) {
	f = Function{
		entry  = entry,
		instrs = make([dynamic]u32, allocator),
		calls  = make([dynamic]Call, allocator),
		jumps  = make([dynamic]u64, allocator),
	}

	leaders = make(map[u64]bool, context.temp_allocator)
	visited := make(map[u64]bool, context.temp_allocator)
	work := make([dynamic]u64, context.temp_allocator)
	leaders[entry] = true
	append(&work, entry)

	for len(work) > 0 {
		addr := pop(&work)
		if addr in visited do continue
		visited[addr] = true
		idx, ok := blocks.get(s, addr)
		if !ok {
			// Block.lift_failed does not cover this: it stays false if `addr` is a leader.
			f.unknown_exit = true
			continue
		}
		append(&f.instrs, idx)
		flow, jumps, calls := blocks.flow_in(s, fs, rs, idx, entries, assumed, copied)
		if flow.calls_next do append(&f.jumps, addr + u64(s.instrs[idx].size))
		if flow.is_return do f.returns = true
		if flow.unresolved & {.Jump, .Branch} != {} do f.unknown_exit = true
		// An empty list, even a complete one, says nothing about where the jump goes.
		if .Jump in flow.computed && len(jumps) == 0 do f.unknown_exit = true
		if target, has := flow.call.?; has do append(&f.calls, Call{site = addr, target = target})
		for target in calls do append(&f.calls, Call{site = addr, target = target})
		for e in flow.edges[:flow.n_edges] {
			if e.kind == .Jump && !follow_jump(&f, fs, rs, entries, assumed, addr, e.target) do continue
			if flow.terminates do leaders[e.target] = true
			append(&work, e.target)
		}
		for target in jumps {
			if !follow_jump(&f, fs, rs, entries, assumed, addr, target) do continue
			leaders[target] = true
			append(&work, target)
		}
	}
	return
}

// Records the jump at `site` and says whether its target belongs to the function.
@(private = "file")
follow_jump :: proc(f: ^Function, fs: ^facts.Store, rs: ^facts.Read_Set, entries, assumed: map[u64]bool, site, target: u64) -> bool {
	append(&f.jumps, target)
	if target == f.entry || target not_in entries do return true
	append(&f.calls, Call{site = site, target = target, tail = true})
	// Whether this function returns depends on whether the tail-called one does. Nothing here
	// uses the answer, but the read must be recorded, or a change would not dirty `f`.
	_ = blocks.callee_no_return(fs, rs, target, assumed)
	return false
}

// The calls and tail calls of the instruction at `site`. The slice points into f.calls.
calls_at :: proc(f: ^Function, site: u64) -> []Call {
	lo, hi := 0, len(f.calls)
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if f.calls[mid].site < site do lo = mid + 1
		else do hi = mid
	}
	end := lo
	for end < len(f.calls) && f.calls[end].site == site do end += 1
	return f.calls[lo:end]
}

@(private = "file")
call_less :: proc(a, b: Call) -> bool {
	if a.site != b.site do return a.site < b.site
	if a.target != b.target do return a.target < b.target
	return !a.tail && b.tail
}

@(private)
sort_unique :: proc(list: ^[dynamic]$T, less: proc(a, b: T) -> bool) {
	slice.sort_by(list[:], less)
	resize(list, len(slice.unique(list[:])))
}

// The bytes of the member instructions as ranges [lo, hi), sorted; touching and overlapping
// ones are merged. The slice is the caller's.
ranges :: proc(f: ^Function, s: ^blocks.Store, allocator := context.allocator) -> [][2]u64 {
	out := make([dynamic][2]u64, allocator)
	for idx in f.instrs {
		i := s.instrs[idx]
		lo, hi := i.addr, i.addr + u64(i.size)
		if n := len(out); n > 0 && lo <= out[n - 1][1] {
			out[n - 1][1] = max(out[n - 1][1], hi)
		} else {
			append(&out, [2]u64{lo, hi})
		}
	}
	return out[:]
}

// "The instruction at `addr` is part of function `fn`."
Member :: struct {
	addr: u64,
	fn:   u32, // index in Program.list
}

Program :: struct {
	list:    [dynamic]Function, // sorted by entry
	index:   map[u64]int,       // entry -> index in list
	members: [dynamic]Member,   // sorted by (addr, fn); shared code has a row per function
}

program_destroy :: proc(p: ^Program) {
	for &f in p.list do function_destroy(&f)
	delete(p.list)
	delete(p.index)
	delete(p.members)
	p^ = {}
}

// The addresses of d.functions as a set, for `build`. The map is the caller's.
known_entries :: proc(d: ^blocks.Discovery, allocator := context.allocator) -> (entries: map[u64]bool) {
	entries = make(map[u64]bool, allocator)
	for start in d.functions do entries[start.addr] = true
	return
}

// One function for each of d.functions, which are also the known entries. `d` must be current
// for `fs`: then everything a function reaches was reached by discovery and nothing is lifted.
// Scratch, also that of every build, goes to context.temp_allocator and is not freed here: the
// caller frees it.
compose :: proc(d: ^blocks.Discovery, s: ^blocks.Store, fs: ^facts.Store, allocator := context.allocator) -> (p: Program) {
	recompose(&p, d, s, fs, nil, allocator)
	return
}

// Makes `p` what compose would give now, but builds only the functions that are new or out of
// date. The others move to the new list as they are. Their instruction indices stay right, as
// the block store only grows. `p` must be empty or from compose or recompose with the same
// stores and allocator.
// The entries of the functions built are appended to `built`, if it is given, in address order.
// changed == false: `p` was current and has not been touched.
recompose :: proc(p: ^Program, d: ^blocks.Discovery, s: ^blocks.Store, fs: ^facts.Store, built: ^[dynamic]u64, allocator := context.allocator) -> (changed: bool) {
	entries := known_entries(d, context.temp_allocator)
	order := make([dynamic]u64, 0, len(d.functions), context.temp_allocator)
	for start in d.functions do append(&order, start.addr)
	slice.sort(order[:]) // d.functions lists each address once

	keep := make([]bool, len(order), context.temp_allocator)
	changed = len(order) != len(p.list)
	for entry, i in order {
		at, known := p.index[entry]
		keep[i] = known && is_up_to_date(&p.list[at], fs, p.index, entries)
		if !keep[i] do changed = true
	}
	if !changed do return

	old := p^
	defer program_destroy(&old)
	p^ = Program{
		list    = make([dynamic]Function, 0, len(order), allocator),
		index   = make(map[u64]int, allocator),
		members = make([dynamic]Member, allocator),
	}
	for entry, i in order {
		p.index[entry] = len(p.list)
		at, known := old.index[entry]
		if keep[i] {
			append(&p.list, old.list[at])
			old.list[at] = {} // `p` owns its memory now
			continue
		}
		reads: facts.Read_Set
		facts.read_set_init(&reads, allocator)
		f := build(s, fs, entry, entries, &reads, allocator = allocator)
		f.reads = reads
		f.builds = known ? old.list[at].builds + 1 : 1
		append(&p.list, f)
		if built != nil do append(built, entry)
	}

	for f, fn in p.list {
		for idx in f.instrs do append(&p.members, Member{addr = s.instrs[idx].addr, fn = u32(fn)})
	}
	slice.sort_by(p.members[:], proc(a, b: Member) -> bool {
		return a.addr < b.addr || (a.addr == b.addr && a.fn < b.fn)
	})
	return
}

// Whether building `f` again would give the same function: no fact it read has changed, and no
// jump in it has become a tail call or stopped being one. `old_entries` has the entries it was
// checked against last as keys.
@(private = "file")
is_up_to_date :: proc(f: ^Function, fs: ^facts.Store, old_entries: map[u64]int, entries: map[u64]bool) -> bool {
	for target in f.jumps do if (target in old_entries) != (target in entries) do return false
	return !facts.is_stale(fs, &f.reads)
}

// The functions that contain the instruction at `addr`, sorted by entry; empty if none does.
// The slice points into p.members.
owners :: proc(p: ^Program, addr: u64) -> []Member {
	lo, hi := 0, len(p.members)
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if p.members[mid].addr < addr do lo = mid + 1
		else do hi = mid
	}
	end := lo
	for end < len(p.members) && p.members[end].addr == addr do end += 1
	return p.members[lo:end]
}
