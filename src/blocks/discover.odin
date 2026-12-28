package blocks

import "core:fmt"
import "core:slice"
import "core:strings"
import "../facts"
import "../ir"

Edge_Kind :: enum u8 {
	Fallthrough, // sequential execution into the next instruction
	Branch,      // conditional branch, taken
	Not_Taken,   // conditional branch, not taken
	Jump,        // unconditional jump to a constant target, or to one a Jump_Targets fact gives
	Call_Return, // ASSUMPTION: the call returns to the next instruction
}

Edge :: struct {
	kind:   Edge_Kind,
	target: u64,
}

// Which control-flow ops of an instruction have a computed (non-constant) target.
Computed :: enum u8 {
	Branch, // conditional branch
	Jump,   // unconditional jump, e.g. AVR ijmp
	Call,   // e.g. AVR icall
}

// Control flow of one instruction, derived from its lifted IR (not from the decoder).
Flow :: struct {
	edges:      [3]Edge,
	n_edges:    int,
	call:       Maybe(u64),        // constant call target
	computed:   bit_set[Computed], // ops whose target is computed
	unresolved: bit_set[Computed], // flow_of: computed; flow_in: minus those the facts fully resolve
	is_return:  bool,
	calls_next: bool,              // a constant call to the instruction after it, see flow_in
	terminates: bool,              // ends a basic block
	// Only from flow_in, for a constant jump that is taken as the computed jump it leads to: the
	// instructions between them, the computed jump last. See way_of. The memory is the Store's.
	through:    []u32,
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
			else do f.computed += {.Branch}
		case .Jump:
			f.terminates = true
			unconditional = true
			switch op.hint {
			case .Call:
				if ir.is_const(op.a) do f.call = op.a.value
				else do f.computed += {.Call}
				add(&f, .Call_Return, next)
			case .Return:
				f.is_return = true
			case .None:
				if ir.is_const(op.a) do add(&f, .Jump, op.a.value)
				else do f.computed += {.Jump}
			}
		}
	}
	f.unresolved = f.computed
	if target, has := f.call.?; has && !has_branch do f.calls_next = target == next
	if !unconditional do add(&f, has_branch ? .Not_Taken : .Fallthrough, next)
	return
}

// The most instructions of a way. `__tablejump2__` has 6, on devices with more than 128 KiB of flash 8, and
// `__prologue_saves__` of libgcc, the longest one there, 28.
MAX_WAY :: 32

// The instructions that a constant jump always runs before the next computed jump, from its target up
// to and with that jump. Empty if the instruction is no such jump, or if the way does not end like
// that: each instruction must have one way on, so a branch, a skip, a call, a return, code that cannot
// be lifted and more than MAX_WAY instructions end it. Further constant jumps are part of it.
//
// avr-gcc jumps into `__tablejump2__` for a switch. Each jump into such a shared piece has its own
// table, so a Jump_Targets fact on it says where that one goes, and the piece runs as part of it.
//
// Says only what the code is, never what a fact says. The result is the Store's and lives as long.
way_of :: proc(s: ^Store, idx: u32) -> []u32 { return way_behind(s, flow_of(s, idx)) }

// The same for an instruction with the flow `jump`, as flow_of gives it.
@(private = "file")
way_behind :: proc(s: ^Store, jump: Flow) -> []u32 {
	target, is_jump := only_jump(jump)
	if !is_jump do return nil
	if way, known := s.ways[target]; known do return way

	way: [MAX_WAY]u32
	at := target
	n := 0 // of the way, if it ends as it should
	for k in 0 ..< MAX_WAY {
		i, ok := get(s, at)
		if !ok do break
		way[k] = i
		f := flow_of(s, i)
		if f.computed == {.Jump} && f.n_edges == 0 { // no branch before it
			n = k + 1
			break
		}
		if !f.terminates {
			at = f.edges[0].target
		} else {
			at = only_jump(f) or_break
		}
	}
	s.ways[target] = n == 0 ? nil : slice.clone(way[:n], s.allocator)
	return s.ways[target]
}

// The target of an instruction that does nothing with the control flow but one constant jump. Branches can come
// before a jump, but there is only one jump, call or return, see ir.validate.
@(private = "file")
only_jump :: proc(f: Flow) -> (target: u64, ok: bool) {
	if f.n_edges != 1 || f.edges[0].kind != .Jump || f.computed != {} do return
	return f.edges[0].target, true
}

Block :: struct {
	start:        u64,
	instrs:       [dynamic]u32,
	edges:        [dynamic]Edge, // with the Jump edges a Jump_Targets fact gives
	call:         Maybe(u64),
	call_targets: [dynamic]u64,  // targets of an indirect call, from a Call_Target fact
	indirect:     bool,          // has a computed target that facts do not fully give
	unresolved:   bit_set[Computed], // which ones; indirect is unresolved != {}
	is_return:    bool,
	lift_failed:  bool,          // runs into an address that could not be lifted and is no leader
	// The last instruction is a constant jump that counts as the computed jump at the end of these
	// instructions, which run after it and are no part of the block. See Flow.through.
	through:      []u32,
}

block_destroy :: proc(b: ^Block) {
	delete(b.instrs)
	delete(b.edges)
	delete(b.call_targets)
	b^ = {}
}

// A candidate function entry, with every reason for it; at least one is set. The ids are from
// the store given to discover_facts.
Function_Start :: struct {
	addr:           u64,
	fact:           facts.Fact_Id, // the winning Function_Entry fact, if it says "is an entry"; else 0
	no_return_fact: facts.Fact_Id, // the User No_Return fact that names it, or 0
	// Target of a reachable call: constant, or from a Call_Target fact. Not set by a constant call
	// to the instruction after it: that is a call only if there is another reason here. If it
	// counted, it would keep the entry alive when that reason goes.
	call_target:    bool,
}

// Writes why `f` is a function, each reason as " (...)": the source of its Function_Entry
// fact with the fact's note, then "User: No_Return fact" if the user named it with one, then
// "Call_Target" if a reachable call reaches it. The note tells apart entries of one source
// (reset vector, ELF entry point, symbol). Examples: " (Binary_Metadata: reset vector)",
// " (User: command line) (Call_Target)", " (User: No_Return fact)", " (Call_Target)".
write_entry_reasons :: proc(sb: ^strings.Builder, fs: ^facts.Store, f: Function_Start) {
	if fact, ok := facts.get(fs, f.fact); ok {
		fmt.sbprintf(sb, " (%v", fact.source)
		if fact.note != "" do fmt.sbprintf(sb, ": %s", fact.note)
		strings.write_byte(sb, ')')
	}
	if f.no_return_fact != 0 do strings.write_string(sb, " (User: No_Return fact)")
	if f.call_target do strings.write_string(sb, " (Call_Target)")
}

Discovery :: struct {
	blocks:    [dynamic]Block,
	block_at:  map[u64]int,
	functions: [dynamic]Function_Start, // seeds in address order, then new call targets
	failed:    [dynamic]u64,            // reachable addresses that could not be lifted
	reads:     facts.Read_Set,          // what discovery read from the fact store
	// Reached instructions whose bytes overlap: {outer start, inner start}, sorted. L1 keeps
	// both; later layers that assume one instruction per byte must check this.
	overlaps:  [dynamic][2]u64,
}

discovery_destroy :: proc(d: ^Discovery) {
	for &b in d.blocks do block_destroy(&b)
	delete(d.blocks)
	delete(d.block_at)
	delete(d.functions)
	delete(d.failed)
	delete(d.overlaps)
	facts.read_set_destroy(&d.reads)
}

// Recursive traversal from the Function_Entry facts that say "is an entry" and the User
// No_Return facts, following the control flow found in the lifted IR and the targets that
// Jump_Targets and Call_Target facts give for computed jumps and calls (see flow_in). A call
// that cannot return by the No_Return facts gets no Call_Return edge. A constant call to the
// next instruction makes no function, and is a call at all only if something else makes its
// target one (see flow_in). Every fact consulted is recorded in d.reads (never peeked at), so
// facts.is_stale(fs, &d.reads) tells exactly when to rerun.
//
// A User No_Return fact, whatever it says, names its address a function, unless the user also
// says that it is not an entry. Otherwise the fact would count only while something else makes
// the address an entry, and that can depend on No_Return facts again. Facts derived by an
// analysis do not name entries: they are about functions that are already known.
//
// Scratch goes to context.temp_allocator and is not freed here: the caller frees it.
discover_facts :: proc(s: ^Store, fs: ^facts.Store, allocator := context.allocator) -> (d: Discovery) {
	d.blocks = make([dynamic]Block, allocator)
	d.block_at = make(map[u64]int, allocator)
	d.functions = make([dynamic]Function_Start, allocator)
	d.failed = make([dynamic]u64, allocator)
	d.overlaps = make([dynamic][2]u64, allocator)
	facts.read_set_init(&d.reads, allocator)

	leaders := make(map[u64]bool, context.temp_allocator)
	visited := make(map[u64]bool, context.temp_allocator) // value: lifted ok
	function_at := make(map[u64]int, context.temp_allocator) // index in d.functions
	work := make([dynamic]u64, context.temp_allocator)
	reached := make([dynamic]u32, context.temp_allocator)

	denied := make(map[u64]bool, context.temp_allocator) // the user says "not an entry"
	for f in facts.read_kind(fs, &d.reads, .Function_Entry, context.temp_allocator) {
		addr := f.key.subject.addr
		if f.value.(facts.Entry_Info).is_entry {
			function_at[addr] = len(d.functions)
			append(&d.functions, Function_Start{addr = addr, fact = f.id})
		} else if f.source == .User {
			denied[addr] = true
		}
	}
	for f in facts.read_user_kind(fs, &d.reads, .No_Return, context.temp_allocator) {
		addr := f.key.subject.addr
		if addr in denied do continue
		if i, seen := function_at[addr]; seen do d.functions[i].no_return_fact = f.id
		else do append(&d.functions, Function_Start{addr = addr, no_return_fact = f.id})
	}
	slice.sort_by(d.functions[:], proc(a, b: Function_Start) -> bool { return a.addr < b.addr })
	for start, i in d.functions {
		function_at[start.addr] = i
		leaders[start.addr] = true
		append(&work, start.addr)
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
		// Not all entries are known yet, so no call to the next instruction is a call here (nil).
		// What is reached is the same either way: the next instruction, also if it never returns.
		f, jumps, calls := flow_in(s, fs, &d.reads, idx, nil)
		if target, has := f.call.?; has {
			add_call_target(&d, &function_at, target)
			leaders[target] = true
			append(&work, target)
		}
		// A fact target that cannot be lifted ends up in d.failed, like a bad seed.
		for target in calls {
			add_call_target(&d, &function_at, target)
			leaders[target] = true
			append(&work, target)
		}
		for e in f.edges[:f.n_edges] {
			if f.terminates do leaders[e.target] = true
			append(&work, e.target)
		}
		// The code that such a jump runs through is code, even if no function has it as its own.
		if len(f.through) > 0 {
			first := s.instrs[f.through[0]].addr
			leaders[first] = true
			append(&work, first)
		}
		// Only computed jumps, and constant ones that are taken as such, get fact targets. Both end a block.
		for target in jumps {
			leaders[target] = true
			append(&work, target)
		}
	}

	// Now all entries are known, each for a reason other than a call to the next instruction, so
	// the order of seeds and traversal does not matter for those calls either.
	entries := make(map[u64]bool, context.temp_allocator)
	for f in d.functions do entries[f.addr] = true

	starts := make([dynamic]u64, context.temp_allocator)
	for addr in leaders do append(&starts, addr)
	slice.sort(starts[:])

	for start in starts {
		blk, ok := form_block(s, fs, &d.reads, start, &leaders, entries, allocator = allocator)
		if !ok do continue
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
	// The work list pops in reverse seed order, so the visit order depends on how the seeds
	// were ordered; the printed list must not.
	slice.sort(d.failed[:])
	return
}

@(private = "file")
add_call_target :: proc(d: ^Discovery, function_at: ^map[u64]int, target: u64) {
	if i, seen := function_at[target]; seen {
		d.functions[i].call_target = true
	} else {
		function_at[target] = len(d.functions)
		append(&d.functions, Function_Start{addr = target, call_target = true})
	}
}

// The block at `start`: the instructions from there up to the first one that ends a block, or
// up to the next address in `leaders`, which gets a Fallthrough edge whether or not it can be
// lifted. ok == false, with nothing allocated, if `start` itself cannot be lifted.
// The caller decides what a leader is: discovery uses one set for the whole program. The set
// must hold the targets of every control-flow edge the caller followed, or blocks overlap.
// Facts are read through flow_in, with `entries`, `assumed` and `copied`, and recorded in `rs`.
form_block :: proc(s: ^Store, fs: ^facts.Store, rs: ^facts.Read_Set, start: u64, leaders: ^map[u64]bool, entries: map[u64]bool, assumed: map[u64]bool = nil, copied: map[u64]bool = nil, allocator := context.allocator) -> (blk: Block, ok: bool) {
	idx := get(s, start) or_return
	blk = Block{
		start        = start,
		instrs       = make([dynamic]u32, allocator),
		edges        = make([dynamic]Edge, allocator),
		call_targets = make([dynamic]u64, allocator),
	}
	for {
		append(&blk.instrs, idx)
		f, jumps, calls := flow_in(s, fs, rs, idx, entries, assumed, copied)
		if f.terminates {
			for e in f.edges[:f.n_edges] do append(&blk.edges, e)
			// A fact may list a target twice; the block gets it once.
			for target in jumps {
				e := Edge{.Jump, target}
				if !slice.contains(blk.edges[:], e) do append(&blk.edges, e)
			}
			for target in calls {
				if !slice.contains(blk.call_targets[:], target) do append(&blk.call_targets, target)
			}
			blk.call = f.call
			blk.indirect = f.unresolved != {}
			blk.unresolved = f.unresolved
			blk.is_return = f.is_return
			blk.through = f.through
			return blk, true
		}
		next := f.edges[0].target
		if next in leaders {
			append(&blk.edges, Edge{.Fallthrough, next})
			return blk, true
		}
		lifted: bool
		idx, lifted = get(s, next)
		if !lifted {
			blk.lift_failed = true
			return blk, true
		}
	}
}

// flow_of plus what the facts say about it. flow_of itself stays a pure function of the
// lifted IR (layer 1). Every fact consulted here is recorded in `rs`, also when there is
// none, so adding one later makes the reader stale.
// - A computed jump with a winning Jump_Targets fact on Code(addr) gets a Jump edge to each
//   target (returned in `jumps`).
// - A constant jump that always runs into a computed one (see way_of) and has a winning
//   Jump_Targets fact itself is taken as that computed jump: it has no edge to its constant target,
//   the fact's targets are its own, and `through` has what it runs before. Another jump into the same
//   code has another fact, so each has only its own targets. Without a fact it is the constant jump.
// - A computed call with a winning Call_Target fact on Call_Site(addr) calls each target
//   (returned in `calls`).
// - `complete == false` means "there may be more targets": the listed ones are followed
//   and the op stays in `unresolved`, as it may still go elsewhere. Only a complete list
//   takes it out.
// - A call loses its Call_Return edge if it cannot return: a constant call whose target
//   has a winning No_Return fact, or a computed call with a complete, non-empty target list
//   whose every target has one. The No_Return reads for such a list stop at the first
//   target that returns, as the answer does not depend on the targets after it.
// - A constant call to the instruction after it (f.calls_next) is a call only if that is in
//   `entries`, the known function entries. Else it is straight-line code: no call, a
//   Fallthrough edge, no end of a block, and no No_Return read. avr-gcc reserves stack with
//   `rcall .+0`, where the pushed return address is never used. Such a call must not be a reason
//   for its target to be in `entries`.
// Facts on other instructions are not read, as they cannot
// change the result. Computed conditional branches take no targets (AVR has none).
// `assumed` answers No_Return for the entries in it, see callee_no_return.
// `copied` has constant jumps that lead to a computed one and are taken as if a fact gave them unknown
// targets, whatever one says. Nothing is read for them. An analysis that looks for their targets needs that.
// The returned slices belong to the fact store and live until store_destroy.
flow_in :: proc(s: ^Store, fs: ^facts.Store, rs: ^facts.Read_Set, idx: u32, entries: map[u64]bool, assumed: map[u64]bool = nil, copied: map[u64]bool = nil) -> (f: Flow, jumps: []u64, calls: []u64) {
	f = flow_of(s, idx)
	if f.calls_next && f.edges[0].target not_in entries {
		f.call = nil
		f.edges[0].kind = .Fallthrough
		f.terminates = false
		return
	}
	addr := s.instrs[idx].addr
	if .Jump in f.computed {
		if jt, found := facts.read(fs, rs, facts.make_key(.Jump_Targets, facts.code(addr))); found {
			t := jt.value.(facts.Targets)
			jumps = t.addrs
			if t.complete do f.unresolved -= {.Jump}
		}
	} else if way := way_behind(s, f); len(way) > 0 {
		t: facts.Targets
		if addr not_in copied {
			jt, found := facts.read(fs, rs, facts.make_key(.Jump_Targets, facts.code(addr)))
			if !found do return
			t = jt.value.(facts.Targets)
		}
		f.n_edges = 0
		f.computed = {.Jump}
		if !t.complete do f.unresolved = {.Jump}
		f.through = way
		return f, t.addrs, nil
	}
	no_return := false
	if target, has := f.call.?; has do no_return = callee_no_return(fs, rs, target, assumed)
	if .Call in f.computed {
		if ct, found := facts.read(fs, rs, facts.make_key(.Call_Target, facts.call_site(addr))); found {
			t := ct.value.(facts.Targets)
			calls = t.addrs
			if t.complete {
				f.unresolved -= {.Call}
				// An empty list says nothing about returning, so the call is assumed to return.
				all := len(calls) > 0
				for c in calls {
					if !callee_no_return(fs, rs, c, assumed) {
						all = false
						break
					}
				}
				if all do no_return = true
			}
		}
	}
	if !no_return do return
	n := 0
	for e in f.edges[:f.n_edges] {
		if e.kind == .Call_Return do continue
		f.edges[n] = e
		n += 1
	}
	f.n_edges = n
	return
}

// Whether a call to `entry` does not return: the value in `assumed` (true = does not return)
// if `entry` is in it, else what the winning No_Return fact says. No fact means it is assumed
// to return; that answer is recorded too.
// An assumed answer wins over any fact, and nothing is read or recorded for it. An analysis
// that derives No_Return facts needs that: it tries out answers for functions that call each
// other, and add_derived refuses a fact on a key its producer has read.
callee_no_return :: proc(fs: ^facts.Store, rs: ^facts.Read_Set, entry: u64, assumed: map[u64]bool = nil) -> bool {
	if no_return, ok := assumed[entry]; ok do return no_return
	nr, found := facts.read(fs, rs, facts.make_key(.No_Return, facts.function(entry)))
	return found && nr.value.(facts.No_Return_Info).no_return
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
