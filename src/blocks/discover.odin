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
	indirect:   bool,              // flow_of: computed != {}; flow_in: not fully resolved by facts
	is_return:  bool,
	terminates: bool,              // ends a basic block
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
	f.indirect = f.computed != {}
	if !unconditional do add(&f, has_branch ? .Not_Taken : .Fallthrough, next)
	return
}

// Input type for function entries from a frontend or the CLI, converted to facts by
// add_entry_facts. Discovery output uses Function_Start instead. Entry_Source mixes fact
// sources with a discovery result (Call_Target); delete it, together with discover_entries,
// once frontends (avr.vector_table_entries) return addresses with a fact source and the
// tests that call discover with entries use discover_facts.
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
	start:        u64,
	instrs:       [dynamic]u32,
	edges:        [dynamic]Edge, // with the Jump edges a Jump_Targets fact gives
	call:         Maybe(u64),
	call_targets: [dynamic]u64,  // targets of an indirect call, from a Call_Target fact
	indirect:     bool,          // has a computed target that facts do not fully give
	is_return:    bool,
	lift_failed:  bool,          // runs into an address that could not be lifted
}

// A candidate function entry. Both can hold: a seed that is also called. `fact` is an id in
// the store given to discover_facts.
Function_Start :: struct {
	addr:        u64,
	fact:        facts.Fact_Id, // the Function_Entry fact that seeded it; 0 if only called
	call_target: bool,          // target of a reachable call: constant, or from a Call_Target fact
}

// Writes why `f` is a function, each reason as " (...)": the source of its Function_Entry
// fact with the fact's note, then "Call_Target" if a reachable call reaches it. The note
// tells apart entries of one source (reset vector, ELF entry point, symbol). Examples:
// " (Binary_Metadata: reset vector)", " (User: command line) (Call_Target)", " (Call_Target)".
// Writes nothing for a seed without a fact (discover_entries).
write_entry_reasons :: proc(sb: ^strings.Builder, fs: ^facts.Store, f: Function_Start) {
	if fact, ok := facts.get(fs, f.fact); ok {
		fmt.sbprintf(sb, " (%v", fact.source)
		if fact.note != "" do fmt.sbprintf(sb, ": %s", fact.note)
		strings.write_byte(sb, ')')
	}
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
	for &b in d.blocks {
		delete(b.instrs)
		delete(b.edges)
		delete(b.call_targets)
	}
	delete(d.blocks)
	delete(d.block_at)
	delete(d.functions)
	delete(d.failed)
	delete(d.overlaps)
	facts.read_set_destroy(&d.reads)
}

discover :: proc {
	discover_facts,
	discover_entries,
}

// Recursive traversal from the Function_Entry facts that say "is an entry", following the
// control flow found in the lifted IR and the targets that Jump_Targets and Call_Target
// facts give for computed jumps and calls (see flow_in). A call that cannot return by the
// No_Return facts gets no Call_Return edge. Every fact consulted is recorded in d.reads
// (read/read_kind, never peek), so facts.is_stale(fs, &d.reads) tells exactly when to rerun.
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

	// read_kind sorts by key, so the seeds come in address order.
	seeds := facts.read_kind(fs, &d.reads, .Function_Entry, context.temp_allocator)
	for f in seeds {
		info := f.value.(facts.Entry_Info)
		if !info.is_entry do continue
		addr := f.key.subject.addr
		function_at[addr] = len(d.functions)
		append(&d.functions, Function_Start{addr = addr, fact = f.id})
		leaders[addr] = true
		append(&work, addr)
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
		f, jumps, calls := flow_in(s, fs, &d.reads, idx)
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
		// Only computed jumps get fact targets, and they always end a block.
		for target in jumps {
			leaders[target] = true
			append(&work, target)
		}
	}

	starts := make([dynamic]u64, context.temp_allocator)
	for addr in leaders do append(&starts, addr)
	slice.sort(starts[:])

	for start in starts {
		if _, ok := get(s, start); !ok do continue
		blk := Block{
			start        = start,
			instrs       = make([dynamic]u32, allocator),
			edges        = make([dynamic]Edge, allocator),
			call_targets = make([dynamic]u64, allocator),
		}
		cur := start
		for {
			idx, ok := get(s, cur)
			if !ok {
				blk.lift_failed = true
				break
			}
			append(&blk.instrs, idx)
			f, jumps, calls := flow_in(s, fs, &d.reads, idx)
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
	// The work list pops in reverse seed order, so the visit order depends on how the seeds
	// were ordered; the printed list must not.
	slice.sort(d.failed[:])
	return
}

// Compatibility for callers that still pass a list of entries (several tests); remove
// together with Entry_Source (see there). Every entry is a seed, as
// before, Call_Target entries too.
// The fact store is temporary and destroyed before returning, so the result keeps only
// addresses and call_target: every Function_Start.fact is 0 and d.reads is empty (an empty
// read set is never stale). Callers that need sources or staleness use discover_facts.
discover_entries :: proc(s: ^Store, entries: []Entry, allocator := context.allocator) -> (d: Discovery) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	seeds := make([]Entry, len(entries), context.temp_allocator)
	for e, i in entries {
		seeds[i] = e
		// add_entry_facts refuses Call_Target; as a seed only the address matters here.
		if e.source == .Call_Target do seeds[i].source = .Heuristic
	}
	err := add_entry_facts(&fs, seeds)
	// Cannot fail: Call_Target, the only source add_entry_facts refuses, was replaced above,
	// and a Code subject with an Entry_Info value always passes add's checks.
	assert(err.kind == .None, "add_entry_facts refused an entry with a fact source; it only refuses Call_Target")

	d = discover_facts(s, &fs, allocator)
	facts.read_set_destroy(&d.reads)
	for &f in d.functions do f.fact = 0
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

// flow_of plus what the facts say about it. flow_of itself stays a pure function of the
// lifted IR (layer 1). Every fact consulted here is recorded in `rs`, also when there is
// none, so adding one later makes the reader stale.
// - A computed jump with a winning Jump_Targets fact on Code(addr) gets a Jump edge to each
//   target (returned in `jumps`).
// - A computed call with a winning Call_Target fact on Call_Site(addr) calls each target
//   (returned in `calls`).
// - `complete == false` means "there may be more targets": the listed ones are followed
//   and the instruction stays `indirect`, as it may still go elsewhere. Only a complete
//   list clears `indirect`. Nothing else in the pipeline uses the difference yet.
// - A call loses its Call_Return edge if it cannot return: a constant call whose target
//   has a winning No_Return fact, or a computed call with a complete, non-empty target list
//   whose every target has one. The No_Return reads for such a list stop at the first
//   target that returns, as the answer does not depend on the targets after it.
// Facts on instructions without a computed jump or call are not read, as they cannot
// change the result. Computed conditional branches take no targets (AVR has none).
// The returned slices belong to the fact store and live until store_destroy.
@(private)
flow_in :: proc(s: ^Store, fs: ^facts.Store, rs: ^facts.Read_Set, idx: u32) -> (f: Flow, jumps: []u64, calls: []u64) {
	f = flow_of(s, idx)
	addr := s.instrs[idx].addr
	unresolved := f.computed
	if .Jump in f.computed {
		if jt, found := facts.read(fs, rs, facts.make_key(.Jump_Targets, facts.code(addr))); found {
			t := jt.value.(facts.Targets)
			jumps = t.addrs
			if t.complete do unresolved -= {.Jump}
		}
	}
	no_return := false
	if target, has := f.call.?; has do no_return = callee_no_return(fs, rs, target)
	if .Call in f.computed {
		if ct, found := facts.read(fs, rs, facts.make_key(.Call_Target, facts.call_site(addr))); found {
			t := ct.value.(facts.Targets)
			calls = t.addrs
			if t.complete {
				unresolved -= {.Call}
				// An empty list says nothing about returning, so the call is assumed to return.
				all := len(calls) > 0
				for c in calls {
					if !callee_no_return(fs, rs, c) {
						all = false
						break
					}
				}
				if all do no_return = true
			}
		}
	}
	f.indirect = unresolved != {}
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

@(private = "file")
callee_no_return :: proc(fs: ^facts.Store, rs: ^facts.Read_Set, entry: u64) -> bool {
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
