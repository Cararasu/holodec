package functions

import "core:slice"
import "../arch"
import "../blocks"
import "../facts"
import "../ir"

// A jump that looks like a tail call to a function that is not a known entry.
Guess :: struct {
	site:   u64, // address of the jump
	target: u64, // the guessed entry
}

// The guesses for the function at `entry`, sorted by site; each target is listed once.
//
// `entries` are the known entries without those that are only guesses, else a guess would take
// away its own reason: once its target is an entry, nothing proposes it any more. With them
// left out, the code behind a guessed entry is part of the function that jumps there, so that
// function also finds the tail calls of the guessed one. An `entry` not in `entries` gets no
// guesses.
// `open` is the result of function_open. A tail-called function missing in it counts as open.
//
// A constant unconditional jump J to T is a guess if all of these hold. W is the code of the
// function, W - J what is left of it if J is not followed, R the code reached from T.
// 1. T is not a known entry (that is a tail call already) nor `entry` (a loop), and it can be
//    lifted.
// 2. The function does not start with a constant jump. Else it is a stub (vector slot, reset
//    jump, thunk), and the code behind it is the body of one function, not several.
// 3. The function is closed: no unknown exit in W and no tail call to an open function. With
//    an unresolved jump table, code not found yet may also lead to T.
// 4. J is not what a branch or skip runs into when it is not taken: `brne .+2; rjmp far` is
//    how a compiler branches further than a branch reaches.
// 5. T is not in W - J, so J is the only way in. Else T is a loop head, a join or an epilogue.
// 6. R shares no instruction with W - J, or T is a cold block that comes back. A jump from R
//    to `entry` is a tail call and not followed: two functions may tail-call each other.
// 7. No instruction of R has a byte between the first and the last byte of W - J: compilers
//    don't put a function inside another one. And R does not contain the instruction after J,
//    unless that is T: `rjmp test; body: ..; test: ..; brne body` is a loop.
// 8. No path from T in R releases stack that R did not push itself, see releases_stack. Else
//    T is an epilogue that restores the registers this function saved.
// 9. R has no computed jump, even one whose targets the facts give. `ijmp` belongs to a switch, and
//    the check of its index and the default code to the function that jumps there: libgcc's
//    __tablejump2__ would take the cases away from it. A constant jump into such code counts as computed
//    if a Jump_Targets fact gives it targets of its own, see blocks.flow_in. That reads no new fact: R is
//    part of W, whose walk has read it and is in `rs`.
//
// The result changes only with
// - the facts recorded in `rs`: those the walk of W reads, as all other code looked at is part
//   of W. No Function_Entry fact is among them, so the guesses can be added as Function_Entry
//   facts derived from `rs`.
// - whether `entry` is in `entries`.
// - for each address in `jumps`, whether it is in `entries` and, if so, what `open` says about it.
//   These are Function.jumps of W: the targets of all its jumps and of its constant calls to
//   the next instruction, sorted and unique. The caller must compare them, as neither
//   parameter is a fact read. The function's own list is not enough: the function ends at a
//   guessed entry, W goes on. `jumps` is also complete if there are no guesses, as a new entry
//   can cut off what prevents them. It is empty if the answer depends on none of them: for an
//   `entry` that is not in `entries`, cannot be lifted, or is a stub.
//
// Cost: walking W once, then searches in it that take no more memory. The code reached without
// the jumps still to be decided grows with every decision, so all these steps together are one
// walk, and a jump that it has come to is decided first. It rejects most jumps inside a function.
// Each jump it does not reject costs a walk of R and one of W - J, so a function made of n tail
// calls in a chain takes time quadratic in n.
// Two more bounds that only made-up code comes near: after each decision the undecided jumps are
// looked at again, which is quadratic in their number. And rule 8 visits a node of R again each
// time its depth drops, so up to the size of R times the deepest push: 4 s for 48000 words
// written for it, but linear for ordinary code.
// Scratch goes to context.temp_allocator and is not freed here: the caller frees it.
propose :: proc(s: ^blocks.Store, fs: ^facts.Store, entry: u64, entries: map[u64]bool, open: map[u64]bool, rs: ^facts.Read_Set, allocator := context.allocator) -> (guesses: [dynamic]Guess, jumps: [dynamic]u64) {
	guesses = make([dynamic]Guess, allocator)
	jumps = make([dynamic]u64, allocator)
	if entry not_in entries do return

	// Rule 2. The answer depends on no fact, so leaving `rs` empty is right.
	first, ok := blocks.get(s, entry)
	if !ok do return
	first_flow := blocks.flow_of(s, first)
	for e in first_flow.edges[:first_flow.n_edges] do if e.kind == .Jump do return

	whole, _ := walk(s, fs, entry, entries, rs, allocator = context.temp_allocator)
	sort_unique(&whole.jumps, proc(a, b: u64) -> bool { return a < b })
	append(&jumps, ..whole.jumps[:])
	// Rule 3. This also covers "T can be lifted": an address that cannot is an unknown exit.
	if whole.unknown_exit do return
	for c in whole.calls {
		if !c.tail do continue
		is_open, known := open[c.target]
		if is_open || !known do return
	}

	c := code_make(s, fs, whole.instrs[:], entries, rs)
	not_taken := make([]bool, len(c.instrs), context.temp_allocator)
	for n in c.next do if n.kind == .Not_Taken do not_taken[n.to] = true

	// The jumps still to be decided.
	Candidate :: struct {
		site, target: u32, // nodes of c
	}
	pending := make([dynamic]Candidate, context.temp_allocator)
	left_out := make([]bool, len(c.instrs), context.temp_allocator)
	for idx, node in c.instrs {
		if not_taken[node] do continue // rule 4
		// A target from a Jump_Targets fact is a computed jump, mostly a switch case. Also if the fact
		// is on a constant jump (see blocks.flow_in): flow_of still has a target that is not in W.
		if c.computed[node] do continue
		flow := blocks.flow_of(s, idx)
		for e in flow.edges[:flow.n_edges] {
			if e.kind != .Jump || e.target == entry || e.target in entries do continue // rule 1
			append(&pending, Candidate{site = u32(node), target = c.at[e.target]})
			left_out[node] = true
		}
	}
	if len(pending) == 0 do return
	slice.sort_by_with_data(pending[:], proc(a, b: Candidate, data: rawptr) -> bool {
		c := (^Code)(data)
		return code_instr(c, a.site).addr < code_instr(c, b.site).addr
	}, &c)

	// `common` is reached from the entry without any pending jump, so it is part of W - J for
	// each of them, and a T in its span fails rule 7. A decided jump is no longer left out,
	// guess or not: W - J leaves out nothing but J.
	common := part_make(&c)
	jumped_to := make([]bool, len(c.instrs), context.temp_allocator)
	part_add(&common, 0)
	grow_common(&common, left_out, jumped_to)
	decided :: proc(common: ^Part, cand: Candidate, left_out, jumped_to: []bool) {
		left_out[cand.site] = false
		if !common.has[cand.site] do return
		part_add(common, cand.target)
		grow_common(common, left_out, jumped_to)
	}

	reached, rest := part_make(&c), part_make(&c)
	depth := make([]i64, len(c.instrs), context.temp_allocator)
	work := make([dynamic]u32, context.temp_allocator)
	for {
		for grew := true; grew; {
			grew = false
			n := 0
			for cand in pending {
				if in_span(code_instr(&c, cand.target), common.span) {
					decided(&common, cand, left_out, jumped_to)
					grew = true
				} else {
					pending[n] = cand
					n += 1
				}
			}
			resize(&pending, n)
		}
		if len(pending) == 0 do break

		// One that `common` has reached, so that `common` grows by all that is behind it. There always is one, as W is
		// reached from the entry. Which one comes first changes only the work: the answers are about W, not `common`.
		next := 0
		for cand, i in pending do if common.has[cand.site] {
			next = i
			break
		}
		cand := pending[next]
		ordered_remove(&pending, next)
		if is_tail_call(&c, cand.site, cand.target, common.span, &reached, &rest) && !has_computed_jump(&c, &reached) && !releases_stack(&c, &reached, depth, &work) {
			append(&guesses, Guess{site = code_instr(&c, cand.site).addr, target = code_instr(&c, cand.target).addr})
		}
		decided(&common, cand, left_out, jumped_to)
	}
	slice.sort_by(guesses[:], proc(a, b: Guess) -> bool { return a.site < b.site })
	return
}

// Counts the nodes that is_tail_call has walked in this thread, in test builds only.
@(thread_local)
tail_call_steps: int

// Rules 5 to 7 for the jump at node `site` to node `target`. `known` is the span of a part of
// W - J, to give up early. `rest` is scratch, and so is `reached`, but if the result is true it
// is R, starting with the target.
@(private = "file")
is_tail_call :: proc(c: ^Code, site, target: u32, known: [2]u64, reached, rest: ^Part) -> bool {
	jump := code_instr(c, site)
	after := jump.addr + u64(jump.size)
	part_clear(reached)
	part_add(reached, target)
	for i := 0; i < len(reached.nodes); i += 1 {
		node := reached.nodes[i]
		instr := code_instr(c, node)
		if in_span(instr, known) do return false
		if instr.addr == after && node != target do return false
		for n in code_next(c, node) {
			// Seen from T, the function's entry is another function.
			if n.kind == .Jump && n.to == 0 do continue
			part_add(reached, n.to)
		}
	}
	when ODIN_TEST do tail_call_steps += len(reached.nodes)

	part_clear(rest)
	part_add(rest, 0)
	for i := 0; i < len(rest.nodes); i += 1 {
		node := rest.nodes[i]
		for n in code_next(c, node) {
			if n.kind == .Jump && node == site do continue
			part_add(rest, n.to)
		}
	}
	when ODIN_TEST do tail_call_steps += len(rest.nodes)
	// Rule 7, and with it rules 5 and 6: all bytes of an instruction in W - J are in its span.
	// If rule 7 is ever relaxed, the other two need checks of their own.
	for node in reached.nodes do if in_span(code_instr(c, node), rest.span) do return false
	return true
}

// Rule 9.
@(private = "file")
has_computed_jump :: proc(c: ^Code, reached: ^Part) -> bool {
	for node in reached.nodes do if c.computed[node] do return true
	return false
}

// Rule 8 for the code in `reached`, whose first node is where it is entered. True if some path
// may pop more than it pushed. A return may: what it pops at depth 0 is the caller's return
// address. Also true if the stack pointer gets a value that is not itself plus a constant, so a
// function that sets up a frame (`out SPL, r28`) is not told from an epilogue that removes one.
// That needs a real stack analysis.
// `depth` is scratch, one per node: how many bytes the code has pushed at least when it gets
// there. A node is looked at again only if that goes down, and it never goes below 0, so this
// ends also for loops that push or pop. `work` is scratch too.
@(private = "file")
releases_stack :: proc(c: ^Code, reached: ^Part, depth: []i64, work: ^[dynamic]u32) -> bool {
	for node in reached.nodes do depth[node] = max(i64)
	clear(work)
	depth[reached.nodes[0]] = 0
	append(work, reached.nodes[0])
	for len(work) > 0 {
		node := pop(work)
		pushed, known := stack_effect(c.s.fe.arch, blocks.instr_ops(c.s, c.instrs[node]))
		if !known do return true
		before := depth[node]
		after := before + pushed
		if after < 0 && !blocks.flow_of(c.s, c.instrs[node]).is_return do return true
		for n in code_next(c, node) {
			if n.kind == .Jump && n.to == 0 do continue // as in is_tail_call
			// The callee pops the return address that the call pushed. A call to the next
			// instruction that is no call (blocks.flow_in) has a Fallthrough edge: its push counts.
			d := n.kind == .Call_Return ? before : after
			if d >= depth[n.to] do continue
			depth[n.to] = d
			append(work, n.to)
		}
	}
	return false
}

// How many bytes the ops of one instruction push, or pop if it is negative. A call pushes its
// return address, a return pops it. Not `known` if the stack pointer gets a value that is not
// itself plus a constant, also in a part of it only, or if a branch may skip the change.
stack_effect :: proc(a: ^arch.Architecture, ops: []ir.Op) -> (pushed: i64, known: bool) {
	if a.stack_pointer == arch.REG_NONE do return 0, false
	branched := false
	for op in ops {
		if branched && writes_stack_pointer(a, op) do return 0, false
		if op.code == .Branch do branched = true
	}
	offset := stack_offset(a, ops, ir.reg(a.stack_pointer, a.registers[a.stack_pointer].bits)) or_return
	return -offset, true
}

// The value of `o` after `ops` as the distance from the stack pointer before them.
@(private = "file")
stack_offset :: proc(a: ^arch.Architecture, ops: []ir.Op, o: ir.Operand) -> (offset: i64, known: bool) {
	is_sp := o.kind == .Reg && o.reg == a.stack_pointer
	if !is_sp && o.kind != .Temp do return 0, false
	#reverse for op, i in ops {
		if is_sp {
			if !writes_stack_pointer(a, op) do continue
			if op.dst.reg != a.stack_pointer do return 0, false // a part of it, or more
		} else if op.dst.kind != .Temp || op.dst.index != o.index {
			continue
		}
		if op.c.kind != .None do return 0, false // plus a carry
		#partial switch op.code {
		case .Copy:
			return stack_offset(a, ops[:i], op.a)
		case .Add:
			x, y := op.a, op.b
			if ir.is_const(x) do x, y = y, x
			if !ir.is_const(y) do return 0, false
			offset = stack_offset(a, ops[:i], x) or_return
			return offset + ir.sign_extend(y.value, y.bits), true
		case .Sub:
			if !ir.is_const(op.b) do return 0, false
			offset = stack_offset(a, ops[:i], op.a) or_return
			return offset - ir.sign_extend(op.b.value, op.b.bits), true
		}
		return 0, false
	}
	return 0, is_sp
}

@(private = "file")
writes_stack_pointer :: proc(a: ^arch.Architecture, op: ir.Op) -> bool {
	return op.dst.kind == .Reg && arch.root_of(a, op.dst.reg) == arch.root_of(a, a.stack_pointer)
}

// Follows everything in `common` but the jumps left out. Two of those to the same target are
// two ways in, so the target is in W - J for either of them: the second one is followed.
// `jumped_to` holds the targets of the first ones.
@(private = "file")
grow_common :: proc(common: ^Part, left_out, jumped_to: []bool) {
	for common.done < len(common.nodes) {
		node := common.nodes[common.done]
		common.done += 1
		for n in code_next(common.code, node) {
			if n.kind == .Jump && left_out[node] && !jumped_to[n.to] {
				jumped_to[n.to] = true
				continue
			}
			part_add(common, n.to)
		}
	}
}

// The code of a closed function as a graph. Node i is instruction instrs[i], node 0 the entry.
// Searching it needs no fact reads and no maps.
@(private = "file")
Code :: struct {
	s:        ^blocks.Store,
	instrs:   []u32,          // store indices, in the order of the walk
	at:       map[u64]u32,    // address -> node
	next:     [dynamic]Next,
	first:    []int,          // those of node i are next[first[i]:first[i + 1]]
	// Which nodes are computed jumps, or constant ones that blocks.flow_in takes as such.
	computed: []bool,
}

@(private = "file")
Next :: struct {
	to:   u32,
	kind: blocks.Edge_Kind,
}

// `instrs` must be all a walk with the same facts and `entries` gives, without an unknown exit.
@(private = "file")
code_make :: proc(s: ^blocks.Store, fs: ^facts.Store, instrs: []u32, entries: map[u64]bool, rs: ^facts.Read_Set) -> (c: Code) {
	c.s = s
	c.instrs = instrs
	c.at = make(map[u64]u32, context.temp_allocator)
	c.next = make([dynamic]Next, context.temp_allocator)
	c.first = make([]int, len(instrs) + 1, context.temp_allocator)
	c.computed = make([]bool, len(instrs), context.temp_allocator)
	for idx, node in instrs do c.at[s.instrs[idx].addr] = u32(node)
	entry := s.instrs[instrs[0]].addr
	for idx, node in instrs {
		flow, jumps, _ := blocks.flow_in(s, fs, rs, idx, entries)
		c.computed[node] = .Jump in flow.computed
		for e in flow.edges[:flow.n_edges] {
			if e.kind == .Jump && e.target != entry && e.target in entries do continue // a tail call
			append(&c.next, Next{to = c.at[e.target], kind = e.kind})
		}
		for target in jumps {
			if target != entry && target in entries do continue
			append(&c.next, Next{to = c.at[target], kind = .Jump})
		}
		c.first[node + 1] = len(c.next)
	}
	return
}

@(private = "file")
code_instr :: proc(c: ^Code, node: u32) -> blocks.Instr {
	return c.s.instrs[c.instrs[node]]
}

@(private = "file")
code_next :: proc(c: ^Code, node: u32) -> []Next {
	return c.next[c.first[node]:c.first[node + 1]]
}

// A set of nodes that a search fills. `nodes` is also its work list.
@(private = "file")
Part :: struct {
	code:  ^Code,
	has:   []bool,
	nodes: [dynamic]u32,
	done:  int,    // nodes[:done] have been followed (grow_common only)
	span:  [2]u64, // from the first to the last byte of the instructions, as [lo, hi)
}

@(private = "file")
part_make :: proc(c: ^Code) -> (p: Part) {
	p.code = c
	p.has = make([]bool, len(c.instrs), context.temp_allocator)
	p.nodes = make([dynamic]u32, 0, len(c.instrs), context.temp_allocator)
	p.span = {max(u64), 0}
	return
}

@(private = "file")
part_clear :: proc(p: ^Part) {
	for node in p.nodes do p.has[node] = false
	clear(&p.nodes)
	p.span = {max(u64), 0}
}

@(private = "file")
part_add :: proc(p: ^Part, node: u32) {
	if p.has[node] do return
	p.has[node] = true
	append(&p.nodes, node)
	i := code_instr(p.code, node)
	p.span = {min(p.span[0], i.addr), max(p.span[1], i.addr + u64(i.size))}
}

// By bytes, not by start address: an instruction that only overlaps the code is in it too.
@(private = "file")
in_span :: proc(i: blocks.Instr, bytes: [2]u64) -> bool {
	return i.addr < bytes[1] && i.addr + u64(i.size) > bytes[0]
}

// Which functions of `p` can leave to somewhere unknown: those with an unknown exit and those
// that tail-call an open function, also through several tail calls or in a cycle. A plain call
// to an open function does not count, as control comes back from it. A tail call to a function
// missing in `p` counts as open, since nothing is known about it.
// Has a value for every entry in `p`, so that a reader can tell a closed function from a
// missing one. It uses Function.calls and not the call graph, which has no edge for a missing
// function. Scratch goes to context.temp_allocator and is not freed here: the caller frees it.
function_open :: proc(p: ^Program, allocator := context.allocator) -> (open: map[u64]bool) {
	// The tail calls to each function as a linked list. Links are index + 1, 0 ends a list.
	Tail_Call :: struct {
		from, next: int,
	}
	open = make(map[u64]bool, allocator)
	tail_calls := make([dynamic]Tail_Call, context.temp_allocator)
	first := make([]int, len(p.list), context.temp_allocator)
	work := make([dynamic]int, context.temp_allocator)
	for f, fn in p.list {
		is_open := f.unknown_exit
		for c in f.calls {
			if !c.tail do continue
			if to, known := p.index[c.target]; known {
				append(&tail_calls, Tail_Call{from = fn, next = first[to]})
				first[to] = len(tail_calls)
			} else {
				is_open = true
			}
		}
		open[f.entry] = is_open
		if is_open do append(&work, fn)
	}
	for len(work) > 0 {
		to := pop(&work)
		for link := first[to]; link != 0; link = tail_calls[link - 1].next {
			from := tail_calls[link - 1].from
			if open[p.list[from].entry] do continue
			open[p.list[from].entry] = true
			append(&work, from)
		}
	}
	return
}
