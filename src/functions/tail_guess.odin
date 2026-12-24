package functions

import "core:slice"
import "../blocks"
import "../facts"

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
//
// The result changes only with
// - the facts recorded in `rs`: those the walk of W reads, as all other code looked at is part
//   of W. No Function_Entry fact is among them, so the guesses can be added as Function_Entry
//   facts derived from `rs`.
// - whether `entry` is in `entries`.
// - for each address in `jumps`, whether it is in `entries` and what `open` says about it.
//   These are the targets of all jumps in W, sorted and unique. The caller must compare them,
//   as neither parameter is a fact read. Function.jumps is not enough: the function ends at a
//   guessed entry, W goes on. `jumps` is also complete if there are no guesses, as a new entry
//   can cut off what prevents them. It is empty if the answer depends on none of them: for an
//   `entry` that is not in `entries`, cannot be lifted, or is a stub.
//
// Cost: walking W once, then searches in it that take no more memory. The code reached without
// the jumps still to be decided grows with every decision, so all these steps together are one
// walk. It rejects most jumps inside a function. Each jump it does not reject costs a walk of R
// and one of W - J, so a function made of n tail calls in a chain takes time quadratic in n.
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
		// flow_of, not flow_in: a target from a Jump_Targets fact is a computed jump, mostly a
		// switch case.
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

		cand := pending[0]
		ordered_remove(&pending, 0)
		if is_tail_call(&c, cand.site, cand.target, common.span, &reached, &rest) {
			append(&guesses, Guess{site = code_instr(&c, cand.site).addr, target = code_instr(&c, cand.target).addr})
		}
		decided(&common, cand, left_out, jumped_to)
	}
	return
}

// Rules 5 to 7 for the jump at node `site` to node `target`. `known` is the span of a part of
// W - J, to give up early. `reached` and `rest` are scratch.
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

	part_clear(rest)
	part_add(rest, 0)
	for i := 0; i < len(rest.nodes); i += 1 {
		node := rest.nodes[i]
		for n in code_next(c, node) {
			if n.kind == .Jump && node == site do continue
			part_add(rest, n.to)
		}
	}
	// Rule 7, and with it rules 5 and 6: all bytes of an instruction in W - J are in its span.
	// If rule 7 is ever relaxed, the other two need checks of their own.
	for node in reached.nodes do if in_span(code_instr(c, node), rest.span) do return false
	return true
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
	s:      ^blocks.Store,
	instrs: []u32,          // store indices, in the order of the walk
	at:     map[u64]u32,    // address -> node
	next:   [dynamic]Next,
	first:  []int,          // those of node i are next[first[i]:first[i + 1]]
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
	for idx, node in instrs do c.at[s.instrs[idx].addr] = u32(node)
	entry := s.instrs[instrs[0]].addr
	for idx, node in instrs {
		flow, jumps, _ := blocks.flow_in(s, fs, rs, idx)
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
