package functions

import "core:fmt"
import "core:slice"
import "core:strings"
import "../blocks"
import "../facts"

// The texts holodec.exe prints about functions. They need the results of the last `update`, with
// no fact changed since. Facts are only looked up here, not recorded as read. Lists are in
// address order, so the text is the same on every run. Scratch goes to context.temp_allocator and
// is not freed here: the caller frees it.

// One line about the whole program, without a newline: "; 12 functions (1 from a tail call), 3 do
// not return, 2 shared blocks, 1 recursive SCC".
// - "from a tail call" counts the guessed functions, see is_guessed. The parentheses are left out
//   if there are none.
// - "do not return": the winning No_Return fact says so, whoever added it.
// - "shared blocks" are blocks of the discovery (the ones that are printed) with several owners.
write_summary :: proc(sb: ^strings.Builder, a: ^Analysis, fs: ^facts.Store) {
	guessed, no_return, shared, recursive := 0, 0, 0, 0
	for start in a.discovery.functions {
		if is_guessed(a, fs, start) do guessed += 1
		if f, ok := no_return_fact(fs, start.addr); ok && f.value.(facts.No_Return_Info).no_return do no_return += 1
	}
	for b in a.discovery.blocks do if len(owners(&a.fns, b.start)) > 1 do shared += 1
	for scc in a.graph.sccs do if scc.recursive do recursive += 1

	n := len(a.fns.list)
	fmt.sbprintf(sb, "; %d function%s", n, plural(n))
	if guessed > 0 do fmt.sbprintf(sb, " (%d from %s)", guessed, guessed == 1 ? "a tail call" : "tail calls")
	fmt.sbprintf(sb, ", %d %s not return", no_return, no_return == 1 ? "does" : "do")
	fmt.sbprintf(sb, ", %d shared block%s", shared, plural(shared))
	fmt.sbprintf(sb, ", %d recursive SCC%s", recursive, plural(recursive))
}

// For the label of the function at `entry`: " (no return: Proven)", with the source of the
// winning No_Return fact. Nothing if there is none or if it says "returns".
write_no_return_note :: proc(sb: ^strings.Builder, fs: ^facts.Store, entry: u64) {
	f, ok := no_return_fact(fs, entry)
	if ok && f.value.(facts.No_Return_Info).no_return do fmt.sbprintf(sb, " (no return: %v)", f.source)
}

// The most functions "shared by" names. All unused interrupt vectors can share one handler, and
// that would make a line of over a hundred addresses in the normal output.
@(private = "file")
MAX_SHARED_BY :: 8

// For the label of the discovery's block at `start`: "    ; shared by 0x0028, 0x0100", with the
// entries of the functions it belongs to. Nothing if there is only one. After the first
// MAX_SHARED_BY follows only a count: " and 118 more". For code that is in none: "    ; in no function".
write_shared_by :: proc(sb: ^strings.Builder, a: ^Analysis, start: u64) {
	fns := owners(&a.fns, start)
	if in_no_function(a, start) do strings.write_string(sb, "    ; in no function")
	if len(fns) < 2 do return
	strings.write_string(sb, "    ; shared by ")
	named := min(len(fns), MAX_SHARED_BY)
	for m, i in fns[:named] do write_address(sb, i, a.fns.list[m.fn].entry)
	if len(fns) > named do fmt.sbprintf(sb, " and %d more", len(fns) - named)
}

// Whether the block of the discovery at `start` is in no function. That is so for shared code if every jump into it has
// targets of its own, see blocks.Block.through. It also goes for what is only reached from there, by the targets that a
// fact gives for the computed jump in that code.
in_no_function :: proc(a: ^Analysis, start: u64) -> bool { return len(a.fns.list) > 0 && len(owners(&a.fns, start)) == 0 }

// Whether a block of the discovery is there only because jumps with targets of their own run through it.
// If it ends in the computed jump, that one goes where each of them says, and nothing about it is
// unknown.
only_run_through :: proc(a: ^Analysis, blk: ^blocks.Block) -> bool {
	if !in_no_function(a, blk.start) do return false
	// The code up to the end of the block. It is straight, so it is the same for all that come to this end.
	last := blk.instrs[len(blk.instrs) - 1]
	way := make(map[u32]bool, context.temp_allocator)
	for b in a.discovery.blocks {
		if at, found := slice.linear_search(b.through, last); found do for idx in b.through[:at + 1] do way[idx] = true
	}
	if len(way) == 0 do return false
	// Somebody else who comes there needs the targets. A way can begin in code that belongs to a function: who comes to that
	// part goes on through a jump in there, and for this one the block says itself where it goes.
	for b in a.discovery.blocks {
		if b.instrs[len(b.instrs) - 1] in way do continue
		for e in b.edges {
			to := a.discovery.block_at[e.target] or_continue
			if a.discovery.blocks[to].instrs[0] in way && in_no_function(a, e.target) do return false
		}
	}
	return true
}

// Whether a jump is a tail call. In shared code it can be both: for the function that starts at the
// target it is a loop, for the others a tail call.
Tail_Call :: enum u8 {
	No,
	Yes,
	Except_Target,
}

// For a Jump edge from the instruction at `site` to `target`, over all functions it belongs to.
tail_call :: proc(a: ^Analysis, site, target: u64) -> Tail_Call {
	tail, loop := false, false
	for m in owners(&a.fns, site) {
		f := &a.fns.list[m.fn]
		if f.entry == target {
			loop = true
			continue
		}
		for c in calls_at(f, site) do if c.tail && c.target == target do tail = true
	}
	if !tail do return .No
	return loop ? .Except_Target : .Yes
}

// What tail_call says: nothing, " (tail call)" or " (tail call except in 0x0100)". The exception is
// always `target` itself.
write_tail_call_note :: proc(sb: ^strings.Builder, a: ^Analysis, site, target: u64) {
	switch tail_call(a, site, target) {
	case .No:
	case .Yes:           strings.write_string(sb, " (tail call)")
	case .Except_Target: fmt.sbprintf(sb, " (tail call except in 0x%04x)", target)
	}
}

// One line per function, sorted by entry, for example:
//   ; function 0x0028: 8 blocks, 0x0028-0x00a6; calls 0x0028; recursive
// After the address comes the name in `names`, if there is one. Then, each part only if there is
// something to say:
// - the number of blocks and the byte ranges, end exclusive. The blocks are the function's own.
//   More can be printed for the same code, as another function may jump into the middle of one.
// - the targets of calls and of tail calls, each once.
// - "jumps through": where the shared code begins that jumps with targets of their own go through, see
//   blocks.Block.through. It is no part of the function.
// - "may continue in unknown code": the function has an unknown exit (Function.unknown_exit), so
//   blocks and calls can be missing. Not said again after "could not lift".
// - "recursive": it calls itself. "recursive (with 0x00a6)": it and these reach each other.
// - what the winning No_Return fact says, with its source and note, also if that is "returns".
// - the note of the guess, if it is a guessed function (see is_guessed).
// Lists are never cut off: this is the place to look for all of it.
write_functions :: proc(sb: ^strings.Builder, a: ^Analysis, s: ^blocks.Store, fs: ^facts.Store, names: map[u64]string) {
	guessed := guessed_entries(a, fs, context.temp_allocator)
	for _, fn in a.fns.list do write_function(sb, a, s, fs, names, guessed, fn)
}

// The entries of the guessed functions, see is_guessed. The map is the caller's.
guessed_entries :: proc(a: ^Analysis, fs: ^facts.Store, allocator := context.allocator) -> (guessed: map[u64]bool) {
	guessed = make(map[u64]bool, allocator)
	for start in a.discovery.functions do if is_guessed(a, fs, start) do guessed[start.addr] = true
	return
}

// The line of write_functions for a.fns.list[fn]. `guessed` is from guessed_entries.
write_function :: proc(sb: ^strings.Builder, a: ^Analysis, s: ^blocks.Store, fs: ^facts.Store, names: map[u64]string, guessed: map[u64]bool, fn: int) {
	f := &a.fns.list[fn]
	targets := make([dynamic]u64, context.temp_allocator)
	fmt.sbprintf(sb, "; function 0x%04x", f.entry)
	if name, named := names[f.entry]; named do fmt.sbprintf(sb, " %s", name)
	if len(f.blocks) == 0 {
		fmt.sbprintf(sb, ": no blocks, could not lift 0x%04x", f.entry)
	} else {
		fmt.sbprintf(sb, ": %d block%s, ", len(f.blocks), plural(len(f.blocks)))
		for r, i in ranges(f, s, context.temp_allocator) {
			fmt.sbprintf(sb, "%s0x%04x-0x%04x", i > 0 ? ", " : "", r[0], r[1])
		}
	}

	for tail in ([?]bool{false, true}) {
		clear(&targets)
		for c in f.calls do if c.tail == tail do append(&targets, c.target)
		if len(targets) == 0 do continue
		sort_unique(&targets, proc(a, b: u64) -> bool { return a < b })
		strings.write_string(sb, tail ? "; tail calls " : "; calls ")
		for target, i in targets do write_address(sb, i, target)
	}
	clear(&targets)
	for b in f.blocks do if len(b.through) > 0 do append(&targets, blocks.instr(s, b.through[0]).addr)
	if len(targets) > 0 {
		sort_unique(&targets, proc(a, b: u64) -> bool { return a < b })
		strings.write_string(sb, "; jumps through ")
		for target, i in targets do write_address(sb, i, target)
	}
	if f.unknown_exit && len(f.blocks) > 0 do strings.write_string(sb, "; may continue in unknown code")

	if scc := a.graph.sccs[a.graph.scc_of[fn]]; scc.recursive {
		strings.write_string(sb, "; recursive")
		if scc.count > 1 {
			strings.write_string(sb, " (with ")
			n := 0
			for other in scc_members(&a.graph, scc) {
				if int(other) == fn do continue
				write_address(sb, n, a.fns.list[other].entry)
				n += 1
			}
			strings.write_byte(sb, ')')
		}
	}

	if nr, ok := no_return_fact(fs, f.entry); ok {
		strings.write_string(sb, "; ")
		facts.write_value(sb, nr.value)
		fmt.sbprintf(sb, " (%v", nr.source)
		if nr.note != "" do fmt.sbprintf(sb, ": %s", nr.note)
		strings.write_byte(sb, ')')
	}
	if guessed[f.entry] {
		guess, _ := facts.peek(fs, facts.make_key(.Function_Entry, facts.code(f.entry)))
		fmt.sbprintf(sb, "; guessed (%s)", guess.note)
	}
	strings.write_byte(sb, '\n')
}

// What to tell the user about an error of `update`, without a newline; nothing for .None.
write_update_error :: proc(sb: ^strings.Builder, err: Update_Error) {
	switch err.kind {
	case .None:
	case .Not_Converged:
		strings.write_string(sb, "warning: the user facts contradict each other or the code (for example -noreturn and -noentry on one address); continuing without proven no-return functions and guessed entries")
	case .Tables_Not_Converged:
		strings.write_string(sb, "warning: the targets of the computed jumps kept changing; continuing without any jump table")
	case .Fact:
		fmt.sbprintf(sb, "internal error: the function analysis cannot add a fact about 0x%04x: %v", err.entry, err.fact)
	}
}

// Whether the function is there only because of our guess. The winning fact says so, as `update`
// makes no guess for an address that is an entry for another reason too: another fact, a User
// No_Return fact or a reachable call.
is_guessed :: proc(a: ^Analysis, fs: ^facts.Store, start: blocks.Function_Start) -> bool {
	f, ok := facts.get(fs, start.fact)
	return ok && f.producer == a.guesser
}

@(private = "file")
no_return_fact :: proc(fs: ^facts.Store, entry: u64) -> (facts.Fact, bool) {
	return facts.peek(fs, facts.make_key(.No_Return, facts.function(entry)))
}

// Item `i` of a list.
@(private = "file")
write_address :: proc(sb: ^strings.Builder, i: int, addr: u64) {
	fmt.sbprintf(sb, "%s0x%04x", i > 0 ? ", " : "", addr)
}

@(private = "file")
plural :: proc(n: int) -> string { return n == 1 ? "" : "s" }
