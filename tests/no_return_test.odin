package tests

import "core:fmt"
import "core:math/rand"
import "core:reflect"
import "core:slice"
import "core:strings"
import "core:testing"
import "../src/avr"
import "../src/blocks"
import "../src/facts"
import "../src/functions"

// Proven No_Return facts derived by functions.update: hand-assembled programs at BASE (0x100),
// the compiled fibonacci programs, and random programs against a brute-force solution.

Claim_Prog :: struct {
	f:  Fixture,
	fs: facts.Store,
	a:  functions.Analysis,
}

// `x` must not move afterwards: the fixture's store points into it.
claim_prog_init :: proc(t: ^testing.T, x: ^Claim_Prog, words: []u16, seeds: []u64, base := BASE, loc := #caller_location) {
	fixture_init(&x.f, words, base = base)
	facts.store_init(&x.fs)
	functions.analysis_init(&x.a, &x.fs)
	for addr in seeds {
		_, err := facts.add(&x.fs, facts.make_key(.Function_Entry, facts.code(addr)), facts.Entry_Info{is_entry = true}, .Binary_Metadata)
		testing.expect_value(t, err, facts.Error.None, loc = loc)
	}
}

claim_prog_destroy :: proc(x: ^Claim_Prog) {
	functions.analysis_destroy(&x.a)
	facts.store_destroy(&x.fs)
	fixture_destroy(&x.f)
}

@(private = "file")
RET :: u16(0x9508)
@(private = "file")
NOP :: u16(0x0000)
@(private = "file")
IJMP :: u16(0x9409)
@(private = "file")
ICALL :: u16(0x9509)
@(private = "file")
UNLIFTABLE :: u16(0xFFFF)

@(private = "file")
rcall :: proc(at, to: u64) -> u16 { return 0xD000 | u16((i64(to) - i64(at) - 2) / 2) & 0xFFF }
@(private = "file")
rjmp :: proc(at, to: u64) -> u16 { return 0xC000 | u16((i64(to) - i64(at) - 2) / 2) & 0xFFF }
@(private = "file")
brne :: proc(at, to: u64) -> u16 { return 0xF401 | (u16((i64(to) - i64(at) - 2) / 2) & 0x7F) << 3 }

no_return_key :: proc(entry: u64) -> facts.Key {
	return facts.make_key(.No_Return, facts.function(entry))
}

user_says :: proc(t: ^testing.T, x: ^Claim_Prog, entry: u64, no_return: bool, loc := #caller_location) -> facts.Fact_Id {
	id, err := facts.set_user(&x.fs, no_return_key(entry), facts.No_Return_Info{no_return = no_return})
	testing.expect_value(t, err, facts.Error.None, loc = loc)
	return id
}

@(private = "file")
wins_no_return :: proc(fs: ^facts.Store, entry: u64) -> bool {
	f, ok := facts.peek(fs, no_return_key(entry))
	return ok && f.value.(facts.No_Return_Info).no_return
}

// The id of the analysis's claim on `entry`, disabled ones included; 0 if there is none.
claim_id :: proc(x: ^Claim_Prog, entry: u64) -> facts.Fact_Id {
	for id in facts.facts_of(&x.fs, no_return_key(entry)) {
		f, _ := facts.get(&x.fs, id)
		if f.producer == x.a.producer && f.state != .Retracted do return id
	}
	return 0
}

// update succeeds, and everything it leaves behind is right (update_checked).
settle :: proc(t: ^testing.T, x: ^Claim_Prog, loc := #caller_location) {
	testing.expect_value(t, update_checked(t, x, loc), functions.Update_Error{}, loc = loc)
}

// An update that may fail to converge. Either way its results must agree with the facts and be
// what a new analysis of the same input facts, with the same `no_guesses`, gives. `built` must say
// what was built, and the guessed entries must be the right ones.
update_checked :: proc(t: ^testing.T, x: ^Claim_Prog, loc := #caller_location) -> functions.Update_Error {
	before := make(map[u64]int, context.temp_allocator)
	for f in x.a.fns.list do before[f.entry] = f.builds
	err := functions.update(&x.a, &x.f.store, &x.fs)
	if err.kind == .Fact do return err
	built := make([dynamic]u64, context.temp_allocator)
	for f in x.a.fns.list {
		// Dropped and added again within the update, a function starts at 1 again.
		again := f.builds <= before[f.entry] && slice.contains(x.a.built[:], f.entry)
		if again || f.entry not_in before || f.builds != before[f.entry] do append(&built, f.entry)
	}
	testing.expectf(t, slice.equal(x.a.built[:], built[:]), "built is %x, but %x were built", x.a.built[:], built[:], loc = loc)
	testing.expect(t, !facts.is_stale(&x.fs, &x.a.discovery.reads), "discovery is stale", loc = loc)
	testing.expect_value(t, len(x.a.fns.list), len(x.a.discovery.functions), loc = loc)
	testing.expect_value(t, len(x.a.graph.scc_of), len(x.a.fns.list), loc = loc)
	for &f in x.a.fns.list {
		testing.expectf(t, !facts.is_stale(&x.fs, &f.reads), "function 0x%x is stale", f.entry, loc = loc)
		can_return := f.returns || f.unknown_exit
		for c in f.calls do if c.tail && !wins_no_return(&x.fs, c.target) do can_return = true
		claimed := claim_id(x, f.entry) != 0
		if err.kind == .Not_Converged do testing.expectf(t, !claimed, "function 0x%x has a claim", f.entry, loc = loc)
		else do testing.expectf(t, claimed == !can_return, "function 0x%x: claimed is %v, but can return is %v", f.entry, claimed, can_return, loc = loc)
	}

	fresh: Claim_Prog
	defer claim_prog_destroy(&fresh)
	blocks.store_init(&fresh.f.store, &x.f.fe)
	copy_input_facts(t, &fresh.fs, &x.fs, loc)
	functions.analysis_init(&fresh.a, &fresh.fs)
	fresh.a.no_guesses = x.a.no_guesses
	testing.expect_value(t, functions.update(&fresh.a, &fresh.f.store, &fresh.fs), err, loc = loc)
	if x.a.no_guesses {
		// Not even one that was retracted again: this is what never guessing gives.
		for f in fresh.fs.facts do testing.expect(t, f.producer != fresh.a.guesser, "a guess was made", loc = loc)
	}
	expect_same_results(t, x, &fresh, loc)
	expect_right_guesses(t, x, err.kind == .None, loc)
	return err
}

// The guesses in the store are the ones the definition asks for: those `propose` gives for every
// function there is without them. If update did not converge or guesses are switched off, there
// are none.
@(private = "file")
expect_right_guesses :: proc(t: ^testing.T, x: ^Claim_Prog, converged: bool, loc := #caller_location) {
	want := make([dynamic]string, context.temp_allocator)
	if converged && !x.a.no_guesses {
		// The same facts, but the claims as input and no guesses.
		y: Claim_Prog
		defer claim_prog_destroy(&y)
		blocks.store_init(&y.f.store, &x.f.fe)
		copy_input_facts(t, &y.fs, &x.fs, loc)
		for f in x.fs.facts {
			if f.producer != x.a.producer || f.state == .Retracted do continue
			_, err := facts.add(&y.fs, f.key, f.value, f.source)
			testing.expect_value(t, err, facts.Error.None, loc = loc)
		}
		d := blocks.discover_facts(&y.f.store, &y.fs)
		defer blocks.discovery_destroy(&d)
		p := functions.compose(&d, &y.f.store, &y.fs)
		defer functions.program_destroy(&p)
		entries := functions.known_entries(&d, context.temp_allocator)
		open := functions.function_open(&p, context.temp_allocator)
		for f in p.list {
			reads: facts.Read_Set
			facts.read_set_init(&reads, context.temp_allocator)
			guesses, _ := functions.propose(&y.f.store, &y.fs, f.entry, entries, open, &reads, context.temp_allocator)
			for g in guesses do append(&want, fmt.tprintf("0x%x: tail call from 0x%04x", g.target, g.site))
		}
	}
	got := make([dynamic]string, context.temp_allocator)
	for f in guess_facts(x) do append(&got, fmt.tprintf("0x%x: %s", f.key.subject.addr, f.note))
	slice.sort(want[:])
	slice.sort(got[:])
	testing.expectf(t, slice.equal(got[:], want[:]), "guesses %v, want %v", got, want, loc = loc)
}

// The facts for guessed entries, disabled ones included, in the order they were added.
guess_facts :: proc(x: ^Claim_Prog) -> []facts.Fact {
	list := make([dynamic]facts.Fact, context.temp_allocator)
	for f in x.fs.facts do if f.producer == x.a.guesser && f.state != .Retracted do append(&list, f)
	return list[:]
}

// Fills the new store `to` with everything in `from` that no analysis derived.
@(private = "file")
copy_input_facts :: proc(t: ^testing.T, to, from: ^facts.Store, loc := #caller_location) {
	facts.store_init(to)
	for source in facts.Source do facts.set_source_enabled(to, source, facts.source_enabled(from, source))
	for f in from.facts {
		if f.producer != 0 || f.state == .Retracted do continue
		id, err := facts.add(to, f.key, f.value, f.source, f.note)
		testing.expect_value(t, err, facts.Error.None, loc = loc)
		if f.source == .User && f.state == .Disabled do facts.disable(to, id)
	}
	for sup in facts.suppressions(from, context.temp_allocator) do facts.suppress(to, sup.key, sup.source)
}

// update does not converge: the results are valid and without claims, and the next update
// returns them again without a new search.
expect_fallback :: proc(t: ^testing.T, x: ^Claim_Prog, loc := #caller_location) {
	testing.expect_value(t, update_checked(t, x, loc), functions.Update_Error{kind = .Not_Converged}, loc = loc)
	expect_claims(t, x, {}, loc)
	discoveries, generation := x.a.discoveries, x.fs.generation
	testing.expect_value(t, update_checked(t, x, loc), functions.Update_Error{kind = .Not_Converged}, loc = loc)
	testing.expect_value(t, x.a.discoveries, discoveries, loc = loc)
	testing.expect_value(t, x.fs.generation, generation, loc = loc)
	testing.expect_value(t, len(x.a.built), 0, loc = loc)
}

// Whether two analyses have the same results, compared as expect_same_results says.
@(private = "file")
same_results :: proc(x, y: ^Claim_Prog) -> bool {
	same_instrs :: proc(x, y: ^Claim_Prog, a, b: []u32) -> bool {
		if len(a) != len(b) do return false
		for idx, i in a do if x.f.store.instrs[idx].addr != y.f.store.instrs[b[i]].addr do return false
		return true
	}
	same_blocks :: proc(x, y: ^Claim_Prog, a, b: []blocks.Block) -> bool {
		if len(a) != len(b) do return false
		for p, i in a {
			q := b[i]
			if p.start != q.start || p.call != q.call || p.unresolved != q.unresolved do return false
			if p.is_return != q.is_return || p.lift_failed != q.lift_failed do return false
			if !slice.equal(p.edges[:], q.edges[:]) || !slice.equal(p.call_targets[:], q.call_targets[:]) do return false
			if !same_instrs(x, y, p.instrs[:], q.instrs[:]) do return false
		}
		return true
	}
	same_reads :: proc(x, y: ^Claim_Prog, a, b: ^facts.Read_Set) -> bool {
		if a.kinds != b.kinds || a.user_kinds != b.user_kinds || len(a.points) != len(b.points) do return false
		for key, id in a.points {
			other := b.points[key] or_return
			f, _ := facts.get(&x.fs, id)
			g, _ := facts.get(&y.fs, other)
			// reflect.equal does not look into a union that has a slice in it.
			v, w := reflect.get_union_variant(f.value), reflect.get_union_variant(g.value)
			if f.source != g.source || !reflect.equal(v, w, including_indirect_array_recursion = true) do return false
		}
		return true
	}
	same_guesses :: proc(a, b: []facts.Fact) -> bool {
		if len(a) != len(b) do return false
		// The order they were added in can differ. Entry and note together are unique.
		less :: proc(f, g: facts.Fact) -> bool {
			return f.key.subject.addr < g.key.subject.addr || (f.key == g.key && f.note < g.note)
		}
		slice.sort_by(a, less)
		slice.sort_by(b, less)
		for f, i in a do if f.key != b[i].key || f.source != b[i].source || f.state != b[i].state || f.note != b[i].note do return false
		return true
	}

	d, e := &x.a.discovery, &y.a.discovery
	if !same_blocks(x, y, d.blocks[:], e.blocks[:]) || !same_reads(x, y, &d.reads, &e.reads) do return false
	if !slice.equal(d.failed[:], e.failed[:]) || !slice.equal(d.overlaps[:], e.overlaps[:]) do return false
	if len(d.functions) != len(e.functions) do return false
	for start, i in d.functions {
		if start.addr != e.functions[i].addr || start.call_target != e.functions[i].call_target do return false
	}

	p, q := &x.a.fns, &y.a.fns
	if len(p.list) != len(q.list) || !slice.equal(p.members[:], q.members[:]) do return false
	for &f, fn in p.list {
		g := &q.list[fn]
		if f.entry != g.entry || f.returns != g.returns || f.unknown_exit != g.unknown_exit do return false
		if (claim_id(x, f.entry) != 0) != (claim_id(y, f.entry) != 0) do return false
		if !slice.equal(f.calls[:], g.calls[:]) || !slice.equal(f.jumps[:], g.jumps[:]) do return false
		if !same_instrs(x, y, f.instrs[:], g.instrs[:]) || !same_blocks(x, y, f.blocks[:], g.blocks[:]) do return false
		if !same_reads(x, y, &f.reads, &g.reads) do return false
		for program in ([]^functions.Program{p, q}) {
			at, indexed := program.index[f.entry]
			if !indexed || at != fn do return false
			for b, i in f.blocks do if program.list[fn].block_at[b.start] != i do return false
		}
	}

	if !same_guesses(guess_facts(x), guess_facts(y)) do return false
	g, h := &x.a.graph, &y.a.graph
	return slice.equal(g.edges[:], h.edges[:]) && slice.equal(g.first[:], h.first[:]) &&
		slice.equal(g.scc_of[:], h.scc_of[:]) && slice.equal(g.sccs[:], h.sccs[:]) && slice.equal(g.members[:], h.members[:])
}

// Two analyses of the same instructions have the same results. Instructions are compared by
// address: the stores may have lifted them in a different order. A fact read is compared by what
// it says, as the ids of claims differ.
expect_same_results :: proc(t: ^testing.T, x, y: ^Claim_Prog, loc := #caller_location) {
	// The text is only for the message: the random tests compare thousands of results.
	if same_results(x, y) do return
	describe :: proc(x: ^Claim_Prog) -> string {
		sb := strings.builder_make(context.temp_allocator)
		write_blocks :: proc(sb: ^strings.Builder, x: ^Claim_Prog, list: []blocks.Block) {
			for b in list {
				fmt.sbprintf(sb, "  block 0x%x:", b.start)
				for idx in b.instrs do fmt.sbprintf(sb, " 0x%x", x.f.store.instrs[idx].addr)
				fmt.sbprintfln(sb, " %v call %v %x %v %v %v", b.edges[:], b.call, b.call_targets[:], b.unresolved, b.is_return, b.lift_failed)
			}
		}
		write_reads :: proc(sb: ^strings.Builder, x: ^Claim_Prog, rs: ^facts.Read_Set) {
			keys := make([dynamic]facts.Key, context.temp_allocator)
			for key in rs.points do append(&keys, key)
			slice.sort_by(keys[:], facts.key_less)
			fmt.sbprintf(sb, "  reads %v %v", rs.kinds, rs.user_kinds)
			for key in keys {
				f, _ := facts.get(&x.fs, rs.points[key])
				fmt.sbprintf(sb, ", %v 0x%x: %v %v", key.kind, key.subject.addr, f.source, f.value)
			}
			fmt.sbprintln(sb)
		}
		d := &x.a.discovery
		write_blocks(&sb, x, d.blocks[:])
		write_reads(&sb, x, &d.reads)
		for start in d.functions do fmt.sbprintf(&sb, "0x%x %v, ", start.addr, start.call_target)
		fmt.sbprintfln(&sb, "failed %x, overlaps %x", d.failed[:], d.overlaps[:])
		for &f, fn in x.a.fns.list {
			at, indexed := x.a.fns.index[f.entry]
			fmt.sbprintfln(&sb, "function 0x%x: calls %v, jumps %x, returns %v, unknown exit %v, claimed %v, index %v", f.entry, f.calls[:], f.jumps[:], f.returns, f.unknown_exit, claim_id(x, f.entry) != 0, indexed && at == fn)
			fmt.sbprint(&sb, "  members")
			for idx in f.instrs do fmt.sbprintf(&sb, " 0x%x", x.f.store.instrs[idx].addr)
			fmt.sbprintln(&sb)
			for b, i in f.blocks do if f.block_at[b.start] != i do fmt.sbprintfln(&sb, "  block_at is wrong for 0x%x", b.start)
			write_blocks(&sb, x, f.blocks[:])
			write_reads(&sb, x, &f.reads)
		}
		guesses := make([dynamic]string, context.temp_allocator)
		for f in guess_facts(x) do append(&guesses, fmt.tprintf("0x%x %v %v: %s", f.key.subject.addr, f.source, f.state, f.note))
		slice.sort(guesses[:]) // the order they were added in can differ
		fmt.sbprintfln(&sb, "guesses %v", guesses)
		fmt.sbprintfln(&sb, "members %v", x.a.fns.members[:])
		g := &x.a.graph
		fmt.sbprintfln(&sb, "graph %v %v %v %v %v", g.edges[:], g.first[:], g.scc_of[:], g.sccs[:], g.members[:])
		return strings.to_string(sb)
	}
	a, b := describe(x), describe(y)
	// The whole text can be long, so only the first line that differs is shown.
	lines_b := strings.split_lines(b, context.temp_allocator)
	for line, i in strings.split_lines(a, context.temp_allocator) {
		other := i < len(lines_b) ? lines_b[i] : ""
		if line == other do continue
		testing.expectf(t, false, "the results differ in line %d:\n%s\n%s", i + 1, line, other, loc = loc)
		return
	}
	testing.expect(t, false, "the results differ in length or in something that is not printed", loc = loc)
}

// The analysis claims exactly the functions in `want` (sorted), whether or not the claims win.
expect_claims :: proc(t: ^testing.T, x: ^Claim_Prog, want: []u64, loc := #caller_location) {
	got := make([dynamic]u64, context.temp_allocator)
	for f in x.fs.facts {
		if f.producer != x.a.producer || f.state == .Retracted do continue
		testing.expect_value(t, f.source, facts.Source.Proven, loc = loc)
		testing.expect_value(t, f.note, "no reachable return", loc = loc)
		testing.expect_value(t, f.value.(facts.No_Return_Info).no_return, true, loc = loc)
		append(&got, f.key.subject.addr)
	}
	slice.sort(got[:])
	testing.expectf(t, slice.equal(got[:], want), "claims on %x, want %x", got, want, loc = loc)
}

expect_entries :: proc(t: ^testing.T, x: ^Claim_Prog, want: []u64, loc := #caller_location) {
	got := make([dynamic]u64, context.temp_allocator)
	for f in x.a.fns.list do append(&got, f.entry)
	testing.expectf(t, slice.equal(got[:], want), "functions %x, want %x", got, want, loc = loc)
}

@(private = "file")
has_block :: proc(x: ^Claim_Prog, start: u64) -> bool {
	return start in x.a.discovery.block_at
}

// 0x100  A: rcall E
// 0x102     nop
// 0x104     ret
// 0x106  E: rjmp E
@(private = "file")
CALLS_ENDLESS_LOOP := [?]u16{0xD002, NOP, RET, 0xCFFF}

@(test)
no_return_endless_loop_is_proven :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, CALLS_ENDLESS_LOOP[:], {0x100})
	defer claim_prog_destroy(&x)

	// What a plain discovery lifts; the analysis must not lift more.
	first := blocks.discover_facts(&x.f.store, &x.fs)
	testing.expect(t, 0x102 in first.block_at)
	blocks.discovery_destroy(&first)
	lifted := len(x.f.store.instrs)

	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x106})
	for entry in ([]u64{0x100, 0x106}) {
		f, ok := facts.peek(&x.fs, no_return_key(entry))
		testing.expect(t, ok && f.producer == x.a.producer, "the claim does not win")
	}
	testing.expect_value(t, len(x.f.store.instrs), lifted)
	testing.expect(t, x.a.discoveries >= 2)

	call := x.a.discovery.blocks[x.a.discovery.block_at[0x100]]
	testing.expect_value(t, len(call.edges), 0) // no Call_Return
	testing.expect_value(t, call.call.? or_else 0, 0x106)
	testing.expect(t, !has_block(&x, 0x102))
	testing.expect_value(t, len(x.a.fns.list[0].instrs), 1)
}

@(test)
no_return_second_update_changes_nothing :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, CALLS_ENDLESS_LOOP[:], {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	discoveries, generation, count := x.a.discoveries, x.fs.generation, len(x.fs.facts)
	settle(t, &x)
	testing.expect_value(t, x.a.discoveries, discoveries)
	testing.expect_value(t, x.fs.generation, generation)
	testing.expect_value(t, len(x.fs.facts), count)
}

@(test)
no_return_through_tail_call :: proc(t: ^testing.T) {
	// 0x100  A: rjmp T
	// 0x102  T: rjmp T, or ret
	for returns in ([]bool{false, true}) {
		x: Claim_Prog
		claim_prog_init(t, &x, {rjmp(0x100, 0x102), returns ? RET : rjmp(0x102, 0x102)}, {0x100, 0x102})
		defer claim_prog_destroy(&x)
		settle(t, &x)
		testing.expect_value(t, len(x.a.fns.list[0].calls), 1) // it is a tail call
		if returns do expect_claims(t, &x, {})
		else do expect_claims(t, &x, {0x100, 0x102})
	}
}

// 0x100  F: rcall G
// 0x102     ret
// 0x104  G: rcall F
// 0x106     ret
@(private = "file")
NO_EXIT_PAIR := [?]u16{0xD001, RET, 0xDFFD, RET}

@(test)
no_return_mutual_recursion_without_exit :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, NO_EXIT_PAIR[:], {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x104})
	testing.expect(t, !has_block(&x, 0x102) && !has_block(&x, 0x106))
}

@(test)
no_return_mutual_recursion_with_exit :: proc(t: ^testing.T) {
	// 0x100  F: rcall G
	// 0x102     ret
	// 0x104  G: brne L
	// 0x106     rcall F
	// 0x108  L: ret
	x: Claim_Prog
	claim_prog_init(t, &x, {rcall(0x100, 0x104), RET, brne(0x104, 0x108), rcall(0x106, 0x100), RET}, {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_claims(t, &x, {})
}

@(test)
no_return_recursion_without_exit_calls_itself :: proc(t: ^testing.T) {
	// 0x100  rcall 0x100
	// 0x102  ret
	x: Claim_Prog
	claim_prog_init(t, &x, {rcall(0x100, 0x100), RET}, {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_claims(t, &x, {0x100})
}

// A ring of functions that each call the next one, and only the last one returns without that. The
// answer has to go all the way around, in either direction, but no function may be walked more
// than twice for it: once at first and once when its callee turns out to return.
//   f(i): nop; rcall f(i +- 1); ret     the last one: brne over the rcall
@(test)
no_return_long_ring_is_walked_twice :: proc(t: ^testing.T) {
	N :: 500
	for forward in ([?]bool{true, false}) {
		last := forward ? N - 1 : 0
		words: [3 * N]u16
		for i in 0 ..< N {
			at := BASE + 6 * u64(i)
			callee := (forward ? i + 1 : i + N - 1) % N
			words[3 * i] = i == last ? brne(at, at + 4) : NOP
			words[3 * i + 1] = rcall(at + 2, BASE + 6 * u64(callee))
			words[3 * i + 2] = RET
		}
		x: Claim_Prog
		claim_prog_init(t, &x, words[:], {BASE})
		defer claim_prog_destroy(&x)
		testing.expect_value(t, functions.update(&x.a, &x.f.store, &x.fs), functions.Update_Error{})
		expect_claims(t, &x, {})
		testing.expect_value(t, len(x.a.fns.list), N)
		testing.expect_value(t, len(x.a.solutions), 1)
		for _, sol in x.a.solutions do testing.expectf(t, sol.walks <= 2 * N, "forward %v: %d walks for %d functions", forward, sol.walks, N)
	}
}

// One function with many callees in its SCC is walked again once for each of them, however often
// it has waited for the same ones. H never returns, all f(i) do.
//   H:    N times: brne over the next two; rcall f(i); rjmp .     then: rjmp .
//   f(i): brne over the rcall; rcall H; ret
@(test)
no_return_many_callees_are_walked_once_each :: proc(t: ^testing.T) {
	N :: 16
	words: [6 * N + 1]u16
	h := BASE + 6 * N // behind the f(i): the solver starts with the highest address
	for i in 0 ..< N {
		f := BASE + 6 * u64(i)
		words[3 * i] = brne(f, f + 4)
		words[3 * i + 1] = rcall(f + 2, h)
		words[3 * i + 2] = RET
		at := h + 6 * u64(i)
		words[3 * (N + i)] = brne(at, at + 6)
		words[3 * (N + i) + 1] = rcall(at + 2, f)
		words[3 * (N + i) + 2] = rjmp(at + 4, at + 4)
	}
	words[6 * N] = rjmp(h + 6 * N, h + 6 * N)
	x: Claim_Prog
	claim_prog_init(t, &x, words[:], {h})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_claims(t, &x, {h})
	testing.expect_value(t, len(x.a.solutions), 1)
	// H once and once more per callee; each f(i) once, as H does not return.
	for _, sol in x.a.solutions do testing.expectf(t, sol.walks <= 2 * N + 1, "%d walks for %d functions", sol.walks, N + 1)
}

@(test)
no_return_unknown_exits_block_claims :: proc(t: ^testing.T) {
	// 0x100  A: ijmp, or an instruction that cannot be lifted, or a call that runs into one,
	//           or an icall (assumed to return) before an endless loop
	Case :: struct {
		words:  [3]u16,
		claims: []u64,
	}
	cases := [?]Case{
		{{IJMP, RET, RET}, {}},
		{{UNLIFTABLE, RET, RET}, {}},
		{{NOP, UNLIFTABLE, RET}, {}},
		{{ICALL, UNLIFTABLE, RET}, {}},
		{{ICALL, rjmp(0x102, 0x102), RET}, {0x100}},
	}
	for &c in cases {
		x: Claim_Prog
		claim_prog_init(t, &x, c.words[:], {0x100})
		defer claim_prog_destroy(&x)
		settle(t, &x)
		expect_claims(t, &x, c.claims)
	}
}

// An empty complete target list says nothing about where the jump goes, although the block is
// not `indirect` then.
@(test)
no_return_empty_jump_targets_block_claims :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, {IJMP}, {0x100})
	defer claim_prog_destroy(&x)
	key := facts.make_key(.Jump_Targets, facts.code(0x100))
	_, err := facts.set_user(&x.fs, key, facts.Targets{complete = true})
	testing.expect_value(t, err, facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {})
	_, err = facts.set_user(&x.fs, key, facts.Targets{addrs = {0x100}, complete = true})
	testing.expect_value(t, err, facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {0x100})
}

@(test)
no_return_user_fact_fixes_scc_member :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, NO_EXIT_PAIR[:], {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	user := user_says(t, &x, 0x100, false)
	settle(t, &x)
	expect_claims(t, &x, {})
	g := x.a.discovery.blocks[x.a.discovery.block_at[0x104]]
	testing.expect(t, slice.contains(g.edges[:], blocks.Edge{.Call_Return, 0x106}), "G's call to F lost its Call_Return")

	testing.expect_value(t, facts.disable(&x.fs, user), facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x104})
}

@(test)
no_return_user_fact_overrules_own_code :: proc(t: ^testing.T) {
	// 0x100  A: rcall B
	// 0x102     ret
	// 0x104  B: ret
	{
		x: Claim_Prog
		claim_prog_init(t, &x, {rcall(0x100, 0x104), RET, RET}, {0x100})
		defer claim_prog_destroy(&x)
		user_says(t, &x, 0x104, true)
		settle(t, &x)
		expect_claims(t, &x, {0x100}) // not B, its code returns
	}
	// The other way round the claim stays as the overruled fact, with its id.
	x: Claim_Prog
	claim_prog_init(t, &x, CALLS_ENDLESS_LOOP[:], {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	id := claim_id(&x, 0x106)
	user_says(t, &x, 0x106, false)
	settle(t, &x)
	expect_claims(t, &x, {0x106})
	testing.expect_value(t, claim_id(&x, 0x106), id)
	testing.expect(t, has_block(&x, 0x102))
}

// -returns on the endless loop: the claim on it stays as the overruled fact, but the one on its
// caller goes, and the code after the call is back.
@(test)
no_return_user_returns_flag_overrides_claim :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, CALLS_ENDLESS_LOOP[:], {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x106})
	flag, err := facts.fact_from_flag("-returns=0x106")
	testing.expect_value(t, err, facts.Cli_Error.None)
	_, ferr := facts.apply_flag(&x.fs, flag)
	testing.expect_value(t, ferr, facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {0x106})
	testing.expect(t, has_block(&x, 0x102))
	sb := strings.builder_make(context.temp_allocator)
	facts.explain(&x.fs, no_return_key(0x106), &sb)
	testing.expect_value(t, strings.to_string(sb), "No_Return function 0x0106: User says returns (command line); overrides Proven does not return (no reachable return)")
}

@(test)
no_return_claims_go_with_the_producer :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, CALLS_ENDLESS_LOOP[:], {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)

	n, err := facts.retract_by_producer(&x.fs, x.a.producer)
	testing.expect_value(t, n, 2)
	testing.expect_value(t, err, facts.Error.None)
	expect_claims(t, &x, {})
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x106})

	// Nobody calls A, so nobody reads its claim and nothing is stale without it.
	testing.expect_value(t, facts.retract(&x.fs, claim_id(&x, 0x100)), facts.Error.None)
	testing.expect(t, !facts.is_stale(&x.fs, &x.a.discovery.reads))
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x106})

	facts.set_source_enabled(&x.fs, .Proven, false)
	settle(t, &x)
	plain: facts.Store
	facts.store_init(&plain)
	defer facts.store_destroy(&plain)
	d := discover_from(t, &x.f, &plain, {0x100})
	defer blocks.discovery_destroy(&d)
	expect_same_blocks(t, &x.a.discovery, &d)
	count := len(x.fs.facts)
	settle(t, &x)
	testing.expect_value(t, len(x.fs.facts), count)

	facts.set_source_enabled(&x.fs, .Proven, true)
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x106})
	testing.expect(t, !has_block(&x, 0x102))
}

@(private = "file")
expect_same_blocks :: proc(t: ^testing.T, got, want: ^blocks.Discovery, loc := #caller_location) {
	if !testing.expect_value(t, len(got.blocks), len(want.blocks), loc = loc) do return
	for w, i in want.blocks {
		g := got.blocks[i]
		testing.expect_value(t, g.start, w.start, loc = loc)
		testing.expectf(t, slice.equal(g.instrs[:], w.instrs[:]), "block 0x%x: instructions differ", w.start, loc = loc)
		testing.expectf(t, slice.equal(g.edges[:], w.edges[:]), "block 0x%x: edges differ", w.start, loc = loc)
	}
}

@(test)
no_return_suppressed_claim_is_kept :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, CALLS_ENDLESS_LOOP[:], {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	id := claim_id(&x, 0x106)
	testing.expect_value(t, facts.disable(&x.fs, id), facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {0x106}) // E's own; without it A returns
	testing.expect_value(t, claim_id(&x, 0x106), id)
	testing.expect(t, has_block(&x, 0x102))
	count := len(x.fs.facts)
	settle(t, &x)
	testing.expect_value(t, len(x.fs.facts), count)

	testing.expect_value(t, facts.enable(&x.fs, id), facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x106})
	testing.expect_value(t, claim_id(&x, 0x106), id)
}

// F and G only do not return because of each other. Switching off the claim on G must not
// leave a claim on F that rests on it.
@(test)
no_return_suppression_inside_scc :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, NO_EXIT_PAIR[:], {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	testing.expect_value(t, facts.suppress(&x.fs, no_return_key(0x104), .Proven), facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {})
	testing.expect_value(t, facts.unsuppress(&x.fs, no_return_key(0x104), .Proven), facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x104})
}

@(test)
no_return_claim_of_dropped_function_is_retracted :: proc(t: ^testing.T) {
	// 0x100  A: rcall X
	// 0x102     rcall E
	// 0x104     ret
	// 0x106  X: ret
	// 0x108  E: rjmp E
	x: Claim_Prog
	claim_prog_init(t, &x, {rcall(0x100, 0x106), rcall(0x102, 0x108), RET, RET, rjmp(0x108, 0x108)}, {0x100})
	defer claim_prog_destroy(&x)
	settle(t, &x)
	expect_entries(t, &x, {0x100, 0x106, 0x108})
	expect_claims(t, &x, {0x100, 0x108})
	user := user_says(t, &x, 0x106, true)
	settle(t, &x)
	expect_entries(t, &x, {0x100, 0x106})
	expect_claims(t, &x, {0x100})
	testing.expect_value(t, facts.retract(&x.fs, user), facts.Error.None)
	settle(t, &x)
	expect_entries(t, &x, {0x100, 0x106, 0x108})
	expect_claims(t, &x, {0x100, 0x108})
}

// Once Y returns, so does X, and only then does A reach its tail call to T. In that pass the
// graph has no edge from A to T yet.
@(test)
no_return_claim_goes_when_tail_call_appears :: proc(t: ^testing.T) {
	// 0x100  A: rcall X
	// 0x102     rjmp T
	// 0x104  X: rcall Y
	// 0x106     ret
	// 0x108  Y: rjmp Y
	// 0x10a  T: one of the variants
	A :: u64(0x100)
	X :: u64(0x104)
	Y :: u64(0x108)
	T :: u64(0x10a)
	Case :: struct {
		what:   string,
		tail:   [3]u16,
		before: []u64, // claims while Y does not return
		after:  []u64, // claims once the user says it does
	}
	cases := [?]Case{
		{"T returns", {RET, NOP, NOP}, {A, X, Y}, {Y}},
		{"T calls A and returns either way", {brne(T, T + 4), rcall(T + 2, A), RET}, {A, X, Y}, {Y}},
		// A and T support each other's claims, before and after for a reason of their own.
		{"T calls A, then returns", {rcall(T, A), RET, NOP}, {A, X, Y, T}, {A, Y, T}},
		{"T jumps to A", {rjmp(T, A), NOP, NOP}, {A, X, Y, T}, {A, Y, T}},
	}
	for c in cases {
		x: Claim_Prog
		words := [?]u16{rcall(A, X), rjmp(0x102, T), rcall(X, Y), RET, rjmp(Y, Y), c.tail[0], c.tail[1], c.tail[2]}
		claim_prog_init(t, &x, words[:], {A, T})
		defer claim_prog_destroy(&x)
		settle(t, &x)
		expect_claims(t, &x, c.before)
		user := user_says(t, &x, Y, false)
		settle(t, &x)
		expect_claims(t, &x, c.after)
		testing.expect(t, wins_no_return(&x.fs, A) == slice.contains(c.after, A), c.what)
		testing.expect_value(t, facts.disable(&x.fs, user), facts.Error.None)
		settle(t, &x)
		expect_claims(t, &x, c.before)
	}
}

// T is called only after X, and X does not return if A does not. The user's fact on T always
// contradicts its code, so what A does depends on whether its jump to T is a tail call, that
// is, on whether T is an entry.
//   0x100  G: rcall X
//   0x102     rcall T
//   0x104     ret
//   0x106  X: rjmp A
//   0x108  A: rjmp T
//   0x10a  T: ret, or rjmp T
//   0x10c  E: rjmp E      only there to have a claim
@(private = "file")
contradiction :: proc(t_returns: bool) -> [7]u16 {
	return {rcall(0x100, 0x106), rcall(0x102, 0x10a), RET, rjmp(0x106, 0x108), rjmp(0x108, 0x10a), t_returns ? RET : rjmp(0x10a, 0x10a), rjmp(0x10c, 0x10c)}
}

user_denies_entry :: proc(t: ^testing.T, x: ^Claim_Prog, addr: u64, loc := #caller_location) -> facts.Fact_Id {
	id, err := facts.set_user(&x.fs, facts.make_key(.Function_Entry, facts.code(addr)), facts.Entry_Info{is_entry = false})
	testing.expect_value(t, err, facts.Error.None, loc = loc)
	return id
}

// The user's fact names T an entry, so there is one answer, whenever the fact came.
@(test)
no_return_contradicting_user_fact_has_one_answer :: proc(t: ^testing.T) {
	Case :: struct {
		no_return: bool,  // what the user says; T's code does the opposite
		before:    []u64, // claims without the user's fact
		after:     []u64,
	}
	cases := [?]Case{
		{true, {0x10c}, {0x100, 0x106, 0x108, 0x10c}}, // not T, its code returns
		{false, {0x100, 0x106, 0x108, 0x10c}, {0x10a, 0x10c}},
	}
	for c in cases {
		words := contradiction(t_returns = c.no_return)
		x, y: Claim_Prog
		claim_prog_init(t, &x, words[:], {0x100, 0x108, 0x10c})
		defer claim_prog_destroy(&x)
		settle(t, &x)
		expect_claims(t, &x, c.before)
		user := user_says(t, &x, 0x10a, c.no_return)
		settle(t, &x)
		expect_claims(t, &x, c.after)
		expect_entries(t, &x, {0x100, 0x106, 0x108, 0x10a, 0x10c})

		claim_prog_init(t, &y, words[:], {0x100, 0x108, 0x10c})
		defer claim_prog_destroy(&y)
		user_says(t, &y, 0x10a, c.no_return)
		settle(t, &y)
		expect_same_results(t, &x, &y)

		facts.retract(&x.fs, user)
		settle(t, &x)
		expect_claims(t, &x, c.before)
	}
}

// With a User "not an entry" on T, the user's "does not return" on it leaves no consistent
// answer: A returns if T is no entry, but then X does, and G calls T.
@(test)
no_return_contradiction_falls_back_to_no_claims :: proc(t: ^testing.T) {
	words := contradiction(t_returns = true)
	Order :: enum { Facts_First, Update_First, No_Return_First, Not_Entry_First }
	first: Claim_Prog
	for order in Order {
		x: Claim_Prog
		p := order == min(Order) ? &first : &x
		claim_prog_init(t, p, words[:], {0x100, 0x108, 0x10c})
		defer if order != min(Order) do claim_prog_destroy(p)
		if order == .Update_First {
			settle(t, p)
			expect_claims(t, p, {0x10c})
		}
		user, denied: facts.Fact_Id
		if order == .Not_Entry_First {
			denied = user_denies_entry(t, p, 0x10a)
			settle(t, p)
			user = user_says(t, p, 0x10a, true)
		} else {
			user = user_says(t, p, 0x10a, true)
			if order == .No_Return_First do settle(t, p)
			denied = user_denies_entry(t, p, 0x10a)
		}
		expect_fallback(t, p)
		expect_entries(t, p, {0x100, 0x106, 0x108, 0x10a, 0x10c})
		testing.expect(t, has_block(p, 0x102))
		if order == min(Order) do continue
		expect_same_results(t, p, &first)

		// Without one of the two facts it converges again.
		facts.retract(&p.fs, order == .Update_First ? user : denied)
		settle(t, p)
		if order == .Update_First do expect_claims(t, p, {0x10c})
		else do expect_claims(t, p, {0x100, 0x106, 0x108, 0x10c})
	}
	claim_prog_destroy(&first)
}

// A suppression is a change too, although no fact changes: the fallback has no claim on A.
@(test)
no_return_fallback_ends_with_a_suppression :: proc(t: ^testing.T) {
	x: Claim_Prog
	words := contradiction(t_returns = true)
	claim_prog_init(t, &x, words[:], {0x100, 0x108, 0x10c})
	defer claim_prog_destroy(&x)
	user_says(t, &x, 0x10a, true)
	user_denies_entry(t, &x, 0x10a)
	expect_fallback(t, &x)
	testing.expect_value(t, facts.suppress(&x.fs, no_return_key(0x108), .Proven), facts.Error.None)
	settle(t, &x)
	// A's claim is switched off, so A and X return, and G gets to T.
	expect_claims(t, &x, {0x100, 0x108, 0x10c})
	testing.expect_value(t, facts.unsuppress(&x.fs, no_return_key(0x108), .Proven), facts.Error.None)
	expect_fallback(t, &x)
}

// T counts as returning, against its code, but only while it is an entry, and it is one only
// while G gets past the call of A. With a claim on A left from before, G would stop there, T's
// loop would be a part of A, and that would agree with all facts as well. So update must not
// start from the old claims here.
@(test)
no_return_old_claims_do_not_choose_the_answer :: proc(t: ^testing.T) {
	// 0x100  G: rcall A
	// 0x102     rcall T
	// 0x104     ret
	// 0x106  A: rjmp T
	// 0x108  T: rjmp T
	G :: u64(0x100)
	A :: u64(0x106)
	T :: u64(0x108)
	words := [?]u16{rcall(G, A), rcall(0x102, T), RET, rjmp(A, T), rjmp(T, T)}
	Why :: enum { Claim_Suppressed, User_Says_Returns_But_No_Entry }
	for why in Why do for settle_first in ([]bool{false, true}) {
		x: Claim_Prog
		claim_prog_init(t, &x, words[:], {G})
		defer claim_prog_destroy(&x)
		if settle_first {
			settle(t, &x)
			expect_entries(t, &x, {G, A})
			expect_claims(t, &x, {G, A})
		}
		switch why {
		case .Claim_Suppressed:
			testing.expect_value(t, facts.suppress(&x.fs, no_return_key(T), .Proven), facts.Error.None)
		case .User_Says_Returns_But_No_Entry:
			user_says(t, &x, T, false)
			user_denies_entry(t, &x, T)
		}
		settle(t, &x)
		// A tail-calls T and so returns. T's own claim is there, but it does not count.
		expect_entries(t, &x, {G, A, T})
		expect_claims(t, &x, {T})

		// Without a change nothing is dropped and derived again.
		generation := x.fs.generation
		settle(t, &x)
		testing.expect_value(t, x.fs.generation, generation)
		testing.expect_value(t, len(x.a.built), 0)
	}
}

// The old claims keep T's contradiction alive: G stops at the call of A, and only H calls T.
// Without them A returns, G calls T whatever X does, and there is an answer. update must find
// it, as a new analysis would.
@(test)
no_return_old_claims_do_not_cause_a_fallback :: proc(t: ^testing.T) {
	// 0x100  G: rcall A
	// 0x102     rcall P
	// 0x104     rcall T
	// 0x106     ret
	// 0x108  A: rjmp P
	// 0x10a  P: rjmp P      the user: returns, no entry
	// 0x10c  H: rcall X
	// 0x10e     rcall T
	// 0x110     ret
	// 0x112  X: rjmp B
	// 0x114  B: rjmp T
	// 0x116  T: ret         the user: does not return, no entry
	A, P, X, B, T :: u64(0x108), u64(0x10a), u64(0x112), u64(0x114), u64(0x116)
	words := [?]u16{
		rcall(0x100, A), rcall(0x102, P), rcall(0x104, T), RET, rjmp(A, P), rjmp(P, P),
		rcall(0x10c, X), rcall(0x10e, T), RET, rjmp(X, B), rjmp(B, T), RET,
	}
	progs: [2]Claim_Prog
	for &x, i in progs {
		claim_prog_init(t, &x, words[:], {0x100, 0x10c, B})
		if i == 0 {
			settle(t, &x)
			expect_claims(t, &x, {0x100, A})
		}
		for addr in ([]u64{P, T}) {
			user_says(t, &x, addr, addr == T)
			user_denies_entry(t, &x, addr)
		}
		settle(t, &x)
		expect_claims(t, &x, {0x100, P, 0x10c, X, B})
	}
	expect_same_results(t, &progs[0], &progs[1])
	for &x in progs do claim_prog_destroy(&x)
}

// Each of T and U is called only while the other is no entry, so one of them is. From nothing
// update does not find that. Then it must not either if the facts on T were there first,
// although the claims from that update lead to an answer. A fact of a lower source than User
// does not name an entry either, so it does the same as a User one on a denied entry.
@(test)
no_return_two_contradictions_do_not_depend_on_order :: proc(t: ^testing.T) {
	// 0x100  G: rcall A     0x10a  H: rcall B
	// 0x102     rcall U     0x10c     rcall T
	// 0x104     ret         0x10e     ret
	// 0x106  A: rjmp T      0x110  B: rjmp U
	// 0x108  T: ret         0x112  U: ret
	G, A, T, H, B, U :: u64(0x100), u64(0x106), u64(0x108), u64(0x10a), u64(0x110), u64(0x112)
	words := [?]u16{
		rcall(G, A), rcall(0x102, U), RET, rjmp(A, T), RET,
		rcall(H, B), rcall(0x10c, T), RET, rjmp(B, U), RET,
	}
	for by_user in ([]bool{false, true}) do for update_between in ([]bool{false, true}) {
		x: Claim_Prog
		claim_prog_init(t, &x, words[:], {G, H})
		defer claim_prog_destroy(&x)
		for addr in ([]u64{T, U}) {
			if by_user {
				user_says(t, &x, addr, true)
				user_denies_entry(t, &x, addr)
			} else {
				_, err := facts.add(&x.fs, no_return_key(addr), facts.No_Return_Info{no_return = true}, .Heuristic)
				testing.expect_value(t, err, facts.Error.None)
			}
			if addr == T && update_between {
				settle(t, &x)
				expect_entries(t, &x, {G, A, T, H, B})
				expect_claims(t, &x, {G, A, H}) // H calls T
			}
		}
		expect_fallback(t, &x)
		expect_entries(t, &x, {G, A, T, H, B, U})
	}
}

@(test)
no_return_refused_fact_is_an_error :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, CALLS_ENDLESS_LOOP[:], {0x100})
	defer claim_prog_destroy(&x)
	producer := x.a.producer
	x.a.producer = 99 // the store never gave this out
	err := functions.update(&x.a, &x.f.store, &x.fs)
	testing.expect_value(t, err, functions.Update_Error{kind = .Fact, fact = .Bad_Producer, entry = 0x106})
	testing.expect_value(t, len(x.a.fns.list), 0)
	x.a.producer = producer
	settle(t, &x)
	expect_claims(t, &x, {0x100, 0x106})
}

// update has scratch memory of its own, so the caller's temporary memory stays valid.
@(test)
no_return_update_keeps_callers_temp_memory :: proc(t: ^testing.T) {
	x: Claim_Prog
	claim_prog_init(t, &x, CALLS_ENDLESS_LOOP[:], {0x100})
	defer claim_prog_destroy(&x)
	mine := fmt.tprintf("written before %s", "update")
	settle(t, &x)
	after := fmt.tprintf("written after %s", "update")
	testing.expect_value(t, mine, "written before update")
	testing.expect_value(t, after, "written after update")
}

@(test)
no_return_fibrec_hex :: proc(t: ^testing.T) {
	x: Claim_Prog
	defer claim_prog_destroy(&x)
	facts.store_init(&x.fs)
	functions.analysis_init(&x.a, &x.fs)
	if !testing.expect(t, fixture_init_hex(&x.f, FIBREC_HEX), "fibrec.hex does not load") do return
	facts.add_reset_vector(&x.fs, 0)
	settle(t, &x)
	testing.expect(t, FIB_ENTRY in x.a.fns.index)
	expect_claims(t, &x, {})
}

// Seeded like the CLI does, from the entry point and the symbols. No function is claimed; the
// reason for each is in `why`, from the disassembly.
@(test)
no_return_fibrec_elf :: proc(t: ^testing.T) {
	x: Claim_Prog
	defer claim_prog_destroy(&x)
	facts.store_init(&x.fs)
	functions.analysis_init(&x.a, &x.fs)
	if !testing.expect(t, fixture_init_elf(&x.f, #load("../workingdir/fibrec.elf")), "fibrec.elf does not load") do return
	_, err := facts.add_binary(&x.fs, &x.f.bin, avr.PMEM)
	testing.expect_value(t, err, facts.Error.None)
	settle(t, &x)
	expect_claims(t, &x, {})

	Why :: enum {
		Returns,      // reaches a ret
		Unknown_Exit, // reaches an ijmp without known targets
	}
	Row :: struct {
		entry: u64,
		why:   Why,
	}
	why := [?]Row{
		{0x000, .Returns},      // startup code; falls through into fibonacci (0x28), ret at 0x66
		{0x028, .Returns},      // fibonacci: calls itself, but the n < 2 paths reach the ret at 0x66
		{0x068, .Returns},      // main: ret at 0x88; it calls fibonacci and printf, which return
		{0x08a, .Unknown_Exit}, // printf: rjmp into __prologue_saves__, which ends in ijmp (0x646)
		{0x0b0, .Unknown_Exit}, // vfprintf: the same
		{0x49c, .Returns},      // strnlen_P: ret at 0x4b4
		{0x4b6, .Returns},      // strnlen: ret at 0x4cc
		{0x4ce, .Returns},      // fputc: ret at 0x534
		{0x536, .Returns},      // __ultoa_invert: ret at 0x598
		{0x5c2, .Returns},      // its helpers: ret at 0x5d8
		{0x5c4, .Returns},      // the same ret
		{0x5da, .Returns},      // ret at 0x5fc
	}
	if !testing.expect_value(t, len(x.a.fns.list), len(why)) do return
	for w, i in why {
		f := &x.a.fns.list[i]
		testing.expect_value(t, f.entry, w.entry)
		testing.expectf(t, f.returns == (w.why == .Returns), "function 0x%x: returns is %v", w.entry, f.returns)
		testing.expectf(t, f.unknown_exit == (w.why == .Unknown_Exit), "function 0x%x: unknown_exit is %v", w.entry, f.unknown_exit)
	}
}

// --- random programs --------------------------------------------------------------------
//
// A program is an array of instructions, FN_SIZE per function, with calls, jumps and branches
// anywhere, also into the middle of functions, and fall-through from one into the next. The
// expected answer comes from this description, not from lifted code: of all 2^n assignments of
// "returns" to the functions, the ones that agree with themselves are kept, and the smallest is
// the solution.

@(private = "file")
FN_COUNT :: 5
@(private = "file")
FN_SIZE :: 4
@(private = "file")
Fn_Set :: bit_set[0 ..< FN_COUNT]
@(private = "file")
ALL_FNS :: Fn_Set{0, 1, 2, 3, 4}
@(private = "file")
Instr_Set :: bit_set[0 ..< FN_COUNT * FN_SIZE]

@(private = "file")
Op_Kind :: enum {
	Nop,
	Ret,
	Call,     // function a
	Call_Any, // icall of function a or b, both known
	Jump,     // instruction a
	Branch,   // instruction a or the next
	Unknown,  // ijmp
}

@(private = "file")
Op :: struct {
	kind: Op_Kind,
	a, b: int,
}

@(private = "file")
Random_Prog :: [FN_COUNT * FN_SIZE]Op

@(private = "file")
addr_of :: proc(i: int) -> u64 { return BASE + 2 * u64(i) }
@(private = "file")
entry_of :: proc(fn: int) -> u64 { return addr_of(fn * FN_SIZE) }

@(private = "file")
random_prog :: proc() -> (p: Random_Prog) {
	n := len(p)
	for &op, i in p {
		switch rand.int_max(16) {
		case 0 ..< 3:
			op.kind = .Nop
		case 3 ..< 5:
			op.kind = .Ret
		case 5 ..< 10:
			op = Op{kind = .Call, a = rand.int_max(FN_COUNT)}
		case 10:
			op = Op{kind = .Call_Any, a = rand.int_max(FN_COUNT), b = rand.int_max(FN_COUNT)}
		case 11 ..< 13:
			op = Op{kind = .Jump, a = rand.int_max(FN_COUNT) * FN_SIZE}
		case 13:
			op = Op{kind = .Jump, a = rand.int_max(n)}
		case 14:
			op = Op{kind = .Branch, a = rand.int_max(n)}
		case 15:
			op.kind = rand.int_max(4) == 0 ? .Unknown : .Nop
		}
		// Nothing may run off the end.
		if i == n - 1 && op.kind != .Ret && op.kind != .Unknown do op = Op{kind = .Jump, a = rand.int_max(n)}
	}
	return
}

@(private = "file")
assemble :: proc(p: ^Random_Prog) -> (words: [FN_COUNT * FN_SIZE]u16) {
	for op, i in p {
		at := addr_of(i)
		switch op.kind {
		case .Nop:      words[i] = NOP
		case .Ret:      words[i] = RET
		case .Call:     words[i] = rcall(at, entry_of(op.a))
		case .Call_Any: words[i] = ICALL
		case .Jump:     words[i] = rjmp(at, addr_of(op.a))
		case .Branch:   words[i] = brne(at, addr_of(op.a))
		case .Unknown:  words[i] = IJMP
		}
	}
	return
}

// Whether `fn` returns if the functions in `returning` do, and the functions its code calls. A
// jump to an instruction in `returning_at` that is not the start of `fn` returns too.
@(private = "file")
walk :: proc(p: ^Random_Prog, fn: int, entries, returning: Fn_Set, returning_at: Instr_Set = {}) -> (returns: bool, called: Fn_Set) {
	seen: [FN_COUNT * FN_SIZE]bool
	work := make([dynamic]int, context.temp_allocator)
	append(&work, fn * FN_SIZE)
	for len(work) > 0 {
		i := pop(&work)
		if seen[i] do continue
		seen[i] = true
		op := p[i]
		switch op.kind {
		case .Nop:
			append(&work, i + 1)
		case .Ret, .Unknown:
			returns = true
		case .Call:
			// A call to the next instruction is one only if that is an entry for another reason.
			if op.a * FN_SIZE == i + 1 && op.a not_in entries {
				append(&work, i + 1)
				break
			}
			called += {op.a}
			if op.a in returning do append(&work, i + 1)
		case .Call_Any:
			called += {op.a, op.b}
			if op.a in returning || op.b in returning do append(&work, i + 1)
		case .Jump:
			target := op.a / FN_SIZE
			if op.a % FN_SIZE == 0 && target != fn && target in entries {
				if target in returning do returns = true
			} else if op.a in returning_at && op.a != fn * FN_SIZE {
				returns = true
			} else {
				append(&work, op.a)
			}
		case .Branch:
			append(&work, op.a, i + 1)
		}
	}
	return
}

// The smallest set of returning functions that agrees with itself. The answers of the
// functions in `fixed` are given: they return exactly if they are in `fixed_returning`.
@(private = "file")
least_solution :: proc(t: ^testing.T, p: ^Random_Prog, entries, fixed, fixed_returning: Fn_Set) -> Fn_Set {
	solutions := make([dynamic]Fn_Set, context.temp_allocator)
	best := ALL_FNS
	for bits in 0 ..< 1 << FN_COUNT {
		set: Fn_Set
		for fn in 0 ..< FN_COUNT do if bits & (1 << uint(fn)) != 0 do set += {fn}
		if set & fixed != fixed_returning & fixed do continue
		ok := true
		for fn in 0 ..< FN_COUNT {
			if fn in fixed do continue
			returns, _ := walk(p, fn, entries, set)
			if returns != (fn in set) do ok = false
		}
		if !ok do continue
		append(&solutions, set)
		if card(set) < card(best) do best = set
	}
	testing.expect(t, len(solutions) > 0, "no solution")
	for s in solutions do testing.expect(t, best <= s, "no least solution")
	return best
}

// What the facts in the store say, kept apart from the store.
@(private = "file")
Expected_Facts :: struct {
	seeds:      Fn_Set,
	user:       Fn_Set, // has a User No_Return fact
	user_no:    Fn_Set, // ... that says "does not return"
	suppressed: Fn_Set,
	proven_off: bool,
}

@(private = "file")
expect_least_solution :: proc(t: ^testing.T, x: ^Claim_Prog, p: ^Random_Prog, e: Expected_Facts) {
	fixed := e.user | e.suppressed
	if e.proven_off do fixed = ALL_FNS
	fixed_returning := fixed - (e.user & e.user_no)
	returning := least_solution(t, p, ALL_FNS, fixed, fixed_returning)

	// The entries: the seeds and what reachable code calls.
	entries := e.seeds
	for {
		grown := entries
		for fn in entries {
			_, called := walk(p, fn, entries, returning)
			grown += called
		}
		if grown == entries do break
		entries = grown
	}

	// Guessed entries are extra, and they can be anywhere. They change no answer, except that with
	// claims switched off a tail call returns, also one to a loop that was code of the caller.
	got_entries: Fn_Set
	guessed: Instr_Set
	for f in x.a.discovery.functions {
		i := int(f.addr - BASE) / 2
		fact, _ := facts.get(&x.fs, f.fact)
		if fact.producer == x.a.guesser && !f.call_target && f.no_return_fact == 0 do guessed += {i}
		else do got_entries += {i / FN_SIZE}
	}
	testing.expectf(t, got_entries == entries, "entries %v, want %v", got_entries, entries)
	for fn in 0 ..< FN_COUNT {
		returns, _ := walk(p, fn, entries, returning, e.proven_off ? guessed : {})
		claimed := claim_id(x, entry_of(fn)) != 0
		is_function := fn in entries || fn * FN_SIZE in guessed
		testing.expectf(t, claimed == (is_function && !returns), "function %d: claimed is %v, returns is %v", fn, claimed, returns)
		if fn not_in entries do continue
		testing.expectf(t, wins_no_return(&x.fs, entry_of(fn)) == (fn not_in returning), "function %d: the winning answer is wrong", fn)
	}
}

@(private = "file")
random_prog_init :: proc(t: ^testing.T, x: ^Claim_Prog, p: ^Random_Prog, seeds: Fn_Set) {
	words := assemble(p)
	claim_prog_init(t, x, words[:], {})
	for fn in seeds do seed(t, x, fn, true)
	for op, i in p {
		if op.kind != .Call_Any do continue
		addrs := make([]u64, 2, context.temp_allocator)
		addrs[0], addrs[1] = entry_of(op.a), entry_of(op.b)
		targets := facts.Targets{addrs = addrs, complete = true}
		_, err := facts.set_user(&x.fs, facts.make_key(.Call_Target, facts.call_site(addr_of(i))), targets)
		testing.expect_value(t, err, facts.Error.None)
	}
}

@(private = "file")
seed :: proc(t: ^testing.T, x: ^Claim_Prog, fn: int, is_entry: bool) {
	_, err := facts.set_user(&x.fs, facts.make_key(.Function_Entry, facts.code(entry_of(fn))), facts.Entry_Info{is_entry = is_entry})
	testing.expect_value(t, err, facts.Error.None)
}

@(private = "file")
RANDOM_PROGRAMS :: 200
@(private = "file")
RANDOM_CHANGES :: 8

// Every function is a seed, so the entries never change; the No_Return facts do.
@(test)
no_return_random_programs_with_changing_facts :: proc(t: ^testing.T) {
	state := rand.create(1)
	context.random_generator = rand.default_random_generator(&state)
	for n in 0 ..< RANDOM_PROGRAMS {
		p := random_prog()
		x: Claim_Prog
		random_prog_init(t, &x, &p, ALL_FNS)
		defer claim_prog_destroy(&x)
		e := Expected_Facts{seeds = ALL_FNS}
		for step in 0 ..= RANDOM_CHANGES {
			settle(t, &x)
			expect_least_solution(t, &x, &p, e)
			if testing.failed(t) {
				fmt.eprintfln("program %d, step %d: %v, facts %v", n, step, p, e)
				return
			}
			fn := rand.int_max(FN_COUNT)
			key := no_return_key(entry_of(fn))
			switch rand.int_max(8) {
			case 0 ..< 3:
				no_return := rand.int_max(2) == 0
				user_says(t, &x, entry_of(fn), no_return)
				e.user += {fn}
				if no_return do e.user_no += {fn}
				else do e.user_no -= {fn}
			case 3 ..< 5:
				if f, ok := facts.peek(&x.fs, key); ok && f.source == .User do facts.retract(&x.fs, f.id)
				e.user -= {fn}
			case 5:
				facts.suppress(&x.fs, key, .Proven)
				e.suppressed += {fn}
			case 6:
				facts.unsuppress(&x.fs, key, .Proven)
				e.suppressed -= {fn}
			case 7:
				if rand.int_max(2) == 0 {
					facts.retract_by_producer(&x.fs, x.a.producer)
				} else {
					e.proven_off = !e.proven_off
					facts.set_source_enabled(&x.fs, .Proven, !e.proven_off)
				}
			}
		}
	}
}

// Only some functions are seeds, so claims decide which others are found. The seeds change.
@(test)
no_return_random_programs_with_changing_entries :: proc(t: ^testing.T) {
	state := rand.create(2)
	context.random_generator = rand.default_random_generator(&state)
	for n in 0 ..< RANDOM_PROGRAMS {
		p := random_prog()
		x: Claim_Prog
		e := Expected_Facts{seeds = {0}}
		random_prog_init(t, &x, &p, e.seeds)
		defer claim_prog_destroy(&x)
		for step in 0 ..= RANDOM_CHANGES {
			settle(t, &x)
			expect_least_solution(t, &x, &p, e)
			if testing.failed(t) {
				fmt.eprintfln("program %d, step %d: %v, facts %v", n, step, p, e)
				return
			}
			fn := rand.int_max(FN_COUNT)
			switch rand.int_max(6) {
			case 0 ..< 4:
				is_entry := fn not_in e.seeds
				seed(t, &x, fn, is_entry)
				e.seeds ~= {fn}
			case 4:
				facts.retract_by_producer(&x.fs, x.a.producer)
			case 5:
				e.proven_off = !e.proven_off
				facts.set_source_enabled(&x.fs, .Proven, !e.proven_off)
			}
		}
	}
}

// Facts anywhere, also in the middle of functions, and claims switched off anywhere. They can
// contradict the code and each other. update_checked compares every result with that of a new
// analysis that sees only the facts as they are then.
@(test)
no_return_random_facts_anywhere :: proc(t: ^testing.T) {
	state := rand.create(3)
	context.random_generator = rand.default_random_generator(&state)
	converged, fell_back := 0, 0
	for n in 0 ..< RANDOM_PROGRAMS {
		p := random_prog()
		// Half of the programs get no suppressions and no address with both a No_Return fact and
		// "not an entry". There update must always converge, and it keeps the old claims.
		wild := n % 2 == 0
		// Half of the wild ones get the shape of `contradiction`, which chance hardly ever makes:
		// function 0 calls A and then T, A jumps to T, and T returns. If the user says that T does
		// not return and is no entry, there is no answer.
		T := 2 + rand.int_max(FN_COUNT - 2)
		if n % 4 == 0 {
			A := 1 + (T + rand.int_max(FN_COUNT - 2)) % (FN_COUNT - 1)
			p[0] = Op{kind = .Call, a = A}
			p[1] = Op{kind = .Call, a = T}
			p[A * FN_SIZE] = Op{kind = .Jump, a = T * FN_SIZE}
			p[T * FN_SIZE] = Op{kind = .Ret}
		}
		x: Claim_Prog
		random_prog_init(t, &x, &p, {0, 1})
		defer claim_prog_destroy(&x)
		for step in 0 ..= 2 * RANDOM_CHANGES {
			err := update_checked(t, &x)
			if err.kind == .None do converged += 1
			else do fell_back += 1
			if !wild do testing.expect_value(t, err, functions.Update_Error{})
			if testing.failed(t) {
				fmt.eprintfln("program %d, step %d: %v", n, step, p)
				for key in facts.keys(&x.fs, context.temp_allocator) {
					sb := strings.builder_make(context.temp_allocator)
					facts.explain(&x.fs, key, &sb)
					fmt.eprintln(strings.to_string(sb))
				}
				return
			}

			what := rand.int_max(wild ? 11 : 6)
			i := rand.int_max(len(p))
			if rand.int_max(2) == 0 do i -= i % FN_SIZE
			// Contradictions matter most on a function that is only an entry if it is called.
			if what > 5 do i = FN_SIZE * (2 + rand.int_max(FN_COUNT - 2))
			if what == 6 do i = FN_SIZE * T
			addr := addr_of(i)
			no_return, entry := no_return_key(addr), facts.make_key(.Function_Entry, facts.code(addr))
			switch what {
			case 0:
				if !wild do unsay(&x.fs, entry)
				user_says(t, &x, addr, false)
			case 1:
				if !wild do unsay(&x.fs, entry)
				user_says(t, &x, addr, true)
			case 2:
				unsay(&x.fs, no_return)
			case 3:
				facts.set_user(&x.fs, entry, facts.Entry_Info{is_entry = true})
			case 4:
				if !wild do unsay(&x.fs, no_return)
				user_denies_entry(t, &x, addr)
			case 5:
				unsay(&x.fs, entry)
			case 6, 7:
				user_says(t, &x, addr, true)
				user_denies_entry(t, &x, addr)
			case 8, 9:
				if facts.is_suppressed(&x.fs, no_return, .Proven) do facts.unsuppress(&x.fs, no_return, .Proven)
				else do facts.suppress(&x.fs, no_return, .Proven)
			case 10:
				facts.set_source_enabled(&x.fs, .Proven, !facts.source_enabled(&x.fs, .Proven))
			}
		}
	}
	testing.expectf(t, converged > 1000 && fell_back > 30, "%d updates converged and %d fell back: too few of one kind", converged, fell_back)
}

// Retracts the user's fact on `key`, if there is one.
@(private = "file")
unsay :: proc(fs: ^facts.Store, key: facts.Key) {
	if f, ok := facts.peek(fs, key); ok && f.source == .User do facts.retract(fs, f.id)
}
