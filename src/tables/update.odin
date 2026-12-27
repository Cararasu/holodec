package tables

import "base:runtime"
import "core:mem/virtual"
import "core:slice"
import "core:strings"
import "../blocks"
import "../facts"
import "../functions"
import "../ssa"

// functions.update, and then again with a Jump_Targets fact for every computed jump that `find` has an answer
// for, until all answers agree with the functions. That is what a session does, and whatever wants the same
// functions as a session has to call this instead of functions.update.
//
// functions.update alone cannot do it: an answer needs the SSA form, and package ssa is above that one.
Updater :: struct {
	producer:   facts.Producer_Id, // of the Jump_Targets facts
	max_rounds: int,               // MAX_ROUNDS; tests lower it
	max_shared: int,               // MAX_SHARED, the same
	// The store's generation after the last update; nil before the first and after .Fact.
	updated_at: Maybe(u64),
	// Counters. Without an unresolved jump an update makes no form and runs functions.update once.
	forms:      int, // SSA forms built
	runs:       int, // of functions.update
	// The last update has found more than max_shared, so no jump that several functions have got a fact. In the results
	// such a jump can have one function only: the others may have been found through its targets, and are gone again.
	too_much_shared: bool,
}

// How often one update may change facts. A switch that is only reached through a case of another one takes a
// round more than that one, so this is about the depth of such a chain.
MAX_ROUNDS :: 64
// How often one fact may change in another way than by a longer list, see `update`.
MAX_REVISIONS :: 8
// Every function with a shared jump gets the cases of all. So this many instructions may all functions together get
// through such jumps: for each jump the number of its functions times the code behind its list, added up. At the limit an
// update takes about a second in a debug build, and beyond it the time grows with the square of the functions.
//
// It is no bound for the time. Only functions and code that are known count, and a run of functions.update with new
// facts can find many more functions with the same jump, each of which gets the cases at once. That is seen in the next
// round, and the results of that run are thrown away: about 9 s if a first switch has 8 cases of 1000 instructions
// each, and they call 100 functions that switch through its jump. The way out would be targets for each function,
// not for the jump.
MAX_SHARED :: 100_000

// What to tell the user if Updater.too_much_shared is set.
SHARED_WARNING :: "computed jumps that several functions share, or would share with their targets known, stay unresolved: each function would get the cases of all, which is too much code"

// An Updater belongs to one fact store and one Analysis, like that one. It has nothing to free. Its facts stay in
// the store, as those of the analysis do.
updater_init :: proc(u: ^Updater, fs: ^facts.Store) {
	u^ = {producer = facts.new_producer(fs), max_rounds = MAX_ROUNDS, max_shared = MAX_SHARED}
}

// What is known about one computed jump during an update.
@(private = "file")
Jump :: struct {
	fact:    facts.Fact_Id, // ours, 0 if there is none
	revised: int,           // how often the fact has changed in another way than by a longer list
	dropped: bool,          // no fact any more in this update
}

@(private = "file")
Ask :: struct {
	entry: u64, // of the function
	jump:  u64,
}

@(private = "file")
Loop :: struct {
	u:       ^Updater,
	a:       ^functions.Analysis,
	s:       ^blocks.Store,
	fs:      ^facts.Store,
	reads:   facts.Read_Set, // of all searches. Nobody asks if it is stale: every change starts from nothing
	jumps:   map[u64]Jump,
	// The answers about the functions as they are. A function that is built again loses its own. What `find` reads
	// besides the function are Location_Value facts, which nobody changes during an update.
	answers: map[Ask]Result,
	built:   map[u64]bool, // by any run of functions.update
}

// Brings `a` and the facts of `u` up to date with the other facts. Everything that functions.update says about its
// results goes for this, too. Afterwards `a.built` has the functions built by any of the runs.
//
// A jump gets a fact if every function that has its code gets an answer from `find`. The list is the union of
// theirs, the source the weakest, and the note names what any of them assumed or did without. If one refuses, there is no
// fact: control can come to the jump through that function, and nothing would say so. A jump that somebody else
// has given targets, be it an incomplete list, is not looked at. If shared jumps would add more code to the functions
// than MAX_SHARED, no jump that several functions have gets a fact for the rest of the update. It has to be all of
// them, as any choice would depend on an order. Every round looks at that before a list gets its fact. A fact that
// is switched off, by its key or its source, is in the store all the same, so that it can be seen and switched on again.
// Only the rule about too much sharing drops it, too, although it adds no code and does not count for the limit.
//
// **The facts are right at the end.** An answer is about a form, and a form without the cases of a jump does not
// have the ways that lead from there back to the jump, with another index or around a condition. So an answer
// only counts if `find` gives it again, list, source and note, on the forms that have the cases of all jumps. The
// loop ends only after a look at every fact in which that was so for every function that has the jump. Then the
// lists hold together: take the first moment in a run of the program in which a jump goes to an address that is not
// in its list. Until then all jumps went where the forms say, so the run has followed them up to this jump. But for each
// run that does, `find` says that the target is in the list. All this is about the code that has been discovered: behind
// another jump or call with unknown targets there can be more, which comes to a shared jump, too, and nobody has asked it.
//
// **It ends.** A round asks for all its jumps on the same functions and only then changes facts. What it changes depends
// on nothing but the answers and Jump, so the order of the jumps does not matter. A fact can
// - be added, once per jump;
// - get a longer list with all the old targets, at most MAX_TARGETS times;
// - change in another way, MAX_REVISIONS times: a list that is not longer (code is gone, as a function turned out never
//   to return), or another source of which one is switched off and one is not, so that the fact starts or stops to count.
//   The source can change in both directions, as often as the functions do: an answer starts or stops to need a register for which there is
//   a Location_Value fact with a weaker source, to leave out a check, or to end only where the type of its index does. A case can lead to
//   where a check says nothing about the index any more, or change what it compares with, which was a number before. If the weaker source is
//   switched off, the fact without its cases and with them can take turns, and this ends that;
// - be dropped for the rest of the update, if there is no answer any more, or at one such change too many. What
//   is dropped does not come back, or two jumps could take turns: with one of them known, the other has no answer,
//   and the first one had it only without the second;
// - get another source or note with the same list. That changes no function and so no answer: if a round does only
//   that, the next one does nothing.
// All but the last can happen only so often. MAX_ROUNDS is far below that bound, and only for the time it would take:
// whoever comes there gets .Tables_Not_Converged and the results without any fact of ours.
//
// Dropping can lose more than needed: if the cases of a wrong list have made another jump lose its answer, that one stays
// unknown although the wrong list goes, too. It never keeps a wrong list.
//
// **The results do not depend on what was there before.** After any change all facts of `u` are taken back first, so
// functions.update gives the results of the other facts alone, and the loop starts from there like a new one.
// Keeping what looks still right would not do: a list that agrees with itself need not be the one that is found from
// nothing. Without a change nothing happens. The price is that the functions with jump tables are built again after every
// change, and that their facts get new ids.
update :: proc(u: ^Updater, a: ^functions.Analysis, s: ^blocks.Store, fs: ^facts.Store) -> functions.Update_Error {
	at, updated := u.updated_at.?
	if updated && at == fs.generation && functions.is_up_to_date(a, fs) do return functions.update(a, s, fs)
	u.updated_at = nil
	u.too_much_shared = false

	keep, scratch: virtual.Arena
	defer virtual.arena_destroy(&keep)
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)
	ka := virtual.arena_allocator(&keep)
	l := Loop{
		u = u, a = a, s = s, fs = fs,
		jumps   = make(map[u64]Jump, ka),
		answers = make(map[Ask]Result, ka),
		built   = make(map[u64]bool, ka),
	}
	facts.read_set_init(&l.reads, ka)

	facts.retract_by_producer(fs, u.producer) // cannot fail, the producer is ours
	err := run_functions(&l)
	for round := 0; err.kind != .Fact; round += 1 {
		if round == u.max_rounds {
			facts.retract_by_producer(fs, u.producer)
			err = run_functions(&l)
			// The next update without a change must say the same. The other warning is the more important one.
			if err.kind == .None {
				err = {kind = .Tables_Not_Converged}
				a.outcome = err
			}
			break
		}
		changed := look_at_jumps(&l, ka)
		free_all(context.temp_allocator)
		if !changed do break
		err = run_functions(&l)
	}
	if err.kind == .Fact {
		facts.retract_by_producer(fs, u.producer) // there are no results that they could be about
		u.too_much_shared = false
		return err
	}
	u.updated_at = fs.generation

	clear(&a.built)
	for entry in l.built do if entry in a.fns.index do append(&a.built, entry)
	slice.sort(a.built[:])
	return err
}

@(private = "file")
run_functions :: proc(l: ^Loop) -> functions.Update_Error {
	l.u.runs += 1
	err := functions.update(l.a, l.s, l.fs)
	for entry in l.a.built do l.built[entry] = true
	old := make([dynamic]Ask, context.temp_allocator)
	for ask in l.answers {
		_, built := slice.binary_search(l.a.built[:], ask.entry)
		if built || ask.entry not_in l.a.fns.index do append(&old, ask)
	}
	for ask in old do delete_key(&l.answers, ask)
	return err
}

// One round. As long as there is something to find it only looks at jumps without a fact, and at those with a fact
// of ours when there is not: to check all of them after each new one would take time quadratic in their number.
@(private = "file")
look_at_jumps :: proc(l: ^Loop, ka: runtime.Allocator) -> (changed: bool) {
	open := make([dynamic]u64, context.temp_allocator)
	for &f in l.a.fns.list {
		if !f.unknown_exit do continue
		for &b in f.blocks {
			if .Jump not_in b.unresolved do continue
			jump := blocks.instr(l.s, b.instrs[len(b.instrs) - 1]).addr
			if l.jumps[jump].fact != 0 do continue // it is switched off
			// A fact of somebody else counts. As we give none then, that cannot change during an update.
			if facts.winner(l.fs, jump_key(jump)) == 0 do append(&open, jump)
		}
	}
	if ask_for(l, open[:], ka) do return true
	ours := make([dynamic]u64, context.temp_allocator)
	for jump, known in l.jumps do if known.fact != 0 do append(&ours, jump)
	return ask_for(l, ours[:], ka)
}

@(private = "file")
ask_for :: proc(l: ^Loop, jumps: []u64, ka: runtime.Allocator) -> (changed: bool) {
	if len(jumps) == 0 do return
	slice.sort(jumps)
	unique := slice.unique(jumps) // a jump can be in several functions
	ask_functions(l, unique, ka)
	found := make(map[u64]Result, context.temp_allocator)
	for jump in unique do if !l.jumps[jump].dropped do found[jump] = answer_of(l, jump)
	if !l.u.too_much_shared do l.u.too_much_shared = is_too_much_shared(l, found)

	all := make([dynamic]u64, context.temp_allocator)
	for jump in found do append(&all, jump)
	if l.u.too_much_shared do for jump, known in l.jumps do if known.fact != 0 && jump not_in found && is_shared(l, jump) {
		append(&all, jump)
	}
	slice.sort(all[:])
	for jump in all {
		r := found[jump]
		if l.u.too_much_shared && is_shared(l, jump) do r = {refusal = .Too_Many_Targets}
		if set_fact(l, jump, &r) do changed = true
	}
	return
}

@(private = "file")
is_shared :: proc(l: ^Loop, jump: u64) -> bool { return len(functions.owners(&l.a.fns, jump)) > 1 }

// Whether the lists of the shared jumps, those in `found` and those of our other facts, are more than max_shared allows.
// It follows the code behind a list as a function would, through the lists of the other jumps, too. The next run of
// functions.update could find more, but then the next round sees that. A list that is switched off adds no code. The
// search itself ends at the limit. It can lift code, so the jumps need an order, or the number of lifted instructions
// would differ from run to run.
@(private = "file")
is_too_much_shared :: proc(l: ^Loop, found: map[u64]Result) -> bool {
	lists := make(map[u64][]u64, context.temp_allocator)
	for jump, known in l.jumps {
		if f, ok := facts.get(l.fs, known.fact); ok && counts(l.fs, f.key, f.source) do lists[jump] = f.value.(facts.Targets).addrs
	}
	for jump, r in found {
		if r.refusal == .None && counts(l.fs, jump_key(jump), r.source) do lists[jump] = r.targets
		else do delete_key(&lists, jump)
	}
	order := make([dynamic]u64, context.temp_allocator)
	for jump in lists do append(&order, jump)
	slice.sort(order[:])

	entries: map[u64]bool
	total := 0
	for jump in order {
		list := lists[jump]
		n := len(functions.owners(&l.a.fns, jump))
		if n < 2 do continue
		if entries == nil do entries = functions.known_entries(&l.a.discovery, context.temp_allocator)
		// Not l.reads: nothing found here gets into a fact.
		reads: facts.Read_Set
		facts.read_set_init(&reads, context.temp_allocator)
		seen := make(map[u64]bool, context.temp_allocator)
		work := make([dynamic]u64, context.temp_allocator)
		append(&work, ..list)
		total += n * len(list)
		for len(work) > 0 && total <= l.u.max_shared {
			addr := pop(&work)
			if addr in seen do continue
			seen[addr] = true
			idx := blocks.get(l.s, addr) or_continue
			total += n
			flow, jumps, _ := blocks.flow_in(l.s, l.fs, &reads, idx, entries)
			for e in flow.edges[:flow.n_edges] do if e.kind != .Jump || e.target not_in entries do append(&work, e.target)
			if ours, ok := lists[addr]; ok do jumps = ours
			for target in jumps do if target not_in entries do append(&work, target)
		}
		if total > l.u.max_shared do return true
	}
	return false
}

@(private = "file")
jump_key :: proc(jump: u64) -> facts.Key { return facts.make_key(.Jump_Targets, facts.code(jump)) }

// Asks the functions that have these jumps, as far as there is no answer yet. One refusal is enough for a jump, the
// functions behind it are not asked then. Each form is made once and freed before the next one.
@(private = "file")
ask_functions :: proc(l: ^Loop, jumps: []u64, ka: runtime.Allocator) {
	Open :: struct {
		fn:   u32, // in l.a.fns.list
		jump: u64,
	}
	open := make([dynamic]Open, context.temp_allocator)
	refused := make(map[u64]bool, context.temp_allocator)
	for jump in jumps {
		if l.jumps[jump].dropped do continue
		n := len(open)
		for m in functions.owners(&l.a.fns, jump) {
			r, known := l.answers[Ask{l.a.fns.list[m.fn].entry, jump}]
			if !known {
				append(&open, Open{m.fn, jump})
			} else if r.refusal != .None {
				resize(&open, n)
				break
			}
		}
	}
	slice.sort_by(open[:], proc(a, b: Open) -> bool { return a.fn < b.fn || (a.fn == b.fn && a.jump < b.jump) })

	form: ^ssa.Function
	defer ssa.destroy(form)
	last: Maybe(u32)
	for o in open {
		if o.jump in refused do continue
		fn := &l.a.fns.list[o.fn]
		if last != o.fn {
			ssa.destroy(form)
			form, _ = ssa.build(l.s, fn) // nil after an error, which is a bug or a lack of memory
			last = o.fn
			l.u.forms += 1
		}
		r := Result{refusal = .No_Jump}
		if form != nil do r = find(form, l.s, l.fs, &l.reads, o.jump, ka)
		if r.refusal != .None do refused[o.jump] = true
		l.answers[Ask{fn.entry, o.jump}] = r
	}
}

// The answers of all functions that have the jump as one. Without such a function there is none.
@(private = "file")
answer_of :: proc(l: ^Loop, jump: u64) -> (all: Result) {
	targets := make([dynamic]u64, context.temp_allocator)
	found := make([dynamic]Assumption, context.temp_allocator)
	left_out := make([dynamic]u64, context.temp_allocator)
	all.source = .Calling_Convention // at most
	for m in functions.owners(&l.a.fns, jump) {
		r, known := l.answers[Ask{l.a.fns.list[m.fn].entry, jump}]
		if !known do return {refusal = .No_Jump} // not asked, as another one has refused
		if r.refusal != .None do return {refusal = r.refusal}
		append(&targets, ..r.targets)
		all.source = min(all.source, r.source)
		all.unknown_ways ||= r.unknown_ways
		all.only_type ||= r.only_type
		for x in r.assumed do add_assumption(&found, x)
		append(&left_out, ..r.left_out)
	}
	if len(targets) == 0 do return {refusal = .No_Jump}
	slice.sort(targets[:])
	all.targets = slice.unique(targets[:])
	if len(all.targets) > MAX_TARGETS do return {refusal = .Too_Many_Targets}
	// As in the answer of one function. Two functions can have facts with different values for a register, and one can need it at its
	// entry and the other after a call.
	sort_assumed(found[:], l.s.fe.arch)
	all.assumed = found[:]
	slice.sort(left_out[:])
	all.left_out = slice.unique(left_out[:])
	return
}

// Whether a fact of that source counts, if there is no stronger one.
@(private = "file")
counts :: proc(fs: ^facts.Store, key: facts.Key, source: facts.Source) -> bool {
	return facts.source_enabled(fs, source) && !facts.is_suppressed(fs, key, source)
}

// Makes our fact on `jump` what `r` says, by the rules given at `update`.
@(private = "file")
set_fact :: proc(l: ^Loop, jump: u64, r: ^Result) -> (changed: bool) {
	key := jump_key(jump)
	known := l.jumps[jump]
	old, has_old := facts.get(l.fs, known.fact)
	if r.refusal != .None && !has_old do return false

	sb := strings.builder_make(context.temp_allocator)
	if r.refusal == .None do write_note(&sb, r, l.s.fe.arch)
	note := strings.to_string(sb)
	if has_old {
		before := old.value.(facts.Targets).addrs
		same_list := slice.equal(before, r.targets)
		if r.refusal == .None && same_list && old.source == r.source && old.note == note do return false
		facts.retract(l.fs, known.fact) // cannot fail, the id is from the store
		known.fact = 0
		switch {
		case r.refusal != .None:
			known.dropped = true
		case counts(l.fs, key, old.source) == counts(l.fs, key, r.source) && (same_list || has_all(r.targets, before)):
		case known.revised == MAX_REVISIONS:
			known.dropped = true
		case:
			known.revised += 1
		}
	}
	if !known.dropped {
		err: facts.Error
		known.fact, err = facts.add_derived(l.fs, &l.reads, key, facts.Targets{addrs = r.targets, complete = true}, r.source, l.u.producer, note)
		assert(err == .None, "the store has refused a Jump_Targets fact") // `find` reads no such key, and the value fits
	}
	l.jumps[jump] = known
	return true
}

// Whether the sorted `list` has everything that the sorted `part` has.
@(private = "file")
has_all :: proc(list, part: []u64) -> bool {
	i := 0
	for v in part {
		for i < len(list) && list[i] < v do i += 1
		if i == len(list) || list[i] != v do return false
	}
	return true
}
