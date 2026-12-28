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
// through such jumps. A jump that no function has any more, as the jumps into the code before it have their own targets,
// is not one of them, see `update`. The rest counts: for each jump the number of its functions times the code behind its
// list, added up. At the limit an update takes about a second in a debug build, and beyond it the time grows with the
// square of the functions.
//
// It is no bound for the time. Only functions and code that are known count, and a run of functions.update with new
// facts can find many more functions with the same jump, each of which gets the cases at once. That is seen in the next
// round, and the results of that run are thrown away: about 9 s if a first switch has 8 cases of 1000 instructions
// each, and they call 100 functions that switch through its jump.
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
	done:    Done, // by all searches
	// The answers about the functions as they are. A function that is built again loses its own. What `find` reads
	// besides the function are Location_Value facts, which nobody changes during an update.
	answers: map[Ask]Result,
	built:   map[u64]bool, // by any run of functions.update
	paths:   Paths,        // of the functions as they are
}

// What the functions have to do with code that several jumps can share. A site is a constant jump that always runs
// into a computed one, see blocks.way_of. All of it is in the temporary allocator and made anew for each round.
@(private = "file")
Paths :: struct {
	sites:   [dynamic]Site,    // in the order of the functions
	// The jumps on a way, by its first address: maybe further sites, and the computed one last.
	behind:  map[u64][]u64,
	kept:    map[Place]bool,   // see `keeps`
	// The open sites that are to have targets of their own. In a form for one of them all are taken as computed jumps:
	// only there each has its own copy of the shared code.
	copied:  map[u64]bool,
	entries: map[u64]bool,
}

@(private = "file")
Site :: struct {
	fn:     u32, // in Analysis.fns.list
	jump:   u64,
	behind: []u64,
	tail:   bool, // the shared code is another function
	own:    bool, // it has targets of its own
	// No fact says anything about it or about a jump behind it, or only one of ours that is switched off.
	open:   bool,
}

@(private = "file")
Place :: struct {
	fn:   u32,
	jump: u64,
}

// Brings `a` and the facts of `u` up to date with the other facts. Everything that functions.update says about its
// results goes for this, too. Afterwards `a.built` has the functions built by any of the runs.
//
// A jump gets a fact if every function that has its code gets an answer from `find`. The list is the union of theirs,
// the source the weakest, and the note names what any of them assumed or did without. If one refuses, there is no fact:
// control can come to the jump through that function, and nothing would say so. A jump that somebody else has given
// targets, be it an incomplete list, is not looked at. If shared jumps would add more code to the functions than
// MAX_SHARED, no jump that several functions have gets a fact for the rest of the update. It has to be all of them, as
// any choice would depend on an order. Every round looks at that before a list gets its fact. A fact that is switched
// off, by its key or its source, is in the store all the same, so that it can be seen and switched on again. Only the
// rule about too much sharing drops it, too, although it adds no code and does not count for the limit.
//
// **A jump into shared code has its own targets.** avr-gcc jumps into `__tablejump2__` for each switch. A fact on the
// computed jump in there would have the cases of all switches. So the fact is for the site, the constant jump into the
// shared code, if that has an answer with a copy of the shared code for each site. The function has the cases then, and
// the shared code is no part of it. That goes also for a site that would be a tail call, as the shared code is a known
// function, and if a single site leads there. What is said here about a jump goes for a site, too. The rules:
// - An unknown jump is better than the cases of another one's switch. A site can itself be in code that several functions
//   share, for example behind a branch in there. If their answers for it are different, it gets the list of the function
//   that has all targets, or no fact if none has them all. The first is one switch that some functions come to in its
//   middle, so that they know more about the index. The second are several switches, and nothing keeps them apart. (An
//   address table with no other cases than another table looks like the first. No compiled code is known that has it.)
// - If the functions that have a jump in shared code have different answers for it, and one of them has a site that leads
//   there and has its own targets, or none as they would be those of several switches, the jump gets no fact.
// - Without such a site the list is the one for all, as for any other jump, and each function gets the cases of the
//   others: all of them branch there or run into it, and if sites lead there, too, these have no answer, or are not
//   asked because of what somebody else has said about the jump, see below. A site in shared code has no answer as soon as
//   one of its functions has none for it, for instance as it never runs there. Then nothing says that it has several
//   switches, also if the others have different answers for it, and the jump behind it can get the targets of all.
// - If the shared code has the whole switch, with the check of the index, the jump in there is an ordinary one, and the
//   sites that lead to it are plain jumps. That is so if each function that keeps the jump has the same answer for it.
//   A function keeps it if it has it even with all open sites cut: it runs into the code, a branch leads there, or it is
//   the function that starts there. So a tail call to a function with a switch stays one, and in
//   `for (;;) switch (x & 7)` the end of each case leads back to the one switch instead of having one of its own.
// - A way can have constant jumps in its middle, which are sites, too. The one next to the computed jump comes first. If
//   it stands for the whole switch, those that lead to it are plain jumps, and so they are if only one function has it:
//   then the code up to there is a part of that function, and not shared.
// - A site can have no answer, for instance as it never runs. Then the function still has the computed jump, although
//   the others there have their own targets. They keep them, and the function stays open. But if two or more ways that
//   never run meet at the computed jump, only the checks that all of them have count there. If these are a limit, the
//   jump gets a list, which can be longer than those of the sites, and the function is closed.
// - If somebody else has said where a jump on the way goes, or that our answer for it shall not count, that holds for
//   the sites, too, as it did before there were any. The other way round, a jump gets no fact while one for a site that
//   leads to it is switched off: it would have the cases that nobody wants there.
//
// **The facts are right at the end.** An answer is about a form, and a form without the cases of a jump does not have
// the ways that lead from there back to the jump, with another index or around a condition. So an answer only counts if
// `find` gives it again, list, source and note, on the forms that have the cases of all jumps. The loop ends only after
// a look at every fact in which that was so for every function that has the jump. Then the lists hold together: take
// the first moment in a run of the program in which a jump goes to an address that is not in its list. Until then all
// jumps went where the forms say, so the run has followed them up to this jump. But for each run that does, `find` says
// that the target is in the list. All this is about the code that has been discovered: behind another jump or call with
// unknown targets there can be more, which comes to a shared jump, too, and nobody has asked it.
//
// **It ends.** A round asks for all its jumps on the same functions and only then changes facts. What it changes depends
// on nothing but the answers and Jump, so the order of the jumps does not matter. A fact can
// - be added, once per jump;
// - get a longer list with all the old targets, at most MAX_TARGETS times;
// - change in another way, MAX_REVISIONS times: a list that is not longer (code is gone, as a function turned out never
//   to return), or another source of which one is switched off and one is not, so that the fact starts or stops to
//   count. The source can change in both directions, as often as the functions do: an answer starts or stops to need a
//   register for which there is a Location_Value fact with a weaker source, to leave out a check, or to end only where
//   the type of its index does. A case can lead to where a check says nothing about the index any more, or change what
//   it compares with, which was a number before. If the weaker source is switched off, the fact without its cases and
//   with them can take turns, and this ends that;
// - be dropped for the rest of the update, if there is no answer any more, or at one such change too many. What
//   is dropped does not come back, or two jumps could take turns: with one of them known, the other has no answer,
//   and the first one had it only without the second;
// - be taken back without that, if a site that leads to the jump gets a fact and had none. It is asked again on the
//   functions as they are then, and can be added once more. The fact of that site can itself be taken back and added
//   again, but only by a site with a longer way. Nothing takes back the fact of a site that no other one leads to, so
//   this ends, too;
// - get another source or note with the same list. That changes no function and so no answer: if a round does only
//   that, the next one does nothing.
// Updater.too_much_shared is set at most once in an update, too, and the jumps are looked at again then.
// All but the last can happen only so often. MAX_ROUNDS is far below that bound, and only for the time it would take:
// whoever comes there gets .Tables_Not_Converged and the results without any fact of ours.
//
// Dropping can lose more than needed: if the cases of a wrong list have made another jump lose its answer, that one
// stays unknown although the wrong list goes, too. It never keeps a wrong list.
//
// **The results do not depend on what was there before.** After any change all facts of `u` are taken back first, so
// functions.update gives the results of the other facts alone, and the loop starts from there like a new one. Keeping
// what looks still right would not do: a list that agrees with itself need not be the one that is found from nothing.
// Without a change nothing happens. The price is that the functions with jump tables are built again after every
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
	done_init(&l.done, ka)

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
	was_too_much := l.u.too_much_shared
	find_sites(l)
	sites := ask_sites(l, ka)
	// Until its sites have their facts, a jump in the shared code belongs to too many functions.
	waits := make(map[u64]bool, context.temp_allocator)
	for site in l.paths.sites {
		if !slice.contains(sites, site.jump) || answer_of(l, site.jump).refusal != .None do continue
		for jump in site.behind do waits[jump] = true
	}

	found := make([dynamic]u64, context.temp_allocator)
	for site in sites do if site not_in waits do append(&found, site)
	for &f in l.a.fns.list {
		if !f.unknown_exit do continue
		for &b in f.blocks {
			if .Jump not_in b.unresolved do continue
			jump := last_of(l, &b)
			if l.jumps[jump].fact != 0 || jump in waits do continue // or it is switched off
			// A fact of somebody else counts. As we give none then, that cannot change during an update.
			if facts.winner(l.fs, jump_key(jump)) == 0 do append(&found, jump)
		}
	}
	slice.sort(found[:])
	open := slice.unique(found[:]) // a jump can be in several functions
	if ask_for(l, open, ka) {
		// What had an answer as long as one site was known can have several now. It is asked again without the one that
		// has got its own fact, and starts from nothing.
		for site in l.paths.sites {
			if !slice.contains(sites, site.jump) || l.jumps[site.jump].fact == 0 do continue
			for jump in site.behind do if known, any := &l.jumps[jump]; any && known.fact != 0 {
				facts.retract(l.fs, known.fact) // cannot fail, the id is from the store
				known.fact = 0
			}
		}
		return true
	}
	ours := make([dynamic]u64, context.temp_allocator)
	for jump, known in l.jumps do if known.fact != 0 {
		append(&ours, jump)
		// A site whose fact is switched off has been asked when longer ways to its shared code were not cut yet, see ask_sites.
		// Its function is not built again for such a fact, so the answer is still that one.
		if jump in l.paths.copied do for m in functions.owners(&l.a.fns, jump) do delete_key(&l.answers, Ask{l.a.fns.list[m.fn].entry, jump})
	}
	slice.sort(ours[:])
	if ask_for(l, ours[:], ka) do return true
	// A shared jump that gets no list after all has stood for the sites that lead there. They can have their own now.
	return !was_too_much && l.u.too_much_shared && look_at_jumps(l, ka)
}

@(private = "file")
last_of :: proc(l: ^Loop, b: ^blocks.Block) -> u64 { return blocks.instr(l.s, b.instrs[len(b.instrs) - 1]).addr }

// Whether the jump is in shared code that a site with a fact of ours leads to, but that fact is switched off. The
// list would come back at the jump then, for all functions that have it.
@(private = "file")
is_blocked :: proc(l: ^Loop, jump: u64) -> bool {
	for site in l.paths.sites do if site.open && l.jumps[site.jump].fact != 0 && slice.contains(site.behind, jump) do return true
	return false
}

// Fills l.paths, but for `copied`.
@(private = "file")
find_sites :: proc(l: ^Loop) {
	p := &l.paths
	p^ = {}
	context.allocator = context.temp_allocator
	for &f, fn in l.a.fns.list do for &b in f.blocks {
		way := blocks.way_of(l.s, b.instrs[len(b.instrs) - 1])
		if len(way) == 0 do continue
		site := Site{fn = u32(fn), jump = last_of(l, &b), own = len(b.through) > 0}
		first := blocks.instr(l.s, way[0]).addr
		if first not_in p.behind {
			behind := make([dynamic]u64)
			for idx, k in way do if k == len(way) - 1 || len(blocks.way_of(l.s, idx)) > 0 do append(&behind, blocks.instr(l.s, idx).addr)
			p.behind[first] = behind[:]
		}
		site.behind = p.behind[first]
		for c in functions.calls_at(&f, site.jump) do if c.tail && c.target == first do site.tail = true
		site.open = facts.winner(l.fs, jump_key(site.jump)) == 0
		for jump in site.behind do if is_said(l, jump) do site.open = false
		append(&p.sites, site)
	}
	if len(p.sites) == 0 do return
	p.entries = functions.known_entries(&l.a.discovery)

	all := make(map[u64]bool)
	for site in p.sites do if site.open do all[site.jump] = true
	for first := 0; first < len(p.sites); {
		fn := p.sites[first].fn
		wanted := make(map[u64]bool)
		end := first
		for ; end < len(p.sites) && p.sites[end].fn == fn; end += 1 {
			if p.sites[end].open do for jump in p.sites[end].behind do wanted[jump] = true
		}
		first = end
		if len(wanted) == 0 do continue
		without := build_with(l, fn, all)
		for idx in without.instrs {
			jump := blocks.instr(l.s, idx).addr
			if jump in wanted do p.kept[{fn, jump}] = true
		}
	}
}

// The function with the jumps in `copied` taken as computed ones, see blocks.flow_in. It is not l.reads that has what it
// reads: these are facts on jumps and calls, and only a Location_Value fact can change what `find` says about a form.
@(private = "file")
build_with :: proc(l: ^Loop, fn: u32, copied: map[u64]bool) -> functions.Function {
	reads: facts.Read_Set
	facts.read_set_init(&reads, context.temp_allocator)
	return functions.build(l.s, l.fs, l.a.fns.list[fn].entry, l.paths.entries, &reads, copied = copied, allocator = context.temp_allocator)
}

// Whether the function has the jump, whatever its open sites get: it is still there if all of them are cut, as it is
// run into, a branch leads there, or the function starts there. An inner site that no other function has is a part of
// the function, and no shared code.
@(private = "file")
keeps :: proc(l: ^Loop, fn: u32, jump: u64) -> bool {
	if l.paths.kept[{fn, jump}] do return true
	alone := len(functions.owners(&l.a.fns, jump)) == 1
	led := false
	for site in l.paths.sites {
		if site.fn != fn do continue
		if site.jump == jump && alone do return true
		if site.open && slice.contains(site.behind, jump) do led = true
	}
	return !led
}

// Whether the code up to the jump is a whole switch for the functions that keep it: each has the same answer for the
// jump. The sites that lead there need none of their own then, but only if the jump can have a fact: one that was dropped
// gets none any more, whatever its answer is now.
@(private = "file")
stands :: proc(l: ^Loop, jump: u64, ka: runtime.Allocator) -> bool {
	owners := functions.owners(&l.a.fns, jump)
	if l.jumps[jump].dropped || (l.u.too_much_shared && len(owners) > 1) || is_blocked(l, jump) do return false
	list: []u64
	n := 0
	for m in owners {
		if !keeps(l, m.fn, jump) do continue
		ask(l, {Open{m.fn, jump}}, ka)
		r := l.answers[Ask{l.a.fns.list[m.fn].entry, jump}]
		if r.refusal != .None || (n > 0 && !slice.equal(list, r.targets)) do return false
		list = r.targets
		n += 1
	}
	return n > 0 // without n it would stand for a tail call to a function that has the jump only through a site of its own
}

// Asks the sites that are to get a fact if there is an answer, by the rules given at `update`. Sorted, each once. Those
// next to the computed jump come first: if one of them stands, the sites that lead to it are plain jumps.
@(private = "file")
ask_sites :: proc(l: ^Loop, ka: runtime.Allocator) -> []u64 {
	p := &l.paths
	context.allocator = context.temp_allocator
	out := make([dynamic]u64)
	standing := make(map[u64]bool)
	most := 0
	for site in p.sites do if site.open {
		most = max(most, len(site.behind))
		for jump, i in site.behind {
			// An inner site without targets is asked below.
			if jump not_in standing && (i == len(site.behind) - 1 || facts.winner(l.fs, jump_key(jump)) != 0) do standing[jump] = stands(l, jump, ka)
		}
	}
	for n in 1 ..= most {
		now := make([dynamic]u64)
		next: for site in p.sites {
			if !site.open || len(site.behind) != n do continue
			if l.jumps[site.jump].fact == 0 {
				for jump in site.behind do if standing[jump] && (site.tail || keeps(l, site.fn, jump)) do continue next
				append(&now, site.jump)
			}
			p.copied[site.jump] = true
		}
		slice.sort(now[:])
		sites := slice.unique(now[:])
		ask_functions(l, sites, ka)
		// A plain jump stands for nothing, and an answer of an earlier round would be about a copy of it. Each jump is asked
		// once here: many functions can share one, and `stands` goes through all of them.
		if n < most do for site in p.sites do if site.open && len(site.behind) == n && p.copied[site.jump] && site.jump not_in standing {
			standing[site.jump] = stands(l, site.jump, ka)
		}
		append(&out, ..sites)
	}
	slice.sort(out[:])
	return out[:]
}

// Whether somebody else has a say in where a jump goes.
@(private = "file")
is_said :: proc(l: ^Loop, jump: u64) -> bool {
	key := jump_key(jump)
	if f, ok := facts.get(l.fs, facts.winner(l.fs, key)); ok && f.producer != l.u.producer do return true
	return facts.is_suppressed(l.fs, key, .Calling_Convention) || facts.is_suppressed(l.fs, key, .Heuristic)
}

@(private = "file")
ask_for :: proc(l: ^Loop, jumps: []u64, ka: runtime.Allocator) -> (changed: bool) {
	if len(jumps) == 0 do return
	ask_functions(l, jumps, ka)
	found := make(map[u64]Result, context.temp_allocator)
	for jump in jumps do found[jump] = is_blocked(l, jump) ? Result{refusal = .No_Jump} : answer_of(l, jump)
	if !l.u.too_much_shared do l.u.too_much_shared = is_too_much_shared(l, found)

	all := make([dynamic]u64, context.temp_allocator)
	for jump in found do append(&all, jump)
	if l.u.too_much_shared do for jump, known in l.jumps do if known.fact != 0 && jump not_in found && is_shared(l, jump) {
		append(&all, jump)
	}
	slice.sort(all[:])
	for jump in all {
		r := l.u.too_much_shared && is_shared(l, jump) ? Result{refusal = .Too_Many_Targets} : found[jump]
		if set_fact(l, jump, &r) do changed = true
	}
	return
}

@(private = "file")
is_shared :: proc(l: ^Loop, jump: u64) -> bool { return len(functions.owners(&l.a.fns, jump)) > 1 }

// Whether the lists of the shared jumps, those in `found` and those of our other facts, are more than Updater.max_shared allows.
// It follows the code behind a list as a function would, through the lists of the other jumps, too. The next run of
// functions.update could find more, but then the next round sees that. A list that is switched off adds no code. An
// empty one in `found` is for a jump that nobody has asked yet: the search does not follow it, whatever its source will
// be. The search itself ends at the limit. It can lift code, so the jumps need an order, or the number of lifted
// instructions would differ from run to run.
@(private = "file")
is_too_much_shared :: proc(l: ^Loop, found: map[u64]Result) -> bool {
	limit := l.u.max_shared
	lists := make(map[u64][]u64, context.temp_allocator)
	for jump, known in l.jumps {
		if f, ok := facts.get(l.fs, known.fact); ok && counts(l.fs, f.key, f.source) do lists[jump] = f.value.(facts.Targets).addrs
	}
	for jump, r in found {
		if r.refusal == .None && (len(r.targets) == 0 || counts(l.fs, jump_key(jump), r.source)) do lists[jump] = r.targets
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
		for len(work) > 0 && total <= limit {
			addr := pop(&work)
			if addr in seen do continue
			seen[addr] = true
			idx := blocks.get(l.s, addr) or_continue
			total += n
			if ours, ok := lists[addr]; ok {
				for target in ours do if target not_in entries do append(&work, target)
				continue
			}
			flow, jumps, _ := blocks.flow_in(l.s, l.fs, &reads, idx, entries)
			for e in flow.edges[:flow.n_edges] do if e.kind != .Jump || e.target not_in entries do append(&work, e.target)
			for target in jumps do if target not_in entries do append(&work, target)
		}
		if total > limit do return true
	}
	return false
}

@(private = "file")
jump_key :: proc(jump: u64) -> facts.Key { return facts.make_key(.Jump_Targets, facts.code(jump)) }

// Asks the functions that have these jumps, as far as there is no answer yet. One refusal is enough for a jump, the
// functions behind it are not asked then. Each form is made once and freed before the next one.
//
// With many functions and shared jumps this can take the time of one times the other, only to find out that it is too
// much for all of them. So those that the fewest functions share come first, twice as many each time, and it ends when
// the lists that are certain by then are too much alone: more of them only add code.
@(private = "file")
ask_functions :: proc(l: ^Loop, jumps: []u64, ka: runtime.Allocator) {
	Shared :: struct {
		jump: u64,
		n:    int, // of its functions
	}
	context.allocator = context.temp_allocator
	open := make([dynamic]Open)
	shared := make([dynamic]Shared)
	for jump in jumps {
		owners := functions.owners(&l.a.fns, jump)
		if len(owners) > 1 do append(&shared, Shared{jump, len(owners)})
		else if len(owners) == 1 do append(&open, Open{owners[0].fn, jump})
	}
	ask(l, open[:], ka)
	slice.sort_by(shared[:], proc(a, b: Shared) -> bool { return a.n != b.n ? a.n < b.n : a.jump < b.jump })
	nowhere := Result{source = .Calling_Convention}
	size := 1
	for from := 0; from < len(shared) && !l.u.too_much_shared; size *= 2 {
		to := min(from + size, len(shared))
		clear(&open)
		for x in shared[from:to] {
			n := len(open)
			for m in functions.owners(&l.a.fns, x.jump) {
				r, known := l.answers[Ask{l.a.fns.list[m.fn].entry, x.jump}]
				if !known {
					append(&open, Open{m.fn, x.jump})
				} else if r.refusal != .None {
					resize(&open, n)
					break
				}
			}
		}
		ask(l, open[:], ka)
		from = to
		certain := make(map[u64]Result)
		for jump in jumps do certain[jump] = is_blocked(l, jump) ? Result{refusal = .No_Jump} : answer_of(l, jump)
		// What has not been asked goes nowhere for now. So does a site on the way of others, as these can have the lists in
		// its place.
		for x in shared[to:] do certain[x.jump] = nowhere
		for site in l.paths.sites do if site.open {
			if site.jump not_in certain do certain[site.jump] = nowhere
			for jump in site.behind[:len(site.behind) - 1] do certain[jump] = nowhere
		}
		l.u.too_much_shared = is_too_much_shared(l, certain)
	}
}

@(private = "file")
Open :: struct {
	fn:   u32, // in l.a.fns.list
	jump: u64,
}

// A site is asked in the function with a copy of the shared code for each site, any other jump and a site with a fact
// in the function as it is.
@(private = "file")
ask :: proc(l: ^Loop, open: []Open, ka: runtime.Allocator) {
	copied := &l.paths.copied
	slice.sort_by_with_data(open, proc(a, b: Open, data: rawptr) -> bool {
		copied := (^map[u64]bool)(data)
		if a.fn != b.fn do return a.fn < b.fn
		if (a.jump in copied) != (b.jump in copied) do return a.jump not_in copied
		return a.jump < b.jump
	}, copied)

	refused := make(map[u64]bool, context.temp_allocator)
	form: ^ssa.Function
	defer ssa.destroy(form)
	last: Maybe(Open)
	for o in open {
		fn := &l.a.fns.list[o.fn]
		if o.jump in refused || (Ask{fn.entry, o.jump}) in l.answers do continue
		is_copy := o.jump in copied
		if before, any := last.?; !any || before.fn != o.fn || (before.jump in copied) != is_copy {
			ssa.destroy(form)
			if is_copy {
				copy := build_with(l, o.fn, copied^)
				form, _ = ssa.build(l.s, &copy)
			} else {
				form, _ = ssa.build(l.s, fn) // nil after an error, which is a bug or a lack of memory
			}
			l.u.forms += 1
		}
		last = o
		r := Result{refusal = .No_Jump}
		if form != nil do r = find(form, l.s, l.fs, &l.reads, o.jump, ka, done = &l.done)
		if r.refusal != .None do refused[o.jump] = true
		l.answers[Ask{fn.entry, o.jump}] = r
	}
}

// The answers of all functions that have the jump as one. Without such a function there is none, nor for a jump that is
// dropped, nor if it would have the lists of several switches, by the rules given at `update`.
@(private = "file")
answer_of :: proc(l: ^Loop, jump: u64) -> (all: Result) {
	if l.jumps[jump].dropped do return {refusal = .No_Jump}
	if l.u.too_much_shared && is_shared(l, jump) do return {refusal = .Too_Many_Targets}
	targets := make([dynamic]u64, context.temp_allocator)
	found := make([dynamic]Assumption, context.temp_allocator)
	left_out := make([dynamic]u64, context.temp_allocator)
	all.source = .Calling_Convention // at most
	owners := functions.owners(&l.a.fns, jump)
	first: []u64
	mixed := false
	for m, i in owners {
		r, known := l.answers[Ask{l.a.fns.list[m.fn].entry, jump}]
		if !known do return {refusal = .No_Jump} // not asked, as another one has refused
		if r.refusal != .None do return {refusal = r.refusal}
		if i == 0 do first = r.targets
		else if !slice.equal(first, r.targets) do mixed = true
		append(&targets, ..r.targets)
		all.source = min(all.source, r.source)
		all.unknown_ways ||= r.unknown_ways
		all.only_type ||= r.only_type
		for x in r.assumed do add_assumption(&found, x)
		append(&left_out, ..r.left_out)
	}
	if len(targets) == 0 do return {refusal = .No_Jump}
	if mixed && (is_of_several(l, jump) || has_site_of_several(l, jump)) do return {refusal = .No_Jump}
	slice.sort(targets[:])
	all.targets = slice.unique(targets[:])
	if len(all.targets) > MAX_TARGETS do return {refusal = .Too_Many_Targets}
	// As in the answer of one function. Two functions can have facts with different values for a register, and one can
	// need it at its entry and the other after a call.
	sort_assumed(found[:], l.s.fe.arch)
	all.assumed = found[:]
	slice.sort(left_out[:])
	all.left_out = slice.unique(left_out[:])
	return
}

// Whether the jump is a site and none of the functions that have it has the targets of all: then they are those of
// several switches. If one has them all, it is one switch, and the others know more about its index, as they start in the
// middle of it. This looks only at the functions and answers as they are now, so nothing depends on an order.
@(private = "file")
is_of_several :: proc(l: ^Loop, jump: u64) -> bool {
	owners := functions.owners(&l.a.fns, jump)
	if len(owners) < 2 do return false
	is_site := false
	for site in l.paths.sites do if site.jump == jump do is_site = true
	if !is_site do return false
	targets := make([dynamic]u64, context.temp_allocator)
	most := 0
	for m in owners {
		r, known := l.answers[Ask{l.a.fns.list[m.fn].entry, jump}]
		// The site gets no list anyway, and not all of them have been asked. The jump behind it can still get one for all, see `update`.
		if !known || r.refusal != .None do return false
		most = max(most, len(r.targets))
		append(&targets, ..r.targets)
	}
	slice.sort(targets[:])
	return most < len(slice.unique(targets[:]))
}

// Whether a function that has the jump has a site that leads there and has targets of its own, or would have those of
// several switches: the jump gets no list for all of them then. A site has been asked before the jumps behind it.
@(private = "file")
has_site_of_several :: proc(l: ^Loop, jump: u64) -> bool {
	owners := functions.owners(&l.a.fns, jump)
	looked_at := make(map[u64]bool, context.temp_allocator) // each site can be in many functions
	for site in l.paths.sites {
		if !slice.contains(site.behind, jump) do continue
		if !site.own {
			if site.jump not_in looked_at do looked_at[site.jump] = is_of_several(l, site.jump)
			if !looked_at[site.jump] do continue
		}
		for m in owners do if m.fn == site.fn do return true
	}
	return false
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
