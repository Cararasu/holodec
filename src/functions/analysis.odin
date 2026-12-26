package functions

import "core:mem"
import "core:mem/virtual"
import "core:slice"
import "../blocks"
import "../facts"

// Discovery, the functions, the No_Return facts and the guessed entries depend on each other: a
// call that cannot return cuts code, less code can mean fewer functions, whether a function
// returns depends on its code, and so does which of its jumps look like tail calls to functions
// nobody has found yet. An Analysis holds the results and `update` brings them to a state where
// they agree.
//
// The No_Return claims and the guesses are facts in the store. Whether they are still there is
// always looked up, so one that somebody else retracts or suppresses is noticed by the next
// update.
Analysis :: struct {
	discovery:   blocks.Discovery,
	discovered:  bool, // false before the first update and after .Fact: discovery is empty
	fns:         Program,
	graph:       Graph,
	producer:    facts.Producer_Id, // of the No_Return claims
	guesser:     facts.Producer_Id, // of the Function_Entry facts for guessed entries
	// Set by the caller, any time after analysis_init: the next update guesses no entries from
	// tail calls and retracts the guesses there are. Heuristic facts of others are not affected.
	no_guesses:  bool,
	// Entries of the functions in `fns` that the last update built, new ones and old ones whose
	// code or calls could have changed; sorted, each once. The other functions are the ones
	// from before that update. Function.builds counts the builds, also several in one update.
	built:       [dynamic]u64,
	passes:      int,                // of settle so far
	discoveries: int,                // discover_facts runs so far
	proposed:    int,                // propose runs so far, each for one function
	solutions:   map[u64]Solution,   // per SCC of the last pass, by its lowest entry
	proposals:   map[u64]Proposal,   // per function that is an entry without the guesses, by entry
	// The result of the last update, and the fs.generation and `no_guesses` it belongs to.
	// `updated_at` is nil if the next update must run even though nothing has changed.
	outcome:     Update_Error,
	updated_at:  Maybe(u64),
	updated_no_guesses: bool,
	allocator:   mem.Allocator,
}

Update_Error_Kind :: enum u8 {
	None,
	// The claims and guesses kept changing: valid results, but without any; `entry` is not set.
	Not_Converged,
	// The store refused a claim or guess on `entry`, for the reason in `fact`; no results.
	Fact,
	// Only from tables.update, which says it in Analysis.outcome, too: the jump tables kept changing.
	// Valid results, but without what they would have given.
	Tables_Not_Converged,
}

Update_Error :: struct {
	kind:  Update_Error_Kind,
	fact:  facts.Error,
	entry: u64,
}

// The results are empty until the first update. An Analysis belongs to one fact store and one
// block store.
analysis_init :: proc(a: ^Analysis, fs: ^facts.Store, allocator := context.allocator) {
	a^ = {}
	a.allocator = allocator
	a.built = make([dynamic]u64, allocator)
	a.solutions = make(map[u64]Solution, allocator)
	a.proposals = make(map[u64]Proposal, allocator)
	a.producer = facts.new_producer(fs)
	a.guesser = facts.new_producer(fs)
}

// Leaves the claims and guesses in the store. If the store lives on and gets another Analysis,
// retract them first, with facts.retract_by_producer for a.producer and for a.guesser: to the
// new one they are foreign facts.
analysis_destroy :: proc(a: ^Analysis) {
	clear_results(a)
	delete(a.solutions)
	delete(a.proposals)
	delete(a.built)
	a^ = {}
}

// Brings the claims and guesses in `fs` and the results in `a` up to date with the facts. It does not look
// for jump tables: a session uses tables.update, which calls this. Call
// it again after any change to the facts or to a.no_guesses. On success nothing in `a` is stale;
// replaced results are freed, so pointers into them are invalid, also those to functions that
// were kept.
//
// The results are always the ones a new Analysis would give for the same input facts and the same
// a.no_guesses, whatever those were before. Only the work done differs: a function is built again
// only if a fact it read or the entry status of one of its jump targets has changed (see
// recompose), and an SCC is solved again only if something its solution depends on has (see
// Solution). Guesses are looked for again only in a function where that can change something (see
// Proposal). If neither a fact nor a.no_guesses has changed since the last update, this one does
// nothing and a.built is empty.
// One thing does depend on what was there before: if two functions guess the same entry, the
// fact that came first wins, so Function_Start.fact can be the one or the other.
//
// .Not_Converged is a warning: the facts contradict each other or the code, and no set of claims
// and guesses was found that agrees with them. The results are then what the input facts alone
// give: all claims and guesses are retracted, and discovery, functions and graph are current for
// the store without them. a.built and a.discoveries count what it took to find that out, too.
// Until the facts or a.no_guesses change, update returns the same again without a new search.
//
// After .Fact there are no results: discovery, functions and graph are empty and the claims and
// guesses are retracted, because claims from an unfinished run are not proven.
update :: proc(a: ^Analysis, s: ^blocks.Store, fs: ^facts.Store) -> Update_Error {
	clear(&a.built)
	if is_up_to_date(a, fs) do return a.outcome

	// The steps leave their scratch in context.temp_allocator, and there are many of them. With
	// an arena of its own, update can free it after each step without touching the caller's
	// temporary memory. Nothing that outlives a step may be allocated there.
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)

	// Before the first pass, so that no old guess has a part in the search. a.proposals can stay:
	// guess_all checks them before use, and adds a retracted guess again.
	if a.no_guesses do facts.retract_by_producer(fs, a.guesser) // cannot fail, the producer is ours
	else do retract_guesses_before_input(fs, a.guesser)
	// With several possible answers the old claims and guesses would decide which one is found.
	from_nothing := claims_decide_what_counts(fs, a.producer)
	if from_nothing do retract_active(a, fs)
	err := settle(a, s, fs)
	if err.kind == .Not_Converged && !from_nothing {
		// Not known to happen, but the old claims and guesses could be what keeps it going.
		retract_active(a, fs)
		err = settle(a, s, fs)
	}
	switch err.kind {
	case .None, .Tables_Not_Converged:
	case .Not_Converged:
		retract_derived(a, fs)
		rebuild(a, s, fs)
	case .Fact:
		clear_results(a)
		retract_derived(a, fs)
	}

	a.outcome = err
	a.updated_at = nil
	if err.kind != .Fact do a.updated_at = fs.generation
	a.updated_no_guesses = a.no_guesses

	// Several passes can build a function, or build one that a later pass drops.
	sort_unique(&a.built, proc(a, b: u64) -> bool { return a < b })
	n := 0
	for entry in a.built {
		if entry not_in a.fns.index do continue
		a.built[n] = entry
		n += 1
	}
	resize(&a.built, n)
	return err
}

// Whether neither a fact nor a.no_guesses has changed since the last update, so that the next one
// does nothing. False before the first update and after .Fact.
is_up_to_date :: proc(a: ^Analysis, fs: ^facts.Store) -> bool {
	at, ok := a.updated_at.?
	return ok && at == fs.generation && a.updated_no_guesses == a.no_guesses
}

// Retracts everything the analysis has added to the store.
@(private = "file")
retract_derived :: proc(a: ^Analysis, fs: ^facts.Store) {
	facts.retract_by_producer(fs, a.producer) // cannot fail, the producers are ours
	facts.retract_by_producer(fs, a.guesser)
}

// Retracts the facts of the analysis that count for anything. One that is switched off does
// not, so it can stay and keep its id, which is what its reader needs to switch it on again.
@(private = "file")
retract_active :: proc(a: ^Analysis, fs: ^facts.Store) {
	for f in fs.facts {
		ours := f.producer == a.producer || f.producer == a.guesser
		if ours && f.state == .Active do facts.retract(fs, f.id) // cannot fail
	}
}

// The facts the analysis has in the store, disabled ones included: all that differs between the
// passes of `settle`. Their values are always the same, so the key says all about a claim.
// For a guess it does not. If F's guess goes and G guesses the same entry, keys alone would look
// like a state that comes back, although only the owner of the fact is new and all is well.
@(private = "file")
Derived :: struct {
	claims:  []facts.Key,     // sorted
	guesses: []Derived_Guess, // sorted
}

@(private = "file")
Derived_Guess :: struct {
	entry: u64, // of the function that has the jump
	guess: Guess,
}

@(private = "file")
derived_facts :: proc(a: ^Analysis, fs: ^facts.Store, allocator: mem.Allocator) -> Derived {
	claims := make([dynamic]facts.Key, allocator)
	for f in fs.facts {
		if f.producer == a.producer && f.state != .Retracted do append(&claims, f.key)
	}
	slice.sort_by(claims[:], facts.key_less)
	guesses := make([dynamic]Derived_Guess, allocator)
	for entry, p in a.proposals do for g in p.guesses {
		if f, ok := facts.get(fs, g.fact); !ok || f.state == .Retracted do continue
		append(&guesses, Derived_Guess{entry = entry, guess = g.guess})
	}
	// A jump has one target, so this order is total.
	slice.sort_by(guesses[:], proc(a, b: Derived_Guess) -> bool {
		return a.entry < b.entry || (a.entry == b.entry && a.guess.site < b.guess.site)
	})
	return Derived{claims = claims[:], guesses = guesses[:]}
}

// Brings discovery, functions and graph up to date with the facts as they are, claims included.
@(private = "file")
rebuild :: proc(a: ^Analysis, s: ^blocks.Store, fs: ^facts.Store) {
	if !a.discovered || facts.is_stale(fs, &a.discovery.reads) {
		blocks.discovery_destroy(&a.discovery)
		a.discovery = blocks.discover_facts(s, fs, a.allocator)
		a.discovered = true
		a.discoveries += 1
		free_all(context.temp_allocator)
	}
	changed := recompose(&a.fns, &a.discovery, s, fs, &a.built, a.allocator)
	free_all(context.temp_allocator)
	if !changed && len(a.graph.first) > 0 do return // empty before the first update
	graph_destroy(&a.graph)
	a.graph = graph_build(&a.fns, a.allocator)
	free_all(context.temp_allocator)
}

// Repeats discovery, composition and the No_Return solver until a pass changes no claim, then
// looks for guesses (unless a.no_guesses) and starts over if one of them changed. In the last pass
// all of them have seen the same facts. What a pass does depends only on the facts, claims and
// guesses included: keeping functions, solutions and proposals that are current saves work and
// changes nothing.
//
// Whatever the claims were before, the ones left at the end are right. In the last pass no claim
// changed, so every claim agrees with the winning facts and with the other claims. That is
// enough: the first claimed function to return would need a claimed callee that had returned
// before it. None is missing either, as every SCC of the final graph has been solved as a whole.
//
// The guesses are right then too. At a fixed point every guessed function is closed, else its
// tail callers were open and would not guess it. So splitting it off hides no open code from
// anybody, and the guesses are the ones made without any guess there (see guess_all).
//
// The guesses do not keep it going either. A guess does not change which calls return: a function
// returns if its code does, whether a part of that code is a function of its own or not. Without
// old guesses the first ones are right once the claims have settled. They change the functions,
// the claims have to settle again for those, and then no guess changes. Old wrong ones can take
// a pass each to go, as one can hide that the next one is wrong (see guess_all).
//
// Usually three to five passes do, plus those for old wrong guesses. But it can go in circles:
// whether a jump target is an entry can depend on a claim, and an answer that contradicts its code
// counts only while it is one (see claims_decide_what_counts). A guess makes an entry, so it can
// be part of such a circle. The claims and guesses are all that differs between passes, so once a
// pass starts with the ones that an earlier one started with, there is no end. The bound on the
// number of passes, one share for each time the claims settle, should never be needed.
@(private = "file")
settle :: proc(a: ^Analysis, s: ^blocks.Store, fs: ^facts.Store) -> Update_Error {
	seen := make([dynamic]Derived, a.allocator) // what each pass started with
	defer {
		for d in seen {
			delete(d.claims, a.allocator)
			delete(d.guesses, a.allocator)
		}
		delete(seen)
	}
	most_functions := 0
	for {
		now := derived_facts(a, fs, a.allocator)
		repeated := false
		for d in seen do if slice.equal(d.claims, now.claims) && slice.equal(d.guesses, now.guesses) do repeated = true
		append(&seen, now)
		if repeated || len(seen) > 2 * (most_functions + 3) do return Update_Error{kind = .Not_Converged}

		a.passes += 1
		rebuild(a, s, fs)
		most_functions = max(most_functions, len(a.fns.list))
		changed, err := solve_all(a, s, fs)
		if err.kind == .None && !changed && !a.no_guesses do changed, err = guess_all(a, s, fs)
		if err.kind != .None do return err
		if !changed do return {}
	}
}

// Brings the claims up to date, bottom-up, so a claim is there before the functions that depend
// on it are solved. What a changed claim does to discovery, functions and graph is left to the
// next pass.
@(private = "file")
solve_all :: proc(a: ^Analysis, s: ^blocks.Store, fs: ^facts.Store) -> (changed: bool, err: Update_Error) {
	entries := known_entries(&a.discovery, a.allocator)
	defer delete(entries)
	changed = drop_claims(fs, a.producer, entries)

	// Solutions of SCCs that are gone stay in `old`.
	old := a.solutions
	a.solutions = make(map[u64]Solution, a.allocator)
	defer {
		for _, &sol in old do solution_destroy(&sol)
		delete(old)
	}
	for scc in a.graph.sccs {
		members := scc_members(&a.graph, scc)
		lowest := a.fns.list[members[0]].entry
		if sol, found := &old[lowest]; found && is_solved(a, fs, entries, members, sol) {
			a.solutions[lowest] = sol^
			sol^ = {}
			continue
		}
		sol, scc_changed, scc_err := solve_no_return(a, s, fs, entries, members)
		a.solutions[lowest] = sol
		if scc_err.kind != .None do return changed, scc_err
		changed ||= scc_changed
	}
	return
}

@(private = "file")
clear_results :: proc(a: ^Analysis) {
	for _, &sol in a.solutions do solution_destroy(&sol)
	clear(&a.solutions)
	for _, &p in a.proposals do proposal_destroy(&p)
	clear(&a.proposals)
	graph_destroy(&a.graph)
	program_destroy(&a.fns)
	blocks.discovery_destroy(&a.discovery)
	a.discovery = {}
	a.discovered = false
}
