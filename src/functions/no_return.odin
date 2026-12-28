package functions

import "../blocks"
import "../facts"

NO_RETURN_NOTE :: "no reachable return"

// What the solver found for one SCC, with everything that decided it. While is_solved says so,
// solving the SCC again would change nothing.
//
// The read sets of the member functions are not enough to tell. Nobody may have read a claim
// that somebody else retracts, a fixed answer can change without a change of the winning fact,
// and the solver reads facts that no member reads in the end: an icall of {M, X} inside M looks
// at X only as long as M seems not to return.
@(private)
Solution :: struct {
	members: [dynamic]Member_Answer, // sorted by entry
	reads:   facts.Read_Set,         // all but the No_Return answers of the members
	jumps:   [dynamic]Jump_Target,   // targets of all jumps the solver came across, sorted, unique
	walks:   int,                    // how often a member was walked to find this
}

@(private)
Member_Answer :: struct {
	entry:   u64,
	fixed:   Maybe(bool), // see fixed_answer
	claimed: bool,        // has a claim of ours, winning or not
}

@(private)
Jump_Target :: struct {
	addr:     u64,
	is_entry: bool,
}

@(private)
solution_destroy :: proc(sol: ^Solution) {
	delete(sol.members)
	facts.read_set_destroy(&sol.reads)
	delete(sol.jumps)
	sol^ = {}
}

// Whether `sol` still holds for the SCC with these members.
@(private)
is_solved :: proc(a: ^Analysis, fs: ^facts.Store, entries: map[u64]bool, members: []u32, sol: ^Solution) -> bool {
	if len(sol.members) != len(members) do return false
	for fn, i in members {
		m := sol.members[i]
		if m.entry != a.fns.list[fn].entry || m.fixed != fixed_answer(fs, m.entry) do return false
		if m.claimed != (find_claim(fs, a.producer, m.entry) != 0) do return false
	}
	for j in sol.jumps do if j.is_entry != (j.addr in entries) do return false
	return !facts.is_stale(fs, &sol.reads)
}

// Decides for the functions of one SCC (indices in a.fns.list) which of them never return, and
// brings their claims up to date. The SCCs below must be done. The solution is the caller's,
// also after an error.
//
// A function returns if it reaches a return, an unknown exit or a tail call to a function that
// returns; code after a call counts only if the callee returns. Members depend on each other,
// so all start as "does not return" and become "returns" when a walk with the current answers
// says so, until nothing changes. An answer never goes back, so this ends. It gives the least
// set of returning functions: f { f(); return; } does not return.
//
// A member is walked again only when one that it was seen to call becomes "returns", so at most
// once more often than it has callees in the SCC. The order does not matter for the answers.
//
// The answers of the members are handed to the walks as `assumed` and never read as facts:
// add_derived refuses a claim on a key that was read. That is also why members with a fixed
// answer are in `assumed`.
//
// Only calls recorded by the walks here are looked at, not a.fns or the graph: they were built
// before the claims of this pass, and calls to functions discovery has not seen have no edge.
//
// context.temp_allocator must be the scratch arena of `update`: it is freed after every walk.
@(private)
solve_no_return :: proc(a: ^Analysis, s: ^blocks.Store, fs: ^facts.Store, entries: map[u64]bool, members: []u32) -> (sol: Solution, changed: bool, err: Update_Error) {
	sol.members = make([dynamic]Member_Answer, 0, len(members), a.allocator)
	sol.jumps = make([dynamic]Jump_Target, a.allocator)
	facts.read_set_init(&sol.reads, a.allocator)
	assumed := make(map[u64]bool, a.allocator) // entry -> does not return
	defer delete(assumed)

	for fn in members {
		entry := a.fns.list[fn].entry
		fixed := fixed_answer(fs, entry)
		assumed[entry] = fixed.? or_else true
		append(&sol.members, Member_Answer{entry = entry, fixed = fixed})
	}

	// Members are indices in sol.members here.
	callers := make(map[u64][dynamic]int, a.allocator) // entry -> members seen to call it
	work := make([dynamic]int, 0, len(members), a.allocator)
	queued := make([]bool, len(members), a.allocator) // is in `work`
	defer {
		for _, list in callers do delete(list)
		delete(callers)
		delete(work)
		delete(queued, a.allocator)
	}
	for m, i in sol.members {
		if m.fixed != nil do continue
		append(&work, i)
		queued[i] = true
	}
	for len(work) > 0 {
		i := pop(&work)
		queued[i] = false
		entry := sol.members[i].entry
		if !assumed[entry] || !can_return(s, fs, entry, entries, &sol, assumed, i, &callers) do continue
		assumed[entry] = false
		waiting := callers[entry] // ranging over the map element itself crashes if there is none
		for caller in waiting do if !queued[caller] {
			append(&work, caller)
			queued[caller] = true
		}
	}

	for &m in sol.members {
		no_return := assumed[m.entry]
		// A fixed member still gets the claim its own code supports, so that the output can say
		// what the user overrode.
		if m.fixed != nil do no_return = !can_return(s, fs, m.entry, entries, &sol, assumed)
		claim_changed, fact_err := set_claim(fs, a.producer, &sol.reads, m.entry, no_return)
		if fact_err != .None do return sol, changed, Update_Error{kind = .Fact, fact = fact_err, entry = m.entry}
		m.claimed = no_return
		changed ||= claim_changed
	}

	sort_unique(&sol.jumps, proc(a, b: Jump_Target) -> bool { return a.addr < b.addr })
	shrink(&sol.jumps) // it is kept, and every walk has added its jumps
	return
}

// The answer for `entry` (true = does not return) that a claim of ours would not change, if
// there is one: a fact of a higher source than Proven, or, while Proven facts are switched off
// for it, whatever holds without them. Without the second case, two functions that call each
// other could support a visible claim on one with a claim on the other that the user has
// switched off.
//
// No read set records this. Solution.fixed does, which also notices that Proven was switched on
// again for a key without a claim, where no winner changes.
@(private = "file")
fixed_answer :: proc(fs: ^facts.Store, entry: u64) -> Maybe(bool) {
	key := facts.make_key(.No_Return, facts.function(entry))
	f, found := facts.peek(fs, key)
	hidden := !facts.source_enabled(fs, .Proven) || facts.is_suppressed(fs, key, .Proven)
	if !hidden && !(found && f.source > .Proven) do return nil
	return found && f.value.(facts.No_Return_Info).no_return
}

// If the answer is no and `callers` is given, adds `member` there to every function whose
// assumed answer the walk used: only a change of one of those can change the answer.
@(private = "file")
can_return :: proc(s: ^blocks.Store, fs: ^facts.Store, entry: u64, entries: map[u64]bool, sol: ^Solution, assumed: map[u64]bool, member := 0, callers: ^map[u64][dynamic]int = nil) -> bool {
	defer free_all(context.temp_allocator)
	sol.walks += 1
	f, _ := walk(s, fs, entry, entries, &sol.reads, assumed, allocator = context.temp_allocator)
	for target in f.jumps do append(&sol.jumps, Jump_Target{addr = target, is_entry = target in entries})
	if f.returns || f.unknown_exit do return true
	for c in f.calls {
		if c.tail && !blocks.callee_no_return(fs, &sol.reads, c.target, assumed) do return true
	}
	if callers == nil do return false
	for c in f.calls do if c.target in assumed {
		list, seen := &callers[c.target]
		if !seen do list = map_insert(callers, c.target, make([dynamic]int, sol.members.allocator))
		append(list, member)
	}
	return false
}

// Makes the store hold a claim of `producer` on `entry` exactly if `no_return`. A claim that is
// already there stays, also a disabled one: a new fact would have a new id, and every reader
// would be rebuilt for the same answer.
@(private = "file")
set_claim :: proc(fs: ^facts.Store, producer: facts.Producer_Id, reads: ^facts.Read_Set, entry: u64, no_return: bool) -> (changed: bool, err: facts.Error) {
	claim := find_claim(fs, producer, entry)
	if no_return == (claim != 0) do return false, .None
	if no_return {
		key := facts.make_key(.No_Return, facts.function(entry))
		_, err = facts.add_derived(fs, reads, key, facts.No_Return_Info{no_return = true}, .Proven, producer, NO_RETURN_NOTE)
	} else {
		err = facts.retract(fs, claim)
	}
	return err == .None, err
}

// The claim of `producer` on `entry`, also a disabled one; 0 if there is none.
@(private = "file")
find_claim :: proc(fs: ^facts.Store, producer: facts.Producer_Id, entry: u64) -> facts.Fact_Id {
	for id in facts.facts_of(fs, facts.make_key(.No_Return, facts.function(entry))) {
		f := facts.get(fs, id) or_continue
		if f.producer == producer && f.state != .Retracted do return id
	}
	return 0
}

// Retracts the claims of `producer` on addresses that are no longer entries.
@(private)
drop_claims :: proc(fs: ^facts.Store, producer: facts.Producer_Id, entries: map[u64]bool) -> (changed: bool) {
	for f in fs.facts {
		if f.producer != producer || f.key.kind != .No_Return || f.state == .Retracted do continue
		if f.key.subject.addr in entries do continue
		facts.retract(fs, f.id) // cannot fail, the id is from the store
		changed = true
	}
	return
}

// Whether claims can decide if a No_Return fact counts at all. It counts for a jump to its
// address only while the address is an entry, and a call that makes it one may be reached or not
// depending on the claims. That matters if the fact says something else than the code there, or
// if our claim on the address is switched off. (With the whole Proven source switched off no claim
// counts anywhere, so they decide nothing.)
// Then there can be several sets of claims that agree with all facts, or none. In any other case
// there is one: an address counts as returning exactly if its code can return, entry or not.
//
// A User fact makes its address an entry, unless the user also denies that (see
// blocks.discover_facts). Facts of other sources never do.
@(private)
claims_decide_what_counts :: proc(fs: ^facts.Store, producer: facts.Producer_Id) -> bool {
	for f in fs.facts {
		if f.key.kind != .No_Return || f.producer == producer do continue
		if f.state != .Active || !facts.source_enabled(fs, f.source) do continue
		if f.source != .User do return true
		entry, found := facts.peek(fs, facts.make_key(.Function_Entry, facts.code(f.key.subject.addr)))
		if found && entry.source == .User && !entry.value.(facts.Entry_Info).is_entry do return true
	}
	for key, sources in fs.suppressed do if key.kind == .No_Return && .Proven in sources do return true
	return false
}
