package functions

import "../blocks"
import "../facts"

NO_RETURN_NOTE :: "no reachable return"

// Decides for the functions of one SCC (indices in a.fns.list) which of them never return, and
// brings their claims up to date. The SCCs below must be done.
//
// A function returns if it reaches a return, an unknown exit or a tail call to a function that
// returns; code after a call counts only if the callee returns. Members depend on each other,
// so all start as "does not return" and become "returns" when a build with the current answers
// says so, until nothing changes. An answer never goes back, so this ends. It gives the least
// set of returning functions: f { f(); return; } does not return.
//
// The answers of the members are handed to the builds as `assumed` and never read as facts:
// add_derived refuses a claim on a key that was read. That is also why members with a fixed
// answer are in `assumed`.
//
// Only calls recorded by the builds here are looked at, not the graph: it was built before the
// claims of this pass, and calls to functions discovery has not seen have no edge.
//
// context.temp_allocator must be the scratch arena of `update`: it is freed after every build.
@(private)
solve_no_return :: proc(a: ^Analysis, s: ^blocks.Store, fs: ^facts.Store, entries: map[u64]bool, members: []u32) -> (changed: bool, err: Update_Error) {
	outside: facts.Read_Set // what the answers depend on besides the members' answers
	facts.read_set_init(&outside, a.allocator)
	defer facts.read_set_destroy(&outside)
	assumed := make(map[u64]bool, a.allocator) // entry -> does not return
	defer delete(assumed)
	fixed := make([]bool, len(members), a.allocator)
	defer delete(fixed, a.allocator)

	for fn, i in members {
		entry := a.fns.list[fn].entry
		answer, is_fixed := fixed_answer(fs, entry)
		assumed[entry] = answer if is_fixed else true
		fixed[i] = is_fixed
	}

	for again := true; again; {
		again = false
		for fn, i in members {
			entry := a.fns.list[fn].entry
			if fixed[i] || !assumed[entry] do continue
			if can_return(s, fs, entry, entries, &outside, assumed) {
				assumed[entry] = false
				again = true
			}
		}
	}

	for fn, i in members {
		entry := a.fns.list[fn].entry
		no_return := assumed[entry]
		// A fixed member still gets the claim its own code supports, so that the output can say
		// what the user overrode.
		if fixed[i] do no_return = !can_return(s, fs, entry, entries, &outside, assumed)
		claim_changed, fact_err := set_claim(fs, a.producer, &outside, entry, no_return)
		if fact_err != .None do return changed, Update_Error{kind = .Fact, fact = fact_err, entry = entry}
		changed ||= claim_changed
	}
	return
}

// The answer for `entry` that a claim of ours would not change, if there is one: a fact of a
// higher source than Proven, or, while Proven facts are switched off for it, whatever holds
// without them. Without the second case, two functions that call each other could support a
// visible claim on one with a claim on the other that the user has switched off.
//
// The read is not recorded: the members' own artifacts read each other's No_Return keys. Not
// covered by any read set: switching Proven on again for a key that has no claim.
@(private = "file")
fixed_answer :: proc(fs: ^facts.Store, entry: u64) -> (no_return: bool, fixed: bool) {
	key := facts.make_key(.No_Return, facts.function(entry))
	unrecorded: facts.Read_Set
	facts.read_set_init(&unrecorded, context.temp_allocator)
	f, found := facts.read(fs, &unrecorded, key)
	hidden := !facts.source_enabled(fs, .Proven) || facts.is_suppressed(fs, key, .Proven)
	if !hidden && !(found && f.source > .Proven) do return false, false
	return found && f.value.(facts.No_Return_Info).no_return, true
}

@(private = "file")
can_return :: proc(s: ^blocks.Store, fs: ^facts.Store, entry: u64, entries: map[u64]bool, outside: ^facts.Read_Set, assumed: map[u64]bool) -> bool {
	defer free_all(context.temp_allocator)
	f := build(s, fs, entry, entries, outside, assumed, context.temp_allocator)
	if f.returns || f.unknown_exit do return true
	for c in f.calls {
		if c.tail && !blocks.callee_no_return(fs, outside, c.target, assumed) do return true
	}
	return false
}

// Makes the store hold a claim of `producer` on `entry` exactly if `no_return`. A claim that is
// already there stays, also a disabled one: a new fact would have a new id, and every reader
// would be rebuilt for the same answer.
@(private = "file")
set_claim :: proc(fs: ^facts.Store, producer: facts.Producer_Id, reads: ^facts.Read_Set, entry: u64, no_return: bool) -> (changed: bool, err: facts.Error) {
	key := facts.make_key(.No_Return, facts.function(entry))
	claim: facts.Fact_Id
	for id in facts.facts_of(fs, key) {
		f := facts.get(fs, id) or_continue
		if f.producer == producer && f.state != .Retracted do claim = id
	}
	if no_return == (claim != 0) do return false, .None
	if no_return {
		_, err = facts.add_derived(fs, reads, key, facts.No_Return_Info{no_return = true}, .Proven, producer, NO_RETURN_NOTE)
	} else {
		err = facts.retract(fs, claim)
	}
	return err == .None, err
}

@(private)
has_claims :: proc(fs: ^facts.Store, producer: facts.Producer_Id) -> bool {
	for f in fs.facts {
		if f.producer == producer && f.key.kind == .No_Return && f.state != .Retracted do return true
	}
	return false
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
