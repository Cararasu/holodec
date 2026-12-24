package functions

import "core:fmt"
import "../blocks"
import "../facts"

// The guesses of `propose` as facts: update adds a Heuristic Function_Entry fact for each, note
// "tail call from 0x...", and keeps them up to date here.

// What propose found for one function, with everything that decided it. While is_current says so,
// proposing again would find the same. It is kept apart from the Function: that is built again
// when one of its guesses becomes an entry, which changes nothing here.
@(private)
Proposal :: struct {
	guesses: [dynamic]Guess_Fact, // sorted by site
	targets: [dynamic]Target,     // the addresses propose says the guesses depend on
	reads:   facts.Read_Set,
}

@(private)
Guess_Fact :: struct {
	guess: Guess,
	fact:  facts.Fact_Id, // ours; somebody else may have retracted or disabled it
}

@(private)
Target :: struct {
	addr:   u64,
	answer: Target_Answer,
}

// All that propose uses of `entries` and `open` for one address.
@(private)
Target_Answer :: enum u8 {
	No_Entry,
	Closed,
	Open, // or missing in `open`
}

@(private)
proposal_destroy :: proc(p: ^Proposal) {
	delete(p.guesses)
	delete(p.targets)
	facts.read_set_destroy(&p.reads)
	p^ = {}
}

@(private = "file")
target_answer :: proc(addr: u64, entries, open: map[u64]bool) -> Target_Answer {
	if addr not_in entries do return .No_Entry
	is_open, known := open[addr]
	return known && !is_open ? .Closed : .Open
}

@(private = "file")
is_current :: proc(fs: ^facts.Store, p: ^Proposal, entries, open: map[u64]bool) -> bool {
	for t in p.targets do if t.answer != target_answer(t.addr, entries, open) do return false
	return !facts.is_stale(fs, &p.reads)
}

// Makes the store hold exactly the guesses that a.fns gives now, one fact per function and jump.
// Two functions that jump to the same address have a fact each, so one can go without the other.
// A guess that is still made keeps its fact, also a disabled one; one that somebody retracted
// is added again. a.fns must be current.
//
// The guesses that are in the store matter for one thing only. The entries without them and the
// code propose looks at do not depend on them, and a guessed function that is open makes its tail
// callers open, as its code would if it were theirs. But a constant call to the next instruction
// is a call while a guess makes that an entry, so the caller looks closed even if the guessed
// function is open. Such a guess goes now, and the caller is found to be open in the next pass
// (see settle).
//
// context.temp_allocator must be the scratch arena of `update`: it is freed after every function.
@(private)
guess_all :: proc(a: ^Analysis, s: ^blocks.Store, fs: ^facts.Store) -> (changed: bool, err: Update_Error) {
	entries := entries_without_guesses(a, s, fs)
	defer delete(entries)
	open := function_open(&a.fns, a.allocator)
	defer delete(open)
	free_all(context.temp_allocator)

	// What stays in `old` belongs to functions that are gone or are only guesses themselves.
	old := a.proposals
	a.proposals = make(map[u64]Proposal, a.allocator)
	defer {
		for _, &p in old do proposal_destroy(&p)
		delete(old)
	}
	for f in a.fns.list {
		if f.entry not_in entries do continue
		p, known := old[f.entry]
		if known do delete_key(&old, f.entry)
		if !known || !is_current(fs, &p, entries, open) {
			before := p
			p = proposal_make(a, s, fs, f.entry, entries, open)
			free_all(context.temp_allocator)
			for b in before.guesses {
				kept := false
				for &g in p.guesses do if g.guess == b.guess {
					g.fact = b.fact
					kept = true
				}
				if !kept && retract_guess(fs, b.fact) do changed = true
			}
			proposal_destroy(&before)
		}
		a.proposals[f.entry] = p

		for &g in p.guesses {
			if fact, ok := facts.get(fs, g.fact); ok && fact.state != .Retracted do continue
			key := facts.make_key(.Function_Entry, facts.code(g.guess.target))
			note := fmt.tprintf("tail call from 0x%04x", g.guess.site)
			fact_err: facts.Error
			g.fact, fact_err = facts.add_derived(fs, &p.reads, key, facts.Entry_Info{is_entry = true}, .Heuristic, a.guesser, note)
			if fact_err != .None do return changed, Update_Error{kind = .Fact, fact = fact_err, entry = g.guess.target}
			changed = true
		}
	}
	for _, p in old do for g in p.guesses do if retract_guess(fs, g.fact) do changed = true
	return
}

@(private = "file")
proposal_make :: proc(a: ^Analysis, s: ^blocks.Store, fs: ^facts.Store, entry: u64, entries, open: map[u64]bool) -> (p: Proposal) {
	a.proposed += 1
	facts.read_set_init(&p.reads, a.allocator)
	guesses, jumps := propose(s, fs, entry, entries, open, &p.reads, context.temp_allocator)
	p.guesses = make([dynamic]Guess_Fact, 0, len(guesses), a.allocator)
	for g in guesses do append(&p.guesses, Guess_Fact{guess = g})
	p.targets = make([dynamic]Target, 0, len(jumps), a.allocator)
	for addr in jumps do append(&p.targets, Target{addr = addr, answer = target_answer(addr, entries, open)})
	return
}

@(private = "file")
retract_guess :: proc(fs: ^facts.Store, id: facts.Fact_Id) -> (changed: bool) {
	if f, ok := facts.get(fs, id); !ok || f.state == .Retracted do return false
	facts.retract(fs, id) // cannot fail, the id is from the store
	return true
}

// The entries discovery would find without the guesses. The map is the caller's, from
// a.allocator.
//
// Function_Start alone does not tell. If the user takes back the entry F, and F jumps to T and T
// calls F, then T is still an entry because F jumps to it, and F because T calls it. So this
// searches from the entries that have a fact which is no guess, over calls and tail calls. That
// reaches the same code as discovery without guesses: a guess only ends a function at a jump that
// is then a tail call.
@(private = "file")
entries_without_guesses :: proc(a: ^Analysis, s: ^blocks.Store, fs: ^facts.Store) -> (entries: map[u64]bool) {
	entries = make(map[u64]bool, a.allocator)
	seen := make([]bool, len(a.fns.list), context.temp_allocator)
	work := make([dynamic]int, context.temp_allocator)
	for start in a.discovery.functions {
		fact, found := facts.get(fs, start.fact)
		if start.no_return_fact == 0 && (!found || fact.producer == a.guesser) do continue
		entries[start.addr] = true
		append(&work, a.fns.index[start.addr])
	}
	for len(work) > 0 {
		fn := pop(&work)
		if seen[fn] do continue
		seen[fn] = true
		for c in a.fns.list[fn].calls {
			if to, known := a.fns.index[c.target]; known do append(&work, to)
			if c.tail do continue
			// As in discovery, a constant call to the next instruction makes no entry.
			idx := blocks.get(s, c.site) or_continue
			if !blocks.flow_of(s, idx).calls_next do entries[c.target] = true
		}
	}
	return
}

// Retracts the guesses that count only because they were there before an input fact of the same
// source: the first one wins. An analysis that starts with that fact would add its guess after
// it, or none if the fact makes the address an entry.
@(private)
retract_guesses_before_input :: proc(fs: ^facts.Store, guesser: facts.Producer_Id) {
	for f in fs.facts {
		if f.producer != guesser || f.state == .Retracted do continue
		for id in facts.facts_of(fs, f.key) {
			other := facts.get(fs, id) or_continue
			if id < f.id || other.producer == guesser || other.source != f.source || other.state == .Retracted do continue
			facts.retract(fs, f.id) // cannot fail, the id is from the store
			break
		}
	}
}
