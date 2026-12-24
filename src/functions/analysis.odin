package functions

import "core:mem"
import "core:mem/virtual"
import "../blocks"
import "../facts"

// Discovery, the functions and the No_Return facts depend on each other: a call that cannot
// return cuts code, less code can mean fewer functions, and whether a function returns depends
// on its code. An Analysis holds the three and `update` brings them to a state where they agree.
//
// The No_Return claims are facts in the store and are not repeated here, so a claim that
// somebody else retracts or suppresses is noticed by the next update.
Analysis :: struct {
	discovery:   blocks.Discovery,
	discovered:  bool, // false before the first update and after an error: discovery is empty
	fns:         Program,
	graph:       Graph,
	producer:    facts.Producer_Id, // of the No_Return claims
	discoveries: int,               // discover_facts runs so far
	// Set after .Not_Converged: the fs.generation the fallback results belong to.
	fallback_at: Maybe(u64),
	allocator:   mem.Allocator,
}

Update_Error_Kind :: enum u8 {
	None,
	Not_Converged, // the claims kept changing: valid results, but without claims; `entry` is not set
	Fact,          // the store refused a claim on `entry`, for the reason in `fact`; no results
}

Update_Error :: struct {
	kind:  Update_Error_Kind,
	fact:  facts.Error,
	entry: u64,
}

// The results are empty until the first update. An Analysis belongs to one fact store.
analysis_init :: proc(a: ^Analysis, fs: ^facts.Store, allocator := context.allocator) {
	a^ = {}
	a.allocator = allocator
	a.producer = facts.new_producer(fs)
}

// Leaves the claims in the store. If the store lives on and gets another Analysis, retract them
// with facts.retract_by_producer(fs, a.producer) first: to the new one they are foreign facts.
analysis_destroy :: proc(a: ^Analysis) {
	clear_results(a)
	a^ = {}
}

// Brings the claims in `fs` and the results in `a` up to date with the facts. Call it again
// after any change to the facts. On success nothing in `a` is stale; the old results are freed,
// so pointers into them are invalid.
//
// .Not_Converged is a warning: the facts contradict each other or the code, and no set of claims
// was found that agrees with them. The results are then what the input facts alone give: all
// claims are retracted, and discovery, functions and graph are current for the store without
// them. They depend on nothing else. Until the facts change, update returns them again without
// a new search; after that it starts from nothing.
//
// After .Fact there are no results: discovery, functions and graph are empty and the claims are
// retracted, because claims from an unfinished run are not proven.
update :: proc(a: ^Analysis, s: ^blocks.Store, fs: ^facts.Store) -> Update_Error {
	if at, ok := a.fallback_at.?; ok && at == fs.generation do return Update_Error{kind = .Not_Converged}
	a.fallback_at = nil

	// The steps leave their scratch in context.temp_allocator, and there are many of them. With
	// an arena of its own, update can free it after each step without touching the caller's
	// temporary memory.
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)

	from_claims := has_claims(fs, a.producer)
	err := settle(a, s, fs)
	if err.kind == .Not_Converged && from_claims {
		// The old claims may be what keeps it going. Without them the outcome depends on the
		// facts alone.
		retract_derived(a, fs)
		err = settle(a, s, fs)
	}
	switch err.kind {
	case .None:
	case .Not_Converged:
		retract_derived(a, fs)
		rebuild(a, s, fs)
		a.fallback_at = fs.generation
	case .Fact:
		clear_results(a)
		retract_derived(a, fs)
	}
	return err
}

// Retracts everything the analysis has added to the store.
@(private = "file")
retract_derived :: proc(a: ^Analysis, fs: ^facts.Store) {
	facts.retract_by_producer(fs, a.producer) // cannot fail, the producer is ours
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
	program_destroy(&a.fns)
	a.fns = compose(&a.discovery, s, fs, a.allocator)
	free_all(context.temp_allocator)
	graph_destroy(&a.graph)
	a.graph = graph_build(&a.fns, a.allocator)
	free_all(context.temp_allocator)
}

// Repeats discovery, composition and the No_Return solver until a pass changes no claim. All
// three have then seen the same facts.
//
// Whatever the claims were before, the ones left at the end are right. In the last pass no claim
// changed, so every claim agrees with the winning facts and with the other claims. That is
// enough: the first claimed function to return would need a claimed callee that had returned
// before it.
//
// Usually two to four passes do. The bound is there because this can go in circles: whether a
// jump target is an entry can depend on a claim, and an answer that contradicts its code counts
// only while it is one. A User No_Return fact makes its address an entry for that reason, so
// it takes a User "not an entry" fact on the same address to get there.
//
// In the same situation there can be several answers that agree with themselves, and the old
// claims decide which one is found. The answer need not come from the user: while the claim on
// a jump target is suppressed, the target counts as returning, but again only while it is an
// entry. The rule above holds for each of the answers.
@(private = "file")
settle :: proc(a: ^Analysis, s: ^blocks.Store, fs: ^facts.Store) -> Update_Error {
	most_functions := 0
	for pass := 1; ; pass += 1 {
		rebuild(a, s, fs)
		entries := known_entries(&a.discovery, a.allocator)
		defer delete(entries)
		changed := drop_claims(fs, a.producer, entries)
		// Bottom-up, so a claim is there before the functions that depend on it are solved. What
		// a changed claim does to the graph is left to the next pass.
		for scc in a.graph.sccs {
			scc_changed, err := solve_no_return(a, s, fs, entries, scc_members(&a.graph, scc))
			if err.kind != .None do return err
			changed ||= scc_changed
		}
		if !changed do return {}

		most_functions = max(most_functions, len(a.fns.list))
		if pass >= most_functions + 3 do return Update_Error{kind = .Not_Converged}
	}
}

@(private = "file")
clear_results :: proc(a: ^Analysis) {
	graph_destroy(&a.graph)
	program_destroy(&a.fns)
	blocks.discovery_destroy(&a.discovery)
	a.discovery = {}
	a.discovered = false
}
