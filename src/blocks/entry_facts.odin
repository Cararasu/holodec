package blocks

import "../facts"

Entry_Error_Kind :: enum u8 {
	None,
	Call_Target, // a discovery result, not a fact source
	Fact,        // facts.add refused the entry; see Entry_Error.fact
}

Entry_Error :: struct {
	kind:  Entry_Error_Kind,
	index: int,         // the offending entry
	fact:  facts.Error, // for .Fact
}

// Turns the entries a frontend or the CLI returns into Function_Entry facts:
// Binary_Entry -> Binary_Metadata, Heuristic -> Heuristic, User -> User. Call_Target is
// refused, and all entries are checked before the first is added, so a refused list leaves
// the store unchanged. Facts are added in list order: for Binary_Metadata and Heuristic the
// first entry at an address wins the tie, a second User entry retracts the first (add keeps
// one user fact per key). All values are "is an entry", so the order changes only the notes.
add_entry_facts :: proc(fs: ^facts.Store, entries: []Entry) -> Entry_Error {
	for e, i in entries {
		if e.source == .Call_Target do return {kind = .Call_Target, index = i}
	}
	for e, i in entries {
		source: facts.Source
		note: string
		switch e.source {
		case .Binary_Entry:
			source, note = .Binary_Metadata, "binary entry"
		case .Heuristic:
			source, note = .Heuristic, "heuristic entry"
		case .User:
			source, note = .User, "user entry"
		case .Call_Target:
			unreachable()
		}
		key := facts.make_key(.Function_Entry, facts.code(e.addr))
		// Code entries always pass add's checks; if one ever failed, the entries before it
		// would stay added.
		if _, err := facts.add(fs, key, facts.Entry_Info{is_entry = true}, source, note); err != .None {
			return {kind = .Fact, index = i, fact = err}
		}
	}
	return {}
}
