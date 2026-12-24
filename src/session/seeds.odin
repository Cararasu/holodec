// Package session is for programs built on holodec: what the command line does with a binary,
// without printing or ending the process. So far it holds only the entry seeds.
package session

import "../avr"
import "../facts"
import "../loader"

// Where the entries that start discovery come from, in the order add_seeds adds them.
Seed :: enum u8 {
	Symbols,       // function symbols, see facts.add_symbols
	Entry_Points,  // the file's entry points
	Default_Entry, // the reset vector 0, only when the file gives no entry point
	Vector_Table,  // see avr.vector_table_entries
}

ALL_SEEDS :: bit_set[Seed]{.Symbols, .Entry_Points, .Default_Entry, .Vector_Table}

// Adds the facts about the program's entries that come from the file and the device. The order
// decides ties: the first fact on an address wins, so a named symbol comes first. Leaving out
// .Entry_Points does not bring in the default entry when the file has one.
//
// Both the CLI and the discovery-recall evaluation (tests/recall.odin, without .Symbols) use
// this, so the evaluation measures what the CLI does. A new source of entries belongs here, and
// its note in recall_facts_without_symbols (tests/recall.odin), or the evaluation fails.
//
// These facts always pass the store's checks, so an error is a bug in holodec; the facts added
// before it stay.
add_seeds :: proc(fs: ^facts.Store, bin: ^loader.Binary, cfg: ^avr.Config, seeds := ALL_SEEDS) -> (err: facts.Error) {
	for seed in Seed {
		if seed not_in seeds do continue
		switch seed {
		case .Symbols:
			facts.add_symbols(fs, bin, avr.PMEM) or_return
		case .Entry_Points:
			facts.add_entry_points(fs, bin) or_return
		case .Default_Entry:
			facts.add_default_entry(fs, bin, 0) or_return
		case .Vector_Table:
			vectors, source := avr.vector_table_entries(&bin.memory, cfg)
			defer delete(vectors)
			facts.add_entries(fs, vectors[:], source, "vector table") or_return
		}
	}
	return .None
}
