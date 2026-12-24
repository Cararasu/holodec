package facts

// Copies the decisions of the user from one store to another: the user facts that are not retracted,
// with note, value and state, the suppressions and the disabled sources. That is what the project
// file holds, applied in the same order as project_from_json does, so a store filled here is the
// same as one loaded from that file. (One difference: an empty note stays empty.) Everything else
// in `from`, its retracted facts included, is left behind.
//
// The copy owns its memory, `from` may be destroyed afterwards. `to` is meant to be new. If it is
// not, its user facts on the same keys are replaced, and suppressions and disabled sources add up.
//
// Keys and values in a store have passed its checks, so an error is a bug in holodec; what was
// copied before it stays in `to`.
copy_decisions :: proc(to, from: ^Store) -> (err: Error) {
	ids := user_facts(from)
	defer delete(ids)
	for id in ids {
		f := from.facts[id - 1]
		copied := set_user(to, f.key, f.value, f.note) or_return
		if f.state == .Disabled do disable(to, copied) or_return
	}
	sups := suppressions(from)
	defer delete(sups)
	for s in sups do suppress(to, s.key, s.source) or_return
	for source in from.disabled_sources do set_source_enabled(to, source, false)
	return .None
}
