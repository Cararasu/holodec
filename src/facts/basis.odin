package facts

import "core:mem"
import "core:slice"

// What a result rests on: the assumptions, each a fact, without which the code alone does not give it.
// They are named by key and source and not by Fact_Id, as an update can add the same fact again under
// another id. A set is never changed, and one with the same content always has the same id, so results
// can share it and ids can be compared.
//
// A set belongs to the table it was made in, and its id means nothing elsewhere. Whoever has results that
// need one owns a table: a Store, or one function in SSA form. basis_of(&to, basis_entries(&from, id))
// takes a set from one table to another. Ids are in the order in which the sets were first made. They are
// not saved.
Basis_Id :: distinct u32 // index + 1 in Basis_Table.sets; 0 is the empty set: nothing but the code

// Hashed by its bytes, so without implicit padding, like Key.
Basis_Entry :: struct {
	key:    Key,
	source: Source,
	_:      [7]u8,
}

#assert(size_of(Basis_Entry) == size_of(Key) + 8 && size_of(Source) == 1)

// Use only the procs here to change it.
Basis_Table :: struct {
	sets:      [dynamic][]Basis_Entry, // each sorted by key, then source, and without duplicates
	ids:       map[string]Basis_Id,    // by the bytes of the set, which are those in `sets`
	scratch:   [dynamic]Basis_Entry,   // the set that is being made
	allocator: mem.Allocator,
}

basis_init :: proc(t: ^Basis_Table, allocator := context.allocator) {
	t.allocator = allocator
	t.sets = make([dynamic][]Basis_Entry, allocator)
	t.ids = make(map[string]Basis_Id, allocator)
	t.scratch = make([dynamic]Basis_Entry, allocator)
}

// Not needed if all of it is in an arena.
basis_destroy :: proc(t: ^Basis_Table) {
	for set in t.sets do delete(set, t.allocator)
	delete(t.sets)
	delete(t.ids)
	delete(t.scratch)
}

// The set of these entries, which can be in any order and there more than once.
basis_of :: proc(t: ^Basis_Table, entries: []Basis_Entry) -> Basis_Id {
	clear(&t.scratch)
	append(&t.scratch, ..entries)
	slice.sort_by(t.scratch[:], entry_less)
	n := 0
	for e in t.scratch {
		if n > 0 && t.scratch[n - 1] == e do continue
		t.scratch[n] = e
		n += 1
	}
	resize(&t.scratch, n)
	return intern(t)
}

// What rests on both `a` and `b`.
basis_union :: proc(t: ^Basis_Table, a, b: Basis_Id) -> Basis_Id {
	if a == b || b == 0 do return a
	if a == 0 do return b
	x, y := basis_entries(t, a), basis_entries(t, b)
	clear(&t.scratch)
	i, k := 0, 0
	for i < len(x) && k < len(y) {
		switch {
		case x[i] == y[k]:
			append(&t.scratch, x[i])
			i += 1
			k += 1
		case entry_less(x[i], y[k]):
			append(&t.scratch, x[i])
			i += 1
		case:
			append(&t.scratch, y[k])
			k += 1
		}
	}
	append(&t.scratch, ..x[i:])
	append(&t.scratch, ..y[k:])
	// One has the other in it.
	if len(t.scratch) == len(x) do return a
	if len(t.scratch) == len(y) do return b
	return intern(t)
}

// Sorted by key, then source. The slice belongs to the table and stays as it is as long as that lives.
// The table must have `id`.
basis_entries :: proc(t: ^Basis_Table, id: Basis_Id) -> []Basis_Entry {
	return id == 0 ? nil : t.sets[id - 1]
}

basis_exists :: proc(t: ^Basis_Table, id: Basis_Id) -> bool {
	return int(id) <= len(t.sets)
}

// The source for a fact that is derived from this: the weakest in it. Never User, which derived facts
// cannot be: what follows from the code and the user's word alone is Proven, like what follows from the
// code.
basis_source :: proc(t: ^Basis_Table, id: Basis_Id) -> Source {
	weakest := Source.Proven
	for e in basis_entries(t, id) do weakest = min(weakest, e.source)
	return weakest
}

@(private = "file")
entry_less :: proc(a, b: Basis_Entry) -> bool {
	if a.key != b.key do return key_less(a.key, b.key)
	return a.source < b.source
}

// The id of the set in `scratch`, which is sorted and without duplicates.
@(private = "file")
intern :: proc(t: ^Basis_Table) -> Basis_Id {
	if len(t.scratch) == 0 do return 0
	if id, found := t.ids[string(slice.to_bytes(t.scratch[:]))]; found do return id
	set := slice.clone(t.scratch[:], t.allocator)
	append(&t.sets, set)
	id := Basis_Id(len(t.sets))
	t.ids[string(slice.to_bytes(set))] = id
	return id
}
