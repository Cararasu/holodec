package facts

import "core:slice"

// Read sets: what an artifact (discovery, a function, a No_Return solution) read from the store,
// so it can tell later whether it is stale and must be rebuilt.
//
// - A point read records the winner id it saw, 0 if there was none. Fact values never
//   change, so the same winner id means the same answer. A losing fact added or removed
//   under the winner does not dirty the reader; a first fact where there was none does.
// - An enumeration records the kind's version. Any change to a fact of that kind dirties
//   it: coarse, but only whole-program artifacts enumerate.
// - An enumeration of the User facts of a kind records a version that only User facts bump.
//   Derived facts are never User facts, so an analysis can enumerate what the user said about
//   a kind it derives facts of, without its own output making it stale.
// - generation is a store generation at which every recorded read was still current, so an
//   unchanged store is answered without looking at the reads.
//
// A read set belongs to one store. Use only the procs here to fill it.
Read_Set :: struct {
	points:         map[Key]Fact_Id, // winner seen; 0 = "no fact" was seen
	kinds:          bit_set[Kind],   // kinds that were enumerated
	kind_seen:      [Kind]u64,       // fs.kind_version[k] at enumeration time
	user_kinds:     bit_set[Kind],   // kinds whose User facts were enumerated
	user_kind_seen: [Kind]u64,       // fs.user_version[k] at enumeration time
	generation:     u64,             // fs.generation when last known clean
}

// The zero Read_Set works too; its map then allocates from context.allocator at the first
// read, as every Odin map does. read_set_init picks the allocator explicitly.
read_set_init :: proc(rs: ^Read_Set, allocator := context.allocator) {
	rs^ = {}
	rs.points = make(map[Key]Fact_Id, allocator)
}

// Frees the map and leaves a zero Read_Set, which records nothing and is never stale.
read_set_destroy :: proc(rs: ^Read_Set) {
	delete(rs.points)
	rs^ = {}
}

// The winning fact for `key`, if any, recording what was seen (also "nothing"). If the key
// was read before, the first winner seen is kept: a result built from two different answers
// for one key is stale either way.
read :: proc(fs: ^Store, rs: ^Read_Set, key: Key) -> (f: Fact, ok: bool) {
	note_first_read(fs, rs)
	id := winner(fs, key)
	if key not_in rs.points do rs.points[key] = id
	if id == 0 do return {}, false
	return fs.facts[id - 1], true
}

// The winners of every key of `kind`, sorted by key_less (so by subject), recording the
// kind's version. Keys without a winner are left out. The slice is the caller's (allocated
// from `allocator`); strings and slices inside the facts belong to the store and live until
// store_destroy. Facts are returned rather than ids so a caller needs no further lookups.
read_kind :: proc(fs: ^Store, rs: ^Read_Set, kind: Kind, allocator := context.allocator) -> []Fact {
	note_first_read(fs, rs)
	if kind not_in rs.kinds {
		rs.kinds += {kind}
		rs.kind_seen[kind] = fs.kind_version[kind]
	}
	return peek_kind(fs, kind, allocator)
}

// The User facts of `kind` that count (active, and the User source is enabled), sorted by
// key_less, recording only that the User facts of the kind were looked at. There is at most
// one per key, and it is the winner. The slice is the caller's, as for read_kind.
read_user_kind :: proc(fs: ^Store, rs: ^Read_Set, kind: Kind, allocator := context.allocator) -> []Fact {
	note_first_read(fs, rs)
	if kind not_in rs.user_kinds {
		rs.user_kinds += {kind}
		rs.user_kind_seen[kind] = fs.user_version[kind]
	}
	out := make([dynamic]Fact, allocator)
	if !source_enabled(fs, .User) do return out[:]
	for f in fs.facts {
		if f.source == .User && f.key.kind == kind && f.state == .Active do append(&out, f)
	}
	slice.sort_by(out[:], proc(a, b: Fact) -> bool { return key_less(a.key, b.key) })
	return out[:]
}

// read_kind without recording, see "reading the store" in facts.odin.
peek_kind :: proc(fs: ^Store, kind: Kind, allocator := context.allocator) -> []Fact {
	ks := keys_of_kind(fs, kind, allocator)
	defer delete(ks, allocator)
	out := make([dynamic]Fact, 0, len(ks), allocator)
	for k in ks {
		if id := winner(fs, k); id != 0 do append(&out, fs.facts[id - 1])
	}
	return out[:]
}

// Whether something `rs` read has changed. If not, rs.generation moves to the current
// generation, so the next check of an unchanged store is the fast path.
is_stale :: proc(fs: ^Store, rs: ^Read_Set) -> bool {
	if rs.generation == fs.generation do return false
	for k in rs.kinds {
		if fs.kind_version[k] != rs.kind_seen[k] do return true
	}
	for k in rs.user_kinds {
		if fs.user_version[k] != rs.user_kind_seen[k] do return true
	}
	for key, id in rs.points {
		if winner(fs, key) != id do return true
	}
	rs.generation = fs.generation
	return false
}

// Adds a fact derived by `producer` from the reads in `rs`. Refused with .Self_Dependency if
// the producer read the key, or enumerated the key's kind: the new fact would change what
// it read, so the producer would be stale the moment it finished. Having enumerated only the
// User facts of the kind (read_user_kind) is fine. A derived fact needs a
// producer (for retract_by_producer) and is never a User fact (.Bad_Producer). Everything
// else is checked as in add.
//
// `basis` is what the fact rests on, from fs.bases. The key itself cannot be in it, and `source` cannot
// be stronger than basis_source gives. It can be weaker, as a heuristic is one without any assumption, too.
add_derived :: proc(fs: ^Store, rs: ^Read_Set, key: Key, value: Value, source: Source, producer: Producer_Id, note := "", basis := Basis_Id(0)) -> (id: Fact_Id, err: Error) {
	if producer == 0 || source == .User do return 0, .Bad_Producer
	if key in rs.points || key.kind in rs.kinds do return 0, .Self_Dependency
	if !basis_exists(&fs.bases, basis) do return 0, .Unknown_Basis
	for e in basis_entries(&fs.bases, basis) do if e.key == key do return 0, .Self_Dependency
	if source > basis_source(&fs.bases, basis) do return 0, .Stronger_Than_Basis
	id, err = add(fs, key, value, source, note, producer)
	if err == .None do fs.facts[id - 1].basis = basis
	return
}

// Until the first read the set holds nothing, so it is current at any generation. Later
// reads leave rs.generation alone: if the store changed since, an earlier read may be stale,
// and only is_stale may decide that.
@(private = "file")
note_first_read :: proc(fs: ^Store, rs: ^Read_Set) {
	if len(rs.points) == 0 && rs.kinds == {} && rs.user_kinds == {} do rs.generation = fs.generation
}
