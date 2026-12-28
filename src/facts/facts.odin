// Package facts is the input of layer 2: statements about the program (function entries,
// no-return functions, jump targets, register values at a point, ...), each with the source
// that claims it. Discovery (package blocks) and the layers above read facts; the lifted
// instructions in blocks.Store never depend on them.
//
// Several facts may claim the same key. They all stay in the store, including losing,
// disabled and retracted ones, so the output can explain why a result holds and turning a
// source off can undo what depended on it (ROADMAP guiding rule 3).
package facts

import "core:fmt"
import "core:mem"
import "core:mem/virtual"
import "core:slice"
import "core:strings"
import "../arch"

// Ordered by priority, lowest first: the conflict rule is "higher source wins".
Source :: enum u8 {
	Heuristic,
	Calling_Convention,
	Binary_Metadata,
	Proven,
	User,
}

Kind :: enum u8 {
	Function_Entry, // subject Code(addr); value Entry_Info
	No_Return,      // subject Function(entry); value No_Return_Info
	Jump_Targets,   // subject Code(addr of the computed jump, or of a constant one into shared code); value Targets
	Call_Target,    // subject Call_Site(addr of the call); value Targets
	Location_Value, // any subject plus a location; value Const_Value
	Stack_Delta,    // subject Function or Call_Site; value Stack_Delta_Info
	Call_Contract,  // reserved for phase 4; add rejects it
}

Subject_Kind :: enum u8 {
	Global,    // no address; for Location_Value: at every function entry and call return
	Code,      // an instruction address; for Location_Value: before that instruction
	Function,  // a function entry; for Location_Value: at entry
	Call_Site, // the address of a call instruction
}

Location_Kind :: enum u8 {
	None,
	Register,
	Memory,
}

// Keys are hashed by their bytes, so Location, Subject and Key have no implicit padding:
// the `_` fields fill it and are always zero. Fields that do not apply to a location kind
// must be zero too (checked in add), so equal locations have equal bytes.
Location :: struct {
	addr:  u64,          // Memory only
	reg:   arch.Reg_Id,  // Register only
	kind:  Location_Kind,
	space: arch.Space_Id, // Memory only
	size:  u8,           // Memory only, in bytes, at least 1
	_:     [3]u8,
}

Subject :: struct {
	addr: u64, // 0 for Global
	loc:  Location,
	kind: Subject_Kind,
	_:    [7]u8,
}

Key :: struct {
	subject: Subject,
	kind:    Kind,
	_:       [7]u8,
}

// One value type per fact kind. The booleans allow negative facts ("not an entry",
// "does return"), so a user can contradict a heuristic, not only switch it off.
Entry_Info :: struct {
	is_entry: bool,
	name:     string,
	size:     u64, // 0 = unknown
}

No_Return_Info :: struct {
	no_return: bool,
}

// For Jump_Targets and Call_Target. complete == false: there may be more targets.
Targets :: struct {
	addrs:    []u64,
	complete: bool,
}

Const_Value :: struct {
	value: u64,
}

// SP after the return minus SP before the call, in bytes, as the caller sees it.
Stack_Delta_Info :: struct {
	delta: i64,
}

Contract_Placeholder :: struct {}

Value :: union {
	Entry_Info,
	No_Return_Info,
	Targets,
	Const_Value,
	Stack_Delta_Info,
	Contract_Placeholder,
}

// index + 1 in Store.facts; 0 means "no fact". Never reused within a store, not saved.
Fact_Id :: distinct u32

// What derived a fact; 0 = an input fact (loader, frontend, user).
Producer_Id :: distinct u32

Fact_State :: enum u8 {
	Active,
	Disabled,  // reversible, see enable
	Retracted, // permanent
}

// A fact never changes except for its state. A new value is a new fact.
Fact :: struct {
	id:       Fact_Id,
	key:      Key,
	value:    Value,
	source:   Source,
	state:    Fact_State,
	producer: Producer_Id,
	// In Store.bases. What a derived fact rests on when it was derived, 0 for an input fact. It explains the fact
	// and does not change it: if something in it is switched off, the read set of the producer notices.
	basis:    Basis_Id,
	note:     string, // where the fact comes from, e.g. "vector slot 2"
}

// "Facts of this source on this key are disabled." Disabling a non-user fact suppresses its
// (key, source), and the suppression is the state that counts: it is what the project file
// saves, and it survives recomputing heuristics (which get new ids on every run).
Suppression :: struct {
	key:    Key,
	source: Source,
}

Error :: enum u8 {
	None,
	Kind_Value_Mismatch, // the value's type is not the one for the key's kind
	Bad_Subject,         // subject kind not allowed for the fact kind, or a stray address/location
	Bad_Location,        // location fields that do not fit its kind
	Reserved_Kind,       // Call_Contract, until phase 4
	Unknown_Fact,        // no fact with this id
	Retracted,           // the fact was retracted and cannot change state any more
	User_Suppression,    // user facts are retracted or disabled, never suppressed
	Bad_Producer,        // producer 0 where one is needed, an id new_producer never returned, or a User fact with a producer
	Self_Dependency,     // add_derived: the producer read the key, or enumerated its kind, or the key is in the basis
	Unknown_Basis,       // add_derived: the store's table has no such basis
	Stronger_Than_Basis, // add_derived: the source is stronger than what the fact rests on
}

Store :: struct {
	facts:            [dynamic]Fact,
	by_key:           map[Key][dynamic]Fact_Id, // ids ascending
	suppressed:       map[Key]bit_set[Source],
	disabled_sources: bit_set[Source],
	// For read sets (reads.odin). kind_version[k] is bumped on every change to facts of kind k
	// that can change a winner, generation also when only a suppression changes: analyses may
	// ask is_suppressed, and an unchanged generation must mean that nothing has changed.
	// user_version[k] is kind_version[k] for User facts only.
	generation:       u64,
	kind_version:     [Kind]u64,
	user_version:     [Kind]u64,
	next_producer:    Producer_Id,
	bases:            Basis_Table, // for Fact.basis
	// Strings and slices inside facts. A zero arena grows on first use.
	arena:            virtual.Arena,
	allocator:        mem.Allocator,
}

store_init :: proc(fs: ^Store, allocator := context.allocator) {
	fs.allocator = allocator
	fs.facts = make([dynamic]Fact, allocator)
	fs.by_key = make(map[Key][dynamic]Fact_Id, allocator)
	fs.suppressed = make(map[Key]bit_set[Source], allocator)
	basis_init(&fs.bases, allocator)
}

store_destroy :: proc(fs: ^Store) {
	for _, ids in fs.by_key do delete(ids)
	delete(fs.by_key)
	delete(fs.suppressed)
	delete(fs.facts)
	basis_destroy(&fs.bases)
	virtual.arena_destroy(&fs.arena)
}

// --- building keys ----------------------------------------------------------------------

code :: proc(addr: u64, loc := Location{}) -> Subject {
	return Subject{kind = .Code, addr = addr, loc = loc}
}

function :: proc(entry: u64, loc := Location{}) -> Subject {
	return Subject{kind = .Function, addr = entry, loc = loc}
}

call_site :: proc(addr: u64, loc := Location{}) -> Subject {
	return Subject{kind = .Call_Site, addr = addr, loc = loc}
}

global :: proc(loc := Location{}) -> Subject {
	return Subject{kind = .Global, loc = loc}
}

register_loc :: proc(reg: arch.Reg_Id) -> Location {
	return Location{kind = .Register, reg = reg}
}

memory_loc :: proc(space: arch.Space_Id, addr: u64, size: u8) -> Location {
	return Location{kind = .Memory, space = space, addr = addr, size = size}
}

make_key :: proc(kind: Kind, subject: Subject) -> Key {
	return Key{subject = subject, kind = kind}
}

// Total order on keys: subject kind, subject address, location, fact kind.
key_less :: proc(a, b: Key) -> bool {
	sa, sb := a.subject, b.subject
	if sa.kind != sb.kind do return sa.kind < sb.kind
	if sa.addr != sb.addr do return sa.addr < sb.addr
	la, lb := sa.loc, sb.loc
	if la.kind != lb.kind do return la.kind < lb.kind
	if la.reg != lb.reg do return la.reg < lb.reg
	if la.space != lb.space do return la.space < lb.space
	if la.addr != lb.addr do return la.addr < lb.addr
	if la.size != lb.size do return la.size < lb.size
	return a.kind < b.kind
}

// Checks that a key is one `add` accepts, independent of the value.
check_key :: proc(key: Key) -> Error {
	if key.kind == .Call_Contract do return .Reserved_Kind
	s := key.subject
	if s.kind == .Global && s.addr != 0 do return .Bad_Subject
	has_loc := s.loc.kind != .None
	ok: bool
	switch key.kind {
	case .Function_Entry, .Jump_Targets:
		ok = s.kind == .Code && !has_loc
	case .No_Return:
		ok = s.kind == .Function && !has_loc
	case .Call_Target:
		ok = s.kind == .Call_Site && !has_loc
	case .Location_Value:
		ok = has_loc
	case .Stack_Delta:
		ok = (s.kind == .Function || s.kind == .Call_Site) && !has_loc
	case .Call_Contract:
		ok = false
	}
	if !ok do return .Bad_Subject
	l := s.loc
	switch l.kind {
	case .None:
		ok = l == Location{}
	case .Register:
		ok = l.reg != arch.REG_NONE && l.addr == 0 && l.space == 0 && l.size == 0
	case .Memory:
		ok = l.reg == 0 && l.size >= 1
	}
	if !ok do return .Bad_Location
	return .None
}

value_matches :: proc(kind: Kind, v: Value) -> bool {
	ok: bool
	switch kind {
	case .Function_Entry:
		_, ok = v.(Entry_Info)
	case .No_Return:
		_, ok = v.(No_Return_Info)
	case .Jump_Targets, .Call_Target:
		_, ok = v.(Targets)
	case .Location_Value:
		_, ok = v.(Const_Value)
	case .Stack_Delta:
		_, ok = v.(Stack_Delta_Info)
	case .Call_Contract:
		_, ok = v.(Contract_Placeholder)
	}
	return ok
}

// --- changing the store -----------------------------------------------------------------

// Adds a fact; strings and slices in `value` and `note` are copied. A user fact retracts
// the previous user fact on the same key, so there is at most one per key. A non-user fact
// whose (key, source) is suppressed starts Disabled.
add :: proc(fs: ^Store, key: Key, value: Value, source: Source, note := "", producer: Producer_Id = 0) -> (id: Fact_Id, err: Error) {
	if err = check_key(key); err != .None do return 0, err
	if !value_matches(key.kind, value) do return 0, .Kind_Value_Mismatch
	if producer > fs.next_producer do return 0, .Bad_Producer
	// User facts are input by definition; a derived fact is never one.
	if producer != 0 && source == .User do return 0, .Bad_Producer

	if source == .User {
		for old in facts_of(fs, key) {
			f := &fs.facts[old - 1]
			if f.source == .User && f.state != .Retracted do retract(fs, old)
		}
	}

	a := virtual.arena_allocator(&fs.arena)
	id = Fact_Id(len(fs.facts) + 1)
	f := Fact{
		id       = id,
		key      = key,
		value    = clone_value(value, a),
		source   = source,
		producer = producer,
		note     = strings.clone(note, a),
	}
	if source != .User && source in fs.suppressed[key] do f.state = .Disabled
	append(&fs.facts, f)

	if ids, found := &fs.by_key[key]; found {
		append(ids, id)
	} else {
		list := make([dynamic]Fact_Id, fs.allocator)
		append(&list, id)
		fs.by_key[key] = list
	}
	bump(fs, key.kind, source)
	return id, .None
}

set_user :: proc(fs: ^Store, key: Key, value: Value, note := "") -> (Fact_Id, Error) {
	return add(fs, key, value, .User, note)
}

// Switches a fact off, reversibly. A user fact is switched off alone. A non-user fact stands
// for its (key, source): disabling it means suppress(key, source), which disables every
// active fact of that pair, so the session looks exactly like a reload of the saved
// suppression (where recomputed facts all start disabled).
disable :: proc(fs: ^Store, id: Fact_Id) -> Error {
	f := fact_ptr(fs, id) or_return
	if f.state == .Retracted do return .Retracted
	if f.source != .User do return suppress(fs, f.key, f.source)
	if f.state == .Active {
		f.state = .Disabled
		bump(fs, f.key.kind, f.source)
	}
	return .None
}

// Undoes disable. For a non-user fact this means unsuppress(key, source): the suppression
// is lifted and every disabled fact of that pair is enabled, even if `id` itself was active.
enable :: proc(fs: ^Store, id: Fact_Id) -> Error {
	f := fact_ptr(fs, id) or_return
	if f.state == .Retracted do return .Retracted
	if f.source != .User do return unsuppress(fs, f.key, f.source)
	if f.state == .Disabled {
		f.state = .Active
		bump(fs, f.key.kind, f.source)
	}
	return .None
}

// Permanently switches a fact off. It stays visible in facts_of and explain. Meant for user
// facts and producer output: a recomputed source (heuristics, binary metadata) adds the
// fact again on the next run, so use disable for those.
retract :: proc(fs: ^Store, id: Fact_Id) -> Error {
	f := fact_ptr(fs, id) or_return
	if f.state == .Retracted do return .None
	f.state = .Retracted
	bump(fs, f.key.kind, f.source)
	return .None
}

// Retracts every fact of producer `p`, for a deriver about to replace its output.
retract_by_producer :: proc(fs: ^Store, p: Producer_Id) -> (n: int, err: Error) {
	if p == 0 || p > fs.next_producer do return 0, .Bad_Producer
	for &f in fs.facts {
		if f.producer != p || f.state == .Retracted do continue
		f.state = .Retracted
		bump(fs, f.key.kind, f.source)
		n += 1
	}
	return n, .None
}

new_producer :: proc(fs: ^Store) -> Producer_Id {
	fs.next_producer += 1
	return fs.next_producer
}

// Hides or shows all facts of a source; their states do not change.
set_source_enabled :: proc(fs: ^Store, source: Source, enabled: bool) {
	if (source not_in fs.disabled_sources) == enabled do return
	if enabled do fs.disabled_sources -= {source}
	else do fs.disabled_sources += {source}
	fs.generation += 1
	for &v in fs.kind_version do v += 1
	if source == .User do for &v in fs.user_version do v += 1
}

source_enabled :: proc(fs: ^Store, source: Source) -> bool {
	return source not_in fs.disabled_sources
}

// Facts of `source` on `key` added from now on start disabled; active ones are disabled now.
suppress :: proc(fs: ^Store, key: Key, source: Source) -> Error {
	if source == .User do return .User_Suppression
	check_key(key) or_return
	if source not_in fs.suppressed[key] {
		fs.suppressed[key] = fs.suppressed[key] + {source}
		fs.generation += 1
	}
	for id in facts_of(fs, key) {
		f := &fs.facts[id - 1]
		if f.source == source && f.state == .Active {
			f.state = .Disabled
			bump(fs, key.kind, source)
		}
	}
	return .None
}

// Lifts a suppression and enables the facts of `source` on `key` that are disabled. Works
// without any such fact in the store, e.g. for a suppression loaded from a project file
// whose heuristic is no longer produced.
unsuppress :: proc(fs: ^Store, key: Key, source: Source) -> Error {
	if source == .User do return .User_Suppression
	check_key(key) or_return
	if set, found := fs.suppressed[key]; found && source in set {
		fs.generation += 1
		set -= {source}
		if card(set) == 0 do delete_key(&fs.suppressed, key)
		else do fs.suppressed[key] = set
	}
	for id in facts_of(fs, key) {
		f := &fs.facts[id - 1]
		if f.source == source && f.state == .Disabled {
			f.state = .Active
			bump(fs, key.kind, source)
		}
	}
	return .None
}

is_suppressed :: proc(fs: ^Store, key: Key, source: Source) -> bool {
	return source in fs.suppressed[key]
}

// --- reading the store ------------------------------------------------------------------
// These do not record reads; they are for printing, saving and the UI. Analyses use the recording
// reads in reads.odin. The exception: an analysis may look without recording if it keeps track
// itself of what the answer was, as functions.Solution.fixed does.

// The fact that holds for `key`: among active facts of enabled sources the highest source
// wins, ties go to the first added. 0 if there is none.
winner :: proc(fs: ^Store, key: Key) -> Fact_Id {
	best: Fact_Id
	best_source: Source
	for id in facts_of(fs, key) {
		f := &fs.facts[id - 1]
		if f.state != .Active || f.source in fs.disabled_sources do continue
		if best == 0 || f.source > best_source {
			best = id
			best_source = f.source
		}
	}
	return best
}

// The winning fact for `key`, if any.
peek :: proc(fs: ^Store, key: Key) -> (f: Fact, ok: bool) {
	id := winner(fs, key)
	if id == 0 do return {}, false
	return fs.facts[id - 1], true
}

get :: proc(fs: ^Store, id: Fact_Id) -> (f: Fact, ok: bool) {
	if id == 0 || int(id) > len(fs.facts) do return {}, false
	return fs.facts[id - 1], true
}

// All facts ever added for `key`, in id order, whatever their state. The slice belongs to
// the store and is valid until the next add.
facts_of :: proc(fs: ^Store, key: Key) -> []Fact_Id {
	if ids, found := fs.by_key[key]; found do return ids[:]
	return nil
}

// Every key that has at least one fact, sorted by key_less.
keys :: proc(fs: ^Store, allocator := context.allocator) -> []Key {
	out := make([dynamic]Key, 0, len(fs.by_key), allocator)
	for k in fs.by_key do append(&out, k)
	slice.sort_by(out[:], key_less)
	return out[:]
}

keys_of_kind :: proc(fs: ^Store, kind: Kind, allocator := context.allocator) -> []Key {
	out := make([dynamic]Key, allocator)
	for k in fs.by_key {
		if k.kind == kind do append(&out, k)
	}
	slice.sort_by(out[:], key_less)
	return out[:]
}

// User facts that are not retracted (at most one per key), sorted by key.
user_facts :: proc(fs: ^Store, allocator := context.allocator) -> []Fact_Id {
	Pair :: struct {
		key: Key,
		id:  Fact_Id,
	}
	pairs := make([dynamic]Pair, allocator)
	defer delete(pairs)
	for f in fs.facts {
		if f.source == .User && f.state != .Retracted do append(&pairs, Pair{f.key, f.id})
	}
	// One such fact per key, so the key order is total.
	slice.sort_by(pairs[:], proc(a, b: Pair) -> bool { return key_less(a.key, b.key) })
	out := make([]Fact_Id, len(pairs), allocator)
	for p, i in pairs do out[i] = p.id
	return out
}

// All suppressions, sorted by key, then source.
suppressions :: proc(fs: ^Store, allocator := context.allocator) -> []Suppression {
	out := make([dynamic]Suppression, allocator)
	for k, set in fs.suppressed {
		for s in set do append(&out, Suppression{k, s})
	}
	slice.sort_by(out[:], proc(a, b: Suppression) -> bool {
		if a.key != b.key do return key_less(a.key, b.key)
		return a.source < b.source
	})
	return out[:]
}

// Writes one line explaining `key`: the winner and every other fact with its state, e.g.
// "Function_Entry 0x0004: User says not an entry; overrides Heuristic entry (vector slot 2)".
// Registers are named if `a` is given. Discarded facts are left out, see is_discarded.
explain :: proc(fs: ^Store, key: Key, sb: ^strings.Builder, a: ^arch.Architecture = nil) {
	fmt.sbprint(sb, key.kind)
	strings.write_byte(sb, ' ')
	write_subject(sb, key.subject, a)
	strings.write_string(sb, ": ")
	ids := facts_of(fs, key)
	w := winner(fs, key)
	if w == 0 {
		strings.write_string(sb, len(ids) == 0 ? "no facts" : "no active fact")
	} else {
		f := fs.facts[w - 1]
		fmt.sbprint(sb, f.source)
		strings.write_string(sb, " says ")
		write_value(sb, f.value)
		write_note(sb, f.note)
	}
	for id in ids {
		if id == w do continue
		f := fs.facts[id - 1]
		if is_discarded(f) do continue
		label: string
		switch {
		case f.state == .Retracted:
			label = "retracted"
		case f.state == .Disabled:
			label = "disabled"
		case f.source in fs.disabled_sources:
			label = "source disabled"
		case:
			label = "overrides"
		}
		fmt.sbprintf(sb, "; %s %v ", label, f.source)
		write_value(sb, f.value)
		write_note(sb, f.note)
	}
}

// Whether `f` is an answer that the analysis it came from has taken back. It tells what the analysis
// tried on the way to its result, not why the result holds, so it is not shown to the user.
is_discarded :: proc(f: Fact) -> bool {
	return f.state == .Retracted && f.producer != 0
}

write_subject :: proc(sb: ^strings.Builder, s: Subject, a: ^arch.Architecture = nil) {
	switch s.kind {
	case .Global:
		strings.write_string(sb, "global")
	case .Code:
		fmt.sbprintf(sb, "0x%04x", s.addr)
	case .Function:
		fmt.sbprintf(sb, "function 0x%04x", s.addr)
	case .Call_Site:
		fmt.sbprintf(sb, "call 0x%04x", s.addr)
	}
	l := s.loc
	switch l.kind {
	case .None:
	case .Register:
		if a != nil && int(l.reg) < len(a.registers) do fmt.sbprintf(sb, " %s", a.registers[l.reg].name)
		else do fmt.sbprintf(sb, " reg %d", l.reg)
	case .Memory:
		if a != nil && int(l.space) < len(a.spaces) do fmt.sbprintf(sb, " [%s", a.spaces[l.space].name)
		else do fmt.sbprintf(sb, " [space %d", l.space)
		fmt.sbprintf(sb, " 0x%04x, %d bytes]", l.addr, l.size)
	}
}

write_value :: proc(sb: ^strings.Builder, v: Value) {
	switch x in v {
	case Entry_Info:
		strings.write_string(sb, x.is_entry ? "entry" : "not an entry")
		if x.name != "" do fmt.sbprintf(sb, x.is_entry ? " %s" : ", name %s", x.name)
		if x.size != 0 do fmt.sbprintf(sb, " (%d bytes)", x.size)
	case No_Return_Info:
		strings.write_string(sb, x.no_return ? "does not return" : "returns")
	case Targets:
		if len(x.addrs) == 0 do strings.write_string(sb, "no targets")
		else do strings.write_string(sb, "targets")
		for t, i in x.addrs do fmt.sbprintf(sb, "%s0x%04x", i == 0 ? " " : ", ", t)
		strings.write_string(sb, x.complete ? " (complete)" : " (maybe more)")
	case Const_Value:
		fmt.sbprintf(sb, "value 0x%x", x.value)
	case Stack_Delta_Info:
		fmt.sbprintf(sb, "stack delta %d", x.delta)
	case Contract_Placeholder:
		strings.write_string(sb, "contract")
	case:
		strings.write_string(sb, "no value")
	}
}

@(private = "file")
write_note :: proc(sb: ^strings.Builder, note: string) {
	if note != "" do fmt.sbprintf(sb, " (%s)", note)
}

@(private = "file")
fact_ptr :: proc(fs: ^Store, id: Fact_Id) -> (f: ^Fact, err: Error) {
	if id == 0 || int(id) > len(fs.facts) do return nil, .Unknown_Fact
	return &fs.facts[id - 1], .None
}

@(private = "file")
bump :: proc(fs: ^Store, kind: Kind, source: Source) {
	fs.generation += 1
	fs.kind_version[kind] += 1
	if source == .User do fs.user_version[kind] += 1
}

@(private = "file")
clone_value :: proc(v: Value, a: mem.Allocator) -> Value {
	#partial switch x in v {
	case Entry_Info:
		c := x
		c.name = strings.clone(x.name, a)
		return c
	case Targets:
		c := x
		c.addrs = slice.clone(x.addrs, a)
		return c
	}
	return v
}
