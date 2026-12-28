// Package tables finds where a computed jump goes, if a jump table or an index that is known to be small says
// so. There are no patterns of instructions in it: the target's whole calculation is done, on the SSA form,
// for every value that what it starts from can have at the jump, and tables are read from the loaded file.
//
// A wrong list is worse than none, so everything that does not fit ends in a Refusal.
//
// Assumed without a check: the program does not write to its code space.
package tables

import "base:runtime"
import "core:fmt"
import "core:math/bits"
import "core:mem/virtual"
import "core:slice"
import "core:strings"
import "../arch"
import "../blocks"
import "../facts"
import "../ir"
import "../loader"
import "../ssa"

Refusal :: enum u8 {
	None,
	No_Jump,           // the form has no computed jump at that address
	Not_A_Table,       // the target does not depend on anything unknown
	Too_Many_Unknowns, // more than MAX_BITS bits that the target and its conditions depend on
	Too_Long,          // the calculation, or what the conditions are computed from, is too large
	Unknown_Condition, // a condition for the jump also depends on something that the target does not depend on, and the others are not enough
	Unlimited,         // nothing says how long the table is, see Sink
	No_Values,         // no combination passes the conditions
	Too_Many_Targets,
	Unreadable,        // a load from outside of the file
	Not_Computed,      // a division by 0
	Not_Lifted,        // there is no instruction at a target
	Reads_Code,        // a target lies in what was read as the table, so that goes on after its end
}

// All unknowns together may have this many bits that matter.
MAX_BITS :: 16
MAX_TARGETS :: 4096
// How many values and dominating edges one `find` looks at, a value again for everything that is computed from it. What
// `settle` does is not part of it. Each attempt has as much again for cuts, see `use_reserve`, and for `can_choose_all`.
MAX_WALK :: 1 << 18
MAX_SINKS :: 8
// Operations that the attempts of one `find` do together, for all combinations. That is about 0.5 s in a debug build. Each attempt has as
// much again for three things, so that these never cost a list: for cuts, for the list if there were cuts, and for the question whether
// somebody has chosen where the table ends, see `can_choose_all`.
MAX_WORK :: 4 << 20

// Where a register of Architecture.zero_at_entry is taken to hold a number.
Assumed_Place :: enum u8 {
	Entry,       // when the function is entered
	After_Calls, // after the calls that the answer depends on
}

Assumption :: struct {
	reg:    arch.Reg_Id,
	value:  u64,
	source: facts.Source, // of the fact that says so, or Calling_Convention; the weaker one of two places
	places: bit_set[Assumed_Place],
}

Result :: struct {
	refusal: Refusal,
	targets: []u64,        // sorted, each once. These are all; nil with a refusal
	assumed: []Assumption, // what it needed, each register and value once, in the order of `sort_assumed`; nil with a refusal
	// The function can also leave to somewhere unknown. If control came back from there to behind the conditions, they
	// would say nothing, so this assumes that it does not.
	unknown_ways: bool,
	// The addresses of the checks that could not be used, sorted, each once; nil if there are none and with a refusal. What they turn
	// away is in the list all the same.
	left_out:     []u64,
	// No check says where one of the tables ends, only the type of the index does: `x > 0` for a signed byte. See `is_end_chosen`.
	only_type:    bool,
	// For a fact about it: Calling_Convention, that of a weaker assumption, or Heuristic with one of the two above. Never Proven, as nothing
	// in the file says how long a table is. That it ends where the checks and masks before it end the index is an assumption about compilers.
	source:       facts.Source,
}

result_destroy :: proc(r: ^Result, allocator := context.allocator) {
	delete(r.targets, allocator)
	delete(r.assumed, allocator)
	delete(r.left_out, allocator)
	r^ = {}
}

// The note for a fact, e.g. "jump table, assumes its index is limited to its length, r1 = 0 also after calls, eind = 0". It names all
// that this answer assumes: "r1 = 0" is about the entry alone, "r1 = 0 after calls" about calls alone. After that comes what it does without:
// "leaves out the check at 0x0152" or "nothing but the type of its index may limit it".
write_note :: proc(sb: ^strings.Builder, r: ^Result, a: ^arch.Architecture) {
	strings.write_string(sb, "jump table, assumes its index is limited to its length")
	for x in r.assumed {
		fmt.sbprintf(sb, x.value < 10 ? ", %s = %d" : ", %s = 0x%x", a.registers[x.reg].name, x.value)
		if .After_Calls in x.places do strings.write_string(sb, .Entry in x.places ? " also after calls" : " after calls")
	}
	for at, i in r.left_out {
		if i == MAX_NOTED {
			fmt.sbprintf(sb, " and %d more", len(r.left_out) - i)
			break
		}
		if i == 0 do strings.write_string(sb, len(r.left_out) == 1 ? ", leaves out the check at" : ", leaves out the checks at")
		fmt.sbprintf(sb, i == 0 ? " 0x%04x" : ", 0x%04x", at)
	}
	if r.only_type do strings.write_string(sb, ", nothing but the type of its index may limit it")
	if r.unknown_ways do strings.write_string(sb, ", no way back from unknown code")
}
// So many checks that are left out are named in a note.
@(private = "file")
MAX_NOTED :: 8

// Adds `a` to a list that has each register and value once.
@(private)
add_assumption :: proc(list: ^[dynamic]Assumption, a: Assumption) {
	for &x in list do if x.reg == a.reg && x.value == a.value {
		x.places += a.places
		x.source = min(x.source, a.source)
		return
	}
	append(list, a)
}

// By the order of the registers in Architecture.zero_at_entry. If one has several values, those for the entry come first, then the
// lower ones.
@(private)
sort_assumed :: proc(list: []Assumption, a: ^arch.Architecture) {
	context.user_ptr = a
	slice.sort_by(list, proc(x, y: Assumption) -> bool {
		zeros := (^arch.Architecture)(context.user_ptr).zero_at_entry
		if x.reg != y.reg {
			at_x, _ := slice.linear_search(zeros, x.reg)
			at_y, _ := slice.linear_search(zeros, y.reg)
			return at_x < at_y
		}
		if (.Entry in x.places) != (.Entry in y.places) do return .Entry in x.places
		return x.value < y.value
	})
}

// Where the computed jump at `jump` goes, in the form `f` of a function that has it. It does not matter if the
// form already has cases for it. `s` is the store that the form is from; nothing is lifted into it, and the
// file is what its frontend reads.
//
// First no register is assumed. If Architecture.zero_at_entry could settle an unknown, it is tried again with these
// registers at 0 when the function is entered and after every call, or at the values that Location_Value facts give, see
// `assumptions`. Only then are facts read, all through `rs`. If both give a list, `is_better` says which one counts.
//
// If a condition also depends on something else (Unknown_Condition), like `x < y`, the same is done once more, and such conditions are left
// out, see `find_conditions`. The others must limit the table by themselves then. The answer says which are missing, and its source is Heuristic:
// the list is too long if one of these is the tighter check. If that gives no list, the refusal is the first one. There also is none if what
// is left is no more than a limit by the type of the index, like `x > 0 && x < y`: that y is the end of the table is too likely.
//
// The answer is about this function: another one can share the jump and come to it with other values.
//
// `any_size` is for tests of the calculation: it does not ask what limits the table.
find :: proc(f: ^ssa.Function, s: ^blocks.Store, fs: ^facts.Store, rs: ^facts.Read_Set, jump: u64, allocator := context.allocator, any_size := false) -> (r: Result) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	x := Search{f = f, s = s, any_size = any_size}
	{
		context.allocator = virtual.arena_allocator(&scratch)
		at, target, found := find_jump(f, jump)
		if !found do return {refusal = .No_Jump}
		doms := ssa.find_dominators(f)
		if !ssa.is_reachable(&doms, at) do return {refusal = .No_Jump}
		x.target = target
		x.unknown_ways = has_other_unknown_exit(f, at)
		x.doms = doms
		x.edges = ssa.dominating_edges(f, &doms, at)
	}
	r = both_attempts(&x, fs, rs, &scratch, allocator)
	if r.refusal != .Unknown_Condition do return
	x.leave_out = true
	if weaker := both_attempts(&x, fs, rs, &scratch, allocator); weaker.refusal == .None do return weaker
	return
}

// Without assumptions and, if these could help, with them, also if there is a list already. gcc writes the upper byte of k = x - 3 as
// `sbc r25, r1`. If r1 can be anything, k is not known to be next to x, so a check of x names no end of a table over k, and
// one of only the lower byte lets too many through. The list of the first attempt never gets lost: what the second one does without
// budget is a refusal.
@(private = "file")
both_attempts :: proc(x: ^Search, fs: ^facts.Store, rs: ^facts.Read_Set, scratch: ^virtual.Arena, allocator: runtime.Allocator) -> (r: Result) {
	x.given = 0
	r = attempt(x, scratch, allocator)
	if !x.could_assume do return

	// The caller's allocator is in the context here, as the read set can grow.
	zeros := x.f.arch.zero_at_entry
	assert(len(zeros) <= MAX_ZEROS)
	x.assumed = make([]Assumption, 2 * len(zeros), virtual.arena_allocator(scratch))
	for reg, i in zeros {
		entry, after, has_after := assumptions(fs, rs, x.f, reg)
		x.assumed[2 * i], x.assumed[2 * i + 1] = entry, after
		x.given |= 1 << uint(2 * i)
		if has_after do x.given |= 1 << uint(2 * i + 1)
	}
	assuming := attempt(x, scratch, allocator)
	if r.refusal != .None do return assuming
	if is_better(&assuming, &r) do r, assuming = assuming, r
	result_destroy(&assuming, allocator)
	return
}

// Whether the answer of the second attempt counts and not the list `first`, which assumes less and stays if both have the same targets. That is
// so, too, if only the second one says that the type ends the list. In compiled code there is no case of that known.
//
// It does if its list is shorter, whatever the sources are: the entries that it does without need another number in the register. If that shorter
// list still is a guess, the longer one only looked better because of numbers that the index never is. And it does if only its end is chosen.
//
// With the same conditions its list is a part of the first one, as the assumed numbers are among those that the first attempt has tried. It
// need not be if the first one could use a check that the second one leaves out: in table[l + (h & n)], h is a part of the index only as long
// as nobody knows that n is 0, and l < h is a check of the index only then. So a list with other targets does not count.
//
// Either both lists leave checks out or none does, see `find`. And one that leaves checks out never is a guess.
@(private = "file")
is_better :: proc(assuming, first: ^Result) -> bool {
	if assuming.refusal != .None do return false
	at := 0
	for to in assuming.targets { // both are sorted
		for at < len(first.targets) && first.targets[at] < to do at += 1
		if at == len(first.targets) || first.targets[at] != to do return false
	}
	return len(assuming.targets) < len(first.targets) || (first.only_type && !assuming.only_type)
}

// What a register of Architecture.zero_at_entry holds at the entry and after a call, by the facts or else by the convention.
//
// At the entry, a fact wins over the convention whatever its source. Of the two facts the stronger one counts, and the one
// about this function if they are equally strong.
//
// After a call, a global fact counts, as it is about every place. One about this function is only about its entry. If it
// says 0 or there is none, a call leaves 0 by convention. If it says something else, the program does not follow the
// convention, so nobody knows what a call leaves.
@(private = "file")
assumptions :: proc(fs: ^facts.Store, rs: ^facts.Read_Set, f: ^ssa.Function, reg: arch.Reg_Id) -> (entry, after: Assumption, has_after: bool) {
	from_fact :: proc(f: ^ssa.Function, reg: arch.Reg_Id, fact: facts.Fact) -> Assumption {
		value := fact.value.(facts.Const_Value).value & ir.mask(f.arch.registers[reg].bits)
		return {reg = reg, value = value, source = fact.source}
	}
	loc := facts.register_loc(reg)
	here, has_here := facts.read(fs, rs, facts.make_key(.Location_Value, facts.function(f.entry, loc)))
	all, has_all := facts.read(fs, rs, facts.make_key(.Location_Value, facts.global(loc)))
	entry = {reg = reg, source = .Calling_Convention}
	after = entry
	if has_all do after = from_fact(f, reg, all)
	if has_here && (!has_all || here.source >= all.source) do entry = from_fact(f, reg, here)
	else do entry = after
	entry.places, after.places = {.Entry}, {.After_Calls}
	return entry, after, has_all || entry.value == 0
}

// The block that ends with the jump, and the target. A jump that is unknown is an exit, one with a fact a
// switch. A block with kind Exit is only one side of another block's terminator: of a branch with a computed
// target, which is no jump, or of the switch.
@(private = "file")
find_jump :: proc(f: ^ssa.Function, addr: u64) -> (at: ssa.Block_Id, target: ssa.Value_Id, ok: bool) {
	for &b, i in f.blocks {
		t := &b.term
		if t.addr != addr || b.kind == .Exit do continue
		if t.kind == .Switch || (t.kind == .Exit && t.exit == .Unknown_Jump) do return ssa.Block_Id(i), t.args[0], true
	}
	return
}

// Whether the function can go somewhere unknown by another way than the jump that ends `at`. A switch over an
// incomplete list has such an exit of its own.
@(private = "file")
has_other_unknown_exit :: proc(f: ^ssa.Function, at: ssa.Block_Id) -> bool {
	for &b, i in f.blocks {
		if ssa.Block_Id(i) == at || b.term.kind != .Exit do continue
		#partial switch b.term.exit {
		case .Not_Lifted:   return true
		case .Unknown_Jump: if b.kind != .Exit || len(b.preds) != 1 || b.preds[0].block != at do return true
		}
	}
	return false
}

// Something that the calculation starts from and that is not known: a value of the entry, a phi, what a call
// left, or a load from memory that can change.
//
// It is known by its value id, and one id stands for one run-time value, also in a loop that computes it again and
// again. Each value of the calculation dominates the next one and the last one the jump, as no phi is looked through:
// one that `settle` knows is a number like a constant, the same each time, and the calculation starts there, too. Say
// v is computed, then w from it, and then v again: from there control cannot get to the jump without passing w, since
// w dominates the jump and v can be reached without w. So at the jump everything has been computed from the last v.
// The same goes for a condition: a dominating edge is passed again after everything its condition was computed from.
// Without that, x could be checked in one round of a loop and be used in the next.
@(private = "file")
Unknown :: struct {
	id:     ssa.Value_Id,
	matter: u64, // the bits that matter for the target or for a condition that is used
}

// The part of an unknown, or of a value of a cut, that something depends on.
@(private = "file")
Part :: struct {
	id:     ssa.Value_Id,
	matter: u64,
}
@(private = "file")
ALL :: ~u64(0)

// Where the length of a table shows: the address of a load from the code space, and the target itself, as far
// as they depend on unknowns other than through what a load has read. What a load reads is up to its own
// address, so if all sinks are limited, everything that the target comes from is.
//
// A sink is limited in one of two ways:
//
// - By masks, all its unknowns: on every way from the unknown to the sink, an And with a constant clears the highest of
//   its bits that arrive there. Up to the And, the bits may only have been moved. After a Not, a sign extension or
//   a sum, an And can be part of the calculation and says nothing. Several masks can put the highest bit or all bits
//   together again. So at every place the bits must end lower than without these Ands, and at least one bit that the sink
//   would depend on without them must get lost.
// - By conditions, all its unknowns together: they are one index, i.e. without conditions all values are different and
//   equally far apart, at least in their lower bits, see `is_short`. Every condition that counts here depends on all bits
//   that the sink depends on, and on no others but higher ones of the same unknowns, and what it alone lets through is one
//   piece of all numbers that the index can be, see `count_next` and `find_order`. Under these conditions, the range from
//   the lowest to the highest value is less than half as long as without them: exactly half is what a check of the sign
//   leaves. A condition on one part of the index says nothing about the other part, and one on what a table holds nothing
//   about its length. One that leaves gaps, like x % 2 == 1, is about something else than where the table ends, even if it
//   looks at the sign as well.
//
// The higher bits are for avr-gcc's switch over an int with a table that is read by lpm: the index is doubled in 16 bits,
// so its highest bit gets lost, but the check looks at it. `x < 0x8003` does not limit such a table.
//
// - By conditions on an index that is computed first, like `lo * 4 + hi`, and then both checked and used. What it is made of does
//   not matter then. A **cut** is a few values that lie on every way from an unknown to the sink, and on every way from one
//   to the condition: the two bytes of that sum. The rule for conditions is asked again as if the program had loaded the values
//   of the cut from data memory, so that each of them could be anything. It has to be the very same value for both. What is computed
//   again is another one, and a condition on a part of the index, on another mix of the same parts, or on the index before
//   something was done to it that the condition does not know, does not look at all of the cut.
//   In truth the values of a cut are not independent: a byte with its sign in the byte above it is no number of 16 bits, and
//   `x < 0x80` only is a check of its sign. So of the values that the sink can really have, the conditions must
//   turn away more than half, too, and leave a range of less than half. Other conditions are left out there, or a check that comes
//   after one of the parts and so never fails would not count.
//
// A limit by conditions can be one by the type of the index alone. That is a list, too, but only a guess, see `is_end_chosen`.
//
// Everything else is refused, also what looks as if two weak reasons made a strong one. What lies behind the end of a
// table can look like targets, so a list that is too long would not be noticed.
@(private = "file")
Sink :: struct {
	value:    ssa.Value_Id,
	last:     u64, // the highest value; after it comes 0
	parts:    []Part,
	only_cut: bool, // it also depends on what a load gives, so only conditions through a cut can limit it
}

// A condition that holds at the jump, as the jump is only reached by one edge of `term`, a Branch or a Switch.
@(private = "file")
Condition :: struct {
	value:    ssa.Value_Id,
	term:     ^ssa.Terminator,
	slot:     int, // the edge
	used:     bool,
	left_out: bool, // see Search.leave_out
	loads:    bool, // it depends on what is loaded from an address that varies
	vague:    bool, // nobody knows exactly which bits it looks at, see `asks_too_much`
	cone:     []ssa.Value_Id,
	matter:   []u64, // per unknown of the target, the bits that it depends on
	parts:    []Part, // the same, without those that it does not depend on
	others:   bool, // it depends on another unknown, too
	derived:  bool, // and one of these is made from an unknown of the target, see find_derived
	zeros:    bool, // one of these could be known with assumptions
	needs:    u64, // the assumptions that it depends on
}

// What `settle` knows about a value.
@(private = "file")
State :: enum u8 {
	Not_Looked_At,
	Open, // no argument has said anything yet
	Known, // it always is the number in Search.env
	Unknown,
}

// Bits of Search.needs. Assumption i of Search.assumed has bit i. HARD: the value also comes from something that no assumption is about.
@(private = "file")
HARD :: u64(1) << 63
@(private = "file")
MAX_ZEROS :: 31 // two bits each

@(private = "file")
Arrow :: struct {
	to:   ssa.Value_Id,
	next: u32, // in Search.arrows, 0 ends the list
}

@(private = "file")
Search :: struct {
	f:            ^ssa.Function,
	s:            ^blocks.Store,
	any_size:     bool,
	target:       ssa.Value_Id,
	unknown_ways: bool,
	doms:         ssa.Dominators,
	edges:        []ssa.Pred, // that dominate the jump, the last one first
	walked:       int, // of MAX_WALK, by all attempts
	assumed:      []Assumption, // two for each of Architecture.zero_at_entry, for its entry value and after calls
	given:        u64, // those that may be used. None in the first attempt
	leave_out:    bool, // conditions that also depend on something else
	left_out:     [dynamic]u64, // the addresses of those that were, in this attempt
	could_assume: bool, // an unknown could be known with assumptions
	unknowns:     [dynamic]Unknown,
	used:         u64, // the assumptions that the answer needs
	// Per value:
	unknown_at:   []u32, // 1 + the index in `unknowns`
	stamp:        []u32, // of the last walk that came to it
	derived:      []bool, // see find_derived
	related:      []bool, // has to do with an unknown that the target depends on, or with an assumption
	open:         []bool, // depends on an unknown
	matter:       []u64, // for the root of the last `demand`: the bits that it depends on
	planned:      []bool, // in a list of operations to do
	varies:       []bool, // depends on an unknown
	env:          []u64,
	state:        []State, // of what `settle` has looked at
	needs:        []u64, // the same: what it comes from
	leads_to:     []u32, // the first in `arrows`, for what the current `settle` has found
	arrows:       [dynamic]Arrow,
	walk:         u32,
	list:         [dynamic]ssa.Value_Id, // of the last walk
	stack:        [dynamic]Frame,
	work:         int, // of MAX_WORK, by all attempts
	reserve:      struct {walked, work: int}, // what this attempt uses for cuts, or while it does so, what is used of the usual budgets
	on_reserve:   bool,
	cut:          []bool, // per value: it counts as an unknown for now
	sides:        []bit_set[Side], // per value: for `own_cut`
	only_type:    bool, // see Result.only_type
	limits:       [dynamic]Measured, // of sinks whose index are unknowns: what `enumerate` need not look at again
	m:            ir.Machine,
	read:         map[u64]bool, // the bytes that the target was read from
}

// From here on, this attempt uses budgets of its own. It is called where there would be a refusal without cuts, so a search for
// cuts never takes away what the second attempt needs: whatever is found without a cut is found with it, too.
@(private = "file")
use_reserve :: proc(x: ^Search) {
	if x.on_reserve do return
	x.on_reserve = true
	x.walked, x.reserve.walked = x.reserve.walked, x.walked
	x.work, x.reserve.work = x.reserve.work, x.work
}

@(private = "file")
end_reserve :: proc(x: ^Search) {
	if !x.on_reserve do return
	x.on_reserve = false
	x.walked, x.reserve.walked = x.reserve.walked, x.walked
	x.work, x.reserve.work = x.reserve.work, x.work
}

@(private = "file")
attempt :: proc(x: ^Search, scratch: ^virtual.Arena, allocator: runtime.Allocator) -> (r: Result) {
	defer end_reserve(x)
	x.reserve = {}
	context.allocator = virtual.arena_allocator(scratch)
	f := x.f
	n := len(f.values)
	x.unknowns = make([dynamic]Unknown)
	x.left_out = make([dynamic]u64)
	x.used = 0
	x.unknown_at, x.stamp = make([]u32, n), make([]u32, n)
	x.derived, x.related, x.open = make([]bool, n), make([]bool, n), make([]bool, n)
	x.matter, x.env = make([]u64, n), make([]u64, n)
	x.planned, x.varies = make([]bool, n), make([]bool, n)
	x.cut, x.sides = make([]bool, n), make([]bit_set[Side], n)
	x.state, x.needs, x.leads_to = make([]State, n), make([]u64, n), make([]u32, n)
	x.arrows = make([dynamic]Arrow)
	x.read = make(map[u64]bool)
	x.limits = make([dynamic]Measured)
	x.list, x.stack = make([dynamic]ssa.Value_Id), make([dynamic]Frame)
	x.walk = 0
	// No register, and no memory but the file.
	x.m = {arch = f.arch, backing = loader.memory_reader, backing_user = x.s.fe.mem}

	found, ok := collect(x, x.target)
	if !ok do return {refusal = .Too_Long}
	cone := slice.clone(found)
	demand(x, {{x.target, ALL}}, cone)
	bits_of_target := 0
	for id in cone {
		#partial switch kind_of(x, id) {
		case .Unknown:
			if x.matter[id] == 0 do continue
			if could_be_known(x, id) do x.could_assume = true
			append(&x.unknowns, Unknown{id = id, matter = x.matter[id]})
			x.unknown_at[id] = u32(len(x.unknowns))
			x.varies[id] = true
			bits_of_target += int(bits.count_ones(x.matter[id]))
		case .Known:
			if x.matter[id] != 0 do x.used |= x.needs[id]
		case .Computed:
			from, _ := inputs(x, id)
			for arg in from do if x.varies[arg] do x.varies[id] = true
		}
	}
	if len(x.unknowns) == 0 do return {refusal = .Not_A_Table}
	if bits_of_target > MAX_BITS do return {refusal = .Too_Many_Unknowns}

	sinks: []Sink
	conditions: []Condition
	targets: []u64
	conditions, r.refusal = find_conditions(x)
	if r.refusal == .None && !x.any_size {
		sinks, r.refusal = find_sinks(x, cone)
		if r.refusal == .None do r.refusal = measure(x, sinks, conditions)
		if r.refusal == .None && x.only_type && len(x.left_out) > 0 do r.refusal = .Unlimited
	}
	if r.refusal == .None {
		if x.on_reserve do x.work = 0
		targets, r.refusal = enumerate(x, conditions, cone)
	}
	if r.refusal == .None do r.refusal = check_targets(x, targets)
	if r.refusal != .None do return

	r.targets = slice.clone(targets, allocator)
	assumed := make([dynamic]Assumption)
	r.unknown_ways = x.unknown_ways
	r.source = .Calling_Convention
	for a, i in x.assumed do if x.used & (1 << uint(i)) != 0 {
		add_assumption(&assumed, a)
		r.source = min(r.source, a.source)
	}
	r.only_type = x.only_type
	if x.only_type do r.source = .Heuristic
	if len(x.left_out) > 0 {
		r.source = .Heuristic
		slice.sort(x.left_out[:])
		r.left_out = slice.clone(x.left_out[:], allocator)
	}
	sort_assumed(assumed[:], f.arch)
	if len(assumed) > 0 do r.assumed = slice.clone(assumed[:], allocator)
	return
}

// --- the calculation ----------------------------------------------------------------------------

@(private = "file")
Value_Kind :: enum u8 {
	Constant,
	Known, // by `settle`: with an assumption, or a phi of equal numbers
	Unknown,
	Computed,
}

// Constant memory is the code space. Data memory never is, even if the file gives its first contents. `collect` must have come to
// the value, as only that calls `settle`.
@(private = "file")
kind_of :: proc(x: ^Search, id: ssa.Value_Id) -> Value_Kind {
	v := &x.f.values[id]
	if x.cut[id] do return .Unknown
	#partial switch v.kind {
	case .Const:
		return .Constant
	case .Entry, .Phi, .Result:
		if x.state[id] == .Known do return .Known
	case .Op:
		if v.code == .Undefined || (v.code == .Load && v.space != x.f.arch.code_space) do return .Unknown
		return .Computed
	}
	return .Unknown
}

// The arguments that a value depends on, and the index of the first of them. x - x - c is 0 - c whatever x is, and
// a carry or overflow of it follows from that result alone (ir.carries: with x == y nothing else is left). One of x + x + c
// follows from x alone, so that is what it depends on, and not the sum.
@(private = "file")
inputs :: proc(x: ^Search, id: ssa.Value_Id) -> (list: []ssa.Value_Id, first: int) {
	if kind_of(x, id) != .Computed do return
	list = ssa.args(x.f, id)
	#partial switch x.f.values[id].code {
	case .Load: first = 1 // the memory
	case .Sub, .Xor: if list[0] == list[1] do first = 2
	case .Carry, .Overflow:
		if _, ok := doubled(x.f, list[0]); ok do return ssa.args(x.f, list[0])[:1], 0
	}
	return list[first:], first
}

@(private = "file")
Frame :: struct {
	id:   ssa.Value_Id,
	next: int, // the input to go to next
}

// The assumption that is about this value: an entry value or what a call left. What an intrinsic or an ordered write leaves is
// no matter of a convention.
@(private = "file")
assumption_about :: proc(x: ^Search, id: ssa.Value_Id) -> (index: uint, ok: bool) {
	v := &x.f.values[id]
	#partial switch v.kind {
	case .Entry:
	case .Result:
		if x.f.values[ssa.args(x.f, id)[0]].kind != .Call do return
		index = 1
	case:
		return
	}
	at := slice.linear_search(x.f.arch.zero_at_entry, x.f.vars[v.imm].reg) or_return
	return index + 2 * uint(at), true
}

// Whether an unknown rests on nothing but numbers and what an assumption can be about.
@(private = "file")
could_be_known :: proc(x: ^Search, id: ssa.Value_Id) -> bool { return x.needs[id] != 0 && x.needs[id] & HARD == 0 }

// Finds out whether an entry value, a result or a phi always is the same number, for this attempt, and sets x.state, x.needs and,
// if so, x.env. A phi is if all its arguments are that number: constants, assumed values, other such phis, and what is computed from
// nothing else. It can also depend on itself: a value first counts as the number that its first arguments give, and that
// is taken back, with all that comes from it, if another one does not fit. What is left is right: take the first moment in a run
// in which one of these values is something else. It was made from others that were right, so it is right, too.
//
// A load is no such number, also from a constant address: nobody would note that the target was read from there.
//
// It is not part of MAX_WALK, as a loop with a large switch leads through most of its function, and it needs no bound of its
// own: all calls of an attempt together take time in proportion to the size of the form. Everything that is walked through
// keeps its answer, so every value is walked once, and every argument is one arrow. A value tells its users again only when
// its state or its needs change. The state does so at most twice, from Open to Known to Unknown, and the needs only get more
// bits, of which there are two for each of Architecture.zero_at_entry and HARD.
@(private = "file")
settle :: proc(x: ^Search, root: ssa.Value_Id) {
	if x.state[root] != .Not_Looked_At do return
	f := x.f
	clear(&x.arrows)
	append(&x.arrows, Arrow{})
	found := make([dynamic]ssa.Value_Id) // everything that this call looks at first
	changed := make([dynamic]ssa.Value_Id)
	append(&found, root)
	x.state[root] = .Open
	for next := 0; next < len(found); next += 1 {
		id := found[next]
		v := &f.values[id]
		from: []ssa.Value_Id
		if i, assumable := assumption_about(x, id); assumable {
			x.needs[id] = 1 << i
			x.state[id] = .Unknown
			if x.given & x.needs[id] != 0 do x.state[id], x.env[id] = .Known, x.assumed[i].value
		} else if v.kind == .Phi {
			from = ssa.args(f, id)
		} else if kind_of(x, id) == .Computed && v.code != .Load {
			from, _ = inputs(x, id)
		} else {
			x.state[id], x.needs[id] = .Unknown, HARD
		}
		for arg in from {
			if f.values[arg].kind == .Const do continue
			append(&x.arrows, Arrow{id, x.leads_to[arg]})
			x.leads_to[arg] = u32(len(x.arrows) - 1)
			if x.state[arg] == .Not_Looked_At {
				x.state[arg] = .Open
				append(&found, arg)
			}
		}
		if len(from) == 0 && v.kind == .Op do hear(x, id, ssa.NO_VALUE)
		for arg in from do if f.values[arg].kind == .Const || x.state[arg] != .Open do hear(x, id, arg)
		if x.state[id] != .Open do append(&changed, id)
	}
	// What an earlier call has found does not change any more.
	for len(changed) > 0 {
		arg := pop(&changed)
		for i := x.leads_to[arg]; i != 0; i = x.arrows[i].next {
			if hear(x, x.arrows[i].to, arg) do append(&changed, x.arrows[i].to)
		}
	}
	for id in found do if x.state[id] == .Open do x.state[id] = .Unknown // nothing leads there
}

// Tells a phi or an operation what is known about its argument `arg`.
@(private = "file")
hear :: proc(x: ^Search, id, arg: ssa.Value_Id) -> (changed: bool) {
	state_of :: proc(x: ^Search, id: ssa.Value_Id) -> State { return x.f.values[id].kind == .Const ? .Known : x.state[id] }
	before, needs := x.state[id], x.needs[id]
	x.needs[id] |= x.needs[arg]
	now := before
	value := x.env[id]
	if now == .Unknown {
	} else if arg != ssa.NO_VALUE && state_of(x, arg) == .Unknown {
		now = .Unknown
	} else if x.f.values[id].kind == .Phi {
		// An operation that has heard of only one argument is still open, but says what it needs.
		if state_of(x, arg) == .Known {
			if now == .Open do value = value_of(x, arg)
			now = value == value_of(x, arg) ? .Known : .Unknown
		}
	} else if now == .Open {
		now = .Known
		from, _ := inputs(x, id)
		for other in from do if state_of(x, other) != .Known do now = .Open
		if now == .Known {
			err: ir.Exec_Error
			value, err = ssa.compute(&x.m, x.f, x.env, id)
			if err != .None {
				now = .Unknown
				x.needs[id] |= HARD
			}
		}
	}
	x.state[id] = now
	x.env[id] = now == .Known ? value : 0
	return now != before || x.needs[id] != needs
}

// The values that `root` is computed from and itself, without constants, each after its inputs. The list is valid
// until the next call. With `only_new` it is without what the last calls have come to. Not ok: the budget of the
// whole search is used up, so there can be no answer.
@(private = "file")
collect :: proc(x: ^Search, root: ssa.Value_Id, only_new := false) -> (cone: []ssa.Value_Id, ok: bool) {
	if !only_new do x.walk += 1
	clear(&x.list)
	clear(&x.stack)
	if x.stamp[root] == x.walk do return nil, true
	append(&x.stack, Frame{id = root})
	x.stamp[root] = x.walk
	for len(x.stack) > 0 {
		top := &x.stack[len(x.stack) - 1]
		if top.next == 0 {
			x.walked += 1
			if x.walked > MAX_WALK do return nil, false
			#partial switch x.f.values[top.id].kind {
			case .Entry, .Phi, .Result: settle(x, top.id)
			case .Op:
				// `asked` wants to know a mask or a factor that always is the same number, like r18 after clr r18.
				#partial switch x.f.values[top.id].code {
				case .And, .Or, .Mul, .Shl, .LShr, .AShr: for arg in ssa.args(x.f, top.id) do if x.f.values[arg].kind == .Op do settle(x, arg)
				}
			}
		}
		id := top.id
		from, _ := inputs(x, id)
		if top.next < len(from) {
			arg := from[top.next]
			top.next += 1
			if x.stamp[arg] == x.walk do continue
			x.stamp[arg] = x.walk
			append(&x.stack, Frame{id = arg})
			continue
		}
		pop(&x.stack)
		if kind_of(x, id) != .Constant do append(&x.list, id)
	}
	return x.list[:], true
}

// Sets x.matter for the values of `cone`, which is what `roots` are computed from. Only the bits `matter` of these matter. With `direct`
// it does not look through a load whose address depends on an unknown. The Ands in `copies` count as if they cleared nothing.
@(private = "file")
demand :: proc(x: ^Search, roots: []Part, cone: []ssa.Value_Id, direct := false, copies: map[ssa.Value_Id]bool = nil) {
	f := x.f
	for id in cone do x.matter[id] = 0
	for r in roots do x.matter[r.id] |= ir.mask(f.values[r.id].bits) & r.matter
	#reverse for id in cone {
		v := &f.values[id]
		if direct && v.code == .Load && x.varies[id] do continue
		list, first := inputs(x, id)
		is_copy := id in copies
		for arg, i in list do x.matter[arg] |= (is_copy ? x.matter[id] : asked(x, id, first + i, x.matter[id])) & ir.mask(f.values[arg].bits)
	}
}

// The x of x + x.
@(private = "file")
doubled :: proc(f: ^ssa.Function, id: ssa.Value_Id) -> (term: ssa.Value_Id, ok: bool) {
	if f.values[id].code != .Add do return
	list := ssa.args(f, id)
	return list[0], list[0] == list[1]
}

// The bits of argument `i` that the bits `d` of the operation `id` depend on, or more; the caller cuts them to the
// width of the argument. Bits outside of it can be anything then, without changing those in `d`.
//
// For `is_about_all`, more would be wrong. So these are only bits that the operation looks at, but for those in `asks_too_much`.
// A sum or a comparison looks at all bits up to the highest one, also if a constant has zeros there, as in x < 8.
@(private = "file")
asked :: proc(x: ^Search, id: ssa.Value_Id, i: int, d: u64) -> u64 {
	up_to_highest :: proc(d: u64) -> u64 { return ir.mask(64 - u8(bits.count_leading_zeros(d))) }

	if d == 0 do return 0
	f := x.f
	v := &f.values[id]
	list := ssa.args(f, id)
	width := f.values[list[0]].bits
	#partial switch v.code {
	case .Copy, .Not, .Xor, .ZExt:
		return d
	case .Or:
		c, known := other_number(x, list, i)
		return known ? d &~ c : d
	case .And:
		c, known := other_number(x, list, i)
		return known ? d & c : d
	case .SExt:
		return d &~ ir.mask(width) == 0 ? d : d | u64(1) << uint(width - 1)
	case .Extract:
		return d << uint(v.imm)
	case .Concat:
		return i == 0 ? d : d >> uint(width)
	case .Mul: // by 2^n, or a multiple of it, the highest n bits get lost
		c, known := other_number(x, list, i)
		if !known do return up_to_highest(d)
		if c == 0 do return 0
		return (c & (c - 1) == 0 ? d : up_to_highest(d)) >> uint(bits.count_trailing_zeros(c))
	case .Add, .Sub, .Neg:
		// x + x + c is a shift, and c is its lowest bit. On AVR that makes an index a word address: the bit that gets lost
		// at the top must not count, or two indices would give one address.
		if _, shift := doubled(f, id); shift do return i == 2 ? d & 1 : d >> 1
		return up_to_highest(d) // a carry only goes up
	case .Carry, .Overflow:
		n := v.code == .Carry ? u8(v.imm) : width
		// The carry of x + x is the bit of x that gets lost, and it overflows if that is not the one below. If this asked for all of
		// x, a check of the sign and bit 0 would be one of the whole index, as a sign is copied with such a carry.
		if _, ok := doubled(f, list[0]); ok do return ir.mask(n) &~ ir.mask(n - (v.code == .Carry ? 1 : 2))
		return ir.mask(n) // of the sum, from which it goes on to what that was made from
	case .Shl, .LShr, .AShr:
		if i == 1 do return ALL
		n, known := other_number(x, list, i)
		if !known do return ALL
		sign := u64(1) << uint(width - 1)
		if n >= u64(width) do return v.code == .AShr ? sign : 0
		if v.code == .Shl do return d >> uint(n)
		copies := v.code == .AShr && d &~ (ir.mask(width) >> uint(n)) != 0
		return d << uint(n) | (copies ? sign : 0)
	}
	return ALL
}

// The number that a value always is, if it is a constant or `settle` has found one.
@(private = "file")
number_of :: proc(x: ^Search, id: ssa.Value_Id) -> (n: u64, known: bool) {
	return value_of(x, id), x.f.values[id].kind == .Const || x.state[id] == .Known
}

// The number that the argument beside `i` always is. If both are known by `settle`, neither counts here: with two zeros, each
// would say that the other one does not matter, and what they were assumed from would not be named.
@(private = "file")
other_number :: proc(x: ^Search, list: []ssa.Value_Id, i: int) -> (n: u64, known: bool) {
	n, known = number_of(x, list[1 - i])
	if x.state[list[i]] == .Known && x.f.values[list[1 - i]].kind != .Const do known = false
	return
}

// Whether `asked` can say more for this operation than it looks at: a division by a power of 2 is a mask or a shift, and if nobody
// knows by how much something is shifted, it need not be all. Nor if a mask or a factor depends on no unknown but is no number that
// `asked` knows, like one that is loaded from a constant address. x.open must be known.
@(private = "file")
asks_too_much :: proc(x: ^Search, id: ssa.Value_Id) -> bool {
	is_number :: proc(x: ^Search, id: ssa.Value_Id) -> bool {
		_, known := number_of(x, id)
		return known
	}
	if !x.open[id] || kind_of(x, id) != .Computed do return false
	list := ssa.args(x.f, id)
	#partial switch x.f.values[id].code {
	case .UDiv, .URem, .SDiv, .SRem: return true
	case .Shl, .LShr, .AShr:         return !is_number(x, list[1])
	case .Mul, .And, .Or:
		for arg in list do if !x.open[arg] && !is_number(x, arg) do return true
	}
	return false
}

// --- the length of a table ----------------------------------------------------------------------

// The sinks of the target's calculation `cone` that no mask limits. x.varies is known for it.
@(private = "file")
find_sinks :: proc(x: ^Search, cone: []ssa.Value_Id) -> (sinks: []Sink, refusal: Refusal) {
	f := x.f
	list := make([dynamic]Sink)
	append(&list, Sink{value = x.target, last = ir.mask(f.values[x.target].bits)})
	demand(x, {{x.target, ALL}}, cone)
	for id in cone {
		v := &f.values[id]
		if kind_of(x, id) != .Computed || v.code != .Load || !x.varies[id] || x.matter[id] == 0 do continue
		append(&list, Sink{value = ssa.args(f, id)[1], last = ir.mask(f.arch.spaces[v.space].addr_bits)})
	}
	if len(list) > MAX_SINKS do return nil, .Too_Long

	n := 0
	for sink in list {
		sink := sink
		walked, ok := collect(x, sink.value)
		if !ok do return nil, .Too_Long
		demand(x, {{sink.value, ALL}}, walked, direct = true)
		parts := make([dynamic]Part)
		loads := false
		masked := 0
		for id in walked {
			if x.matter[id] == 0 do continue
			if at := x.unknown_at[id]; at != 0 {
				append(&parts, Part{id, x.matter[id]})
				if is_masked(x, sink.value, walked, id) or_return do masked += 1
			} else if kind_of(x, id) == .Computed && f.values[id].code == .Load && x.varies[id] do loads = true
		}
		if len(parts) == 0 do continue // it depends only on what others have read
		if !loads && masked == len(parts) do continue
		// If an index is added to what a table gave, there is no telling the one from the other.
		sink.only_cut = loads
		// Until cuts came, a mask for only some was a refusal, too. A condition on all of them limits these as well.
		if loads || masked > 0 do use_reserve(x)
		sink.parts = parts[:]
		list[n] = sink
		n += 1
	}
	return list[:n], .None
}

// Whether masks limit `unknown` in the calculation `cone` of `root`, see Sink. x.matter is known for that.
@(private = "file")
is_masked :: proc(x: ^Search, root: ssa.Value_Id, cone: []ssa.Value_Id, unknown: ssa.Value_Id) -> (masked: bool, refusal: Refusal) {
	// What is known about a value.
	Way :: struct {
		here:   u64, // where it has bits of the unknown, which have only been moved
		all:    u64, // where it would have them without the masks
		others: u64, // where it can have others that are not 0
		mixed:  bool, // it is calculated from the unknown in another way
		open:   bool, // a way without a mask leads here
	}
	f := x.f
	x.walked += 3 * len(cone) // with the two demands below
	if x.walked > MAX_WALK do return false, .Too_Long
	ways := make(map[ssa.Value_Id]Way)
	way_of :: proc(x: ^Search, ways: map[ssa.Value_Id]Way, id: ssa.Value_Id) -> Way {
		v := &x.f.values[id]
		if v.kind == .Const do return {others = v.imm}
		return ways[id]
	}
	masks := make(map[ssa.Value_Id]bool)
	for id in cone {
		v := &f.values[id]
		width := ir.mask(v.bits)
		if id == unknown {
			ways[id] = {here = width, all = width, open = true}
			continue
		}
		list, _ := inputs(x, id)
		w := Way{others = width}
		for arg in list {
			from := way_of(x, ways, arg)
			if from.here != 0 || from.mixed do w.mixed = true
			if from.open && x.matter[arg] != 0 do w.open = true
		}
		if w.mixed && v.code != .Load {
			a, b: Way
			a = way_of(x, ways, list[0])
			if len(list) > 1 do b = way_of(x, ways, list[1])
			open := w.open
			if !a.mixed && !b.mixed do #partial switch v.code {
			case .Copy, .ZExt:
				w = a
			case .Extract:
				by := uint(v.imm)
				w = {here = a.here >> by & width, all = a.all >> by & width, others = a.others >> by & width}
			case .Concat:
				by := uint(f.values[list[0]].bits)
				w = {here = a.here | b.here << by, all = a.all | b.all << by, others = a.others | b.others << by}
			case .Or: // bits that do not meet are only put next to each other
				if a.here & (b.here | b.others) == 0 && b.here & a.others == 0 do w = {here = a.here | b.here, all = a.all | b.all, others = a.others | b.others}
			case .Shl, .LShr:
				if n := &f.values[list[1]]; n.kind == .Const {
					by := uint(min(n.imm, 64))
					if v.code == .Shl do w = {here = a.here << by & width, all = a.all << by & width, others = a.others << by & width}
					else do w = {here = a.here >> by, all = a.all >> by, others = a.others >> by}
				}
			case .And:
				c := &f.values[list[1]]
				if f.values[list[0]].kind == .Const {
					c = &f.values[list[0]]
					a = b
				}
				if c.kind != .Const do break
				w = {here = a.here & c.imm, all = a.all, others = a.others & c.imm}
				if highest_bit(a.here) & c.imm == 0 {
					masks[id] = true
					open = false
				}
			}
			// The highest bit can come back from another way, or a shift can lose what the mask has cleared.
			if !w.mixed do w.open = open || (w.here != 0 && highest_bit(w.here) == highest_bit(w.all))
		}
		ways[id] = w
	}
	if ways[root].open do return
	matter := x.matter[unknown]
	demand(x, {{root, ALL}}, cone, direct = true, copies = masks)
	lost := x.matter[unknown] != matter
	demand(x, {{root, ALL}}, cone, direct = true)
	return lost, .None
}

@(private = "file")
highest_bit :: proc(v: u64) -> u64 { return v == 0 ? 0 : u64(1) << (63 - uint(bits.count_leading_zeros(v))) }

// Whether what depends on `parts` depends on all of `index` and on nothing else but higher bits of it.
@(private = "file")
is_about_all :: proc(parts, index: []Part) -> bool {
	if len(parts) != len(index) do return false
	for p in index {
		m := u64(0)
		for q in parts do if q.id == p.id do m = q.matter
		if m & ir.mask(64 - u8(bits.count_leading_zeros(p.matter))) != p.matter do return false
	}
	return true
}

// Whether what depends on `parts` depends on nothing but `index`, or some of it.
@(private = "file")
is_about_some :: proc(parts, index: []Part) -> bool {
	next: for q in parts {
		for p in index do if q.id == p.id do continue next
		return false
	}
	return true
}

// Refuses if the conditions do not limit one of the sinks. Sets x.only_type.
@(private = "file")
measure :: proc(x: ^Search, sinks: []Sink, conditions: []Condition) -> Refusal {
	done := make([]bool, len(sinks))
	limits := make([dynamic]Limit)
	open := make([dynamic]Sink)
	for first, i in sinks {
		if done[i] do continue
		// All with the same parts at once. The two bytes of an entry have two sinks.
		group := make([dynamic]Sink)
		for other, k in sinks[i:] do if slice.equal(other.parts, first.parts) && other.only_cut == first.only_cut {
			append(&group, other)
			done[i + k] = true
		}
		if !first.only_cut {
			counting := make([dynamic]Condition)
			for c in conditions do if !c.loads && !c.vague && is_about_all(c.parts, first.parts) do append(&counting, c)
			m, even := lay_out(x, group[:], counting[:]) or_return
			limited := false
			for even && !limited {
				if found := count_next(x, &m) or_return; !found do break
				limited = is_short(&m)
			}
			if limited {
				append(&x.limits, m)
				append(&limits, Limit{sinks = group[:], m = m})
				continue
			}
		}
		if len(conditions) == 0 do return .Unlimited
		use_reserve(x)
		append(&open, ..group[:])
	}
	cut_all(x, open[:], conditions, &limits) or_return
	x.only_type = !can_choose_all(x, limits[:], conditions)
	return .None
}

// Sinks that are limited, but maybe only by the type of their index.
@(private = "file")
Limit :: struct {
	sinks: []Sink,
	m:     Measured,
	real:  []bool, // for a cut, what `find_real` gives
}

// Whether all of these limits have an end that somebody has chosen: with the conditions that have been looked at, with more of them, or
// through a cut that was not needed before. It has budgets of its own, for the list must not depend on what is found here.
@(private = "file")
can_choose_all :: proc(x: ^Search, limits: []Limit, conditions: []Condition) -> bool {
	walked, work := x.walked, x.work
	defer x.walked, x.work = walked, work
	x.walked, x.work = 0, 0
	open := make([dynamic]Sink)
	next: for &l in limits {
		for {
			if is_end_chosen(x, &l) do continue next
			found, refusal := count_next(x, &l.m)
			if refusal != .None do return false
			if !found do break
		}
		append(&open, ..l.sinks)
	}
	return cut_all(x, open[:], conditions) == .None
}

// The index of some sinks, and what the conditions say about it.
@(private = "file")
Measured :: struct {
	parts:      []Part, // of the index
	above:      []Part, // the higher bits of the same values that only the conditions depend on
	index_bits: uint,
	rows:       []Row, // for each sink
	order:      []u32, // for each number that the index can be, the combination of `parts` that makes it
	conditions: []Condition, // that are about the whole index
	judged:     int, // so many of them, see `count_next`
	passes:     []bool, // those that count, for all combinations: the lowest bits of a number are for `parts`, those above them for `above`
	bounded:    []bool, // the same without those that only take single numbers away, like x != 3, for `is_end_chosen`
	counted:    [dynamic]Counted,
}

// A condition that counts for a row.
@(private = "file")
Counted :: struct {
	index:   int, // in Measured.conditions
	alone:   []bool, // what it lets through, like Measured.passes
	ends:    bool, // it can say where a table ends: it refuses two numbers that follow each other, and not exactly half of all
}

// Whether the highest bit of the index is that of a value, so that the upper half of the numbers are the negative ones if it has a sign.
@(private = "file")
top_is_sign :: proc(x: ^Search, m: ^Measured) -> bool {
	top := u64(m.order[len(m.order) / 2]) // the combination with only that bit
	for p in m.parts {
		if v := spread(top, p.matter); v != 0 do return v == 1 << (x.f.values[p.id].bits - 1)
		top >>= uint(bits.count_ones(p.matter))
	}
	return false
}

// The values of a sink for all combinations of the parts of its index.
@(private = "file")
Row :: struct {
	values: []u64,
	last:   u64, // Sink.last
	step:   u64, // how far apart they are
	at:     []u32, // the place of each value in the row of all of them
	order:  []u32, // the other way round: 1 + the index of the value at each place
}

// Computes the values of `sinks` for all that their index can be. The index are the parts that all of them have, and any value is
// possible for these. Not even: something is no index, whatever the conditions say. That comes before any condition is
// looked at, and soon for most sums of two unknowns.
@(private = "file")
lay_out :: proc(x: ^Search, sinks: []Sink, conditions: []Condition) -> (m: Measured, even: bool, refusal: Refusal) {
	if len(conditions) == 0 || len(sinks[0].parts) == 0 do return
	roots := make([]Part, len(sinks))
	for sink, k in sinks do roots[k] = {sink.value, ALL}
	cone, _, ok := look(x, ..roots)
	if !ok do return m, false, .Too_Long // each of them could be computed
	once := make([dynamic]ssa.Value_Id)
	slice.fill(x.planned, false)
	list := sort_out(x, cone, &once)
	run(x, once[:]) or_return

	m = {parts = sinks[0].parts, above = make([]Part, len(sinks[0].parts)), conditions = conditions}
	m.index_bits = count_bits(m.parts)
	for p, k in m.parts {
		m.above[k].id = p.id
		for c in conditions do for q in c.parts do if q.id == p.id do m.above[k].matter |= q.matter &~ p.matter
	}
	all_bits := m.index_bits + count_bits(m.above)
	if all_bits > MAX_BITS do return // only with a cut, as the bits of the unknowns have been counted

	count := 1 << m.index_bits
	m.rows = make([]Row, len(sinks))
	seen := make([]map[u64]bool, len(sinks))
	for &row, k in m.rows {
		row = {values = make([]u64, count), last = sinks[k].last, at = make([]u32, count), order = make([]u32, count)}
		seen[k] = make(map[u64]bool, count)
	}
	for n in 0 ..< count {
		set_index(x, &m, n)
		run(x, list) or_return
		for &row, k in m.rows {
			v := value_of(x, sinks[k].value) & row.last
			if v in seen[k] do return
			seen[k][v] = true
			row.values[n] = v
		}
	}
	for &row in m.rows do if !put_in_a_row(&row) do return
	known: bool
	m.order, known = find_order(m.rows)
	if !known do return
	m.passes, m.bounded = make([]bool, 1 << all_bits), make([]bool, 1 << all_bits)
	m.counted = make([dynamic]Counted)
	slice.fill(m.passes, true)
	slice.fill(m.bounded, true)
	return m, true, .None
}

// The combinations in the order of the numbers that they are as an index of the table. Not known: a combination is no such number, or not the
// same one for all rows.
//
// It is only known what a combination is made of, like the two bytes of an int or a byte whose halves were swapped, but not what a bit of
// that is worth in the index. The address shows it: if only that bit is set, it differs from the one for 0 by the size of an entry times 2^n,
// and the zeros at the end of that number count n, whatever the size is. The number itself does not: with 3 * x or a struct of 257 bytes it
// goes over the end of 16 bits, and then the upper byte adds less than the lower one. For x ~ 3 it is negative.
@(private = "file")
find_order :: proc(rows: []Row) -> (order: []u32, known: bool) {
	count := len(rows[0].values)
	order = make([]u32, count)
	for row, k in rows {
		bit_at: [64]u32 // for each number of zeros, the bit of the combination
		for bit := 1; bit < count; bit <<= 1 {
			zeros := bits.count_trailing_zeros(row.values[bit] - row.values[0])
			if bit_at[zeros] != 0 do return
			bit_at[zeros] = u32(bit)
		}
		next := 1
		for bit in bit_at do if bit != 0 {
			if k > 0 && order[next] != bit do return
			for n in 0 ..< next do order[next + n] = order[n] | bit
			next <<= 1
		}
	}
	return order, true
}

@(private = "file")
set_index :: proc(x: ^Search, m: ^Measured, n: int) {
	for p in m.parts do x.env[p.id] = 0
	set_parts(x, m.above, set_parts(x, m.parts, u64(n)))
}

// The other way round: which combination the values of the parts are now.
@(private = "file")
index_of :: proc(x: ^Search, m: ^Measured) -> (n: u64) {
	shift := uint(0)
	for parts in ([][]Part{m.parts, m.above}) do for p in parts {
		n |= gather(x.env[p.id], p.matter) << shift
		shift += uint(bits.count_ones(p.matter))
	}
	return
}

// Looks at the next condition that has not been judged yet, and takes from m.passes what it refuses, if it counts. Not `found`: there
// is none any more. More conditions only leave less, so the caller asks after each one whether it is enough: all are computed for
// every combination, and mostly the first one is the check of the index.
//
// It counts if the numbers that it lets through follow each other without gaps. They go around like all numbers of n bits, so that x != 3 has
// no gap, either. It is about the numbers of the index and not about the addresses: in 16 bits 3 * x can be every address, and x < 9
// leaves gaps there.
@(private = "file")
count_next :: proc(x: ^Search, m: ^Measured, any_gaps := false) -> (found: bool, refusal: Refusal) {
	if m.judged == len(m.conditions) do return
	c := &m.conditions[m.judged]
	m.judged += 1
	once, list := make([dynamic]ssa.Value_Id), make([dynamic]ssa.Value_Id)
	for id in c.cone do if kind_of(x, id) == .Computed do append(x.varies[id] ? &list : &once, id)
	run(x, once[:]) or_return
	// Bits that another condition has brought in are 0 here, and what this one says is the same for all of them.
	others, shift := 0, m.index_bits
	for p in m.above {
		own := u64(0)
		for q in c.parts do if q.id == p.id do own = q.matter
		others |= int(gather(p.matter &~ own, p.matter)) << shift
		shift += uint(bits.count_ones(p.matter))
	}
	count := 1 << m.index_bits
	alone, some := make([]bool, len(m.passes)), make([]bool, count)
	changes := 0 // from a number that passes to one that does not, or back. With gaps there soon are more than two
	before := false
	for combination, number in m.order {
		at := int(combination)
		for n := at; n < len(alone); n += count {
			if n & others != 0 {
				alone[n] = alone[n &~ others]
				continue
			}
			set_index(x, m, n)
			run(x, list[:]) or_return
			alone[n] = holds(x, c)
			if alone[n] do some[at] = true
		}
		if number > 0 && some[at] != before do changes += 1
		if changes > 2 && !any_gaps do return true, .None
		before = some[at]
	}
	two_in_a_row := false // x != 3 is a hole and no end, and so is (w & 0x7FFF) != 128, which refuses two numbers that are far apart
	for combination, number in m.order {
		next := m.order[(number + 1) % count]
		for n := 0; n < len(alone); n += count do if !alone[int(combination) + n] && !alone[int(next) + n] do two_in_a_row = true
	}
	is_half := 2 * slice.count(alone, false) == len(alone)
	for yes, n in alone do if !yes {
		m.passes[n] = false
		if two_in_a_row do m.bounded[n] = false
	}
	append(&m.counted, Counted{index = m.judged - 1, alone = alone, ends = two_in_a_row && !is_half})
	return true, .None
}

// Whether a condition says where the range that is left ends, i.e. compares with a number that somebody has chosen, for each of the sinks.
// `x > 0` for a signed byte leaves 1 to 127, however long the table is: that it ends there is only because the type does.
//
// The question is what the index would be without the checks. If it can really be the next number behind the last one that is left, and a check refuses
// that, then the check has made the end. If it never gets there, only the type or a mask has. `ends_in_cut` asks that, and a few things that this does not
// show.
//
// "Next" is about the numbers of the index and not about the addresses, which can run backwards, as for table[8 - x]. And each condition is asked in the
// row of its own cut with the sink, see `own_cut`: the last values that the check and the jump have in common. That is the only row in which its number and
// the ends of the type are what they were for the programmer. In
//     signed char k = x - 1; if (k > 0) goto *table[k];
// that is k, which ends at 127. In the row of x that would be 128, a number like any other. In
//     signed char y = 100 - x; long k = y + 3; if (k > 5) goto *table[k];
// it is k, too, which ends at 130. Counted by x, the last one that is left is k = 6, and the next one is k = 5, as if the check had made that end.
// Where a row was found to be short does not matter. The other conditions count as well there, for what they leave: x > 0 and k < 100 have different
// cuts, and k < 100 is the end.
//
// What a condition sees of its own cut decides how it is asked, see `View`:
// - all of it, or only some bits, like (int8_t)(k & 0xF8) > 0: it is computed for each number of the row. The second one is no limit of k by itself, but
//   it can end it.
// - also a carry of it: k + 3 as a long, or gcc -O0, which compares 4 bytes where the jump uses 2. That cannot be computed from the values of the cut, but
//   what it says about the numbers that there really are is known from the row in which it has counted.
// - anything else: it names no end.
//
// It is asked whenever another condition has been counted, and one yes is enough: then these conditions are a limit with an end of their own. So
// for x < 128 && x >= 47 && x < 129 the answer depends on the order, and if a check has been left out, also whether there is a list. Nobody writes
// that, and a guess or a refusal is the safe one of the two.
//
// What is a real check all the same, like `case 32 ... 127` for a signed char, only gets a weaker source if nothing is there behind 127. What is not seen:
// a bit of a product, like (x * 3 & 0x300) == 0x100, which leaves 86 to 170, (int8_t)(k & 0xF8) > 0 for an int k = (int8_t)x + 5, which leaves
// 8 to 127, and k > 0 as above in front of table[x], which leaves 2 to 128: k is not in the jump, so x is all that they have in common. The same if only the
// lower byte of k is the index: `long k = (int8_t)x + 3; if (2 * k > 11) goto *table[(uint8_t)k]` leaves 6 to 130, but the byte goes on to 131: k = -125.
@(private = "file")
is_end_chosen :: proc(x: ^Search, l: ^Limit) -> bool {
	counted := l.m.counted[:]
	owns := make([][]Own, len(l.sinks)) // for each sink, those of the conditions
	for sink, i in l.sinks {
		walked, ok := collect(x, sink.value)
		if !ok do return false
		cone := slice.clone(walked)
		owns[i] = make([]Own, len(counted))
		for &own, k in owns[i] {
			c := l.m.conditions[counted[k].index]
			// It has come here with only what had to be computed for it from the values of another cut.
			walked, ok = collect(x, c.value)
			if !ok do return false
			own = own_cut(x, sink, cone, slice.clone(walked), c.value)
		}
	}
	there, left := make([]bool, len(l.m.passes)), make([]bool, len(l.m.passes))
	for yes, n in l.m.bounded {
		there[n] = l.real == nil || l.real[n]
		left[n] = there[n] && yes
	}
	// However many are missing: this can be the row of an int with a signed byte in it, and that begins at -128 all the same.
	highest, is_lowest := begins_lowest(x, &l.m, there, left, len(there))
	done := make([]bool, len(l.sinks))
	next: for first, i in owns {
		if done[i] do continue
		// The two bytes of an entry at once, as each row can take most of the budget.
		group := make([dynamic]Sink)
		others: for other, k in owns[i:] {
			for own, n in other do if !slice.equal(own.cut, first[n].cut) do continue others
			append(&group, l.sinks[i + k])
			done[i + k] = true
		}
		for own, n in first {
			if own.view == .Nothing do continue
			asked_before := false
			for other in first[:n] do if other.view != .Nothing && slice.equal(other.cut, own.cut) do asked_before = true
			if asked_before do continue
			asked := make([dynamic]Asked)
			for c, k in counted do if first[k].view != .Nothing && slice.equal(first[k].cut, own.cut) && (!is_lowest || lets_through(c.alone, highest)) {
				condition := l.m.conditions[c.index]
				condition.cone, condition.parts = first[k].cone, first[k].parts
				append(&asked, Asked{condition, k, c, first[k].view == .More})
			}
			if ends_in_cut(x, l, there, left, group[:], own.cut, asked[:]) do continue next
		}
		return false
	}
	return true
}

// A condition that may say where the range ends, in the row of its own cut.
@(private = "file")
Asked :: struct {
	condition: Condition,
	of:        int, // its index in Measured.counted of the row in which it has counted
	counted:   Counted,
	carried:   bool, // View.More: only that row knows what it lets through
}

// Whether what is left begins at the lowest negative number, and if so, the combinations for the highest one that is not negative. A condition that does
// not let these through is one like x < -100. The lowest number need not be one that there is: 2 * x + 3 as a signed byte begins at -127. So up to
// `missing` numbers below what is left belong to it, if there are none of them and the conditions let them through.
@(private = "file")
begins_lowest :: proc(x: ^Search, m: ^Measured, there, left: []bool, missing: int) -> (highest: []int, yes: bool) {
	if !top_is_sign(x, m) do return
	count := 1 << m.index_bits
	stays, open := make([]bool, count), make([]bool, count)
	for combination, number in m.order do for n := int(combination); n < len(left); n += count {
		if left[n] do stays[number] = true
		if there[n] ? left[n] : m.bounded[n] do open[number] = true
	}
	first, length := shortest_range(stays)
	if length == 0 do return
	for n := 0; n < missing && first > count / 2 && open[first - 1]; n += 1 do first -= 1
	if first != count / 2 do return
	list := make([dynamic]int)
	for number := count / 2 - 1; number >= 0 && len(list) == 0; number -= 1 {
		for n := int(m.order[number]); n < len(there); n += count do if there[n] do append(&list, n)
	}
	return list[:], true
}

// How many numbers in a row are missing at most between two that there are, from the lowest negative number to the highest one. What is missing before the
// first one and after the last one does not count: a byte in an int leaves nearly all numbers of the int there.
@(private = "file")
widest_hole :: proc(exists: []bool) -> (widest: int) {
	count := len(exists)
	before := -1
	for n in 0 ..< count do if exists[(n + count / 2) % count] {
		if before >= 0 do widest = max(widest, n - before - 1)
		before = n
	}
	return
}

@(private = "file")
lets_through :: proc(alone: []bool, combinations: []int) -> bool {
	for n in combinations do if alone[n] do return true
	return false
}

// Whether one of the conditions `asked` says where the range ends, in the row of `cut`, which is theirs. All that count for `l` are used for what is
// left there. `there_is` are the combinations of `l` that there are, and `is_left` what is left of these.
//
// The condition must refuse the first number behind the range that the index can really be. A number that it never is says nothing: if x is a signed byte
// and w the same as an int, w < 200 ends at 127, where x does. It must be near, not more than half of the row away: the negative numbers come after the
// highest one, but nobody gets to them by going on. The end is not chosen, although there is such a number,
// - if it is the highest number of the index, or the highest one that is not negative. `x > 200` leaves the numbers up to 255, and so does bit 8 of
//   x + 100. After k > 0 gcc knows that k is not negative and extends it without a sign, so 128 is the next address then.
// - if it begins at the lowest negative number, and the end is that of x < -100. In x >= 128 && x < 200 for an unsigned byte, the end comes from a check
//   that says nothing about the begin, so it is chosen. As no check has made such a begin, it can also be that of another row: k = x + 39 begins at -89
//   for a signed byte. For a byte without a sign, k = x - 45 begins at -45, which is x = 0, and k < 31 is an end.
// - if only a condition has it that leaves exactly half of all numbers, as a sign does: (int8_t)(x + 1) >= 0 ends at 126.
// - if what is left is only short because of conditions that take single numbers away, like x >= 0 && x != 0.
@(private = "file")
ends_in_cut :: proc(x: ^Search, l: ^Limit, there_is, is_left: []bool, sinks: []Sink, cut: []ssa.Value_Id, asked: []Asked) -> bool {
	count_as_unknown(x, cut, true)
	defer count_as_unknown(x, cut, false)
	group, _ := look_from(x, sinks, make([]bool, len(sinks)), nil) // what each condition needs is known from own_cut
	if len(group) < len(sinks) do return false
	m := l.m
	there, left := there_is, is_left
	if !slice.equal(group[0].parts, m.parts) {
		conditions := make([]Condition, len(asked))
		for c, k in asked do conditions[k] = c.condition
		even: bool
		refusal: Refusal
		m, even, refusal = lay_out(x, group, conditions)
		if refusal != .None || !even do return false
		for &c, k in asked {
			if c.carried {
				c.counted.alone = make([]bool, len(m.passes))
				slice.fill(c.counted.alone, true)
				continue
			}
			m.judged = k
			if _, refusal = count_next(x, &m, any_gaps = true); refusal != .None do return false // among the numbers that there are it has none
			c.counted = m.counted[len(m.counted) - 1]
		}
		there, left = make([]bool, len(m.passes)), make([]bool, len(m.passes))
		count_as_unknown(x, cut, false)
		if !carry_over(x, l, there_is, is_left, &m, there, left, asked) do return false
	}

	count := 1 << m.index_bits
	exists, stays := make([]bool, count), make([]bool, count) // by numbers
	for combination, number in m.order do for n := int(combination); n < len(there); n += count {
		if there[n] do exists[number] = true
		if left[n] do stays[number] = true
	}
	first, length := shortest_range(stays)
	if length == 0 do return true // nothing passes
	_, all := shortest_range(exists)
	if 2 * length >= all do return false
	last := (first + length - 1) % count
	end := top_is_sign(x, &m) && last < count / 2 ? count / 2 : count // of the type
	highest, is_lowest := begins_lowest(x, &m, there, left, widest_hole(exists))
	for n := int(m.order[last]); n < len(left); n += count do if left[n] {
		above := n - int(m.order[last]) // the same number with other bits above it is another value
		next := next_there_is(&m, there, last, min(last + count / 2, end), above) or_continue
		for c in asked do if c.counted.ends && !c.counted.alone[next] && (!is_lowest || lets_through(c.counted.alone, highest)) do return true
	}
	return false
}

// The first number after `last` and before `end` that the index really can be, as a combination of `m` with the bits `above`. The addresses must go on, up
// or down: where they jump over half of the row or more from one number to the next, a value on the way has started again at its other end, and that is
// another place in the table. So a signed byte is seen to end at 127 if its address has the sign, also if nobody knows which bit of it is one.
@(private = "file")
next_there_is :: proc(m: ^Measured, there: []bool, last, end, above: int) -> (combination: int, found: bool) {
	for number in last + 1 ..< end {
		from, to := m.order[number - 1], m.order[number]
		for &row in m.rows {
			up, down := (row.values[to] - row.values[from]) & row.last, (row.values[from] - row.values[to]) & row.last
			if min(up, down) >= u64(len(m.order) / 2) * row.step do return
		}
		combination = int(to) + above
		if there[combination] do return combination, true
	}
	return
}

// Which combinations of `to` there are, and which of these the conditions of `l` leave. The values that `to` is about are computed from those of `l`, or
// a check would not be about all of the index there. Sets for the conditions that are carried over which of these they let through: a combination that
// comes from several of `l` counts as refused if one of these is. Not ok: no budget left.
@(private = "file")
carry_over :: proc(x: ^Search, l: ^Limit, there_is, is_left: []bool, to: ^Measured, there, left: []bool, asked: []Asked) -> bool {
	for p in l.m.parts do x.cut[p.id] = true
	defer for p in l.m.parts do x.cut[p.id] = false
	roots := make([]Part, len(to.parts))
	for p, k in to.parts do roots[k] = {p.id, p.matter | to.above[k].matter}
	cone, _ := look(x, ..roots) or_return
	once := make([dynamic]ssa.Value_Id)
	slice.fill(x.planned, false)
	list := sort_out(x, cone, &once)
	if run(x, once[:]) != .None do return false
	for yes, n in is_left {
		if !there_is[n] do continue
		set_index(x, &l.m, n)
		if run(x, list) != .None do return false
		at := index_of(x, to)
		there[at] = true
		if yes do left[at] = true
		for c in asked do if c.carried && !l.m.counted[c.of].alone[n] do c.counted.alone[at] = false
	}
	return true
}

// Whether the conditions that count leave less than half of each row.
@(private = "file")
is_short :: proc(m: ^Measured) -> bool {
	some := make([]bool, 1 << m.index_bits)
	for yes, n in m.passes do if yes do some[n & (len(some) - 1)] = true
	for &row in m.rows do if !is_short_row(&row, some) do return false
	return true
}

@(private = "file")
count_bits :: proc(parts: []Part) -> (n: uint) {
	for p in parts do n += uint(bits.count_ones(p.matter))
	return
}

// Adds the lowest bits of `n` to the values of `parts`, and returns the others.
@(private = "file")
set_parts :: proc(x: ^Search, parts: []Part, n: u64) -> (rest: u64) {
	rest = n
	for p in parts {
		x.env[p.id] |= spread(rest, p.matter)
		rest >>= uint(bits.count_ones(p.matter))
	}
	return
}

// Whether the values are different and equally far apart, and what their places are.
//
// An address can be computed in fewer bits than the space has. avr-gcc makes a char an int with its sign, and adds a table in 16 bits,
// or that int without a sign in 24. Then the values below the table are 0x10000 too high, and there are two rows. So they
// only have to be equally far apart in some number of lower bits, the largest one for which they are.
@(private = "file")
put_in_a_row :: proc(row: ^Row) -> (even: bool) {
	for lower := row.last; lower >= u64(len(row.values) - 1) && lower != 0; lower >>= 1 {
		row.step, even = in_a_row(row.values, lower, row.at, row.order)
		if even do return
	}
	return
}

// Whether the values that pass are in a range of less than half of the row. 0 comes after `last`, and if the values go all around, the
// range can begin at any of them. Those that pass must be in one piece in all bits: a table does not go on somewhere else.
@(private = "file")
is_short_row :: proc(row: ^Row, passes: []bool) -> bool {
	// The longest gap between two that pass is what the range leaves out. It can be in the middle if the first value comes
	// again after the last one. If not, that range is no single piece.
	first, begin, end := -1, 0, 0
	longest := 0
	for i, place in row.order do if passes[i - 1] {
		if first < 0 do first, begin = place, place
		else if place - end - 1 > longest do longest, begin = place - end - 1, place
		end = place
	}
	if first < 0 do return true // nothing passes
	n := len(row.order)
	if outside := first + n - 1 - end; outside >= longest do longest, begin = outside, first
	if 2 * longest <= n do return false
	start := row.values[row.order[begin] - 1]
	for v, i in row.values do if passes[i] {
		place := (int(row.at[i]) - begin) %% n
		if (v - start) & row.last != u64(place) * row.step do return false
	}
	return true
}

// Whether the values are different and equally far apart in the bits of `lower`, and what their places are.
@(private = "file")
in_a_row :: proc(values: []u64, lower: u64, at, row: []u32) -> (step: u64, even: bool) {
	// The table can go over the end of the space, so its lowest value is looked for around the first one.
	unused := uint(bits.count_leading_zeros(lower))
	below, above := i64(0), i64(0)
	for v in values {
		d := i64((v - values[0]) << unused) >> unused
		below, above = min(below, d), max(above, d)
	}
	lowest, length, gaps := values[0] + u64(below), u64(above - below), u64(len(values) - 1)
	step = length / gaps
	if step == 0 || step * gaps != length do return
	slice.zero(row)
	for v, i in values {
		place := ((v - lowest) & lower) / step
		if place * step != (v - lowest) & lower || row[place] != 0 do return
		row[place], at[i] = u32(i + 1), u32(place)
	}
	return step, true
}

// --- cuts ---------------------------------------------------------------------------------------

// Refuses if one of the sinks is not limited by conditions through a cut, see Sink.
//
// Each condition has a cut of its own with the sink, the last values that the two have in common. It only counts if it is about
// all of that one, and then for all cuts that it is about: `x >= 5` and `x - 5 < 10` limit one index together. One about the upper
// byte of x - 5 is not about all of its own, though it depends on all of x. One that also needs a carry of its own cut cannot be asked there,
// but it can count for a cut before that: in `long k = x + 3; if (x > 3 && k < 30) goto *table[k];` k < 30 ends x.
//
// The limits are added to `limits`. Without that, one by the type of an index is none.
@(private = "file")
cut_all :: proc(x: ^Search, sinks: []Sink, conditions: []Condition, limits: ^[dynamic]Limit = nil) -> Refusal {
	limited := make([]bool, len(sinks))
	for sink, i in sinks {
		if limited[i] do continue
		found, ok := collect(x, sink.value)
		if !ok do return .Too_Long
		cone := slice.clone(found)
		cuts := make([dynamic][]ssa.Value_Id)
		whole := make([dynamic]Condition)
		next: for &c in conditions {
			x.walked += len(cone) + len(c.cone)
			if x.walked > MAX_WALK do return .Too_Long
			own := own_cut(x, sink, cone, c.cone, c.value)
			if own.view < .All do continue
			append(&whole, c)
			for other in cuts do if slice.equal(other, own.cut) do continue next
			append(&cuts, own.cut)
		}
		for cut in cuts {
			count_as_unknown(x, cut, true)
			group, counting := look_from(x, sinks[i:], limited[i:], whole[:])
			limit, good, refusal := find_limit(x, cut, group, counting, any_end = limits != nil)
			count_as_unknown(x, cut, false)
			if refusal == .Too_Long do return refusal
			if refusal != .None || !good do continue // e.g. the values of the cut are never 0 in truth, and something is divided by one
			for other in group do for s, k in sinks do if s.value == other.value {
				limited[k] = true
			}
			if limits != nil do append(limits, limit)
			break
		}
		if !limited[i] do return .Unlimited
	}
	return .None
}

// Whether `conditions`, which all are about the whole index, limit it, both for any values of `cut`, which must count as unknowns, and
// for those that these really can have. That is asked last, as only a list that is found needs it. Without `any_end`, somebody must have
// chosen where it ends.
@(private = "file")
find_limit :: proc(x: ^Search, cut: []ssa.Value_Id, group: []Sink, conditions: []Condition, any_end: bool) -> (l: Limit, limited: bool, refusal: Refusal) {
	l.sinks = group
	even: bool
	l.m, even = lay_out(x, group, conditions) or_return
	if !even do return
	for count_next(x, &l.m) or_return {
		if !is_short(&l.m) do continue
		if l.real == nil {
			// The conditions are computed from the values of the cut whatever these count as, so that need not be undone.
			known: bool
			count_as_unknown(x, cut, false)
			l.real, known = find_real(x, &l.m) or_return
			if !known do return
		}
		if most_turned_away(&l.m, l.real) && (any_end || is_end_chosen(x, &l)) do return l, true, .None
	}
	return
}

@(private = "file")
count_as_unknown :: proc(x: ^Search, cut: []ssa.Value_Id, yes: bool) { for id in cut do x.cut[id] = yes }

@(private = "file")
Side :: enum u8 { Sink, Condition }

// How much a condition looks at of what the sink needs of a cut.
@(private = "file")
View :: enum u8 {
	Nothing, // or nobody knows
	Some,    // and at nothing else: a few bits, or only one of two bytes
	All,
	More,    // also at a carry of it, which the values do not say: the number that it compares has more bits than the index
}

// The own cut of a sink and a condition.
@(private = "file")
Own :: struct {
	cut:   []ssa.Value_Id,
	view:  View,
	cone:  []ssa.Value_Id, // what has to be computed for the condition from there
	parts: []Part, // what the condition looks at. Nothing is known about both for View.More
}

// The outer edge of what a sink and a condition have in common: of all values that both are computed from and that depend on
// an unknown, those that are read by one that only one of the two needs. `cone` is that of the sink. If an unknown is not
// common, there is a way around these values, and `look` finds it as one more part.
//
// The view is Nothing, so that the condition says neither what limits the table nor where it ends, if
// - only the sink also needs something that is not in the cut, like the upper byte of k = x + 5 if only the lower one is checked, or the carry of a sum
//   in it. Then the condition is about no more than a part of the index, but there is no row in which that could be seen. If the condition needs
//   more as well, nobody knows that here, and the view is More. There is no row either then, so it names no end, but the cuts further up see all of it;
// - the condition also looks at something else, like (k > 0) & (x != 7) in one.
//
// If nobody knows which bits it looks at (Condition.vague), it has not counted, and `look_from` leaves it out. If there is no budget left, that ends
// whatever the caller does next.
@(private = "file")
own_cut :: proc(x: ^Search, sink: Sink, cone, of_condition: []ssa.Value_Id, condition: ssa.Value_Id) -> (own: Own) {
	BOTH :: bit_set[Side]{.Sink, .Condition}
	for id in cone do x.sides[id] += {.Sink}
	for id in of_condition do x.sides[id] += {.Condition}
	edge := make(map[ssa.Value_Id]bool)
	for list in ([][]ssa.Value_Id{cone, of_condition}) do for id in list {
		if x.sides[id] == BOTH do continue
		from, _ := inputs(x, id)
		for arg in from do if x.sides[arg] == BOTH && x.varies[arg] do edge[arg] = true
	}
	list := make([dynamic]ssa.Value_Id)
	for id in cone do if edge[id] do append(&list, id)
	for id in cone do x.sides[id] = {}
	for id in of_condition do x.sides[id] = {}

	own.cut = list[:]
	count_as_unknown(x, own.cut, true)
	defer count_as_unknown(x, own.cut, false)
	_, index, _ := look(x, {sink.value, ALL}) // empty if it needs something that the cut does not say
	ok: bool
	own.cone, own.parts, ok = look(x, {condition, ALL})
	if ok {
		if is_about_all(own.parts, index) do own.view = .All
		else if is_about_some(own.parts, index) do own.view = .Some
		return
	}
	own.view = .More // or it needs a load. Such a condition counts nowhere, so nobody asks whether it ends a table
	return
}

// The first of `sinks` and the others that depend on the same parts of the cut, and the conditions that are about all of these. The
// values of the cut must count as unknowns. Nothing if the first one cannot be computed from it.
@(private = "file")
look_from :: proc(x: ^Search, sinks: []Sink, limited: []bool, conditions: []Condition) -> (group: []Sink, counting: []Condition) {
	same := make([dynamic]Sink)
	for sink, i in sinks {
		if limited[i] do continue
		_, parts, ok := look(x, {sink.value, ALL})
		if !ok || (i > 0 && !slice.equal(parts, same[0].parts)) {
			if i == 0 do return
			continue
		}
		append(&same, Sink{value = sink.value, last = sink.last, parts = parts})
	}
	about := make([dynamic]Condition)
	next: for c in conditions {
		c := c
		c.cone, c.parts = look(x, {c.value, ALL}) or_continue
		for id in c.cone do if asks_too_much(x, id) do continue next
		if is_about_all(c.parts, same[0].parts) do append(&about, c)
	}
	return same[:], about[:]
}

// What has to be computed for the bits `matter` of all of `roots`, and what of the cut they depend on, and of unknowns that are not behind it. Not ok: a
// load from an address that varies, or no budget left.
//
// Several values that are computed one after the other must be asked together. What only the second one needs can be an input of what the first one
// needs, too, for bits that do not matter there. With a list for each one, this would come too late.
@(private = "file")
look :: proc(x: ^Search, roots: ..Part) -> (cone: []ssa.Value_Id, parts: []Part, ok: bool) {
	walked := make([dynamic]ssa.Value_Id)
	x.walk += 1
	for r in roots do append(&walked, ..(collect(x, r.id, only_new = true) or_return))
	demand(x, roots, walked[:])
	needed, on := make([dynamic]ssa.Value_Id), make([dynamic]Part)
	for id in walked {
		if x.matter[id] == 0 do continue
		#partial switch kind_of(x, id) {
		case .Unknown:
			append(&on, Part{id, x.matter[id]})
		case .Computed:
			v := &x.f.values[id]
			if v.code == .Load && x.varies[id] do return
			// The sum alone does not say what its carry was, and what it was made from would not be computed.
			if (v.code == .Carry || v.code == .Overflow) && x.cut[ssa.args(x.f, id)[0]] do return
			append(&needed, id)
		}
	}
	return needed[:], on[:], true
}

// Which combinations of `m` there really can be, as in Measured.passes. Only the values of the cut have to be computed here, for all
// values of the unknowns. What a load gives counts as an unknown, too: nothing has said yet where its address ends. Not known: there
// are too many values.
@(private = "file")
find_real :: proc(x: ^Search, m: ^Measured) -> (real: []bool, known: bool, refusal: Refusal) {
	stops := make([dynamic]ssa.Value_Id)
	defer for id in stops do x.cut[id] = false
	for u in x.unknowns {
		append(&stops, u.id)
		x.cut[u.id] = true
	}
	roots := make([]Part, len(m.parts))
	for p, k in m.parts {
		roots[k] = {p.id, p.matter | m.above[k].matter}
		walked, ok := collect(x, p.id)
		if !ok do return nil, false, .Too_Long
		for id in walked do if x.f.values[id].code == .Load && x.varies[id] && !x.cut[id] {
			append(&stops, id)
			x.cut[id] = true
		}
	}
	cone, from, found := look(x, ..roots)
	if !found do return
	once := make([dynamic]ssa.Value_Id)
	slice.fill(x.planned, false)
	list := sort_out(x, cone, &once)
	n_bits := count_bits(from)
	if n_bits > MAX_BITS do return
	run(x, once[:]) or_return
	real = make([]bool, len(m.passes))
	for n in u64(0) ..< 1 << n_bits {
		for p in from do x.env[p.id] = 0
		set_parts(x, from, n)
		run(x, list) or_return
		real[index_of(x, m)] = true
	}
	return real, true, .None
}

// Whether the conditions that count turn away more than half of the `real` values of the index, and leave a range of less than half of theirs.
@(private = "file")
most_turned_away :: proc(m: ^Measured, real: []bool) -> bool {
	there, passed := make([]bool, 1 << m.index_bits), make([]bool, 1 << m.index_bits)
	for yes, n in real do if yes {
		there[n & (len(there) - 1)] = true
		if m.passes[n] do passed[n & (len(there) - 1)] = true
	}
	if 2 * slice.count(passed, true) >= slice.count(there, true) do return false
	for row in m.rows do if 2 * range_of(passed, row.at) >= range_of(there, row.at) do return false
	return true
}

// How long the shortest range is that has all places with `has`. It can go over the end of the row, as the upper half of an index
// can be below 0.
@(private = "file")
range_of :: proc(has: []bool, places: []u32) -> int {
	row := make([]bool, len(has))
	for yes, i in has do if yes do row[places[i]] = true
	_, length := shortest_range(row)
	return length
}

@(private = "file")
shortest_range :: proc(row: []bool) -> (begin, length: int) {
	first, found := slice.linear_search(row, true)
	if !found do return
	begin = first
	gap, longest := 0, 0
	for i in 1 ..= len(row) {
		at := (first + i) % len(row)
		if row[at] {
			if gap > longest do begin, longest = at, gap
			gap = 0
		} else do gap += 1
	}
	return begin, len(row) - longest
}

// --- conditions ---------------------------------------------------------------------------------

// The conditions that hold at the jump, without those that have nothing to do with the target. If one of the others cannot
// be used, there is no answer: a list without it could be too long, and nobody would know. Those that depend on no unknown
// at all are used, too. If one of them does not hold, an assumption is wrong or the jump is never reached.
//
// They are in the order to look at them. First those that load nothing, from the jump back, as the last check of an index is
// most often the one that refuses nearly all values. Then those that load, in the order that the program comes to them,
// so that one that guards a load of the next does so here, too.
//
// With x.leave_out, a condition that also depends on another unknown is left out instead, and noted: `x < y` brings in no bits and no
// assumptions. Two kinds still end the search. If an assumption could settle one of the unknowns, the attempt with
// assumptions has to look at it first, as the check may be a usable one then: `cpc r25, r1`. And a condition on something that was made from the
// index, like `ok[x]` or a phi, may well be the check that the program relies on. Programs that were written against it got wrong lists without
// this rule. In the C programs that were measured it only costs right ones, see the README, but a refusal is the better mistake.
@(private = "file")
find_conditions :: proc(x: ^Search) -> (conditions: []Condition, refusal: Refusal) {
	find_derived(x) or_return
	list := make([dynamic]Condition)
	x.walk += 1
	for e in x.edges {
		x.walked += 1
		t := &x.f.blocks[e.block].term
		switch t.kind {
		case .Goto: continue // no condition
		case .Branch:
		case .Switch: if int(e.slot) >= len(t.cases) do return nil, .Unknown_Condition // to any other target, which is an exit
		case .None, .Exit, .No_Return: return nil, .Unknown_Condition // nothing comes after these
		}
		cone, ok := collect(x, t.args[0], only_new = true)
		if !ok do return nil, .Too_Long
		for id in cone {
			from, _ := inputs(x, id)
			kind := kind_of(x, id)
			x.open[id] = kind == .Unknown
			x.related[id] = (kind == .Known && x.needs[id] != 0) || x.unknown_at[id] != 0 || (kind == .Unknown && x.derived[id])
			for arg in from {
				if x.open[arg] do x.open[id] = true
				if x.related[arg] do x.related[id] = true
			}
		}
		value := t.args[0]
		if x.related[value] || !x.open[value] do append(&list, Condition{value = value, term = t, slot = int(e.slot)})
	}
	for &c in list {
		cone, ok := collect(x, c.value)
		if !ok do return nil, .Too_Long
		demand(x, {{c.value, ALL}}, cone)
		c.cone, c.matter = slice.clone(cone), make([]u64, len(x.unknowns))
		for id in cone do if x.matter[id] != 0 do #partial switch kind_of(x, id) {
		case .Unknown:
			if at := x.unknown_at[id]; at != 0 do c.matter[at - 1] = x.matter[id]
			else {
				c.others = true
				if x.derived[id] do c.derived = true
				if could_be_known(x, id) do c.zeros = true
			}
		case .Known:
			c.needs |= x.needs[id]
		case .Computed:
			if asks_too_much(x, id) do c.vague = true
		}
		// It holds always or never, whatever the target's unknowns are. That it holds is nothing that the list rests on, so an
		// assumption that only such a condition needs is not named: without it, the condition would be about something else.
		if !c.others && slice.all_of(c.matter, 0) do c.used = true
	}

	// A condition can bring in more bits of an unknown, and another one be about these.
	for more := true; more; {
		more = false
		for &c in list {
			if c.used || c.left_out do continue
			c.used = c.derived
			for u, i in x.unknowns do if u.matter & c.matter[i] != 0 do c.used = true
			if !c.used do continue
			if c.others {
				if c.zeros do x.could_assume = true
				if !x.leave_out || c.derived || (c.zeros && x.given == 0) do return nil, .Unknown_Condition
				append(&x.left_out, c.term.addr)
				c.used, c.left_out = false, true
				continue
			}
			total := 0
			for &u, i in x.unknowns {
				if c.matter[i] &~ u.matter != 0 do more = true
				u.matter |= c.matter[i]
				total += int(bits.count_ones(u.matter))
			}
			if total > MAX_BITS do return nil, .Too_Many_Unknowns // this also ends the loop soon
			x.used |= c.needs
		}
	}

	found := make([dynamic]Condition)
	first_to_load := 0
	for &c in list {
		if !c.used do continue
		parts := make([dynamic]Part)
		for u, i in x.unknowns do if c.matter[i] != 0 do append(&parts, Part{u.id, c.matter[i]})
		c.parts = parts[:]
		for id in c.cone do if kind_of(x, id) == .Computed {
			from, _ := inputs(x, id)
			for arg in from do if x.varies[arg] do x.varies[id] = true
			if x.f.values[id].code == .Load && x.varies[id] do c.loads = true
		}
		inject_at(&found, first_to_load, c)
		if !c.loads do first_to_load += 1
	}
	return found[:], .None
}

// Sets x.derived for what is made from an unknown of the target. It also goes through a phi and from an address to
// what is loaded from it, as `collect` does not. A condition on such an unknown says something about the target's, but not
// what. Not seen: what a call makes, and what goes through data memory or an ordered write (on AVR only the I flag).
//
// Only what is made from the last value of the unknown counts. A phi that it does not dominate, like that of an outer loop, has
// one from an earlier round.
@(private = "file")
find_derived :: proc(x: ^Search) -> Refusal {
	f := x.f
	for u in x.unknowns {
		seen := make(map[ssa.Value_Id]bool)
		todo := make([dynamic]ssa.Value_Id)
		append(&todo, u.id)
		begin := f.values[u.id].block
		for len(todo) > 0 {
			from := pop(&todo)
			for i := f.values[from].users; i != 0; i = f.uses[i].next {
				x.walked += 1
				if x.walked > MAX_WALK do return .Too_Long
				id, _, is_value := ssa.user_value(f.uses[i].user)
				if !is_value || id in seen do continue
				v := &f.values[id]
				#partial switch v.kind {
				case .Phi: if v.block == begin || !ssa.dominates(&x.doms, begin, v.block) do continue
				case .Op:  if v.code == .Load && i == v.first_use do continue // the memory
				case:      continue
				}
				seen[id] = true
				x.derived[id] = true
				append(&todo, id)
			}
		}
	}
	return .None
}

@(private = "file")
holds :: proc(x: ^Search, c: ^Condition) -> bool {
	v := value_of(x, c.value)
	if c.term.kind == .Switch do return v == c.term.cases[c.slot]
	return (v != 0) == (c.slot == 0)
}

// --- all combinations ---------------------------------------------------------------------------

@(private = "file")
run :: proc(x: ^Search, list: []ssa.Value_Id) -> Refusal {
	x.work += len(list) + 1
	if x.work > MAX_WORK do return .Too_Long
	for id in list {
		value, err := ssa.compute(&x.m, x.f, x.env, id)
		switch err {
		case .None:
		case .Unreadable_Memory:         return .Unreadable
		case .Division_By_Zero, .Bad_Op: return .Not_Computed
		}
		x.env[id] = value
	}
	return .None
}

// Puts the lowest bits of `v` where `mask` has bits.
@(private = "file")
spread :: proc(v, mask: u64) -> (r: u64) {
	if mask & (mask + 1) == 0 do return v & mask
	v := v
	for rest := mask; rest != 0; rest &= rest - 1 {
		if v & 1 != 0 do r |= rest & -rest
		v >>= 1
	}
	return
}

// The bits of `v` where `mask` has bits, next to each other.
@(private = "file")
gather :: proc(v, mask: u64) -> (r: u64) {
	if mask & (mask + 1) == 0 do return v & mask
	at := uint(0)
	for rest := mask; rest != 0; rest &= rest - 1 {
		if v & (rest & -rest) != 0 do r |= 1 << at
		at += 1
	}
	return
}

// Puts what `cone` needs and no earlier list has into a new one or, if it does not depend on an unknown, into `once`.
@(private = "file")
sort_out :: proc(x: ^Search, cone: []ssa.Value_Id, once: ^[dynamic]ssa.Value_Id) -> []ssa.Value_Id {
	list := make([dynamic]ssa.Value_Id)
	for id in cone {
		if x.planned[id] do continue
		x.planned[id] = true
		switch kind_of(x, id) {
		case .Constant, .Known, .Unknown: // one that does not matter stays 0
		case .Computed:
			append(x.varies[id] ? &list : once, id)
		}
	}
	return list[:]
}

@(private = "file")
enumerate :: proc(x: ^Search, conditions: []Condition, target_cone: []ssa.Value_Id) -> (targets: []u64, refusal: Refusal) {
	// What does not depend on an unknown is computed once. The rest is a flat list for each condition and one for the
	// target, without what an earlier list has.
	once := make([dynamic]ssa.Value_Id)
	slice.fill(x.planned, false)
	lists := make([][]ssa.Value_Id, len(conditions))
	for c, i in conditions do lists[i] = sort_out(x, c.cone, &once)
	target_list := sort_out(x, target_cone, &once)
	run(x, once[:]) or_return

	// The bytes that the target is read from count wherever they are loaded: a condition can look at the same value.
	note_read :: proc(x: ^Search, id: ssa.Value_Id) {
		v := &x.f.values[id]
		address := value_of(x, ssa.args(x.f, id)[1])
		for i in 0 ..< u64(v.bits / 8) do x.read[(address + i) & ir.mask(x.f.arch.spaces[v.space].addr_bits)] = true
	}
	loads := make([dynamic]ssa.Value_Id)
	for id in target_cone do if kind_of(x, id) == .Computed && x.f.values[id].code == .Load {
		if x.varies[id] do append(&loads, id)
		else do note_read(x, id)
	}

	combination_bits := uint(0)
	for u in x.unknowns do combination_bits += uint(bits.count_ones(u.matter))
	seen := make(map[u64]bool)
	list := make([dynamic]u64)
	combinations: for n in u64(0) ..< 1 << combination_bits {
		rest := n
		for u in x.unknowns {
			x.env[u.id] = spread(rest, u.matter)
			rest >>= uint(bits.count_ones(u.matter))
		}
		// Most combinations are refused by a check that has been computed for all of them already.
		for &m in x.limits do if !m.passes[index_of(x, &m)] do continue combinations
		for &c, i in conditions {
			run(x, lists[i]) or_return
			if !holds(x, &c) do continue combinations
		}
		x.work += len(loads) // to note what they read is work, too
		run(x, target_list) or_return
		for id in loads do note_read(x, id)
		to := value_of(x, x.target)
		if to in seen do continue
		if len(list) == MAX_TARGETS do return nil, .Too_Many_Targets
		seen[to] = true
		append(&list, to)
	}
	if len(list) == 0 do return nil, .No_Values
	slice.sort(list[:])
	return list[:], .None
}

@(private = "file")
value_of :: proc(x: ^Search, id: ssa.Value_Id) -> u64 {
	v := &x.f.values[id]
	return v.kind == .Const ? v.imm : x.env[id]
}

// --- targets ------------------------------------------------------------------------------------

// Lifts into a store of its own: a list that is refused must not leave instructions in the real one.
@(private = "file")
check_targets :: proc(x: ^Search, targets: []u64) -> Refusal {
	s: blocks.Store
	blocks.store_init(&s, x.s.fe)
	for to in targets {
		at, ok := blocks.get(&s, to)
		if !ok do return .Not_Lifted
		for i in 0 ..< u64(blocks.instr(&s, at).size) do if to + i in x.read do return .Reads_Code
	}
	return .None
}
