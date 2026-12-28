// Package tables finds where a computed jump goes, if a jump table or an index that is known to be small says
// so. There are no patterns of instructions in it: the target's whole calculation is done, on the SSA form,
// for every value that what it starts from can have at the jump, and tables are read from the loaded file.
//
// A wrong list is worse than none, so everything that does not fit ends in a Refusal.
//
// Assumed without a check: the program does not write to its code space.
//
// This file has the search itself: `find` and its attempts, the calculation, the conditions, and trying all combinations. limits.odin finds
// out where a table ends, chosen_end.odin whether somebody has chosen that end, done.odin remembers what has been calculated, and update.odin
// makes facts of the answers.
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
// `any_size` is for tests of the calculation: it does not ask what limits the table. `done` changes nothing but the time.
find :: proc(f: ^ssa.Function, s: ^blocks.Store, fs: ^facts.Store, rs: ^facts.Read_Set, jump: u64, allocator := context.allocator, any_size := false, done: ^Done = nil) -> (r: Result) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	x := Search{f = f, s = s, any_size = any_size, done = done}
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
@(private)
Unknown :: struct {
	id:     ssa.Value_Id,
	matter: u64, // the bits that matter for the target or for a condition that is used
}

// The part of an unknown, or of a value of a cut, that something depends on.
@(private)
Part :: struct {
	id:     ssa.Value_Id,
	matter: u64,
}
@(private)
ALL :: ~u64(0)

// A condition that holds at the jump, as the jump is only reached by one edge of `term`, a Branch or a Switch.
@(private)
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
@(private)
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

@(private)
Search :: struct {
	f:            ^ssa.Function,
	s:            ^blocks.Store,
	any_size:     bool,
	done:         ^Done, // or nil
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
@(private)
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

	conditions: []Condition
	targets: []u64
	conditions, r.refusal = find_conditions(x)
	if r.refusal == .None do targets, r.refusal = calculate_once(x, conditions, cone)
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

// The targets, and x.only_type. Whatever this looks at has to be in what `calculate_once` compares.
@(private)
calculate :: proc(x: ^Search, conditions: []Condition, cone: []ssa.Value_Id) -> (targets: []u64, refusal: Refusal) {
	x.reserve = {}
	defer end_reserve(x)
	if !x.any_size {
		sinks := find_sinks(x, cone) or_return
		measure(x, sinks, conditions) or_return
		if x.only_type && len(x.left_out) > 0 do return nil, .Unlimited
	}
	if x.on_reserve do x.work = 0
	targets = enumerate(x, conditions, cone) or_return
	check_targets(x, targets) or_return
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
@(private)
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
@(private)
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

@(private)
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
@(private)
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
@(private)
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
@(private)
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
@(private)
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

@(private)
holds :: proc(x: ^Search, c: ^Condition) -> bool {
	v := value_of(x, c.value)
	if c.term.kind == .Switch do return v == c.term.cases[c.slot]
	return (v != 0) == (c.slot == 0)
}

// --- all combinations ---------------------------------------------------------------------------

@(private)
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
@(private)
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
@(private)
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
@(private)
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

@(private)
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
