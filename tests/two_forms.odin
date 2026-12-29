package tests

import "core:fmt"
import "core:mem/virtual"
import "core:slice"
import "core:testing"
import "../src/ir"
import "../src/simplify"
import "../src/ssa"

// The plain and the simplified SSA form of a function, side by side. Both have the same blocks, and a value that both
// have has the same id. So everything that has to agree can be named in both:
//
// - `same_effects` compares what there is: blocks, edges, terminators, and every load, store, call, intrinsic, ordered
//   write, result and entry value, their order, the memory they take, and the table of places.
// - It leaves a list of the pairs of values that must have the same bits: what the effects and terminators take, what the
//   places lead to, and each value of the plain form with what it is now. `run_two_forms` runs both forms from the same
//   state and compares these at the end of each block. `walk_two_forms` does so along random paths, see two_forms_walk.odin.
// - `compare_origins` compares the origins, which nothing of the above looks at: no run shows them. A test asks for it itself.
//
// That holds for every rule of package simplify, so a new one needs nothing here.

Ssa_Version :: enum {
	Plain,
	Simplified,
}

// Simplifies and validates a form that a test has built.
simplify_form :: proc(t: ^testing.T, f: ^ssa.Function, rules := ~bit_set[simplify.Rule]{}, loc := #caller_location) -> (stats: simplify.Stats, ok: bool) {
	err: ssa.Edit_Error
	stats, err = simplify.simplify(f, rules = rules)
	testing.expectf(t, err == .None, "0x%x: %v", f.entry, err, loc = loc) or_return
	testing.expectf(t, !stats.stopped, "0x%x: the rules do not come to an end: %v", f.entry, stats, loc = loc) or_return
	invalid := ssa.validate(f)
	return stats, testing.expectf(t, invalid.kind == .None, "0x%x, simplified: %v", f.entry, invalid, loc = loc)
}

// --- what there is ------------------------------------------------------------------------------

// Two values whose bits must be the same at the end of a block.
Form_Check :: struct {
	kind:       enum u8 {
		Place,      // `at` is an index in Function.places
		Argument,   // `arg` of the value `at`
		Terminator, // `arg` of the terminator
		Value,      // the value `at`, or what has replaced it
	},
	bits:       u8,
	offset:     [Ssa_Version]u8, // where they start
	at:         u32,
	arg:        u32,
	value:      [Ssa_Version]ssa.Value_Id,
}

// The first difference between two forms of a function, in the temporary allocator, or "". `checks`, allocated with
// `allocator`, are what is left to compare for each block. Both must be valid.
same_effects :: proc(plain, simplified: ^ssa.Function, allocator := context.allocator) -> (checks: [][]Form_Check, difference: string) {
	context.allocator = context.temp_allocator
	// Package simplify assumes nothing, so nothing may rest on anything.
	for f in ([]^ssa.Function{plain, simplified}) {
		for u, i in f.uses do if u.basis != 0 do return nil, fmt.tprintf("use %d has a basis", i)
		for p in f.places do if p.basis != 0 do return nil, fmt.tprintf("%s has a basis", place_text(f, p))
		for m, i in f.meta do if m.basis != 0 do return nil, fmt.tprintf("value %d was replaced with a basis", i)
	}
	if plain.entry != simplified.entry || plain.unknown_exit != simplified.unknown_exit do return nil, "another entry or other unknown exits"
	if len(plain.blocks) != len(simplified.blocks) do return nil, "another number of blocks"
	lists := make([][dynamic]Form_Check, len(plain.blocks))
	for &p, i in plain.blocks {
		s := &simplified.blocks[i]
		same := p.kind == s.kind && p.addr == s.addr && slice.equal(p.preds[:], s.preds[:]) && p.term.kind == s.term.kind &&
			p.term.exit == s.term.exit && p.term.addr == s.term.addr && p.term.through == s.term.through &&
			slice.equal(p.term.succs[:], s.term.succs[:]) && slice.equal(p.term.cases, s.term.cases)
		if !same do return nil, fmt.tprintf("block %d: another block, edge or terminator", i)
		difference = compare_arguments(&lists[i], plain, simplified, p.term.args, s.term.args, .Terminator, 0)
		if difference != "" do return nil, fmt.tprintf("the end of block %d: %s", i, difference)

		effects, left := effects_of(plain, p.values[:]), effects_of(simplified, s.values[:])
		if !slice.equal(effects, left) do return nil, fmt.tprintf("block %d has the effects %v, in the plain form %v", i, left, effects)
		for id in effects {
			v, w := plain.values[id], simplified.values[id]
			if v.kind != w.kind || v.code != w.code || v.type != w.type || v.bits != w.bits || v.space != w.space || v.imm != w.imm || v.addr != w.addr || v.site != w.site {
				return nil, fmt.tprintf("value %d is another effect", id)
			}
			difference = compare_arguments(&lists[i], plain, simplified, ssa.args(plain, id), ssa.args(simplified, id), .Argument, u32(id))
			if difference != "" do return nil, fmt.tprintf("value %d (%v, %v): %s", id, v.kind, v.code, difference)
		}
		for id in s.phis do if simplified.values[id].type == .Memory {
			if plain.values[id].kind != .Phi || !slice.equal(ssa.args(plain, id), ssa.args(simplified, id)) do return nil, fmt.tprintf("the phi %d takes other memory", id)
		}
	}
	doms := ssa.find_dominators(plain)
	difference = compare_places(lists, plain, simplified, &doms)
	if difference != "" do return nil, difference
	difference = compare_values(lists, plain, simplified, &doms)
	if difference != "" do return nil, difference
	checks = make([][]Form_Check, len(lists), allocator)
	for list, i in lists do checks[i] = slice.clone(list[:], allocator)
	return checks, ""
}

// Of the values of a block, those that must be there in every form, in their order.
@(private = "file")
effects_of :: proc(f: ^ssa.Function, list: []ssa.Value_Id) -> []ssa.Value_Id {
	effects := make([dynamic]ssa.Value_Id)
	for id in list do if v := f.values[id]; v.kind != .Op || v.code == .Load || v.code == .Store do append(&effects, id)
	return effects[:]
}

@(private = "file")
compare_arguments :: proc(list: ^[dynamic]Form_Check, plain, simplified: ^ssa.Function, a, b: []ssa.Value_Id, kind: type_of(Form_Check{}.kind), at: u32) -> string {
	if len(a) != len(b) do return "another number of arguments"
	for x, i in a {
		v, w := plain.values[x], simplified.values[b[i]]
		if v.type != w.type || v.bits != w.bits do return fmt.tprintf("argument %d has another type or width", i)
		if v.type != .Bits {
			if x != b[i] do return fmt.tprintf("argument %d is %d, in the plain form %d", i, b[i], x)
			continue
		}
		if v.kind == .Const {
			if w.kind != .Const || w.imm != v.imm do return fmt.tprintf("argument %d is no longer the constant 0x%x", i, v.imm)
			continue
		}
		append(list, Form_Check{kind = kind, bits = v.bits, at = at, arg = u32(i), value = {.Plain = x, .Simplified = b[i]}})
	}
	return ""
}

@(private = "file")
compare_places :: proc(lists: [][dynamic]Form_Check, plain, simplified: ^ssa.Function, doms: ^ssa.Dominators) -> string {
	if len(plain.places) != len(simplified.places) do return "another number of places"
	for i in 1 ..< len(plain.places) {
		p, s := plain.places[i], simplified.places[i]
		what := place_text(plain, p)
		definition :: proc(p: ssa.Place) -> ssa.Place {
			p := p
			p.value, p.next, p.offset, p.gone, p.basis = 0, 0, 0, .None, 0
			return p
		}
		if definition(p) != definition(s) do return fmt.tprintf("%s: another place", what)
		if p.gone != .None {
			if s.gone != p.gone do return fmt.tprintf("%s: %v, in the plain form %v", what, s.gone, p.gone)
			continue
		}
		v := plain.values[p.value]
		#partial switch s.gone {
		case .None:
		case .Unused:
			// Not if something still needs the value, or what it was replaced by.
			if ssa.resolve(simplified, p.value) != ssa.NO_VALUE do return fmt.tprintf("%s: gone, but its value is not", what)
			continue
		case .Trivial_Phis:
			if p.kind != .Phi || simplified.values[p.value].kind != .Removed do return fmt.tprintf("%s: gone, but there is no phi that was removed", what)
			continue
		case:
			return fmt.tprintf("%s: gone for %v, which nothing here knows", what, s.gone)
		}
		check := Form_Check{
			kind = .Place, bits = p.bits, at = u32(i),
			offset = {.Plain = p.offset, .Simplified = s.offset}, value = {.Plain = p.value, .Simplified = s.value},
		}
		w := simplified.values[s.value]
		if v.kind == .Const {
			if w.kind != .Const || check_bits(plain, nil, check, .Plain) != check_bits(simplified, nil, check, .Simplified) {
				return fmt.tprintf("%s: no longer the constant 0x%x", what, v.imm)
			}
			continue
		}
		if !ssa.is_reachable(doms, v.block) do continue // never runs
		if !is_there(doms, w, v.block) do return fmt.tprintf("%s: its value is not computed on every way to it", what)
		append(&lists[v.block], check)
	}
	return ""
}

// The values themselves, also those that no effect and no place shows. What nothing needs any more is nothing now.
@(private = "file")
compare_values :: proc(lists: [][dynamic]Form_Check, plain, simplified: ^ssa.Function, doms: ^ssa.Dominators) -> string {
	for v, i in plain.values {
		if v.type != .Bits || v.kind == .Const || !ssa.is_reachable(doms, v.block) do continue
		now := ssa.resolve(simplified, ssa.Value_Id(i))
		if now == ssa.NO_VALUE do continue
		w := simplified.values[now]
		if w.type != .Bits || w.bits != v.bits do return fmt.tprintf("value %d has become one of another type or width", i)
		if !is_there(doms, w, v.block) do return fmt.tprintf("value %d has become one that is not computed on every way to it", i)
		append(&lists[v.block], Form_Check{kind = .Value, bits = v.bits, at = u32(i), value = {.Plain = ssa.Value_Id(i), .Simplified = now}})
	}
	return ""
}

// The first difference between the origins of two forms, in the temporary allocator, or "". Origins can move and be cut, but each
// bit of each stays in one, also of what is gone (at values[0]). And a place whose value came from the instruction at the place
// still leads to bits that do.
compare_origins :: proc(plain, simplified: ^ssa.Function) -> string {
	left := make(map[ssa.Origin]int, context.temp_allocator)
	of :: proc(o: ssa.Origin) -> ssa.Origin { return {addr = o.addr, site = o.site, reg = o.reg} }
	for m in simplified.meta do for at := m.origins; at != 0; at = simplified.origins[at].next do left[of(simplified.origins[at])] += int(simplified.origins[at].bits)
	for m in plain.meta do for at := m.origins; at != 0; at = plain.origins[at].next do left[of(plain.origins[at])] -= int(plain.origins[at].bits)
	for o in plain.origins[1:] do if n := left[of(o)]; n != 0 do return fmt.tprintf("the origin 0x%x: %d bits too many or, below 0, lost", o.addr, n)
	comes_from_there :: proc(f: ^ssa.Function, p: ssa.Place) -> bool {
		for at := f.meta[p.value].origins; at != 0; at = f.origins[at].next {
			o := f.origins[at]
			if o.addr == p.addr && o.site == p.site && o.offset <= p.offset && int(o.offset) + int(o.bits) >= int(p.offset) + int(p.bits) do return true
		}
		return false
	}
	for p, i in plain.places[1:] {
		s := simplified.places[i + 1]
		if p.gone != .None || s.gone != .None || !comes_from_there(plain, p) do continue
		if !comes_from_there(simplified, s) do return fmt.tprintf("%s: its bits do not come from there any more", place_text(plain, p))
	}
	return ""
}

// Whether `v` is computed whenever control comes to the end of `block`.
@(private = "file")
is_there :: proc(doms: ^ssa.Dominators, v: ssa.Value, block: ssa.Block_Id) -> bool {
	return v.kind == .Const || v.block == block || ssa.dominates(doms, v.block, block)
}

@(private = "file")
place_text :: proc(f: ^ssa.Function, p: ssa.Place) -> string {
	return fmt.tprintf("the place %v 0x%x %s", p.kind, p.addr, f.arch.registers[p.reg].name)
}

check_bits :: proc(f: ^ssa.Function, values: []u64, c: Form_Check, version: Ssa_Version) -> u64 {
	v := &f.values[c.value[version]]
	return ((v.kind == .Const ? v.imm : values[c.value[version]]) >> c.offset[version]) & ir.mask(c.bits)
}

// --- what they compute --------------------------------------------------------------------------

Two_Forms :: struct {
	forms:      ^[Ssa_Version]Ssa_Functions, // the same functions in both
	checks:     map[u64][][]Form_Check, // per entry, for the functions that a run came to
	arena:      virtual.Arena, // for `checks`
	// What the plain forms have computed in the current run: the blocks in their order, and the bits for all their checks.
	visits:     [dynamic]Block_Visit,
	bits:       [dynamic]u64,
	visit, bit: int, // up to where the simplified ones have done the same
	difference: string, // the first one of this run, in the temporary allocator
	compared:   [type_of(Form_Check{}.kind)]int, // in all runs
	reached:    map[Block_Visit]bool, // the blocks that were compared in any run
}

Block_Visit :: struct {
	entry: u64,
	block: ssa.Block_Id,
}

two_forms_destroy :: proc(x: ^Two_Forms) {
	virtual.arena_destroy(&x.arena)
	delete(x.visits)
	delete(x.bits)
	delete(x.reached)
}

// The checks for the function at `entry`, and what differs without running it. Both have a form.
two_forms_checks :: proc(x: ^Two_Forms, entry: u64) -> (checks: [][]Form_Check, difference: string) {
	if found, ok := x.checks[entry]; ok do return found, ""
	allocator := virtual.arena_allocator(&x.arena)
	if x.checks == nil do x.checks = make(map[u64][][]Form_Check, allocator)
	plain, simplified := ssa_functions_lookup(&x.forms[.Plain], entry), ssa_functions_lookup(&x.forms[.Simplified], entry)
	if plain == nil || simplified == nil do return nil, "there is only one form"
	checks, difference = same_effects(plain, simplified, allocator)
	if difference == "" do x.checks[entry] = checks
	return
}

@(private = "file")
record_block :: proc(user: rawptr, f: ^ssa.Function, block: ssa.Block_Id, values: []u64) {
	x := (^Two_Forms)(user)
	if x.difference != "" do return
	checks, difference := two_forms_checks(x, f.entry)
	if difference != "" {
		x.difference = fmt.tprintf("0x%x: %s", f.entry, difference)
		return
	}
	append(&x.visits, Block_Visit{f.entry, block})
	for c in checks[block] do append(&x.bits, check_bits(f, values, c, .Plain))
}

@(private = "file")
compare_block :: proc(user: rawptr, f: ^ssa.Function, block: ssa.Block_Id, values: []u64) {
	x := (^Two_Forms)(user)
	if x.difference != "" || x.visit == len(x.visits) do return // the results of the runs say whether that is right
	if want := x.visits[x.visit]; want != {f.entry, block} {
		x.difference = fmt.tprintf("0x%x: comes to block %d, the plain form to block %d of 0x%x", f.entry, block, want.block, want.entry)
		return
	}
	x.visit += 1
	x.reached[{f.entry, block}] = true
	for c in x.checks[f.entry][block] {
		got, want := check_bits(f, values, c, .Simplified), x.bits[x.bit]
		x.bit += 1
		x.compared[c.kind] += 1
		if got == want do continue
		x.difference = difference_text(f, block, c, got, want)
		return
	}
}

// `f` is the simplified form.
difference_text :: proc(f: ^ssa.Function, block: ssa.Block_Id, c: Form_Check, got, want: u64) -> string {
	what: string
	switch c.kind {
	case .Place:      what = place_text(f, f.places[c.at])
	case .Argument:   what = fmt.tprintf("argument %d of value %d", c.arg, c.at)
	case .Terminator: what = fmt.tprintf("argument %d of the terminator", c.arg)
	case .Value:      what = fmt.tprintf("value %d, now %d,", c.at, c.value[.Simplified])
	}
	return fmt.tprintf("0x%x, block %d: %s is 0x%x, in the plain form 0x%x", f.entry, block, what, got, want)
}

// Runs the function at `entry` in both forms from the state `m`, which stays as it is, until `stop`. The result is that
// of the plain ones, which may go further than `max_steps` if the simplified ones come to an end behind that. `difference`
// is "" if they agree in all that `checks` have, in the loads and stores, and in how they end and what they leave.
run_two_forms :: proc(x: ^Two_Forms, m: ^ir.Machine, entry: u64, stop: ssa.Stop, max_steps: int) -> (r: ssa.Run_Result, difference: string) {
	Side :: struct {
		m:        ir.Machine,
		accesses: [dynamic]ir.Access,
		r:        ssa.Run_Result,
	}
	clear(&x.visits)
	clear(&x.bits)
	x.visit, x.bit, x.difference = 0, 0, ""
	sides: [Ssa_Version]Side
	for &side, version in sides {
		side.accesses = make([dynamic]ir.Access, context.temp_allocator)
		side.m = m^
		side.m.regs = slice.clone(m.regs, context.temp_allocator)
		side.m.written = make(map[ir.Mem_Key]u8, context.temp_allocator)
		for key, v in m.written do side.m.written[key] = v
		side.m.observer_user = &side.accesses
		side.m.observer = proc(user: rawptr, access: ir.Access) { append((^[dynamic]ir.Access)(user), access) }
		// A simplified form can have more values in a block than the plain one, but not so many more.
		limit := max_steps
		if version == .Simplified && sides[.Plain].r.end != .Step_Limit do limit = 1000 + 4 * sides[.Plain].r.steps
		at_end := version == .Plain ? record_block : compare_block
		side.r = ssa.run(x.forms[version].s, &side.m, ssa_functions_lookup, &x.forms[version], entry, stop, limit, at_block_end = at_end, at_block_end_user = x)
		if x.difference != "" do return sides[.Plain].r, x.difference
	}
	p, s := &sides[.Plain], &sides[.Simplified]
	r = p.r
	n := min(len(p.accesses), len(s.accesses))
	for i in 0 ..< n do if p.accesses[i] != s.accesses[i] do return r, fmt.tprintf("0x%x: access %d is %v, in the plain form %v", entry, i, s.accesses[i], p.accesses[i])
	// The steps of the two are not the same, so at the limit one of them is further.
	if r.end == .Step_Limit && s.r.end == .Step_Limit do return
	// Whether the end of the simplified form is the right one, only the end of the plain one says.
	if r.end == .Step_Limit && x.visit == len(x.visits) {
		if max_steps > 1 << 22 do return r, fmt.tprintf("0x%x: ends with %v, the plain form goes on and on", entry, s.r)
		return run_two_forms(x, m, entry, stop, 8 * max_steps)
	}
	same := r.end == s.r.end && r.pc == s.r.pc && r.error == s.r.error && r.target == s.r.target && x.visit == len(x.visits) &&
		len(p.accesses) == len(s.accesses) && p.m.intrinsics == s.m.intrinsics && len(p.m.written) == len(s.m.written)
	// The registers of the machine are only up to date there.
	if r.end == .Reached_Stop || r.end == .Lift_Failed do same &&= slice.equal(p.m.regs, s.m.regs)
	for key, v in p.m.written do same &&= s.m.written[key] == v
	if !same do difference = fmt.tprintf("0x%x: ends with %v and %d accesses, the plain form with %v and %d, or leaves another state", entry, s.r, len(s.accesses), r, len(p.accesses))
	return
}
