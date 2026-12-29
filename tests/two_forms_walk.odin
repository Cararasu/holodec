package tests

import "core:fmt"
import "core:math/rand"
import "core:slice"
import "../src/arch"
import "../src/ir"
import "../src/ssa"

// Both forms of a function side by side along random paths of its graph, whatever the conditions say. Real runs, see
// `run_two_forms`, come to few blocks and see few values there: most of the code waits for a certain input. Here every
// block that has a way to it is reached, with any values.
//
// So a path can be one that no run takes, and both forms must agree there, too. That holds for package simplify as long as no
// rule uses what a branch says about a value, or what a call, the memory or the program's start give. It ends with
// phase 5.2, which cuts edges and uses conditions and facts: its forms can be compared only on paths that
// do not contradict what it has used.

// What the paths of several functions came to.
Two_Forms_Walk :: struct {
	reachable: int, // blocks that the graphs have a way to
	reached:   int, // of these
	values:    int, // computed in the plain forms
	divisions: int, // paths that a division by 0 has ended
}

@(private = "file")
Walk_Side :: struct {
	f:        ^ssa.Function,
	m:        ir.Machine,
	values:   []u64, // by Value_Id, as `ssa.compute` needs them
	accesses: [dynamic]ir.Access, // of the current block
	memory:   u64, // the seed of what was not written
}

// Goes `paths` random paths of at most `max_blocks` blocks through the function at `entry`, and up to four times as many as
// long as there is a block that none has reached. Compared are, at the end of each block, all that `same_effects`
// has left to compare, the loads and stores of the block, and whether a division by 0 has ended it. The first difference is
// in the temporary allocator, "" if there is none.
//
// An entry value, what a call gives and an `Undefined` are any values, which depend only on the visit and the value's
// id. Calls are not entered, but the memory is another one afterwards. The numbers come from context.random_generator.
walk_two_forms :: proc(x: ^Two_Forms, w: ^Two_Forms_Walk, entry: u64, paths, max_blocks: int) -> (difference: string) {
	checks: [][]Form_Check
	checks, difference = two_forms_checks(x, entry)
	if difference != "" do return
	context.allocator = context.temp_allocator
	sides: [Ssa_Version]Walk_Side
	for &s, version in sides {
		s.f = ssa_functions_lookup(&x.forms[version], entry)
		s.values = make([]u64, len(s.f.values))
		ir.machine_init(&s.m, s.f.arch)
		s.m.backing_user = &s
		s.m.backing = proc(user: rawptr, space: arch.Space_Id, addr: u64) -> (u8, bool) {
			return u8(walk_value((^Walk_Side)(user).memory, addr ~ u64(space) << 60, 8)), true
		}
		s.m.observer_user = &s.accesses
		s.m.observer = proc(user: rawptr, access: ir.Access) { append((^[dynamic]ir.Access)(user), access) }
	}
	f := sides[.Plain].f
	doms := ssa.find_dominators(f)
	left := 0 // blocks to reach
	for i in 0 ..< len(f.blocks) do if ssa.is_reachable(&doms, ssa.Block_Id(i)) do left += 1
	w.reachable += left
	visits := make([]int, len(f.blocks))
	for n := 0; n < paths || (left > 0 && n < 4 * paths); n += 1 {
		seed := rand.uint64()
		for &s in sides {
			clear(&s.m.written)
			s.memory = seed
		}
		block, edge := ssa.Block_Id(0), 0
		for _ in 0 ..< max_blocks {
			seed = rand.uint64()
			errors: [Ssa_Version]ir.Exec_Error
			for &s, version in sides do errors[version] = walk_block(&s, block, edge, seed)
			w.values += len(f.blocks[block].values)
			if visits[block] == 0 {
				left -= 1
				w.reached += 1
			}
			visits[block] += 1

			p, s := &sides[.Plain], &sides[.Simplified]
			if errors[.Plain] != errors[.Simplified] || (errors[.Plain] != .None && errors[.Plain] != .Division_By_Zero) {
				return fmt.tprintf("0x%x, block %d: ends with %v, the plain form with %v", entry, block, errors[.Simplified], errors[.Plain])
			}
			if !slice.equal(p.accesses[:], s.accesses[:]) do return fmt.tprintf("0x%x, block %d: the accesses %v, in the plain form %v", entry, block, s.accesses, p.accesses)
			if errors[.Plain] != .None {
				w.divisions += 1
				break
			}
			for c in checks[block] {
				got, want := check_bits(s.f, s.values, c, .Simplified), check_bits(f, p.values, c, .Plain)
				if got != want do return difference_text(s.f, block, c, got, want)
			}

			succs := f.blocks[block].term.succs[:]
			if len(succs) == 0 do break
			// The one that was visited least, or any, so that long ways through a loop are there, too.
			slot := rand.int_max(len(succs))
			if rand.int_max(4) > 0 {
				first := slot
				for i in 1 ..< len(succs) {
					k := (first + i) % len(succs)
					if visits[succs[k]] < visits[succs[slot]] do slot = k
				}
			}
			to := succs[slot]
			edge = 0
			for f.blocks[to].preds[edge] != (ssa.Pred{block, u32(slot)}) do edge += 1
			block = to
		}
	}
	return ""
}

// Computes the values of a block that is entered by its predecessor number `edge`. `seed` is that of the visit.
@(private = "file")
walk_block :: proc(s: ^Walk_Side, block: ssa.Block_Id, edge: int, seed: u64) -> ir.Exec_Error {
	value :: proc(s: ^Walk_Side, id: ssa.Value_Id) -> u64 {
		v := &s.f.values[id]
		return v.kind == .Const ? v.imm : s.values[id]
	}
	f := s.f
	clear(&s.accesses)
	b := &f.blocks[block]
	// All arguments are read before any phi changes: one can be the argument of another.
	phis := make([]u64, len(b.phis), context.temp_allocator)
	for phi, i in b.phis do phis[i] = value(s, ssa.args(f, phi)[edge])
	for phi, i in b.phis do s.values[phi] = phis[i]
	for id in b.values {
		v := &f.values[id]
		switch v.kind {
		case .Op:
			if v.code == .Undefined do s.values[id] = walk_value(seed, u64(id), v.bits)
			else do s.values[id] = ssa.compute(&s.m, f, s.values, id) or_return
		case .Entry:
			if v.type == .Bits do s.values[id] = walk_value(seed, u64(id), v.bits)
		case .Result:
			if v.type != .Bits do continue
			of := v.args[0]
			if f.values[of].kind == .Ordered_Write do s.values[id] = value(s, ssa.args(f, of)[0]) // what was written
			else do s.values[id] = walk_value(seed, u64(id), v.bits)
		case .Call, .Intrinsic:
			clear(&s.m.written)
			s.memory = oracle_mix(seed ~ u64(id))
		case .Ordered_Write:
		case .None, .Removed, .Const, .Phi:
			return .Bad_Op
		}
	}
	return .None
}

// A value that depends only on the two numbers. Often it is one at which something changes: near 0, near the largest
// one, or near the smallest signed one. For some seeds all are of one such kind, all of any of them, or all are the same, as
// a chain of carries or of comparisons with 0 needs that in every part.
@(private = "file")
walk_value :: proc(seed, id: u64, bits: u8) -> (v: u64) {
	x := oracle_mix(seed ~ oracle_mix(id + 1))
	kind := x % 6
	switch y := oracle_mix(seed); y % 8 {
	case 0, 1, 2: kind = y % 8
	case 3:       x, kind = y, y % 6
	case 4, 5:    kind %= 3
	}
	x >>= 8
	switch kind {
	case 0: v = x % 3
	case 1: v = ~(x % 3)
	case 2: v = 1 << (bits - 1) - x & 1
	case:   v = oracle_mix(x)
	}
	return v & ir.mask(bits)
}
