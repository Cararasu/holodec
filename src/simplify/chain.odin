package simplify

import "../ir"
import "../ssa"

// Additions and subtractions of parts of a number, each with the carry of the one below it, become one of the whole number.
//
// With `low` of L bits and `high` of H bits that has the carry out of all bits of `low` as its carry in, and T the same operation on
// both together, whatever they are and with the carry into `low`:
//
//	low = T[0:L]                    high = T[L:H]
//	carry(low, k) = carry(T, k)     carry(high, k) = carry(T, L + k)
//	overflow(high) = overflow(T)    overflow(low) = carry(T, L) ^ carry(T, L - 1)
//
// An overflow is where the carries out of the last two bits differ. There is none of a single bit, so L - 1 is at least 1 there.

// Why two parts stay apart. `Equal` can be behind some of it: if it has put an earlier equal sum into the place of the low part, that can
// be in another block or before the operands of the high one, and it can be joined already. With the other sum still there they would fit,
// but then it is computed twice. That is 3 of the 63 late operands in the corpus.
Not_Joined :: enum u8 {
	Late_Operand, // an operand of the high part is computed only after the low part
	Other_Block,
	Too_Wide,     // more than 64 bits together. The high part starts another number, with the carry out of 64 bits as its carry in
	From_Inside,  // the carry comes out of the middle of a sum, mostly as that was joined with another high part
}

@(private = "file")
Parts :: enum u8 {
	None, // there is no low part
	Fit,
	Stay, // for one of the reasons above
}

// `Chain` joins two parts at a time and is asked at the high one, so it takes the same short time for a chain of any length. As values are looked at in
// the order they are computed, a number is put together from its lowest part on: the carry into the third part is that out of the
// sum of the first two by then. What does not fit any more is the lowest part of the next number.
//
// The sum of both takes the place of `low`, so every user of the two is behind it. For that, all operands must be there already.
// It is a pure value, so it does not matter which effects are between `low` and `high`. But an operand that is computed
// there is not moved up, as it can come from a load.
@(private)
chain :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	high := id
	low, parts, _ := low_part_of(e, high)
	if parts != .Fit do return
	n := 0
	for part in ([2]ssa.Value_Id{low, high}) do for use := f.values[part].users; use != 0; use = f.uses[use].next do n += 1
	e.work += n
	// For each value that asks at most two carries and what puts them together, and before that the operands and the sum. `put_together` can
	// make a constant for each operand, too. They fit, as the carry between the parts asks, too, and needs only one of its three.
	if !make_room(e, 3 * n + 3) do return

	x := put_together(e, Before(low), arg(e, low, 0), arg(e, high, 0))
	y := put_together(e, Before(low), arg(e, low, 1), arg(e, high, 1))
	operands := [3]ssa.Value_Id{x, y, ssa.NO_VALUE}
	count := int(f.values[low].n_args)
	if count == 3 do operands[2] = arg(e, low, 2)
	border := f.values[low].bits
	sum := insert(e, f.values[low].code, border + f.values[high].bits, operands[:count], before = low)

	// First what asks for a carry: as long as that is there, `ssa.replace` refuses the two.
	for part in ([2]ssa.Value_Id{low, high}) {
		below := part == high ? u64(border) : 0
		for use := f.values[part].users; use != 0; use = f.uses[use].next {
			e.work += 1
			by, _ := ssa.user_value(f.uses[use].user) or_continue
			code := op_of(f, by)
			if code != .Carry && code != .Overflow do continue
			arg(e, by, 0) // that it asks about this part
			// Where it was, so that a flag keeps the address of the instruction that sets it.
			new: ssa.Value_Id
			switch {
			case code == .Carry: new = insert(e, .Carry, 1, {sum}, below + f.values[by].imm, before = by)
			case part == high:   new = insert(e, .Overflow, 1, {sum}, before = by)
			case:
				into := insert(e, .Carry, 1, {sum}, u64(border) - 1, before = by)
				out := insert(e, .Carry, 1, {sum}, u64(border), before = by)
				new = insert(e, .Xor, 1, {out, into}, before = by)
			}
			instead(e, by, new)
		}
	}
	instead(e, low, sum, {0, border})
	instead(e, high, sum, {border, f.values[high].bits})
}

// The part below `high`: the same operation, whose carry out of all bits is the carry into `high`.
@(private = "file")
low_part_of :: proc(e: ^Engine, high: ssa.Value_Id) -> (low: ssa.Value_Id, parts: Parts, why: Not_Joined) {
	f := e.f
	code := op_of(f, high)
	if (code != .Add && code != .Sub) || f.values[high].n_args != 3 do return
	carry := arg(e, high, 2)
	if op_of(f, carry) != .Carry do return
	low = arg(e, carry, 0)
	if op_of(f, low) != code do return
	l, h := f.values[low], f.values[high]
	switch {
	case f.values[carry].imm != u64(l.bits): return low, .Stay, .From_Inside
	case int(l.bits) + int(h.bits) > 64:     return low, .Stay, .Too_Wide
	case l.block != h.block:                 return low, .Stay, .Other_Block
	}
	for nth in 0 ..< 2 do if !ssa.is_computed_before(f, &e.doms, arg(e, high, nth), low) do return low, .Stay, .Late_Operand
	return low, .Fit, nil
}

// How many parts stay apart, once the rules that join them have come to an end.
@(private)
count_not_joined :: proc(e: ^Engine) -> (count: [Not_Joined]int) {
	for block in e.order {
		for id := ssa.first_value(e.f, block, .Values); id != ssa.NO_VALUE; id = ssa.next_value(e.f, id) {
			e.at = id
			e.work += 1
			if _, parts, why := low_part_of(e, id); parts == .Stay do count[why] += 1
		}
	}
	return
}

@(private)
Before :: distinct ssa.Value_Id
@(private)
End_Of :: distinct ssa.Block_Id
@(private)
Position :: union #no_nil {
	Before,
	End_Of,
}

// concat(low, high) at that position, for an operand or the argument of a phi. Constants at the high end become one, as the parts come one after the
// other: x, 0, 0 is concat(x, 0) and not concat(concat(x, 0), 0). All else is for the rules about pieces.
@(private)
put_together :: proc(e: ^Engine, at: Position, low, high: ssa.Value_Id) -> ssa.Value_Id {
	f := e.f
	low, high := low, high
	bits := f.values[low].bits + f.values[high].bits
	if k, known := constant_of(f, high); known {
		if l, both := constant_of(f, low); both do return ssa.constant(f, l | k << f.values[low].bits, bits)
		rest, l, has_constant := low, u64(0), op_of(f, low) == .ZExt
		if has_constant {
			rest = arg(e, low, 0)
		} else if op_of(f, low) == .Concat {
			if l, has_constant = constant_of(f, arg(e, low, 1)); has_constant do rest = arg(e, low, 0)
		}
		if has_constant {
			between := f.values[low].bits - f.values[rest].bits
			low, high = rest, ssa.constant(f, l | k << between, between + f.values[high].bits)
		}
	}
	id: ssa.Value_Id
	switch position in at {
	case Before:
		id = insert(e, .Concat, bits, {low, high}, before = ssa.Value_Id(position))
	case End_Of:
		err: ssa.Insert_Error
		id, err = ssa.insert_at_end(f, ssa.Block_Id(position), .Concat, bits, {low, high})
		assert(err == .None)
	}
	return id
}

@(private)
carry_of_constants :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	code := op_of(f, id)
	if code != .Carry && code != .Overflow do return
	sum := arg(e, id, 0)
	k: [3]u64
	for nth in 0 ..< int(f.values[sum].n_args) {
		known: bool
		k[nth], known = constant_of(f, arg(e, sum, nth))
		if !known do return
	}
	bits := f.values[sum].bits
	result, _ := ir.eval(f.values[sum].code, k[0], k[1], k[2], bits)
	carries := ir.carries(f.values[sum].code, k[0], k[1], result & ir.mask(bits))
	instead(e, id, ssa.constant(f, code == .Carry ? ir.eval_carry(carries, f.values[id].imm) : ir.eval_overflow(carries, bits), 1))
}

// If only zeros are added or subtracted up to there, nothing is carried.
@(private)
carry_of_zeros :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	code := op_of(f, id)
	if code != .Carry && code != .Overflow do return
	sum := arg(e, id, 0)
	if f.values[sum].n_args != 2 do return
	k, known := constant_of(f, arg(e, sum, 1))
	// For an overflow all bits count: its last two carries are the same only then.
	if known && k & ir.mask(code == .Carry ? u8(f.values[id].imm) : f.values[sum].bits) == 0 do instead(e, id, ssa.constant(f, 0, 1))
}

// Whether a number is 0 is often asked part by part, too. With more parts the results are put together one after the other, and
// the neighbour can be the one before the last, if that before it is something else.
@(private)
zero_chain :: proc(e: ^Engine, id: ssa.Value_Id) {
	f := e.f
	if op_of(f, id) != .And do return
	x, y := arg(e, id, 0), arg(e, id, 1)
	for pair in ([2][2]ssa.Value_Id{{x, y}, {y, x}}) {
		one, other := pair[0], pair[1]
		if op_of(f, one) != .Eq do continue
		if both := both_are_zero(e, one, other); both != ssa.NO_VALUE {
			instead(e, id, both)
			return
		}
		if op_of(f, other) != .And do continue
		for nth in 0 ..< 2 {
			both := both_are_zero(e, one, arg(e, other, nth))
			if both == ssa.NO_VALUE do continue
			new := insert(e, .And, 1, {arg(e, other, 1 - nth), both})
			instead(e, id, new)
			return
		}
	}
}

// If x and y are eq(v[o:a], 0) and eq(v[o+a:b], 0) in any order: eq(v[o:a+b], 0), else NO_VALUE.
@(private = "file")
both_are_zero :: proc(e: ^Engine, x, y: ssa.Value_Id) -> ssa.Value_Id {
	piece_that_is_zero :: proc(e: ^Engine, id: ssa.Value_Id) -> (v: ssa.Value_Id, from, to: u64) {
		if op_of(e.f, id) != .Eq do return
		piece := arg(e, id, 0)
		if op_of(e.f, piece) != .Extract do return
		if k, known := constant_of(e.f, arg(e, id, 1)); !known || k != 0 do return
		from = e.f.values[piece].imm
		return arg(e, piece, 0), from, from + u64(e.f.values[piece].bits)
	}
	v, from, to := piece_that_is_zero(e, x)
	if v == ssa.NO_VALUE do return ssa.NO_VALUE
	w, from_2, to_2 := piece_that_is_zero(e, y)
	if v != w do return ssa.NO_VALUE
	switch {
	case to == from_2: to = to_2
	case to_2 == from: from = from_2
	case:              return ssa.NO_VALUE
	}
	bits := u8(to - from)
	if bits != e.f.values[v].bits do v = insert(e, .Extract, bits, {v}, from)
	return insert(e, .Eq, 1, {v, ssa.constant(e.f, 0, bits)})
}
