// Whether the end of a table that limits.odin has found is one that somebody has chosen, as in `x < 10`, or only that of a type, as in `x > 0`
// for a signed byte. Then the list is a guess, see Result.only_type, or none if a check was left out.
package tables

import "core:math/bits"
import "core:slice"
import "../ssa"

// Whether all of these limits have an end that somebody has chosen: with the conditions that have been looked at, with more of them, or
// through a cut that was not needed before. It has budgets of its own, for the list must not depend on what is found here.
@(private)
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
@(private)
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
