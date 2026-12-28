// Finds what limits the length of a table: masks, conditions on the index, or conditions on something that the index is computed from.
//
// `find_sinks` gives the places where the length shows and that no mask limits, `measure` asks the conditions about them. Where the unknowns
// themselves are no index, `cut_all` tries values between them and the jump. A limit without a chosen end is one as well, only a weaker one:
// that is asked in chosen_end.odin.
package tables

import "core:math/bits"
import "core:slice"
import "../ir"
import "../ssa"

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
@(private)
Sink :: struct {
	value:    ssa.Value_Id,
	last:     u64, // the highest value; after it comes 0
	parts:    []Part,
	only_cut: bool, // it also depends on what a load gives, so only conditions through a cut can limit it
}

// The sinks of the target's calculation `cone` that no mask limits. x.varies is known for it.
@(private)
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
@(private)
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
@(private)
Limit :: struct {
	sinks: []Sink,
	m:     Measured,
	real:  []bool, // for a cut, what `find_real` gives
}

// The index of some sinks, and what the conditions say about it.
@(private)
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
@(private)
Counted :: struct {
	index:   int, // in Measured.conditions
	alone:   []bool, // what it lets through, like Measured.passes
	ends:    bool, // it can say where a table ends: it refuses two numbers that follow each other, and not exactly half of all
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
@(private)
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

@(private)
set_index :: proc(x: ^Search, m: ^Measured, n: int) {
	for p in m.parts do x.env[p.id] = 0
	set_parts(x, m.above, set_parts(x, m.parts, u64(n)))
}

// The other way round: which combination the values of the parts are now.
@(private)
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
@(private)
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
@(private)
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
			good, refusal := find_limit(x, cut, group, counting, limits)
			count_as_unknown(x, cut, false)
			if refusal == .Too_Long do return refusal
			if refusal != .None || !good do continue // e.g. the values of the cut are never 0 in truth, and something is divided by one
			for other in group do for s, k in sinks do if s.value == other.value {
				limited[k] = true
			}
			break
		}
		if !limited[i] do return .Unlimited
	}
	return .None
}

// Whether `conditions`, which all are about the whole index, limit it, both for any values of `cut`, which must count as unknowns, and
// for those that these really can have. That is asked last, as only a list that is found needs it. `limits` is as for `cut_all`: without it,
// somebody must have chosen where the table ends.
@(private = "file")
find_limit :: proc(x: ^Search, cut: []ssa.Value_Id, group: []Sink, conditions: []Condition, limits: ^[dynamic]Limit) -> (limited: bool, refusal: Refusal) {
	l := Limit{sinks = group}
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
		if !most_turned_away(&l.m, l.real) do continue
		if limits != nil do append(limits, l)
		else if !is_end_chosen(x, &l) do continue
		return true, .None
	}
	return
}

@(private)
count_as_unknown :: proc(x: ^Search, cut: []ssa.Value_Id, yes: bool) { for id in cut do x.cut[id] = yes }

@(private)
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
@(private)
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
@(private)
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
@(private)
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
@(private)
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

@(private)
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
