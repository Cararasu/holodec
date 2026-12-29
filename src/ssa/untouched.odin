package ssa

import "core:mem"

// Which registers a call or exit has without this function having written them, for the short text: such a register has the value
// from the entry, what a call left in it, or a phi of only these. A group of phis that refer to each other counts, too.
//
// A phi of no variable has the bits of phis of several registers, and its places say which. The bits of each place are looked at for
// themselves, as if there still were a phi of that register. In an argument they are a part of a concat, a zext or an extract, or of another
// such phi. So whether phis have been joined makes no difference for the answer if the other rules have been applied, too. Only where one of them
// has left an extract of a concat can it differ, as over an edge from a block that cannot be reached: see `register_bits`.
//
// Every step is counted by `count_work`. So for a function with an open edit, Edit.work also says how long this took, for the tests.

@(private)
Untouched :: struct {
	of:   []u32, // per value, the first of its entries in `list`, 0 if it has none
	list: [dynamic]Register_Bits, // [0] is not used
	ends: map[Bits_Of]Bits_Of, // see follow_parts
	way:  [dynamic]Bits_Of, // only while follow_parts runs
}

// Bits [offset, offset + bits) of a value.
@(private)
Bits_Of :: struct {
	id:           Value_Id,
	offset, bits: u8,
}

// Bits [offset, offset + bits) of a value that are what a register has where the value is made: all of an entry value, a result or a phi of the
// register, some of a phi of no variable.
@(private)
Register_Bits :: struct {
	id:           Value_Id,
	var:          u32,
	offset, bits: u8,
	touched:      bool,
	next:         u32, // of the same value
	needed_by:    u32, // the first of the phis that need these bits to be untouched, in a list of `Need`
}

@(private = "file")
Need :: struct {
	by, next: u32,
}

@(private)
find_untouched :: proc(f: ^Function, scratch: mem.Allocator) -> (u: Untouched) {
	u.of = make([]u32, len(f.values), scratch)
	u.list = make([dynamic]Register_Bits, 1, scratch)
	u.ends = make(map[Bits_Of]Bits_Of, scratch)
	u.way = make([dynamic]Bits_Of, scratch)
	add :: proc(u: ^Untouched, x: Register_Bits) {
		x := x
		x.next = u.of[x.id]
		u.of[x.id] = u32(len(u.list))
		append(&u.list, x)
	}
	for v, i in f.values {
		count_work(f)
		if v.type != .Bits do continue
		id := Value_Id(i)
		if v.kind == .Phi && v.imm == NO_VAR {
			for at := f.meta[id].places; at != 0; at = f.places[at].next {
				count_work(f)
				if p := f.places[at]; p.kind == .Phi do add(&u, {id = id, var = f.var_of[p.reg], offset = p.offset, bits = p.bits})
			}
		} else if v.kind == .Entry || v.kind == .Phi || (v.kind == .Result && f.values[v.args[0]].kind == .Call) {
			add(&u, {id = id, var = u32(v.imm), bits = v.bits})
		}
	}

	// All of them are untouched until something says that they are not.
	work := make([dynamic]u32, scratch)
	needs := make([dynamic]Need, 1, scratch)
	for &x, i in u.list[1:] {
		if f.values[x.id].kind != .Phi do continue
		for arg in args(f, x.id) {
			count_work(f)
			from := register_bits(&u, f, {arg, x.offset, x.bits}, x.var, f.values[x.id].imm == NO_VAR)
			if from == 0 {
				x.touched = true
				append(&work, u32(i + 1))
				break
			}
			append(&needs, Need{u32(i + 1), u.list[from].needed_by})
			u.list[from].needed_by = u32(len(needs) - 1)
		}
	}
	for len(work) > 0 {
		for at := u.list[pop(&work)].needed_by; at != 0; at = needs[at].next {
			count_work(f)
			by := &u.list[needs[at].by]
			if by.touched do continue
			by.touched = true
			append(&work, needs[at].by)
		}
	}
	return
}

// Whether the value is one that the register has without having been written.
@(private)
is_untouched :: proc(u: ^Untouched, f: ^Function, id: Value_Id, var: int) -> bool {
	x := register_bits(u, f, {id, 0, f.values[id].bits}, u32(var))
	return x != 0 && !u.list[x].touched
}

// The entry in Untouched.list for these bits of a value, 0 if they are not known to be those of the register. First each step goes
// to a narrower value and then each to a wider one, so there are few. A register that is a concat itself was written: none of the parts
// has all of its bits. So was one that is an extract of a concat, put together with others and taken out again, or an extract of all bits.
//
// `joined`: the bits are those of an argument of a phi of no variable. An extract of a concat says nothing there, as it can be over a border of
// the parts and have all of the registers unchanged: concat(concat(p, q), r)[8:16] is q and r. So it goes on through any number of both.
@(private = "file")
register_bits :: proc(u: ^Untouched, f: ^Function, of: Bits_Of, var: u32, joined := false) -> u32 {
	at := of
	up := false
	for {
		count_work(f)
		next, step := part_of(f, at)
		if step == .None || (step == .Narrower && up) || f.values[next.id].bits == f.values[at.id].bits do break
		up = step == .Wider
		at = next
	}
	if joined do at = follow_parts(u, f, at)
	for i := u.of[at.id]; i != 0; i = u.list[i].next {
		count_work(f)
		if x := &u.list[i]; x.var == var && x.offset == at.offset do return i
	}
	return 0
}

@(private = "file")
Step :: enum {
	None, // the value is no part of another one, nor made of parts
	Narrower,
	Wider,
}

// The value that these bits are taken from, and which of its bits they are. It is NO_VALUE if they are not all from one.
@(private = "file")
part_of :: proc(f: ^Function, at: Bits_Of) -> (from: Bits_Of, step: Step) {
	v := &f.values[at.id]
	if v.kind != .Op do return
	#partial switch v.code {
	case .Extract:
		return {v.args[0], at.offset + u8(v.imm), at.bits}, .Wider
	case .Concat, .ZExt:
		border := f.values[v.args[0]].bits
		if at.offset + at.bits <= border do return {v.args[0], at.offset, at.bits}, .Narrower
		if at.offset >= border && v.code == .Concat do return {v.args[1], at.offset - border, at.bits}, .Narrower
		return {}, .Narrower
	}
	return
}

// Goes on for as long as the bits are taken from another value, up and down in turns. That can be as many steps as there are values, so where each
// one ends is noted: whoever comes to the same bits later is done. In a loop that is cut off, a value can be made from itself, and there is
// no end: then it is NO_VALUE.
@(private = "file")
follow_parts :: proc(u: ^Untouched, f: ^Function, of: Bits_Of) -> (end: Bits_Of) {
	clear(&u.way)
	end = of
	for {
		count_work(f)
		next, step := part_of(f, end)
		if step == .None do break
		if known, ok := u.ends[end]; ok {
			end = known
			break
		}
		u.ends[end] = {} // what it is if the way comes back to here
		append(&u.way, end)
		end = next
	}
	for at in u.way do u.ends[at] = end
	return
}
