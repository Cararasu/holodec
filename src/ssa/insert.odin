package ssa

import "core:mem"
import "../ir"

// Adding and removing values, for passes. All of it is done inside of an edit:
//
//	edit_begin(f)
//	... insert, insert_at_end, replace, remove_unused, remove_if_unused, next_value, is_computed_before ...
//	edit_end(f)
//
// Block.phis and Block.values are plain lists, where every change in the middle moves the rest. So while a
// function is edited, the order of its blocks is kept in linked lists beside it, and `edit_end` writes it back.
// Until then these two are as they were before the first change; only what is in this file and `replace` may
// be used, and `args`, `constant`, `resolve` and the like, which do not look at the order. `edit_sync` writes the order
// back and goes on with the edit, for a look at the function in the middle: it is a right form after every
// single step, which `validate` can check then, but for the phis that `replace` has made trivial. Those are for
// `remove_trivial_phis`, which works inside of an edit, too.
//
// Each step takes as long as what it changes is large, and not as the block is. `replace` moves all users,
// origins and places of `old`. So if x1 is replaced by x2, that by x3 and so on, all that has gathered
// moves again every time, which is quadratic in the length of such a chain. A pass should replace a value by
// the one that is there in the end; going through a block from its start does that.

// Belongs to the function as long as the edit is open. Only for this package, but for `work`.
Edit :: struct {
	allocator: mem.Allocator,
	// Per value, its neighbours in the phis or in the values of its block. NO_VALUE at both ends, and for
	// what is in no block.
	next:      [dynamic]Value_Id,
	prev:      [dynamic]Value_Id,
	// Per value, a number that grows along its list, with gaps, so that a new value mostly finds one between
	// those of its neighbours. For is_computed_before.
	label:     [dynamic]u64,
	alike:     [dynamic]Alike, // per value, for remove_trivial_phis
	blocks:    []Edit_Block,
	changed:   [dynamic]Block_Id, // whose lists in the function are out of date
	// How many list entries, uses, places, origins and arguments the edit has gone over so far. It says how the time
	// grows with the size of a function without a clock.
	work:      int,
}

// Of a phi: all its arguments before `next` are the phi itself or the same value as argument `first`. If `first` is the phi
// itself, all of them are. Within an edit this stays true, as arguments change only by `replace`, and that changes all
// uses of a value alike: two that are the same stay the same. So nobody has to look at them again.
@(private)
Alike :: struct {
	first, next: u32,
}

// Between two labels at the start of an edit, and after the last one. There are fewer than 1 << 30 values, so
// no label comes near the end of an u64.
@(private = "file")
LABEL_STEP :: u64(1) << 32

@(private)
Edit_Block :: struct {
	first:   [Block_List]Value_Id,
	last:    [Block_List]Value_Id,
	changed: bool,
}

Block_List :: enum u8 {
	Phis,
	Values,
}

Edit_Error :: enum u8 {
	None,
	Already_Open,
	Out_Of_Memory, // later allocations are not checked, as in `build`
}

// Starts an edit. Its tables are allocated with `allocator` and not in the function's arena, which would keep
// those of every edit. `edit_end` frees them, and `destroy` those of an edit that is still open.
edit_begin :: proc(f: ^Function, allocator := context.allocator) -> Edit_Error {
	if f.edit != nil do return .Already_Open
	make_tables :: proc(e: ^Edit, values, blocks: int) -> mem.Allocator_Error {
		e.next = make([dynamic]Value_Id, values, e.allocator) or_return
		e.prev = make([dynamic]Value_Id, values, e.allocator) or_return
		e.label = make([dynamic]u64, values, e.allocator) or_return
		e.alike = make([dynamic]Alike, values, e.allocator) or_return
		e.changed = make([dynamic]Block_Id, 0, blocks, e.allocator) or_return // each is in it only once
		e.blocks = make([]Edit_Block, blocks, e.allocator) or_return
		return nil
	}
	e, err := new(Edit, allocator)
	if err != nil do return .Out_Of_Memory
	e.allocator = allocator
	f.edit = e
	if make_tables(e, len(f.values), len(f.blocks)) != nil {
		edit_free(f)
		return .Out_Of_Memory
	}
	for &b, i in f.blocks {
		for list, which in ([Block_List][]Value_Id{.Phis = b.phis[:], .Values = b.values[:]}) {
			last := NO_VALUE
			for id, k in list {
				e.label[id] = u64(k + 1) * LABEL_STEP
				e.prev[id] = last
				if last == NO_VALUE do e.blocks[i].first[which] = id
				else do e.next[last] = id
				last = id
			}
			e.blocks[i].last[which] = last
			e.work += len(list)
		}
	}
	return .None
}

// Writes the order back and ends the edit. Nothing happens if none is open.
edit_end :: proc(f: ^Function) {
	edit_sync(f)
	edit_free(f)
}

// Writes the order of the blocks that have changed since the last time back to Block.phis and Block.values.
edit_sync :: proc(f: ^Function) {
	e := f.edit
	if e == nil do return
	for block in e.changed {
		b, from := &f.blocks[block], &e.blocks[block]
		clear(&b.phis)
		clear(&b.values)
		for id := from.first[.Phis]; id != NO_VALUE; id = e.next[id] do append(&b.phis, id)
		for id := from.first[.Values]; id != NO_VALUE; id = e.next[id] do append(&b.values, id)
		from.changed = false
		e.work += len(b.phis) + len(b.values)
	}
	clear(&e.changed)
}

@(private)
edit_free :: proc(f: ^Function) {
	e := f.edit
	if e == nil do return
	f.edit = nil
	delete(e.next)
	delete(e.prev)
	delete(e.label)
	delete(e.alike)
	delete(e.changed)
	delete(e.blocks, e.allocator)
	free(e, e.allocator)
}

// Adds to Edit.work, if there is an edit.
@(private)
count_work :: proc(f: ^Function, n := 1) {
	if f.edit != nil do f.edit.work += n
}

// --- the order ----------------------------------------------------------------------------------

// The first phi or other value of a block, NO_VALUE if it has none. Only inside of an edit.
first_value :: proc(f: ^Function, block: Block_Id, list: Block_List) -> Value_Id {
	return f.edit.blocks[block].first[list]
}

// The one after it in the same list of its block, NO_VALUE at the end. A removed value has none: ask
// before replacing it. Only inside of an edit.
next_value :: proc(f: ^Function, id: Value_Id) -> Value_Id {
	return f.edit.next[id]
}

@(private = "file")
list_of :: proc(f: ^Function, id: Value_Id) -> (^Edit_Block, Block_List) {
	v := &f.values[id]
	return &f.edit.blocks[v.block], v.kind == .Phi ? .Phis : .Values
}

@(private = "file")
mark_changed :: proc(f: ^Function, block: Block_Id) {
	b := &f.edit.blocks[block]
	if b.changed do return
	b.changed = true
	append(&f.edit.changed, block)
}

// Puts a value that is in no list yet into the one of its block, after `after` or at the start.
@(private)
put_after :: proc(f: ^Function, id, after: Value_Id) {
	e := f.edit
	b, which := list_of(f, id)
	next := after == NO_VALUE ? b.first[which] : e.next[after]
	e.prev[id], e.next[id] = after, next
	if after == NO_VALUE do b.first[which] = id
	else do e.next[after] = id
	if next == NO_VALUE do b.last[which] = id
	else do e.prev[next] = id
	mark_changed(f, f.values[id].block)

	between :: proc(e: ^Edit, after, next: Value_Id) -> (label: u64, ok: bool) {
		low := after == NO_VALUE ? 0 : e.label[after]
		high := next == NO_VALUE ? low + 2 * LABEL_STEP : e.label[next]
		return low + (high - low) / 2, high - low >= 2
	}
	label, ok := between(e, after, next)
	if !ok { // so there is a `next`
		spread_labels(e, id, next)
		label, ok = between(e, after, next)
		assert(ok)
	}
	e.label[id] = label
}

// Makes gaps around `at`, whose label is next to that before it. `new` is in the list already, but has no label
// yet. This is the algorithm of Bender et al. 2002, "Two Simplified Algorithms for Maintaining Order in a List":
// it takes the smallest range of labels around, of a size that is a power of 2, that is not too full, where the
// larger ones must be emptier, and spreads what is in it evenly. So an insert goes over about log(n) values on
// average, whatever the order of the inserts.
@(private = "file")
spread_labels :: proc(e: ^Edit, new, at: Value_Id) {
	before :: proc(e: ^Edit, new, id: Value_Id) -> Value_Id {
		prev := e.prev[id]
		return prev == new && prev != NO_VALUE ? e.prev[prev] : prev
	}
	first, last := at, at
	n := u64(1)
	room := f64(1) // how many a range may have
	for bits in uint(1) ..= 62 {
		room *= 1.5
		size := u64(1) << bits
		from := e.label[at] &~ (size - 1)
		for {
			prev := before(e, new, first)
			if prev == NO_VALUE || e.label[prev] < from do break
			first = prev
			n += 1
		}
		for {
			next := e.next[last]
			if next == NO_VALUE || e.label[next] - from >= size do break
			last = next
			n += 1
		}
		step := size / (n + 1)
		if f64(n) > room || step < 2 do continue
		e.work += int(n)
		label := from
		for id := first; ; id = e.next[id] {
			if id == new do continue
			label += step
			e.label[id] = label
			if id == last do break
		}
		return
	}
}

@(private)
take_out :: proc(f: ^Function, id: Value_Id) {
	e := f.edit
	b, which := list_of(f, id)
	prev, next := e.prev[id], e.next[id]
	if prev == NO_VALUE do b.first[which] = next
	else do e.next[prev] = next
	if next == NO_VALUE do b.last[which] = prev
	else do e.prev[next] = prev
	e.prev[id], e.next[id] = NO_VALUE, NO_VALUE
	mark_changed(f, f.values[id].block)
}

// Whether `a` is always computed before `b`: it is earlier in the same block, or in one that every way to that
// of `b` goes through. A constant is there before everything. No if they are the same, if both are phis of
// one block, if `b` is a constant, and if one of them is no live value. Also no for a `b` in a block that cannot be
// reached, unless `a` is in the same one. `d` must be that of the function; edits do not change it. Without
// one the answer is no for every other block.
//
// Only inside of an edit. It takes the same short time for all, also after inserts.
is_computed_before :: proc(f: ^Function, d: ^Dominators, a, b: Value_Id) -> bool {
	if !is_live(f, a) || !is_live(f, b) do return false
	va, vb := &f.values[a], &f.values[b]
	if vb.kind == .Const do return false
	if va.kind == .Const do return true
	if va.block != vb.block do return d != nil && is_reachable(d, vb.block) && dominates(d, va.block, vb.block)
	if va.kind == .Phi || vb.kind == .Phi do return vb.kind != .Phi
	return f.edit.label[a] < f.edit.label[b]
}

// --- adding -------------------------------------------------------------------------------------

Insert_Error :: enum u8 {
	None,
	No_Edit,         // no edit is open
	No_Position,     // `before` is no live value, or a constant or a phi; or there is no such block
	Not_Pure,        // a Load or Store, or an operation that makes no value
	Argument_Count,
	Dead_Argument,   // no value, or a removed one
	Wrong_Type,      // a memory, or a Call or the like
	Wrong_Width,     // a width that the operation cannot have, or cannot have with these arguments
	Out_Of_Range,    // bits of an Extract or a carry position that the argument does not have; or `imm` for another operation
	Not_Add_Or_Sub,  // what a Carry or Overflow asks about
	Not_Computed,    // an argument is `before` itself
}

// Adds a pure operation directly before `before`, which must be in the values of a block, so a phi is not
// possible. It gets the address and the site of `before`, or if that has none, for both the address of the block's
// first instruction, where such values are. `bits`, `arguments` and `imm` are as in Value, and a third argument of
// an Add or Sub is the carry in.
//
// Checked is all that `validate` asks of an operation by itself. Not checked: whether the arguments are computed
// before it, apart from the case of `Not_Computed` (see is_computed_before), and whether a division can be
// one by 0, which would end the run there. If there is such an operation already, there are two then. The new value
// has no users, no name, no places and no origins; `replace` brings them.
insert :: proc(f: ^Function, before: Value_Id, code: ir.Op_Code, bits: u8, arguments: []Value_Id, imm: u64 = 0) -> (id: Value_Id, err: Insert_Error) {
	if f.edit == nil do return NO_VALUE, .No_Edit
	if !is_live(f, before) do return NO_VALUE, .No_Position
	v := f.values[before]
	if v.kind == .Const || v.kind == .Phi do return NO_VALUE, .No_Position
	for arg in arguments do if arg == before do return NO_VALUE, .Not_Computed
	addr, site := v.addr, v.site
	if v.no_addr do addr, site = f.blocks[v.block].addr, f.blocks[v.block].addr
	return insert_op(f, v.block, f.edit.prev[before], addr, site, code, bits, arguments, imm)
}

// The same at the end of a block, with the address of its terminator. If that is a jump through shared code, the new
// value stands behind the copy of that, but is one of the jump itself.
insert_at_end :: proc(f: ^Function, block: Block_Id, code: ir.Op_Code, bits: u8, arguments: []Value_Id, imm: u64 = 0) -> (id: Value_Id, err: Insert_Error) {
	if f.edit == nil do return NO_VALUE, .No_Edit
	if int(block) >= len(f.blocks) do return NO_VALUE, .No_Position
	addr := f.blocks[block].term.addr
	return insert_op(f, block, f.edit.blocks[block].last[.Values], addr, addr, code, bits, arguments, imm)
}

@(private = "file")
insert_op :: proc(f: ^Function, block: Block_Id, after: Value_Id, addr, site: u64, code: ir.Op_Code, bits: u8, arguments: []Value_Id, imm: u64) -> (id: Value_Id, err: Insert_Error) {
	v := Value{kind = .Op, code = code, type = .Bits, bits = bits, imm = imm, addr = addr, site = site, reg = REG_NONE, block = block}
	if code == .Load || code == .Store do return NO_VALUE, .Not_Pure
	if imm != 0 && code != .Extract && code != .Carry do return NO_VALUE, .Out_Of_Range
	#partial switch check_operation(f, v, arguments) {
	case .None:
	case .Bad_Operation:  return NO_VALUE, .Not_Pure
	case .Argument_Count: return NO_VALUE, .Argument_Count
	case .Dead_Argument:  return NO_VALUE, .Dead_Argument
	case .Wrong_Type:     return NO_VALUE, .Wrong_Type
	case .Out_Of_Range:   return NO_VALUE, .Out_Of_Range
	case .Not_Add_Or_Sub: return NO_VALUE, .Not_Add_Or_Sub
	case:                 return NO_VALUE, .Wrong_Width
	}
	list: [3]Value_Id // `arguments` can be those of a value, which move when one is added
	copy(list[:], arguments)
	id = new_value(f, v, list[:len(arguments)])
	put_after(f, id, after)
	return id, .None
}

// --- removing -----------------------------------------------------------------------------------

// Removes all values that no effect, no terminator and no result needs, also phis that only use each other.
// What stays without a user is what is not pure (see is_pure), and a division that can be one by 0, as
// the run ends there. Constants are in no block and stay, too.
//
// `resolve` gives NO_VALUE for what is removed, and for what it had replaced. Its places are gone, with `Unused` as
// the reason. Its origins go to the list of values[0], so one can still say which instructions left nothing.
//
// Without an open edit it makes one of its own.
remove_unused :: proc(f: ^Function) -> (removed: int, err: Edit_Error) {
	if f.edit == nil {
		edit_begin(f) or_return
		defer edit_end(f)
		return remove_unused(f)
	}
	e := f.edit
	used, used_err := make([]bool, len(f.values), e.allocator)
	if used_err != nil do return 0, .Out_Of_Memory
	defer delete(used, e.allocator)
	// Each value gets in at most once, so nothing below can run out of memory and leave out what is used.
	work, work_err := make([dynamic]Value_Id, 0, len(f.values), e.allocator)
	if work_err != nil do return 0, .Out_Of_Memory
	defer delete(work)

	use :: proc(used: []bool, work: ^[dynamic]Value_Id, id: Value_Id) {
		if used[id] do return
		used[id] = true
		append(work, id)
	}
	for v, i in f.values do if is_live(f, Value_Id(i)) && must_stay(f, v) do use(used, &work, Value_Id(i))
	for b in f.blocks do for arg in b.term.args do use(used, &work, arg)
	for len(work) > 0 {
		list := args(f, pop(&work))
		for arg in list do use(used, &work, arg)
		e.work += len(list)
	}
	e.work += len(f.values)

	for i in 1 ..< len(f.values) {
		id := Value_Id(i)
		if used[i] || !is_live(f, id) do continue
		drop_places(f, id)
		drop_origins(f, id)
		// Each of its users is removed as well, before it or after it, so its list of users ends empty.
		remove(f, id, NO_VALUE)
		removed += 1
	}
	return
}

// The same for the values on `work` alone, for a pass that knows what can have lost its last user: removes those that
// nothing uses, then those of their arguments of which that is true then, and so on. It takes as long as the list and
// what goes are large, and not as the function is. What `remove_unused` keeps stays here, too, and also phis that only use
// each other: only a look at all values finds those.
//
// Uses up `work`, where a value can be several times, or be a constant or removed already. If given, `lost` gets
// the values that have lost a user here; some can be there several times, or be removed since then. Only inside of
// an edit. An error says that one of the two lists could not grow; then unused values can be left.
remove_if_unused :: proc(f: ^Function, work: ^[dynamic]Value_Id, lost: ^[dynamic]Value_Id = nil) -> (removed: int, err: Edit_Error) {
	for len(work) > 0 {
		id := pop(work)
		count_work(f)
		if !is_live(f, id) || f.values[id].users != 0 || must_stay(f, f.values[id]) do continue
		for arg in args(f, id) {
			if _, no_memory := append(work, arg); no_memory != nil do return removed, .Out_Of_Memory
			if lost == nil do continue
			if _, no_memory := append(lost, arg); no_memory != nil do return removed, .Out_Of_Memory
		}
		drop_places(f, id)
		drop_origins(f, id)
		remove(f, id, NO_VALUE)
		removed += 1
	}
	return
}

@(private = "file")
must_stay :: proc(f: ^Function, v: Value) -> bool {
	v := v
	if !is_pure(&v) do return true // also a constant
	if v.kind != .Op do return false
	#partial switch v.code {
	case .UDiv, .URem, .SDiv, .SRem:
		by := &f.values[v.args[1]]
		return by.kind != .Const || by.imm == 0
	}
	return false
}

@(private = "file")
drop_places :: proc(f: ^Function, id: Value_Id) {
	for at := f.meta[id].places; at != 0; {
		p := &f.places[at]
		at = p.next
		p.value, p.next, p.gone, p.basis = NO_VALUE, 0, .Unused, 0
		count_work(f)
	}
	f.meta[id].places = 0
}

@(private = "file")
drop_origins :: proc(f: ^Function, id: Value_Id) {
	for at := f.meta[id].origins; at != 0; {
		o := &f.origins[at]
		next := o.next
		o.next = f.meta[NO_VALUE].origins
		f.meta[NO_VALUE].origins = at
		at = next
		count_work(f)
	}
	f.meta[id].origins = 0
}
