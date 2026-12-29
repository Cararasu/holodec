package ssa

import "core:slice"
import "core:mem/virtual"
import "../facts"
import "../ir"

// Making values, and `replace`, the only way to change who uses what.

// Adds a value at the end of its block, or to its phis. `arguments` must be live values.
@(private)
add_value :: proc(f: ^Function, v: Value, arguments: []Value_Id) -> Value_Id {
	id := new_value(f, v, arguments)
	if v.block != NO_BLOCK {
		b := &f.blocks[v.block]
		append(v.kind == .Phi ? &b.phis : &b.values, id)
	}
	return id
}

@(private)
new_value :: proc(f: ^Function, v: Value, arguments: []Value_Id) -> Value_Id {
	id := Value_Id(len(f.values))
	append(&f.values, v)
	append(&f.meta, Meta{})
	if f.edit != nil {
		append(&f.edit.next, NO_VALUE)
		append(&f.edit.prev, NO_VALUE)
		append(&f.edit.label, 0)
		append(&f.edit.alike, Alike{})
	}
	if len(arguments) > 0 do set_args(f, id, arguments)
	return id
}

// The arguments of a value that has none yet.
@(private)
set_args :: proc(f: ^Function, id: Value_Id, arguments: []Value_Id) {
	v := &f.values[id]
	v.n_args = u32(len(arguments))
	if len(arguments) <= len(v.args) do copy(v.args[:], arguments)
	else do v.list = slice.clone(arguments, virtual.arena_allocator(&f.arena))
	v.first_use = add_uses(f, User(id), arguments)
}

@(private)
set_terminator_args :: proc(f: ^Function, block: Block_Id, arguments: []Value_Id) {
	t := &f.blocks[block].term
	t.args = slice.clone(arguments, virtual.arena_allocator(&f.arena))
	t.first_use = add_uses(f, User(block) | TERMINATOR, arguments)
}

@(private = "file")
add_uses :: proc(f: ^Function, user: User, arguments: []Value_Id) -> (first: u32) {
	first = u32(len(f.uses))
	for arg in arguments {
		append(&f.uses, Use{user = user})
		link(f, arg, u32(len(f.uses) - 1))
	}
	return
}

@(private = "file")
link :: proc(f: ^Function, value: Value_Id, use: u32) {
	head := &f.values[value].users
	f.uses[use].prev = 0
	f.uses[use].next = head^
	if head^ != 0 do f.uses[head^].prev = use
	head^ = use
}

@(private = "file")
unlink :: proc(f: ^Function, value: Value_Id, use: u32) {
	u := f.uses[use]
	if u.prev != 0 do f.uses[u.prev].next = u.next
	else do f.values[value].users = u.next
	if u.next != 0 do f.uses[u.next].prev = u.prev
}

constant :: proc(f: ^Function, value: u64, bits: u8) -> Value_Id {
	key := Const_Key{value & ir.mask(bits), bits}
	if id, ok := f.consts[key]; ok do return id
	id := add_value(f, Value{kind = .Const, type = .Bits, bits = bits, imm = key.value, reg = REG_NONE, block = NO_BLOCK, no_addr = true}, nil)
	f.consts[key] = id
	return id
}

@(private)
add_origin :: proc(f: ^Function, id: Value_Id, o: Origin) {
	o := o
	o.next = f.meta[id].origins
	f.meta[id].origins = u32(len(f.origins))
	append(&f.origins, o)
}

// Bits [offset, offset + bits) of a value. The zero value means all of it.
Piece :: struct {
	offset, bits: u8,
}

Replace_Error :: enum u8 {
	None,
	No_Value,        // one of them does not exist, was replaced already, or is a Call, Intrinsic or Ordered_Write
	Constant,        // `old` is a constant, which unrelated code shares
	Same_Value,
	Type_Mismatch,   // bits for memory, memory of another space, or widths that differ
	Bad_Piece,       // not as wide as `old`, or not inside `new`
	Cyclic,          // `old` is an argument of `new`, which is no phi. Longer ways are not looked for
	Carry_Asked_For, // a Carry or Overflow asks about `old`, and `new` is another operation
	Orders_Memory,   // `old` is a memory that an Ordered_Write gives: accesses could pass the write then
	No_Pass,         // `old` is a phi, whose place needs a reason to be gone, and `pass` is None or Unused. Not if the place moves
	Unknown_Basis,   // Function.bases does not have `basis`; it can be one of another table
}

// Makes everything that uses `old` use `new` instead, or the given piece of it, which must be equal.
// `new` must be computed before every use of `old`, and with a piece before `old`; that is not checked,
// apart from the case of `Cyclic`.
//
// The origins and places of `old` go to `new`. If `old` has no effect, it is removed: `resolve` finds
// from it what its users have now, `new` or an Extract of the piece, so always as many bits as `old`.
// The place of a phi is then gone, with `pass` as the reason, so a phi needs one: nothing is chosen there any more. But if `new` is a
// phi of no variable in the same block, that does the same there. Then `pass` can be None, and the place moves, too. Loads, stores, results,
// also those of ordered writes, and entry values stay where they are, without users. The memory that an
// ordered write gives cannot be replaced at all (`Orders_Memory`).
//
// `basis`, in f.bases, is what it rests on that the two are equal. It is added to that of every use and place
// that moves, and kept for `resolve_with_basis`. It must have the basis of every argument that was looked
// at to find that out, see `arg_basis`. What `new` itself is computed from has its own.
//
// A Carry or Overflow asks about the operation and not only about the value. So if one uses `old`,
// `new` must be the same operation on the same operands. That the operands are the same can rest on
// something that equal values do not need, so the bases of the arguments of both are then added here.
// Phis that use `old` can become trivial; that is for the caller to look at.
//
// It works inside and outside of an edit, see `edit_begin`. Outside, it searches the list of the block for `old`, so
// many replacements in a long block belong into one.
replace :: proc(f: ^Function, old, new: Value_Id, piece := Piece{}, pass := Pass.None, basis := facts.Basis_Id(0)) -> Replace_Error {
	if !is_value(f, old) || !is_value(f, new) do return .No_Value
	if old == new do return .Same_Value
	o, n := f.values[old], f.values[new]
	if o.kind == .Const do return .Constant
	if o.type != n.type || (o.type == .Memory && o.space != n.space) do return .Type_Mismatch
	if o.type == .Memory && o.kind == .Result && f.values[args(f, old)[0]].kind == .Ordered_Write do return .Orders_Memory
	offset: u8
	if piece == {} {
		if o.bits != n.bits do return .Type_Mismatch
	} else {
		if o.type != .Bits || piece.bits != o.bits || int(piece.offset) + int(piece.bits) > int(n.bits) do return .Bad_Piece
		offset = piece.offset
	}
	whole := o.bits == n.bits
	if n.kind != .Phi && slice.contains(args(f, new), old) do return .Cyclic
	asked := carry_asked_for(f, old)
	if asked && !(whole && same_operation(f, old, new)) do return .Carry_Asked_For
	joined := o.kind == .Phi && pass == .None && n.kind == .Phi && n.imm == NO_VAR && n.block == o.block
	if o.kind == .Phi && (pass == .None || pass == .Unused) && !joined do return .No_Pass
	if !facts.basis_exists(&f.bases, basis) do return .Unknown_Basis
	basis := basis
	if asked do for id in ([2]Value_Id{old, new}) do basis = facts.basis_union(&f.bases, basis, all_args_basis(f, id))

	removed := is_pure(&f.values[old])
	by := new // the same width as `old`
	if !whole && (removed || o.users != 0) {
		by = new_value(f, Value{
			kind = .Op, code = .Extract, type = .Bits, bits = o.bits, imm = u64(offset),
			reg = o.reg, addr = o.addr, site = o.site, no_addr = o.no_addr, block = o.block,
		}, {new})
		if f.edit != nil {
			put_after(f, by, o.kind == .Phi ? NO_VALUE : old)
		} else {
			list := &f.blocks[o.block].values
			at, found := slice.linear_search(list[:], old)
			inject_at(list, found ? at + 1 : 0, by) // a phi is not in the list, but before it
		}
	}
	if whole && n.reg == REG_NONE && n.kind != .Const && n.kind != .Phi do f.values[new].reg = o.reg

	for use := o.users; use != 0; {
		next := f.uses[use].next
		set_arg(f, use, by)
		f.uses[use].basis = facts.basis_union(&f.bases, f.uses[use].basis, basis)
		link(f, by, use)
		count_work(f)
		use = next
	}
	f.values[old].users = 0

	for at := f.meta[old].places; at != 0; {
		p := &f.places[at]
		next := p.next
		if p.kind == .Phi && removed && !joined {
			p.value, p.next, p.gone, p.basis = NO_VALUE, 0, pass, 0
		} else {
			p.value = new
			p.offset += offset
			p.basis = facts.basis_union(&f.bases, p.basis, basis)
			p.next = f.meta[new].places
			f.meta[new].places = at
		}
		count_work(f)
		at = next
	}
	f.meta[old].places = 0
	for at := f.meta[old].origins; at != 0; {
		origin := &f.origins[at]
		next := origin.next
		origin.offset += offset
		origin.next = f.meta[new].origins
		f.meta[new].origins = at
		count_work(f)
		at = next
	}
	f.meta[old].origins = 0
	if removed {
		remove(f, old, by)
		f.meta[old].basis = basis
	}
	return .None
}

@(private = "file")
is_value :: proc(f: ^Function, id: Value_Id) -> bool {
	return int(id) < len(f.values) && f.values[id].kind != .Removed && f.values[id].type != .None
}

@(private = "file")
set_arg :: proc(f: ^Function, use: u32, to: Value_Id) {
	id, block, is_val := user_value(f.uses[use].user)
	if is_val do args(f, id)[use - f.values[id].first_use] = to
	else do f.blocks[block].term.args[use - f.blocks[block].term.first_use] = to
}

// Takes a value without users out of its block. `by` is NO_VALUE if nothing replaces it.
@(private)
remove :: proc(f: ^Function, id, by: Value_Id) {
	first := f.values[id].first_use
	for arg, i in args(f, id) do unlink(f, arg, first + u32(i))
	v := &f.values[id]
	count_work(f, 1 + int(v.n_args))
	if f.edit != nil {
		take_out(f, id)
	} else {
		b := &f.blocks[v.block]
		list := v.kind == .Phi ? &b.phis : &b.values
		if at, found := slice.linear_search(list[:], id); found do ordered_remove(list, at)
	}
	v^ = Value{kind = .Removed, args = {0 = by}, reg = REG_NONE, block = NO_BLOCK, no_addr = true}
}

@(private = "file")
carry_asked_for :: proc(f: ^Function, id: Value_Id) -> bool {
	for use := f.values[id].users; use != 0; use = f.uses[use].next {
		count_work(f)
		user, _ := user_value(f.uses[use].user) or_continue
		u := &f.values[user]
		if u.kind == .Op && (u.code == .Carry || u.code == .Overflow) do return true
	}
	return false
}

// Whether two values are the same Add or Sub of the same operands, so that their carries agree.
@(private = "file")
same_operation :: proc(f: ^Function, x, y: Value_Id) -> bool {
	vx, vy := &f.values[x], &f.values[y]
	if vx.kind != .Op || vy.kind != .Op || vx.code != vy.code || vx.bits != vy.bits do return false
	if vx.code != .Add && vx.code != .Sub do return false
	ax, ay := args(f, x), args(f, y)
	carry_in :: proc(f: ^Function, a: []Value_Id) -> Value_Id {
		if len(a) < 3 do return NO_VALUE
		c := &f.values[a[2]]
		return c.kind == .Const && c.imm == 0 ? NO_VALUE : a[2]
	}
	if carry_in(f, ax) != carry_in(f, ay) do return false
	if ax[0] == ay[0] && ax[1] == ay[1] do return true
	return vx.code == .Add && ax[0] == ay[1] && ax[1] == ay[0]
}

// Removes the phis on `work` that only choose between themselves and one other value, and those
// that become so by it. Phis without arguments yet are left alone. Uses up `work`.
// A pass calls it for the phis that used what it has replaced. If given, `changed` gets the values that have
// used a phi that was removed, for a pass that looks at them again, and the other value of that phi if nothing
// uses it then. Some can be there several times, or be removed since then. An error says that one of the two lists
// could not grow; then trivial phis can be left.
//
// Inside of an edit all calls together go over the equal arguments of a phi only once, however often it is on `work`.
// Phis that all become the same value one after the other are the slow chain of replacements that insert.odin tells
// of at its start.
remove_trivial_phis :: proc(f: ^Function, work: ^[dynamic]Value_Id, changed: ^[dynamic]Value_Id = nil) -> Edit_Error {
	for len(work) > 0 {
		phi := pop(work)
		if f.values[phi].kind != .Phi do continue
		only := only_argument(f, phi)
		if only == NO_VALUE do continue
		for use := f.values[phi].users; use != 0; use = f.uses[use].next {
			count_work(f)
			user, _ := user_value(f.uses[use].user) or_continue
			if user == phi do continue
			if f.values[user].kind == .Phi {
				if _, no_memory := append(work, user); no_memory != nil do return .Out_Of_Memory
			}
			if changed != nil {
				if _, no_memory := append(changed, user); no_memory != nil do return .Out_Of_Memory
			}
		}
		// Same variable, and nobody asks a phi for its carry. In a loop that a pass has cut off, the
		// other value can be computed from the phi itself; there it stays.
		// That the phi is this value needs all arguments, also those that are the phi.
		err := replace(f, phi, only, pass = .Trivial_Phis, basis = all_args_basis(f, phi))
		assert(err == .None || err == .Cyclic)
		if changed != nil && f.values[only].users == 0 {
			if _, no_memory := append(changed, only); no_memory != nil do return .Out_Of_Memory
		}
	}
	return .None
}

// The one value that a phi can be, apart from itself. NO_VALUE if there are several, or none.
@(private = "file")
only_argument :: proc(f: ^Function, phi: Value_Id) -> Value_Id {
	list := args(f, phi)
	if len(list) == 0 do return NO_VALUE
	known: Alike
	if f.edit != nil do known = f.edit.alike[phi]
	defer if f.edit != nil do f.edit.alike[phi] = known
	for ; int(known.next) < len(list); known.next += 1 {
		count_work(f)
		arg := list[known.next]
		if arg == phi do continue
		if list[known.first] == phi do known.first = known.next
		if arg != list[known.first] do return NO_VALUE
	}
	only := list[known.first]
	return only == phi ? NO_VALUE : only
}
