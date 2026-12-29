package ssa

import "core:mem"
import "core:mem/virtual"
import "../arch"
import "../blocks"
import "../facts"
import "../functions"
import "../ir"

// The rules that every function in SSA form keeps, for tests and to run after a pass. `validate` needs
// only the function and is what a pass can call after each change. `validate_places` compares the function
// with the code that it was built from, above all the table of places. `validate_built` is only for a
// function that no pass has changed yet: where a value stands in the code, which a pass may change.
//
// None relies on anything being right in the lists and tables: a wrong index is found and not
// followed. Only Function.arch, vars and var_of are taken as they are. None recurses, or changes
// anything.

Invalid_Kind :: enum u8 {
	None,

	// Values
	Bad_Value,      // a type, width, space, variable, register or `no_addr` that its kind or operation cannot have, or a values[0]
	// `site` is another address than `addr`, but it is a call, or `site` is set for what no instruction made. For a
	// place: one that is no register write. Or the function has no instruction at `addr` that runs for `site`, or
	// not in this block.
	Bad_Site,
	Bad_Constant,   // not masked to its width, or not the one that Function.consts has for it
	Bad_Operation,  // an ir operation that makes no value
	Bad_Removed,    // it has users or an address, or leads neither to a live value nor to values[0], as what nothing uses does
	Argument_Count, // for a phi: not one per edge into its block
	Dead_Argument,  // an argument that is no value or a replaced one
	Wrong_Type,     // an argument: a memory for bits, bits for a memory, or a Call or the like outside of a Result
	Wrong_Space,    // an argument is the memory of another space
	Wrong_Width,    // an argument
	Out_Of_Range,   // bits of an Extract or a carry position that the argument does not have
	Not_Add_Or_Sub, // what a Carry or Overflow asks about

	// Blocks
	Bad_Block,      // its kind does not fit its place, its predecessors or its terminator
	Wrong_Block,    // a value is not in the lists of exactly the one block it says
	Misplaced_Phi,  // a phi among the values, or something else among the phis
	Phi_Order,      // the phis of a block are not in the order of the variables, two are for one, or one is after one of no variable
	Trivial_Phi,    // it only chooses between itself and one other value, in a block that can be reached
	Bad_Entry,      // not one Entry value for every variable, in their order and before any call
	// Not one Result for every variable that the call, intrinsic or ordered write changes, in their order, or for a call
	// not after it and before the next one.
	Bad_Result,
	No_Terminator,
	// A number of successors, arguments or cases that its kind cannot have, No_Return without a call, two
	// equal cases, a successor for any other target that is not an Unknown_Jump, or `through` without a
	// computed jump, or not as the function has it for the jump at this address.
	Bad_Terminator,
	Bad_Edge,       // the predecessors are not exactly the successors seen from the other end
	Bad_Exit,       // an exit without a kind, another terminator with one, or a computed target for a known one
	Unknown_Exit,   // Function.unknown_exit is not what the exits say
	Not_Dominated,  // an argument is not computed on every way to its use

	// Side tables
	Bad_Users,      // the uses of a value are not exactly the arguments that are this value
	Bad_Meta,       // not one Meta per value
	Bad_Basis,      // one that Function.bases does not have, or any for a value that is not replaced or a place that is gone
	// Bits that the value does not have, an unknown register, not in the list of one live value, or an
	// instruction that the function does not have, or that is not the one that made the value.
	Bad_Origin,
	Place_Order,    // not sorted, or twice
	// Bits that the value does not have, not the width of its register, gone with a value, Unused without a value that
	// is, or with one that does not come from the instruction, although that has computed what it writes. Of a phi of no
	// variable, bits that another phi's place has, too.
	Bad_Place,
	Dead_Place,     // no live value, although no pass has marked it as gone
	Place_List,     // not in the list of its value, or in another one
	Missing_Place,  // a definition without one; for a phi, one that leads elsewhere
	Unexpected_Place, // no such definition

	Open_Edit,      // an edit has changed the order of `block` and not written it back, see `edit_sync`
}

// What is wrong and where. The first thing found; what depends on it is not looked at.
Invalid :: struct {
	kind:  Invalid_Kind,
	value: Value_Id,    // NO_VALUE if it is about a block, its terminator, or a definition without a place
	block: Block_Id,    // the block of the value, or the one it is about, or NO_BLOCK
	arg:   int,         // which argument, if it is about one
	// For the last ones, the definition.
	place: Place_Kind,
	addr:  u64,
	site:  u64,
	reg:   arch.Reg_Id,
}

// See Value.site.
@(private = "file")
Instruction :: struct {
	addr, site: u64,
}

@(private = "file")
Made :: struct {
	value: Value_Id,
	by:    Instruction,
}

@(private = "file")
Checker :: struct {
	f:     ^Function,
	doms:  Dominators,
	index: []u32,  // per value, its position in the values of its block from 1 on; 1 for a phi, else 0
	known: []bool, // per place, whether there is such a definition
	unused: bool,  // whether a value was removed as nothing uses it
	// Of `validate_places`: the instructions of the function, and the values that have one as an origin.
	code:  map[Instruction]bool,
	made:  map[Made]bool,
	err:   Invalid,
}

// Checks all but whether the code has other register writes and calls than the table of places.
//
// Blocks that cannot be reached are allowed, as a pass can cut an edge. All rules hold in them, but two:
// that arguments dominate their uses, which says nothing there, and that no phi is trivial. In a loop
// without its way in, the only other value of a phi can be computed from the phi, and `replace` refuses
// that. Reachable code cannot use their values, except for a phi over an edge from them.
//
// Not checked: whether a value is the right one, and with it whether a load, store, call or exit has the
// latest memory. Any memory of the space that is computed before it will do. Also not the addresses of
// values, terminators and blocks, except where a place needs them, there must be none, or there are two;
// see the other two procedures. Nor the id of an Intrinsic, which case belongs to which successor, and
// whether a value has origins at all.
//
// Memory that cannot be had is not reported, as in `build`.
validate :: proc(f: ^Function) -> Invalid {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.allocator = virtual.arena_allocator(&scratch)

	if f.edit != nil && len(f.edit.changed) > 0 do return {kind = .Open_Edit, block = f.edit.changed[0]}

	// Each relies on those before it.
	c := Checker{f = f, index = make([]u32, len(f.values)), known = make([]bool, len(f.places))}
	_ = check_values(&c) &&
		check_lists(&c) &&
		check_terminators(&c) &&
		check_edges(&c) &&
		check_order(&c) &&
		check_users(&c) &&
		check_origins(&c) &&
		check_places(&c) &&
		check_definitions(&c)
	return c.err
}

// Compares the function with its code. `f` must be valid, and `s` and `fn` be what it was built from.
//
// - The places for register writes and calls are exactly those of the code: there is one for every
//   register that an instruction of `fn` writes, for its root register, and for every register after a
//   call, and the same for the instructions that a jump runs through, once for each such jump.
// - Where an instruction computes what it writes, the value of the place has that instruction as an origin.
// - Every value that an instruction made, and every origin, has an instruction of the code.
// - A computed jump has the `through` that `fn` has for it.
//
// All that goes for each function that the passes leave behind, too. They cannot add or remove places
// other than by marking them. A marked place needs its definition as well; it is there also if the pass
// has removed the code or made it unreachable, as `s` and `fn` stay as they were. `replace` takes the
// origins of a value and its places to the same other value. A value can go to another block, and a block
// can get the terminator of the next one, but the addresses go with them. If a pass decides a Switch,
// the block has no computed jump any more, and no `through`. If it then joins the block with the one for
// any other target, it must give that jump the `through` of the switch.
//
// This does not show that a place leads to the right value. `validate` knows that only for phis, and
// here nothing is known of what is merely copied, like a constant or another register.
validate_places :: proc(f: ^Function, s: ^blocks.Store, fn: ^functions.Function) -> Invalid {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.allocator = virtual.arena_allocator(&scratch)

	c := Checker{f = f, known = make([]bool, len(f.places)), code = make(map[Instruction]bool), made = make(map[Made]bool)}
	_ = check_code(&c, s, fn)
	return c.err
}

// Checks where the values stand in a valid function that is as `build` has made it. That is no rule for
// later ones: a pass can move a value, join a block with the next one, so that another jump ends it, or
// give a value the origins of another.
//
// - A value stands in the block with its instruction. If that is shared code, the block ends with the
//   jump that it runs for.
// - Its origins are this instruction and no others.
validate_built :: proc(f: ^Function) -> Invalid {
	c := Checker{f = f}
	_ = check_built(&c)
	return c.err
}

@(private = "file")
fail :: proc(c: ^Checker, err: Invalid) -> bool {
	c.err = err
	return false
}

@(private)
is_live :: proc(f: ^Function, id: Value_Id) -> bool {
	return int(id) < len(f.values) && f.values[id].kind != .None && f.values[id].kind != .Removed
}

// --- values -------------------------------------------------------------------------------------

@(private = "file")
Shape :: struct {
	type:  Type,
	bits:  u8, // for an argument, 0 is any width
	space: arch.Space_Id,
}

@(private = "file")
memory :: proc(space: arch.Space_Id) -> Shape { return {type = .Memory, space = space} }
@(private = "file")
wide :: proc(bits: u8) -> Shape { return {type = .Bits, bits = bits} }

@(private = "file")
shape_of :: proc(v: Value) -> Shape {
	return {type = v.type, bits = v.bits, space = v.type == .Memory ? v.space : 0}
}

@(private = "file")
shape_of_var :: proc(f: ^Function, var: int) -> Shape {
	v := f.vars[var]
	return v.reg == REG_NONE ? memory(v.space) : wide(f.arch.registers[v.reg].bits)
}

// `at` says whose argument it is, one that is known to be live.
@(private = "file")
check_arg :: proc(c: ^Checker, at: Invalid, list: []Value_Id, i: int, want: Shape) -> bool {
	at := at
	at.arg = i
	got := shape_of(c.f.values[list[i]])
	switch {
	case got.type != want.type:                      at.kind = .Wrong_Type
	case got.space != want.space:                    at.kind = .Wrong_Space
	case want.bits != 0 && got.bits != want.bits:    at.kind = .Wrong_Width
	case:                                            return true
	}
	return fail(c, at)
}

@(private = "file")
check_live :: proc(c: ^Checker, at: Invalid, list: []Value_Id) -> bool {
	at := at
	at.kind = .Dead_Argument
	for arg, i in list {
		at.arg = i
		if !is_live(c.f, arg) do return fail(c, at)
	}
	return true
}

// The arguments of a call or exit from `first` on are all variables from `var` on.
@(private = "file")
check_state :: proc(c: ^Checker, at: Invalid, list: []Value_Id, first, var: int) -> bool {
	for i in first ..< len(list) do check_arg(c, at, list, i, shape_of_var(c.f, var + i - first)) or_return
	return true
}

@(private = "file")
check_values :: proc(c: ^Checker) -> bool {
	f := c.f
	followed := make([]int, len(f.values)) // by which removed value
	constants := 0
	if len(f.values) == 0 do return fail(c, {kind = .Bad_Value, block = NO_BLOCK})
	if v := &f.values[0]; v.kind != .None || v.type != .None || v.bits != 0 || v.reg != REG_NONE || v.args != {} || v.n_args != 0 || v.users != 0 || v.block != NO_BLOCK {
		return fail(c, {kind = .Bad_Value, block = v.block})
	}
	for i in 1 ..< len(f.values) {
		id, v := Value_Id(i), &f.values[i]
		at := Invalid{value = id, block = v.block}
		if v.kind == .Removed {
			at.kind = .Bad_Removed
			if v.users != 0 || !v.no_addr || v.addr != 0 || v.site != 0 do return fail(c, at)
			if v.args[0] == NO_VALUE do c.unused = true
			// `resolve` would not come back from a circle.
			for to := id; to != NO_VALUE && !is_live(f, to); to = f.values[to].args[0] {
				if int(to) >= len(f.values) || followed[to] == i do return fail(c, at)
				if followed[to] != 0 do break // was fine
				followed[to] = i
			}
			continue
		}
		check_value(c, at, v) or_return
		if v.kind == .Const do constants += 1
	}
	if constants != len(f.consts) do return fail(c, {kind = .Bad_Constant, block = NO_BLOCK})
	return true
}

@(private = "file")
check_value :: proc(c: ^Checker, at: Invalid, v: ^Value) -> bool {
	f := c.f
	bad := at
	bad.kind = .Bad_Value
	switch v.type {
	case .None:   if v.kind != .Call && v.kind != .Intrinsic && v.kind != .Ordered_Write do return fail(c, bad)
	case .Bits:   if v.bits == 0 || v.bits > 64 do return fail(c, bad)
	case .Memory: // the space is looked at below
	}
	if v.type != .Bits && v.bits != 0 do return fail(c, bad)
	if v.reg != REG_NONE { // so not for a memory, which has no bits
		if int(v.reg) >= len(f.arch.registers) || f.arch.registers[v.reg].bits != v.bits do return fail(c, bad)
	}

	if (v.kind == .Const) != (v.block == NO_BLOCK) || (v.block != NO_BLOCK && int(v.block) >= len(f.blocks)) {
		bad.kind = .Wrong_Block
		return fail(c, bad)
	}

	// Whether an instruction made it, see Value.no_addr. An Op without one can only be a piece.
	may, must: bool
	#partial switch v.kind {
	case .Const, .Entry, .Phi: may, must = true, true
	case .Op:                  may = v.code == .Extract
	}
	if (v.no_addr && (!may || v.addr != 0)) || (must && !v.no_addr) do return fail(c, bad)
	if v.site != v.addr && (v.no_addr || v.kind == .Call) {
		bad.kind = .Bad_Site
		return fail(c, bad)
	}

	list := args(f, at.value)
	n := 0
	switch v.kind {
	case .None, .Removed, .Const, .Entry:
	case .Phi:       n = len(f.blocks[v.block].preds)
	case .Call:      n = 1 + len(f.vars)
	case .Intrinsic: n = len(f.arch.spaces)
	case .Ordered_Write: n = 1 + len(f.arch.spaces)
	case .Result:    n = 1
	case .Op:
		n = operand_count(v.code)
		if n < 0 {
			bad.kind = .Bad_Operation
			return fail(c, bad)
		}
		if (v.code == .Add || v.code == .Sub) && v.n_args == 3 do n = 3
	}
	if int(v.n_args) != n || len(list) != n {
		bad.kind = .Argument_Count
		return fail(c, bad)
	}
	check_live(c, at, list) or_return

	switch v.kind {
	case .None, .Removed:
		return fail(c, bad)
	case .Const:
		if v.type != .Bits do return fail(c, bad)
		if v.imm &~ ir.mask(v.bits) != 0 || f.consts[{v.imm, v.bits}] != at.value {
			bad.kind = .Bad_Constant
			return fail(c, bad)
		}
	case .Entry, .Phi, .Result:
		if v.kind == .Phi && v.imm == NO_VAR {
			if v.type != .Bits || v.reg != REG_NONE do return fail(c, bad)
			for i in 0 ..< n do check_arg(c, at, list, i, shape_of(v^)) or_return
			break
		}
		if v.imm >= u64(len(f.vars)) || shape_of(v^) != shape_of_var(f, int(v.imm)) do return fail(c, bad)
		if v.reg != f.vars[v.imm].reg do return fail(c, bad)
		if v.kind == .Phi do for i in 0 ..< n do check_arg(c, at, list, i, shape_of(v^)) or_return
		if v.kind == .Result do check_arg(c, at, list, 0, {}) or_return // a Call, Intrinsic or Ordered_Write
	case .Call:
		if v.type != .None do return fail(c, bad)
		check_arg(c, at, list, 0, wide(f.arch.code_bits)) or_return
		check_state(c, at, list, 1, 0) or_return
	case .Intrinsic:
		if v.type != .None do return fail(c, bad)
		check_state(c, at, list, 0, space_var(f, 0)) or_return
	case .Ordered_Write:
		if v.type != .None || !orders_memory(f, v.imm) do return fail(c, bad)
		check_arg(c, at, list, 0, shape_of_var(f, int(v.imm))) or_return
		check_state(c, at, list, 1, space_var(f, 0)) or_return
	case .Op:
		check_op(c, at, v, list) or_return
	}
	return true
}

// Whether the variable is a register that has, or is, one whose writes order memory accesses.
@(private = "file")
orders_memory :: proc(f: ^Function, var: u64) -> bool {
	if var >= u64(space_var(f, 0)) do return false
	for r, i in f.arch.registers {
		if r.write_orders_memory && arch.root_of(f.arch, arch.Reg_Id(i)) == f.vars[var].reg do return true
	}
	return false
}

// How many operands an operation has, without the carry in; -1 if it makes no value.
@(private = "file")
operand_count :: proc(code: ir.Op_Code) -> int {
	#partial switch code {
	case .Invalid, .Copy, .Branch, .Jump, .Intrinsic:         return -1
	case .Undefined:                                          return 0
	case .Not, .Neg, .ZExt, .SExt, .Extract, .Carry, .Overflow: return 1
	case .Store:                                              return 3 // with the memory
	}
	return 2
}

// What is wrong with an operation that is not in the function yet, but for its place and what `check_value` knows
// about addresses and names.
@(private)
check_operation :: proc(f: ^Function, v: Value, list: []Value_Id) -> Invalid_Kind {
	v := v
	c := Checker{f = f}
	n := operand_count(v.code)
	if n < 0 do return .Bad_Operation
	if len(list) != n && !((v.code == .Add || v.code == .Sub) && len(list) == 3) do return .Argument_Count
	if v.type == .Bits && (v.bits == 0 || v.bits > 64) do return .Bad_Value
	_ = check_live(&c, {}, list) && check_op(&c, {}, &v, list)
	return c.err.kind
}

// The same rules as in ir.validate. The arguments are as many as they should be, and live.
@(private = "file")
check_op :: proc(c: ^Checker, at: Invalid, v: ^Value, list: []Value_Id) -> bool {
	f := c.f
	bad := at
	bad.kind = .Bad_Value
	if (v.type == .Memory) != (v.code == .Store) do return fail(c, bad)
	arg_bits := len(list) > 0 ? f.values[list[0]].bits : 0

	#partial switch v.code {
	case .Undefined:
	case .Load, .Store:
		if int(v.space) >= len(f.arch.spaces) || v.bits % 8 != 0 do return fail(c, bad)
		check_arg(c, at, list, 0, memory(v.space)) or_return
		check_arg(c, at, list, 1, wide(f.arch.spaces[v.space].addr_bits)) or_return
		if v.code == .Load do break
		check_arg(c, at, list, 2, wide(0)) or_return
		if f.values[list[2]].bits % 8 != 0 {
			bad.kind, bad.arg = .Wrong_Width, 2
			return fail(c, bad)
		}
	case .Not, .Neg:
		check_arg(c, at, list, 0, wide(v.bits)) or_return
	case .ZExt, .SExt:
		check_arg(c, at, list, 0, wide(0)) or_return
		if arg_bits >= v.bits {
			bad.kind = .Wrong_Width
			return fail(c, bad)
		}
	case .Extract:
		check_arg(c, at, list, 0, wide(0)) or_return
		if v.imm > 64 || v.imm + u64(v.bits) > u64(arg_bits) {
			bad.kind = .Out_Of_Range
			return fail(c, bad)
		}
	case .Carry, .Overflow:
		if v.bits != 1 do return fail(c, bad)
		asked := f.values[list[0]]
		switch {
		case asked.kind != .Op || (asked.code != .Add && asked.code != .Sub): bad.kind = .Not_Add_Or_Sub
		case v.code == .Carry && (v.imm < 1 || v.imm > u64(arg_bits)):        bad.kind = .Out_Of_Range
		case v.code == .Overflow && arg_bits < 2:                             bad.kind = .Wrong_Width
		case: return true
		}
		return fail(c, bad)
	case .Concat:
		for i in 0 ..< 2 do check_arg(c, at, list, i, wide(0)) or_return
		if int(arg_bits) + int(f.values[list[1]].bits) != int(v.bits) do return fail(c, bad)
	case:
		check_arg(c, at, list, 0, wide(ir.is_compare(v.code) ? 0 : v.bits)) or_return
		check_arg(c, at, list, 1, wide(ir.is_shift(v.code) ? 0 : arg_bits)) or_return
		if ir.is_compare(v.code) && v.bits != 1 do return fail(c, bad)
		if len(list) == 3 do check_arg(c, at, list, 2, wide(1)) or_return
	}
	return true
}

// --- blocks -------------------------------------------------------------------------------------

// Every value is in the one block it says, and what belongs to all variables is there for each.
@(private = "file")
check_lists :: proc(c: ^Checker) -> bool {
	f := c.f
	if len(f.blocks) == 0 do return fail(c, {kind = .No_Terminator, block = NO_BLOCK})
	n_vars := len(f.vars)
	results := make([]int, len(f.values)) // of a Call, Intrinsic or Ordered_Write
	for b, i in f.blocks {
		at := Invalid{block = Block_Id(i)}
		var := -1
		for id in b.phis {
			at.value = id
			check_member(c, at, 1) or_return
			v := f.values[id]
			no_var := v.imm == NO_VAR // these are in any order
			if v.kind != .Phi do at.kind = .Misplaced_Phi
			else if !no_var && int(v.imm) <= var do at.kind = .Phi_Order
			if at.kind != .None do return fail(c, at)
			var = no_var ? max(int) : int(v.imm)
		}
		entries := 0
		// Entry and Result are what the registers of the machine hold when the interpreter comes to them,
		// and a call changes these. An intrinsic, a load or a store does not, and the result of an ordered write
		// comes from its argument.
		last_call := NO_VALUE
		for id, k in b.values {
			at.value = id
			check_member(c, at, u32(k) + 1) or_return
			v := f.values[id]
			#partial switch v.kind {
			case .Phi:
				at.kind = .Misplaced_Phi
			case .Entry:
				if i != 0 || int(v.imm) != entries || last_call != NO_VALUE do at.kind = .Bad_Entry
				entries += 1
			case .Call:
				last_call = id
			case .Result:
				of := &f.values[v.args[0]]
				if of.block != at.block || int(v.imm) != result_var(f, of, results[v.args[0]]) do at.kind = .Bad_Result
				if of.kind == .Call && v.args[0] != last_call do at.kind = .Bad_Result
				results[v.args[0]] += 1
			}
			if at.kind != .None do return fail(c, at)
		}
		if i == 0 && entries != n_vars do return fail(c, {kind = .Bad_Entry})
	}
	for v, i in f.values {
		at := Invalid{value = Value_Id(i), block = v.block}
		#partial switch v.kind {
		case .None, .Removed, .Const:
			continue
		case .Call:
			if results[i] != n_vars do at.kind = .Bad_Result
		case .Intrinsic:
			if results[i] != len(f.arch.spaces) do at.kind = .Bad_Result
		case .Ordered_Write:
			if results[i] != 1 + len(f.arch.spaces) do at.kind = .Bad_Result
		}
		if c.index[i] == 0 do at.kind = .Wrong_Block
		if at.kind != .None do return fail(c, at)
	}
	return true
}

@(private = "file")
check_member :: proc(c: ^Checker, at: Invalid, index: u32) -> bool {
	if !is_live(c.f, at.value) || c.f.values[at.value].block != at.block || c.index[at.value] != 0 {
		at := at
		at.kind = .Wrong_Block
		return fail(c, at)
	}
	c.index[at.value] = index
	return true
}

@(private = "file")
check_terminators :: proc(c: ^Checker) -> bool {
	f := c.f
	unknown := false
	cases_met := make(map[u64]bool)
	for &b, i in f.blocks {
		at := Invalid{block = Block_Id(i)}
		t := &b.term
		bad_block := false
		switch b.kind {
		case .Code:
		case .Entry: bad_block = i != 0
		case .Rest:  bad_block = i == 0 || len(b.preds) > 1 // none if a pass has decided the branch
		case .Exit:  bad_block = i == 0 || t.kind != .Exit
		}
		if bad_block || (i == 0 && b.addr != f.entry) {
			at.kind = .Bad_Block
			return fail(c, at)
		}
		succs, n_args, cases := 0, 0, 0
		switch t.kind {
		case .None:
			at.kind = .No_Terminator
			return fail(c, at)
		case .Goto:   succs = 1
		case .Branch: succs, n_args = 2, 1
		case .Switch:
			cases, n_args = max(len(t.cases), 1), 1
			succs = len(t.succs) == cases + 1 ? cases + 1 : cases
		case .Exit:   n_args = 1 + len(f.vars)
		case .No_Return:
			calls := 0
			for id in b.values do if f.values[id].kind == .Call do calls += 1
			if calls == 0 do at.kind = .Bad_Terminator
		}
		if len(t.succs) != succs || len(t.args) != n_args || len(t.cases) != cases do at.kind = .Bad_Terminator
		if (t.kind == .Exit) != (t.exit != .None) do at.kind = .Bad_Exit
		if t.through != nil && t.kind != .Switch && t.exit != .Unknown_Jump do at.kind = .Bad_Terminator
		if len(t.cases) > 0 do clear(&cases_met) // which takes as long as the largest switch
		for target in t.cases {
			if target in cases_met do at.kind = .Bad_Terminator
			cases_met[target] = true
		}
		if at.kind != .None do return fail(c, at)

		check_live(c, at, t.args) or_return
		#partial switch t.kind {
		case .Branch:
			check_arg(c, at, t.args, 0, wide(1)) or_return
		case .Switch:
			check_arg(c, at, t.args, 0, wide(f.arch.code_bits)) or_return
		case .Exit:
			check_arg(c, at, t.args, 0, wide(f.arch.code_bits)) or_return
			check_state(c, at, t.args, 1, 0) or_return
			switch t.exit {
			case .None, .Return:
			case .Unknown_Jump:
				unknown = true
			case .Not_Lifted, .Tail_Call:
				if t.exit == .Not_Lifted do unknown = true
				if f.values[t.args[0]].kind != .Const {
					at.kind = .Bad_Exit
					return fail(c, at)
				}
			}
		}
	}
	if unknown != f.unknown_exit do return fail(c, {kind = .Unknown_Exit, block = NO_BLOCK})
	return true
}

@(private = "file")
check_edges :: proc(c: ^Checker) -> bool {
	f := c.f
	first := make([]int, len(f.blocks) + 1) // of its successors in `met`
	for b, i in f.blocks {
		first[i + 1] = first[i] + len(b.term.succs)
		for to in b.term.succs do if int(to) >= len(f.blocks) do return fail(c, {kind = .Bad_Edge, block = Block_Id(i)})
		if b.term.kind == .Switch && len(b.term.succs) > len(b.term.cases) {
			other := b.term.succs[len(b.term.cases)]
			if f.blocks[other].term.exit != .Unknown_Jump do return fail(c, {kind = .Bad_Terminator, block = Block_Id(i)})
		}
	}
	met := make([]bool, first[len(f.blocks)])
	for b, i in f.blocks {
		bad := Invalid{kind = .Bad_Edge, block = Block_Id(i)}
		if i == 0 && len(b.preds) != 0 do return fail(c, bad)
		for p in b.preds {
			if int(p.block) >= len(f.blocks) || int(p.slot) >= len(f.blocks[p.block].term.succs) do return fail(c, bad)
			edge := first[p.block] + int(p.slot)
			if f.blocks[p.block].term.succs[p.slot] != Block_Id(i) || met[edge] do return fail(c, bad)
			met[edge] = true
		}
	}
	for b, i in f.blocks {
		for k in 0 ..< len(b.term.succs) do if !met[first[i] + k] do return fail(c, {kind = .Bad_Edge, block = Block_Id(i)})
	}
	return true
}

// Trivial phis, and that values are computed before they are used.
@(private = "file")
check_order :: proc(c: ^Checker) -> bool {
	f := c.f
	c.doms = find_dominators(f)
	for b, i in f.blocks {
		if c.doms.rank[i] == 0 do continue // see `validate`
		at := Invalid{block = Block_Id(i)}
		for id in b.phis {
			at.value = id
			other := NO_VALUE
			several := false
			for arg in args(f, id) {
				if arg == id || arg == other do continue
				if other != NO_VALUE do several = true
				other = arg
			}
			if !several {
				at.kind = .Trivial_Phi
				return fail(c, at)
			}
		}
	}
	for &b, i in f.blocks {
		if c.doms.rank[i] == 0 do continue
		at := Invalid{kind = .Not_Dominated, block = Block_Id(i)}
		for id in b.phis {
			at.value = id
			for arg, k in args(f, id) {
				at.arg = k
				from := b.preds[k].block
				if c.doms.rank[from] != 0 && !is_computed(c, arg, from, max(u32)) do return fail(c, at)
			}
		}
		for id in b.values {
			at.value = id
			for arg, k in args(f, id) {
				at.arg = k
				if !is_computed(c, arg, at.block, c.index[id]) do return fail(c, at)
			}
		}
		at.value = NO_VALUE
		for arg, k in b.term.args {
			at.arg = k
			if !is_computed(c, arg, at.block, max(u32)) do return fail(c, at)
		}
	}
	return true
}

// Whether a value is there before position `index` of a reachable block.
@(private = "file")
is_computed :: proc(c: ^Checker, id: Value_Id, block: Block_Id, index: u32) -> bool {
	v := c.f.values[id]
	if v.kind == .Const do return true
	if v.block == block do return v.kind == .Phi || c.index[id] < index
	return dominates(&c.doms, v.block, block)
}

// --- side tables --------------------------------------------------------------------------------

@(private = "file")
check_users :: proc(c: ^Checker) -> bool {
	f := c.f
	met := make([]bool, len(f.uses))
	for v, i in f.values {
		bad := Invalid{kind = .Bad_Users, value = Value_Id(i), block = v.block}
		prev: u32
		// Ends, as a use has only one `prev`. One from before `first` wraps around.
		for at := v.users; at != 0; at = f.uses[at].next {
			if int(at) >= len(f.uses) || f.uses[at].prev != prev do return fail(c, bad)
			prev = at
			list, first := arguments_of(f, f.uses[at].user)
			if int(at - first) >= len(list) || list[at - first] != Value_Id(i) do return fail(c, bad)
			met[at] = true
		}
	}
	// With this every argument is in the list of its value.
	all_met :: proc(f: ^Function, met: []bool, user: User) -> (arg: int, ok: bool) {
		list, first := arguments_of(f, user)
		for i in 0 ..< len(list) {
			at := int(first) + i
			if at >= len(met) || !met[at] || f.uses[at].user != user do return i, false
		}
		return 0, true
	}
	for v, i in f.values {
		if arg, ok := all_met(f, met, User(i)); !ok do return fail(c, {kind = .Bad_Users, value = Value_Id(i), block = v.block, arg = arg})
	}
	for _, i in f.blocks {
		if arg, ok := all_met(f, met, User(i) | TERMINATOR); !ok do return fail(c, {kind = .Bad_Users, block = Block_Id(i), arg = arg})
	}
	for u, i in f.uses {
		if !met[i] || facts.basis_exists(&f.bases, u.basis) do continue
		id, block, is_val := user_value(u.user)
		_, first := arguments_of(f, u.user)
		return fail(c, {kind = .Bad_Basis, value = id, block = is_val ? f.values[id].block : block, arg = i - int(first)})
	}
	return true
}

// Nothing if there is no such user.
@(private = "file")
arguments_of :: proc(f: ^Function, user: User) -> (list: []Value_Id, first: u32) {
	id, block, is_val := user_value(user)
	if is_val {
		if !is_live(f, id) do return
		return args(f, id), f.values[id].first_use
	}
	if int(block) >= len(f.blocks) do return
	t := f.blocks[block].term
	return t.args, t.first_use
}

@(private = "file")
check_origins :: proc(c: ^Checker) -> bool {
	f := c.f
	if len(f.meta) != len(f.values) do return fail(c, {kind = .Bad_Meta, block = NO_BLOCK})
	met := make([]bool, len(f.origins))
	n := 0
	for m, i in f.meta {
		v := f.values[i]
		bad := Invalid{kind = .Bad_Origin, value = Value_Id(i), block = v.block}
		if !facts.basis_exists(&f.bases, m.basis) || (m.basis != 0 && (v.kind != .Removed || v.args[0] == NO_VALUE)) {
			return fail(c, {kind = .Bad_Basis, value = bad.value, block = bad.block})
		}
		// values[0] has those of the values that nothing uses.
		if m.origins != 0 && !(i == 0 ? c.unused : is_live(f, bad.value)) do return fail(c, bad)
		for at := m.origins; at != 0; at = f.origins[at].next {
			if int(at) >= len(f.origins) || met[at] do return fail(c, bad)
			met[at] = true
			n += 1
			o := f.origins[at]
			bad.addr, bad.site, bad.reg = o.addr, o.site, o.reg
			if int(o.offset) + int(o.bits) > (i == 0 ? 64 : int(v.bits)) do return fail(c, bad)
			if o.reg != REG_NONE && int(o.reg) >= len(f.arch.registers) do return fail(c, bad)
		}
	}
	if n != len(f.origins) - 1 do return fail(c, {kind = .Bad_Origin, block = NO_BLOCK})
	return true
}

@(private = "file")
about :: proc(f: ^Function, kind: Invalid_Kind, p: Place) -> Invalid {
	block := int(p.value) < len(f.values) ? f.values[p.value].block : NO_BLOCK
	return {kind = kind, value = p.value, block = block, place = p.kind, addr = p.addr, site = p.site, reg = p.reg}
}

// Every place by itself, and the lists of places.
@(private = "file")
check_places :: proc(c: ^Checker) -> bool {
	f := c.f
	for i in 1 ..< len(f.places) {
		p := f.places[i]
		if i > 1 && !place_less(f.places[i - 1], p) do return fail(c, about(f, .Place_Order, p))
		if int(p.reg) >= len(f.arch.registers) do return fail(c, about(f, .Bad_Place, p))
		if p.site != p.addr && p.kind != .Write do return fail(c, about(f, .Bad_Site, p))
		if !facts.basis_exists(&f.bases, p.basis) || (p.basis != 0 && p.gone != .None) do return fail(c, about(f, .Bad_Basis, p))
		if p.gone != .None {
			if p.value != NO_VALUE || (p.gone == .Unused && !c.unused) do return fail(c, about(f, .Bad_Place, p))
			continue
		}
		if !is_live(f, p.value) do return fail(c, about(f, .Dead_Place, p))
		v := f.values[p.value]
		if p.bits != f.arch.registers[p.reg].bits || int(p.offset) + int(p.bits) > int(v.bits) do return fail(c, about(f, .Bad_Place, p))
	}
	met := make([]bool, len(f.places))
	for m, i in f.meta {
		for at := m.places; at != 0; at = f.places[at].next {
			if i == 0 || int(at) >= len(f.places) || int(f.places[at].value) != i || met[at] {
				return fail(c, {kind = .Place_List, value = Value_Id(i), block = f.values[i].block})
			}
			met[at] = true
		}
	}
	for i in 1 ..< len(f.places) {
		if !met[i] && f.places[i].gone == .None do return fail(c, about(f, .Place_List, f.places[i]))
	}
	return true
}

// Looks up the place of a definition that there is. `computed`: its value has the instruction as an origin.
@(private = "file")
expect_place :: proc(c: ^Checker, kind: Place_Kind, addr, site: u64, reg: arch.Reg_Id, phi := NO_VALUE, computed := false) -> bool {
	p, found := find_place(c.f, kind, addr, reg, site)
	if !found || (phi != NO_VALUE && p.value != phi) {
		return fail(c, {kind = .Missing_Place, value = phi, block = phi == NO_VALUE ? NO_BLOCK : c.f.values[phi].block, place = kind, addr = addr, site = site, reg = reg})
	}
	if computed && p.gone == .None && (Made{p.value, {addr, site}}) not_in c.made do return fail(c, about(c.f, .Bad_Place, p^))
	c.known[mem.ptr_sub(p, &c.f.places[0])] = true
	return true
}

// `unless_gone`: of these kinds, a place that a pass has marked needs no definition.
@(private = "file")
expect_no_other_place :: proc(c: ^Checker, kinds: bit_set[Place_Kind], unless_gone: bit_set[Place_Kind] = {}) -> bool {
	for p, i in c.f.places {
		if i == 0 || p.kind not_in kinds || c.known[i] || (p.gone != .None && p.kind in unless_gone) do continue
		return fail(c, about(c.f, .Unexpected_Place, p))
	}
	return true
}

// The places of definitions that the function itself shows.
@(private = "file")
check_definitions :: proc(c: ^Checker) -> bool {
	f := c.f
	registers := f.vars[:space_var(f, 0)]
	for r in registers do expect_place(c, .Entry, f.entry, f.entry, r.reg) or_return
	for v, i in f.values {
		#partial switch v.kind {
		case .Phi:
			start := f.blocks[v.block].addr
			if v.imm == NO_VAR do check_joined_phi(c, Value_Id(i)) or_return
			else if v.type == .Bits do expect_place(c, .Phi, start, start, f.vars[v.imm].reg, Value_Id(i)) or_return
		case .Call:
			for r in registers do expect_place(c, .Call_Result, v.addr, v.addr, r.reg) or_return
		}
	}
	return expect_no_other_place(c, {.Entry, .Phi, .Call_Result}, unless_gone = {.Phi, .Call_Result})
}

// The places of phis that a phi of no variable stands for are those of its block, and no two have the same bits.
@(private = "file")
check_joined_phi :: proc(c: ^Checker, id: Value_Id) -> bool {
	f := c.f
	taken: u64
	for at := f.meta[id].places; at != 0; at = f.places[at].next {
		p := f.places[at]
		if p.kind != .Phi do continue // what the program writes can be all or any part of the phi
		if p.addr != f.blocks[f.values[id].block].addr || f.vars[f.var_of[p.reg]].reg != p.reg do return fail(c, about(f, .Unexpected_Place, p))
		bits := ir.mask(p.bits) << p.offset
		if taken & bits != 0 do return fail(c, about(f, .Bad_Place, p))
		taken |= bits
		c.known[at] = true
	}
	return true
}

// Which registers one instruction writes, their roots with them, and whether it has computed what they hold
// after it. Then `build` gives that value the instruction as an origin. A mere copy gets none.
@(private = "file")
writes_of :: proc(f: ^Function, ops: []ir.Op) -> map[arch.Reg_Id]bool {
	regs := make(map[arch.Reg_Id]bool)
	temps := make(map[u16]bool)
	is_part :: proc(f: ^Function, reg: arch.Reg_Id) -> bool {
		return f.arch.registers[reg].bits != f.arch.registers[arch.root_of(f.arch, reg)].bits
	}
	for op in ops {
		computed := op.code != .Copy
		#partial switch op.a.kind {
		case .Temp: computed ||= temps[op.a.index]
		case .Reg:  computed ||= is_part(f, op.a.reg) || regs[arch.root_of(f.arch, op.a.reg)] // a part is taken out of the root
		}
		if op.dst.kind == .Temp do temps[op.dst.index] = computed
		if op.dst.kind != .Reg do continue
		reg := op.dst.reg
		root := arch.root_of(f.arch, reg)
		// Such a write is a value of its own, which the register then holds.
		for r, i in f.arch.registers do if r.write_orders_memory && arch.write_changes(f.arch, reg, arch.Reg_Id(i)) do computed = true
		// A part is put together with the rest of the root. What was written to another part before it is a piece of that
		// now.
		whole := computed || is_part(f, reg)
		for other in regs do if arch.root_of(f.arch, other) == root do regs[other] = whole
		regs[root] = whole
		regs[reg] = computed
	}
	return regs
}

@(private = "file")
check_code :: proc(c: ^Checker, s: ^blocks.Store, fn: ^functions.Function) -> bool {
	f := c.f
	through := make(map[u64]u64) // by the address of the jump
	for idx in fn.instrs do c.code[{s.instrs[idx].addr, s.instrs[idx].addr}] = true
	for blk in fn.blocks {
		if len(blk.through) == 0 do continue
		site := s.instrs[blk.instrs[len(blk.instrs) - 1]].addr
		for idx in blk.through do c.code[{s.instrs[idx].addr, site}] = true
		through[site] = s.instrs[blk.through[0]].addr
	}

	for v, i in f.values {
		at := Invalid{value = Value_Id(i), block = v.block, addr = v.addr, site = v.site}
		if !v.no_addr && v.kind != .None && (Instruction{v.addr, v.site}) not_in c.code {
			at.kind = .Bad_Site
			return fail(c, at)
		}
		for k := f.meta[i].origins; k != 0; k = f.origins[k].next {
			o := f.origins[k]
			by := Instruction{o.addr, o.site}
			c.made[{at.value, by}] = true
			if by in c.code || by == (Instruction{f.entry, f.entry}) do continue // the entry values are from there, also if it cannot be lifted
			at.kind, at.addr, at.site, at.reg = .Bad_Origin, o.addr, o.site, o.reg
			return fail(c, at)
		}
	}

	expect_writes :: proc(c: ^Checker, s: ^blocks.Store, idx: u32, site: u64) -> bool {
		ops := blocks.instr_ops(s, idx)
		writes := writes_of(c.f, ops)
		for op in ops {
			if op.dst.kind != .Reg do continue
			for reg in ([2]arch.Reg_Id{op.dst.reg, arch.root_of(c.f.arch, op.dst.reg)}) {
				expect_place(c, .Write, s.instrs[idx].addr, site, reg, computed = writes[reg]) or_return
			}
		}
		return true
	}
	for idx in fn.instrs do expect_writes(c, s, idx, s.instrs[idx].addr) or_return
	for blk in fn.blocks {
		last := blk.instrs[len(blk.instrs) - 1]
		site := s.instrs[last].addr
		for idx in blk.through do expect_writes(c, s, idx, site) or_return
		ops := blocks.instr_ops(s, last)
		if len(ops) == 0 do continue
		op := ops[len(ops) - 1]
		if op.code != .Jump || op.hint != .Call do continue
		if ir.is_const(op.a) && blk.call == nil do continue // only reserves stack, see blocks.flow_in
		for r in f.vars[:space_var(f, 0)] do expect_place(c, .Call_Result, site, site, r.reg) or_return
	}
	for b, i in f.blocks {
		// The block for any other target of a switch comes after the shared code.
		is_computed := b.term.kind == .Switch || b.term.exit == .Unknown_Jump
		want: Maybe(u64)
		if first, ok := through[b.term.addr]; ok && is_computed && b.kind != .Exit do want = first
		if b.term.through != want do return fail(c, {kind = .Bad_Terminator, block = Block_Id(i), addr = b.term.addr})
	}
	return expect_no_other_place(c, {.Write, .Call_Result})
}

@(private = "file")
check_built :: proc(c: ^Checker) -> bool {
	f := c.f
	for v, i in f.values {
		if v.kind == .None || v.kind == .Removed do continue
		at := Invalid{value = Value_Id(i), block = v.block, addr = v.addr, site = v.site}
		if !v.no_addr {
			b := &f.blocks[v.block]
			if v.site != v.addr ? v.site != b.term.addr : v.addr < b.addr || v.addr > b.term.addr {
				at.kind = .Bad_Site
				return fail(c, at)
			}
		}
		from := v.kind == .Entry ? Instruction{f.entry, f.entry} : {v.addr, v.site}
		for k := f.meta[i].origins; k != 0; k = f.origins[k].next {
			o := f.origins[k]
			if (Instruction{o.addr, o.site}) == from && (!v.no_addr || v.kind == .Entry) do continue
			at.kind, at.addr, at.site, at.reg = .Bad_Origin, o.addr, o.site, o.reg
			return fail(c, at)
		}
	}
	return true
}
