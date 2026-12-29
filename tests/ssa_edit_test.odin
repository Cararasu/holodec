package tests

import "core:fmt"
import "core:log"
import "core:math/rand"
import "core:mem"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"
import "../src/arch"
import "../src/avr"
import "../src/blocks"
import "../src/facts"
import "../src/functions"
import "../src/ir"
import "../src/loader"
import "../src/session"
import "../src/ssa"

// Inserting and removing values of an SSA form, see src/ssa/insert.odin. The rules of the validator for what is
// removed are with its others in ssa_build_test.odin.

@(private = "file")
A :: arch.Reg_Id(0) // 32 bits
@(private = "file")
B :: arch.Reg_Id(1)
@(private = "file")
C :: arch.Reg_Id(2)
@(private = "file")
D :: arch.Reg_Id(3)
@(private = "file")
Z :: arch.Reg_Id(4) // a flag
@(private = "file")
SP :: arch.Reg_Id(5) // 16 bits
@(private = "file")
N_REGISTERS :: 6

@(private = "file")
DATA :: arch.Space_Id(1)

@(private = "file")
fake_registers := [N_REGISTERS]arch.Register{
	{"a", 32, arch.REG_NONE, 0, false, false},
	{"b", 8, arch.REG_NONE, 0, false, false},
	{"c", 8, arch.REG_NONE, 0, false, false},
	{"d", 8, arch.REG_NONE, 0, false, false},
	{"z", 1, arch.REG_NONE, 0, false, false},
	{"sp", 16, arch.REG_NONE, 0, false, false},
}

@(private = "file")
fake_spaces := [?]arch.Memory_Space{{name = "code", addr_bits = 16}, {name = "data", addr_bits = 16}}

// Instructions from START on, one per address, each a list of operations.
@(private = "file")
Code :: [][]ir.Op
@(private = "file")
START :: u64(0x10)

@(private = "file")
Case :: struct {
	code: Code,
	arch: arch.Architecture,
	fe:   blocks.Frontend,
	s:    blocks.Store,
	fs:   facts.Store,
	fn:   functions.Function,
	f:    ^ssa.Function,
}

@(private = "file")
fake_lift :: proc(fe: ^blocks.Frontend, addr: u64, b: ^ir.Builder, text: ^strings.Builder) -> (size: u32, ok: bool) {
	code := (^Case)(fe.user).code
	if addr < START || addr >= START + u64(len(code)) do return 1, false
	for op in code[addr - START] {
		ir.emit(b, op)
		if op.dst.kind == .Temp do b.next_temp = max(b.next_temp, op.dst.index + 1)
	}
	return 1, true
}

// Builds the form of the function at START. `c` must not move afterwards, and `code` must live as long.
// If there are `targets`, they are all that the jump at address `jump` has.
@(private = "file")
case_init :: proc(t: ^testing.T, c: ^Case, code: Code, registers := []arch.Register{}, jump := u64(0), targets := []u64{}, loc := #caller_location) -> bool {
	c.code = code
	c.arch = {
		name = "fake", registers = len(registers) > 0 ? registers : fake_registers[:], spaces = fake_spaces[:],
		code_bits = 16, stack_pointer = SP,
	}
	c.fe = {arch = &c.arch, lift = fake_lift, user = c}
	blocks.store_init(&c.s, &c.fe)
	facts.store_init(&c.fs)
	if len(targets) > 0 {
		_, fact_err := facts.set_user(&c.fs, facts.make_key(.Jump_Targets, facts.code(jump)), facts.Targets{addrs = targets, complete = true})
		testing.expect_value(t, fact_err, facts.Error.None, loc = loc)
	}
	entries := make(map[u64]bool, context.temp_allocator)
	entries[START] = true
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	c.fn = functions.build(&c.s, &c.fs, START, entries, &rs)
	c.fn.reads = rs
	err: ssa.Build_Error
	c.f, err = ssa.build(&c.s, &c.fn)
	return testing.expectf(t, err.kind == .None, "%v", err, loc = loc) && expect_valid(t, c, loc)
}

@(private = "file")
case_destroy :: proc(c: ^Case) {
	ssa.destroy(c.f)
	functions.function_destroy(&c.fn)
	blocks.store_destroy(&c.s)
	facts.store_destroy(&c.fs)
}

@(private = "file")
expect_valid :: proc(t: ^testing.T, c: ^Case, loc := #caller_location) -> bool {
	invalid := ssa.validate(c.f)
	if invalid.kind == .None do invalid = ssa.validate_places(c.f, &c.s, &c.fn)
	return testing.expectf(t, invalid.kind == .None, "%v", invalid, loc = loc)
}

@(private = "file")
expect_text :: proc(t: ^testing.T, f: ^ssa.Function, want: string, detail := ssa.Detail.Short, loc := #caller_location) {
	sb := strings.builder_make(context.temp_allocator)
	ssa.write_function(&sb, f, detail)
	got := strings.to_string(sb)
	lines, _ := strings.replace_all(want, "\r\n", "\n", context.temp_allocator) // a checkout can have CRLF
	testing.expectf(t, got == strings.trim_left(lines, "\n"), "got:\n%s", got, loc = loc)
}

@(private = "file")
r :: proc(id: arch.Reg_Id) -> ir.Operand { return ir.reg(id, fake_registers[id].bits) }
@(private = "file")
k :: proc(v: u64, bits: u8 = 8) -> ir.Operand { return ir.imm(v, bits) }
@(private = "file")
op :: proc(code: ir.Op_Code, dst, a: ir.Operand, b := ir.Operand{}) -> ir.Op { return {code = code, dst = dst, a = a, b = b} }
@(private = "file")
tmp :: proc(index: u16) -> ir.Operand { return {kind = .Temp, index = index, bits = 8} }
@(private = "file")
set :: proc(id: arch.Reg_Id, v: ir.Operand) -> ir.Op { return op(.Copy, r(id), v) }
@(private = "file")
branch :: proc(to: u64) -> ir.Op { return {code = .Branch, a = r(Z), b = k(to, 16)} }
@(private = "file")
ret :: proc() -> ir.Op { return {code = .Jump, a = r(SP), hint = .Return} }

@(private = "file")
place :: proc(f: ^ssa.Function, kind: ssa.Place_Kind, addr: u64, reg: arch.Reg_Id) -> ssa.Value_Id {
	p, ok := ssa.find_place(f, kind, addr, reg)
	return ok ? p.value : ssa.NO_VALUE
}

@(private = "file")
expect_gone :: proc(t: ^testing.T, f: ^ssa.Function, kind: ssa.Place_Kind, addr: u64, reg: arch.Reg_Id, loc := #caller_location) {
	p, ok := ssa.find_place(f, kind, addr, reg)
	if !testing.expect(t, ok, loc = loc) do return
	testing.expectf(t, p.value == ssa.NO_VALUE && p.gone == .Unused && p.basis == 0 && p.next == 0, "%v", p^, loc = loc)
}

// That it rests on a fact about address `n`; with 0 on nothing.
@(private = "file")
assume :: proc(f: ^ssa.Function, n: u64) -> facts.Basis_Id {
	entry := facts.Basis_Entry{key = facts.make_key(.Stack_Delta, facts.function(n)), source = .Heuristic}
	return facts.basis_of(&f.bases, n == 0 ? nil : {entry})
}

@(private = "file")
insert :: proc(t: ^testing.T, f: ^ssa.Function, before: ssa.Value_Id, code: ir.Op_Code, bits: u8, arguments: []ssa.Value_Id, imm: u64 = 0, loc := #caller_location) -> ssa.Value_Id {
	id, err := ssa.insert(f, before, code, bits, arguments, imm)
	testing.expect_value(t, err, ssa.Insert_Error.None, loc = loc)
	return id
}

@(private = "file")
insert_at_end :: proc(t: ^testing.T, f: ^ssa.Function, block: ssa.Block_Id, code: ir.Op_Code, bits: u8, arguments: []ssa.Value_Id, imm: u64 = 0, loc := #caller_location) -> ssa.Value_Id {
	id, err := ssa.insert_at_end(f, block, code, bits, arguments, imm)
	testing.expect_value(t, err, ssa.Insert_Error.None, loc = loc)
	return id
}

// b0 has a store and goes to the loop b1, b2 is behind it. b1 has phis for b and c, b is d + 1 behind the loop.
@(private = "file")
init_loop :: proc(t: ^testing.T, c: ^Case) -> bool {
	i :: proc(ops: ..ir.Op) -> []ir.Op { return slice.clone(ops, context.temp_allocator) }
	return case_init(t, c, slice.clone(Code{
		i(op(.Not, r(B), r(B)), {code = .Store, space = DATA, a = r(SP), b = r(B)}),
		i(op(.Add, tmp(0), r(B), r(C)), set(B, tmp(0)), op(.Carry, r(Z), tmp(0), k(8))),
		i(op(.Xor, r(C), r(C), r(B)), branch(0x11)),
		i(op(.Add, r(B), r(D), k(1))),
		i(ret()),
	}, context.temp_allocator))
}

@(test)
ssa_edit_insert :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	code := Code{
		{op(.Not, r(B), r(B)), {code = .Store, space = DATA, a = r(SP), b = r(B)}},
		{op(.Xor, r(B), r(B), r(C))},
		{op(.Neg, r(C), r(B)), op(.Eq, r(Z), r(C), k(0)), branch(0x11)},
		{ret()},
	}
	if !case_init(t, &c, code) do return
	f := c.f
	LOOP, END :: ssa.Block_Id(1), ssa.Block_Id(2)
	not := place(f, .Write, 0x10, B)
	xor := place(f, .Write, 0x11, B)
	neg := place(f, .Write, 0x12, C)
	phi_b := place(f, .Phi, 0x11, B)
	entry_c := place(f, .Entry, 0x10, C)
	testing.expect_value(t, len(f.blocks[END].values), 0)

	testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
	one := ssa.constant(f, 1, 8) // also a new value, in no block
	first := insert(t, f, f.blocks[0].values[0], .Add, 8, {one, one}) // even before the values at the entry
	middle := insert(t, f, not, .Sub, 8, {entry_c, one})
	start := insert(t, f, xor, .Or, 8, {phi_b, middle})
	second := insert(t, f, xor, .And, 8, {start, one})
	between := insert(t, f, neg, .Concat, 16, {xor, second})
	last := insert_at_end(t, f, LOOP, .Extract, 8, {between}, 8)
	alone := insert_at_end(t, f, END, .Shl, 8, {neg, last})

	// The lists of the function are still the old ones, which `validate` says.
	testing.expect_value(t, len(f.blocks[END].values), 0)
	testing.expect_value(t, ssa.validate(f), ssa.Invalid{kind = .Open_Edit})
	ssa.edit_sync(f)
	expect_valid(t, &c)
	testing.expect_value(t, ssa.replace(f, neg, alone), ssa.Replace_Error.Cyclic)
	expect_valid(t, &c) // still written back, as nothing has changed
	behind := insert_at_end(t, f, END, .ULt, 1, {alone, neg})
	testing.expect_value(t, ssa.validate(f), ssa.Invalid{kind = .Open_Edit, block = END})
	ssa.edit_end(f)
	testing.expect(t, f.edit == nil)
	expect_valid(t, &c)

	at := proc(f: ^ssa.Function, id: ssa.Value_Id) -> int {
		i, _ := slice.linear_search(f.blocks[f.values[id].block].values[:], id)
		return i
	}
	testing.expect(t, at(f, first) == 0 && at(f, middle) == at(f, not) - 1)
	testing.expect(t, slice.equal(f.blocks[LOOP].values[:4], []ssa.Value_Id{start, second, xor, between}))
	testing.expect_value(t, at(f, last), len(f.blocks[LOOP].values) - 1)
	testing.expect(t, slice.equal(f.blocks[END].values[:], []ssa.Value_Id{alone, behind}))
	for w in ([]struct {id: ssa.Value_Id, addr: u64}{{first, 0x10}, {middle, 0x10}, {start, 0x11}, {between, 0x12}, {last, 0x12}, {alone, 0x13}}) {
		v := f.values[w.id]
		testing.expectf(t, v.addr == w.addr && v.site == w.addr && !v.no_addr && v.reg == arch.REG_NONE && f.meta[w.id] == {}, "%v: %v", w, v)
	}

	// A piece in the place of a phi has no address. What is put before it has that of the block.
	testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
	wide := insert_at_end(t, f, 0, .Concat, 16, {not, entry_c})
	testing.expect_value(t, ssa.replace(f, phi_b, wide, {8, 8}, .Unused), ssa.Replace_Error.No_Pass) // it is replaced
	testing.expect_value(t, ssa.replace(f, phi_b, wide, {8, 8}, .Trivial_Phis), ssa.Replace_Error.None)
	piece := ssa.resolve(f, phi_b)
	testing.expect(t, f.values[piece].no_addr && ssa.first_value(f, LOOP, .Values) == piece && ssa.next_value(f, piece) == start)
	before := insert(t, f, piece, .Neg, 8, {not})
	testing.expect(t, f.values[before].addr == 0x11 && f.values[before].site == 0x11 && !f.values[before].no_addr)
	ssa.edit_end(f)
	expect_valid(t, &c)
	free_all(context.temp_allocator)
}

// The code from 0x13 on is part of the function and also in b1, as a copy for the jump at 0x11. What is put before a
// value of the copy is one of the copy, too. What is put behind it is one of the jump.
@(test)
ssa_edit_insert_in_shared_code :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	wide := ir.Operand{kind = .Temp, index = 0, bits = 16}
	code := Code{
		{branch(0x12)},
		{set(B, k(1)), {code = .Jump, a = k(0x13, 16)}},
		{{code = .Jump, a = k(0x13, 16)}},
		{op(.Add, r(B), r(B), r(C)), op(.Not, r(C), r(B))}, // the shared code
		{op(.Concat, wide, r(B), r(C)), {code = .Jump, a = wide}},
		{ret()},
	}
	if !case_init(t, &c, code, jump = 0x11, targets = {0x15}) do return
	f := c.f
	SITE :: u64(0x11)
	sums: [2]ssa.Value_Id
	for site, i in ([2]u64{SITE, 0x13}) {
		p, found := ssa.find_place(f, .Write, 0x13, B, site)
		if !testing.expectf(t, found, "no copy for 0x%x", site) do return
		sums[i] = p.value
	}
	copied, own := f.values[sums[0]].block, f.values[sums[1]].block
	testing.expect(t, copied != own && f.blocks[copied].term.through == u64(0x13) && f.blocks[own].term.through == nil)

	testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
	for sum, i in sums {
		block := f.values[sum].block
		site := i == 0 ? SITE : 0x13
		of_jump := i == 0 ? SITE : 0x14
		before := insert(t, f, sum, .Concat, 16, {ssa.constant(f, 7, 8), ssa.constant(f, 7, 8)})
		behind := insert_at_end(t, f, block, .Neg, 8, {sum})
		testing.expectf(t, f.values[before].addr == 0x13 && f.values[before].site == site, "%v", f.values[before])
		testing.expectf(t, f.values[behind].addr == of_jump && f.values[behind].site == of_jump, "%v", f.values[behind])
		// Its piece in the place of the sum is still one of the copy.
		testing.expect_value(t, ssa.replace(f, sum, before, {8, 8}), ssa.Replace_Error.None)
		piece := f.values[ssa.resolve(f, sum)]
		testing.expectf(t, piece.code == .Extract && piece.addr == 0x13 && piece.site == site && !piece.no_addr, "%v", piece)
		testing.expectf(t, f.values[sum].kind == .Removed && f.values[sum].addr == 0 && f.values[sum].site == 0, "%v", f.values[sum])
		ssa.edit_sync(f)
		expect_valid(t, &c)
	}
	_, err := ssa.remove_unused(f)
	testing.expect_value(t, err, ssa.Edit_Error.None)
	ssa.edit_end(f)
	expect_valid(t, &c)
	free_all(context.temp_allocator)
}

@(test)
ssa_edit_insert_refuses :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	if !init_loop(t, &c) do return
	f := c.f
	not := place(f, .Write, 0x10, B)
	sum := place(f, .Write, 0x11, B)
	phi := place(f, .Phi, 0x11, B)
	sp := place(f, .Entry, 0x10, SP)
	z := place(f, .Entry, 0x10, Z)
	memory := f.blocks[0].values[ssa.space_var(f, DATA)]
	one := ssa.constant(f, 1, 8)
	_, err := ssa.insert(f, sum, .Not, 8, {not})
	testing.expect_value(t, err, ssa.Insert_Error.No_Edit)
	_, err = ssa.insert_at_end(f, 0, .Not, 8, {not})
	testing.expect_value(t, err, ssa.Insert_Error.No_Edit)

	testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
	gone := insert(t, f, sum, .Not, 8, {not})
	n, _ := ssa.remove_unused(f)
	testing.expect(t, n >= 1 && f.values[gone].kind == .Removed)
	values, uses := len(f.values), len(f.uses)
	ssa.edit_sync(f)

	Refusal :: struct {
		before:    ssa.Value_Id,
		code:      ir.Op_Code,
		bits:      u8,
		arguments: []ssa.Value_Id,
		imm:       u64,
		err:       ssa.Insert_Error,
	}
	for w in ([]Refusal{
		{ssa.NO_VALUE, .Not, 8, {not}, 0, .No_Position},
		{100000, .Not, 8, {not}, 0, .No_Position},
		{gone, .Not, 8, {not}, 0, .No_Position},
		{one, .Not, 8, {not}, 0, .No_Position},
		{phi, .Not, 8, {not}, 0, .No_Position},
		{sum, .Load, 8, {memory, sp}, 0, .Not_Pure},
		{sum, .Store, 0, {memory, sp, not}, 0, .Not_Pure},
		{sum, .Copy, 8, {not}, 0, .Not_Pure},
		{sum, .Jump, 16, {sp}, 0, .Not_Pure},
		{sum, .Intrinsic, 8, {}, 0, .Not_Pure},
		{sum, .Not, 8, {}, 0, .Argument_Count},
		{sum, .Not, 8, {not, not}, 0, .Argument_Count},
		{sum, .Xor, 8, {not, not, z}, 0, .Argument_Count},
		{sum, .Add, 8, {not, not, z, z}, 0, .Argument_Count},
		{sum, .Not, 8, {ssa.NO_VALUE}, 0, .Dead_Argument},
		{sum, .Xor, 8, {not, gone}, 0, .Dead_Argument},
		{sum, .Not, 8, {100000}, 0, .Dead_Argument},
		{sum, .Not, 8, {memory}, 0, .Wrong_Type},
		{sum, .Not, 16, {not}, 0, .Wrong_Width},
		{sum, .Xor, 8, {not, sp}, 0, .Wrong_Width},
		{sum, .Add, 8, {not, not, not}, 0, .Wrong_Width}, // the carry in has one bit
		{sum, .Eq, 8, {not, not}, 0, .Wrong_Width},
		{sum, .Concat, 17, {not, not}, 0, .Wrong_Width},
		{sum, .ZExt, 8, {not}, 0, .Wrong_Width},
		{sum, .Undefined, 0, {}, 0, .Wrong_Width},
		{sum, .Undefined, 65, {}, 0, .Wrong_Width},
		{sum, .Extract, 8, {sp}, 9, .Out_Of_Range},
		{sum, .Carry, 1, {sum}, 9, .Not_Computed}, // it is `before`
		{not, .Carry, 1, {sum}, 9, .Out_Of_Range},
		{not, .Carry, 1, {sum}, 0, .Out_Of_Range},
		{sum, .Carry, 1, {not}, 8, .Not_Add_Or_Sub},
		{sum, .Overflow, 1, {one}, 0, .Not_Add_Or_Sub},
		{sum, .Not, 8, {not}, 1, .Out_Of_Range}, // an `imm` that means nothing
		{sum, .Xor, 8, {not, sum}, 0, .Not_Computed},
	}) {
		id, refused := ssa.insert(f, w.before, w.code, w.bits, w.arguments, w.imm)
		testing.expectf(t, id == ssa.NO_VALUE && refused == w.err, "%v: %v", w, refused)
	}
	_, err = ssa.insert_at_end(f, ssa.Block_Id(len(f.blocks)), .Not, 8, {not})
	testing.expect_value(t, err, ssa.Insert_Error.No_Position)
	_, err = ssa.insert_at_end(f, ssa.NO_BLOCK, .Not, 8, {not})
	testing.expect_value(t, err, ssa.Insert_Error.No_Position)
	testing.expect(t, len(f.values) == values && len(f.uses) == uses && len(f.edit.changed) == 0, "a refused insert has changed something")

	// The arguments may be those of a value, which move while the new one is made.
	for _ in 0 ..< 200 {
		id := insert_at_end(t, f, 1, .Xor, 8, ssa.args(f, place(f, .Write, 0x12, C)))
		if !slice.equal(ssa.args(f, id), ssa.args(f, place(f, .Write, 0x12, C))) {
			testing.fail(t)
		}
	}
	ssa.remove_unused(f)
	ssa.edit_end(f)
	expect_valid(t, &c)
	free_all(context.temp_allocator)
}

// Inserts at all kinds of places in one block, compared with a plain list. Every value must be before the next one,
// also when the numbers for that are spread anew. `crowded` numbers have hardly any gaps, so that this happens
// all the time and next to other numbers.
@(test)
ssa_edit_order :: proc(t: ^testing.T) {
	Where :: enum {At_The_Start, At_The_End, Before_The_Last, Before_The_New_One, Anywhere}
	LOOP :: ssa.Block_Id(1)
	state := rand.create(20261231)
	context.random_generator = rand.default_random_generator(&state)
	for spot in Where do for crowded in ([2]bool{false, true}) {
		c: Case
		defer case_destroy(&c)
		if !init_loop(t, &c) do return
		f := c.f
		one := ssa.constant(f, 1, 8)
		testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
		order := slice.clone_to_dynamic(f.blocks[LOOP].values[:], context.temp_allocator)
		at := 0
		for i in 0 ..< 400 {
			if crowded && i % 4 == 0 {
				label := u64(rand.int_max(8))
				for id in order {
					label += rand.choice([]u64{1, 1, 1, 2, 3})
					f.edit.label[id] = label
				}
			}
			switch spot {
			case .At_The_Start:       at = 0
			case .At_The_End:         at = len(order)
			case .Before_The_Last:    at = len(order) - 1
			case .Before_The_New_One: // where it is
			case .Anywhere:           at = rand.int_max(len(order) + 1)
			}
			id := at < len(order) ? insert(t, f, order[at], .Not, 8, {one}) : insert_at_end(t, f, LOOP, .Not, 8, {one})
			inject_at(&order, at, id)
			for b, k in order[1:] {
				a := order[k]
				if ssa.is_computed_before(f, nil, a, b) && !ssa.is_computed_before(f, nil, b, a) do continue
				testing.expectf(t, false, "%v, crowded %v, insert %d: %d and %d", spot, crowded, i, k, k + 1)
				return
			}
		}
		ssa.edit_end(f)
		testing.expect(t, slice.equal(f.blocks[LOOP].values[:], order[:]))
		expect_valid(t, &c)
	}
	free_all(context.temp_allocator)
}

@(test)
ssa_edit_computed_before_in_other_blocks :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	if !init_loop(t, &c) do return
	f := c.f
	not := place(f, .Write, 0x10, B)
	sum, xor := place(f, .Write, 0x11, B), place(f, .Write, 0x12, C) // in the loop
	behind := place(f, .Write, 0x13, B)
	one := ssa.constant(f, 1, 8)
	testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
	context.allocator = context.temp_allocator // for the dominators
	d := ssa.find_dominators(f)
	testing.expect(t, ssa.is_computed_before(f, &d, not, sum) && ssa.is_computed_before(f, &d, sum, behind))
	testing.expect(t, !ssa.is_computed_before(f, &d, sum, not) && !ssa.is_computed_before(f, &d, behind, sum))

	// Without the way into the loop, two blocks cannot be reached. Between those there is no order.
	clear(&f.blocks[0].term.succs)
	d = ssa.find_dominators(f)
	for pair in ([][2]ssa.Value_Id{{not, sum}, {sum, not}, {sum, behind}, {behind, sum}}) {
		testing.expectf(t, !ssa.is_computed_before(f, &d, pair[0], pair[1]), "%v", pair)
	}
	testing.expect(t, ssa.is_computed_before(f, &d, sum, xor) && ssa.is_computed_before(f, &d, one, behind))
	free_all(context.temp_allocator)
}

// b and c only go round in the loop, in a circle of two phis with an operation. Around it, what has to stay without
// a user.
@(test)
ssa_edit_remove_unused :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	code := Code{
		{{code = .Load, space = DATA, dst = r(B), a = r(SP)}},
		{op(.Copy, tmp(0), r(B)), op(.Not, r(B), r(C)), set(C, tmp(0))},
		{op(.Sub, r(A), r(A), k(1, 32)), op(.Ne, r(Z), r(A), k(0, 32)), branch(0x11)},
		{op(.UDiv, r(B), r(D), k(3))},
		{op(.UDiv, r(B), r(D), k(0))},
		{op(.SRem, r(B), k(7), r(D))},
		{op(.Add, tmp(0), r(D), k(1)), set(B, tmp(0)), op(.Carry, r(Z), tmp(0), k(8))},
		{set(B, k(1)), set(C, k(2)), set(Z, k(0, 1))},
		{ret()},
	}
	if !case_init(t, &c, code) do return
	f := c.f
	load := place(f, .Write, 0x10, B)
	phi_b, phi_c := place(f, .Phi, 0x11, B), place(f, .Phi, 0x11, C)
	not := place(f, .Write, 0x11, B)
	by_three := place(f, .Write, 0x13, B)
	by_zero := place(f, .Write, 0x14, B)
	by_any := place(f, .Write, 0x15, B)
	sum, carry := place(f, .Write, 0x16, B), place(f, .Write, 0x16, Z)
	testing.expect(t, f.values[phi_b].kind == .Phi && f.values[phi_c].kind == .Phi && place(f, .Write, 0x11, C) == phi_b)

	// A chain of replaced values that ends at one that goes, with a basis on the way.
	testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
	x := insert(t, f, sum, .Neg, 8, {by_any})
	y := insert(t, f, sum, .Neg, 8, {by_any})
	z := insert(t, f, sum, .Neg, 8, {by_any})
	testing.expect_value(t, ssa.replace(f, x, y, basis = assume(f, 1)), ssa.Replace_Error.None)
	testing.expect_value(t, ssa.replace(f, y, z, basis = assume(f, 2)), ssa.Replace_Error.None)
	testing.expect_value(t, ssa.replace(f, by_three, z, basis = assume(f, 3)), ssa.Replace_Error.None)

	removed, err := ssa.remove_unused(f)
	testing.expect(t, removed == 6 && err == .None, fmt.tprint(removed, err)) // z, both phis, not, sum, carry
	ssa.edit_sync(f)
	expect_valid(t, &c) // with ways of several steps to nothing
	for id in ([]ssa.Value_Id{x, y, z, by_three, phi_b, phi_c, not, sum, carry}) {
		testing.expect_value(t, f.values[id].kind, ssa.Kind.Removed)
		last, basis := ssa.resolve_with_basis(f, id)
		testing.expectf(t, last == ssa.NO_VALUE && basis == 0, "%d: %d, %d", id, last, basis)
		testing.expect(t, f.values[id].args[0] == ssa.NO_VALUE && f.meta[id] == {} && f.values[id].users == 0) // and the way is short now
		testing.expect(t, ssa.next_value(f, id) == ssa.NO_VALUE && f.edit.prev[id] == ssa.NO_VALUE)
		testing.expect_value(t, ssa.replace(f, id, by_any), ssa.Replace_Error.No_Value)
		testing.expect_value(t, ssa.replace(f, by_any, id), ssa.Replace_Error.No_Value)
	}
	for id in ([]ssa.Value_Id{load, by_zero, by_any}) do testing.expect(t, f.values[id].kind == .Op && f.values[id].users == 0 && ssa.resolve(f, id) == id)
	testing.expect_value(t, ssa.first_value(f, 1, .Phis), place(f, .Phi, 0x11, A))
	ssa.edit_end(f)
	expect_valid(t, &c)

	// Which places are gone, also those that were moved to something that went later.
	expect_gone(t, f, .Phi, 0x11, B)
	expect_gone(t, f, .Phi, 0x11, C)
	expect_gone(t, f, .Write, 0x11, B)
	expect_gone(t, f, .Write, 0x11, C)
	expect_gone(t, f, .Write, 0x13, B)
	expect_gone(t, f, .Write, 0x16, B)
	expect_gone(t, f, .Write, 0x16, Z)
	gone := 0
	for p in f.places do if p.gone != .None do gone += 1
	testing.expect_value(t, gone, 7)
	testing.expect_value(t, place(f, .Write, 0x14, B), by_zero)

	// The instructions that left nothing. A phi has none.
	addrs := make([dynamic]u64, context.temp_allocator)
	for at := f.meta[ssa.NO_VALUE].origins; at != 0; at = f.origins[at].next do append(&addrs, f.origins[at].addr)
	slice.sort(addrs[:])
	testing.expect(t, slice.equal(addrs[:], []u64{0x11, 0x13, 0x16, 0x16}), fmt.tprint(addrs))
	expect_text(t, f, `
b0:  0x0010
  b.1 = load data[sp.0]
  goto b1
b1:  0x0011  from b0, b1
  a.1 = phi  b0: a.0, b1: a.2
  a.2 = sub a.1, 0x1
  z.1 = ne a.2, 0x0
  if z.1 goto b1 else b2
b2:  0x0013  from b1
  return  a = a.2, b = 0x1, c = 0x2, ...
`)

	// Nothing is left to do, and that needs no edit.
	removed, err = ssa.remove_unused(f)
	testing.expect(t, removed == 0 && err == .None && f.edit == nil)
	expect_valid(t, &c)
	free_all(context.temp_allocator)
}

// A run ends at a division by 0, so only one by another constant can go.
@(test)
ssa_edit_unused_divisions :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	if !init_loop(t, &c) do return
	f := c.f
	unknown := place(f, .Entry, START, D)
	zero, three := ssa.constant(f, 0, 8), ssa.constant(f, 3, 8)
	testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
	for code in ([]ir.Op_Code{.UDiv, .URem, .SDiv, .SRem}) do for by in ([]ssa.Value_Id{unknown, zero, three}) {
		for given in ([]bool{false, true}) {
			id := insert_at_end(t, f, 0, code, 8, {unknown, by})
			work := make([dynamic]ssa.Value_Id, context.temp_allocator)
			append(&work, id)
			if given do ssa.remove_if_unused(f, &work)
			else do ssa.remove_unused(f)
			testing.expectf(t, (f.values[id].kind == .Op) == (by != three), "%v by %v", code, f.values[by])
		}
	}
	ssa.edit_end(f)
	expect_valid(t, &c)
	free_all(context.temp_allocator)
}

// The target of a switch is needed, though nothing else uses it.
@(test)
ssa_edit_unused_beside_a_switch :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	target := ir.Operand{kind = .Temp, index = 0, bits = 16}
	code := Code{
		{op(.Add, target, r(SP), k(2, 16)), op(.Not, tmp(1), r(B)), {code = .Jump, a = target}},
		{set(B, k(1))},
		{ret()},
	}
	if !case_init(t, &c, code, jump = START, targets = {0x11, 0x12}) do return
	testing.expect_value(t, c.f.blocks[0].term.kind, ssa.Terminator_Kind.Switch)
	removed, _ := ssa.remove_unused(c.f)
	testing.expect_value(t, removed, 1) // the `not`
	expect_valid(t, &c)
	free_all(context.temp_allocator)
}

@(private = "file")
Ration :: struct {
	backing: mem.Allocator,
	left:    int, // how many more allocations succeed
	live:    int,
}

@(private = "file")
ration_proc :: proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, mem.Allocator_Error) {
	x := (^Ration)(data)
	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed:
		if x.left == 0 do return nil, .Out_Of_Memory
		x.left -= 1
		x.live += 1
	case .Free:
		if old != nil do x.live -= 1
	}
	return x.backing.procedure(x.backing.data, mode, size, alignment, old, old_size, loc)
}

@(test)
ssa_edit_memory :: proc(t: ^testing.T) {
	c: Case
	defer case_destroy(&c)
	if !init_loop(t, &c) do return
	f := c.f

	// Without enough memory nothing is left behind.
	ration := Ration{backing = context.allocator}
	allocator := mem.Allocator{ration_proc, &ration}
	failed := 0
	for {
		ration.left = failed
		err := ssa.edit_begin(f, allocator)
		if err == .None do break
		testing.expect(t, err == .Out_Of_Memory && f.edit == nil && ration.live == 0)
		failed += 1
		if !testing.expect(t, failed < 20) do return
	}
	testing.expect(t, failed >= 5 && ration.live == failed, fmt.tprint(failed, ration.live))
	testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.Already_Open)
	for left in 0 ..< 2 { // it needs two
		ration.left = left
		removed, err := ssa.remove_unused(f)
		testing.expect(t, removed == 0 && err == .Out_Of_Memory, fmt.tprint(left, removed, err))
	}
	ssa.edit_end(f)
	testing.expect_value(t, ration.live, 0)
	ssa.edit_end(f) // nothing
	expect_valid(t, &c)

	// An edit leaves nothing in the arena but the values it adds.
	used := f.arena.total_used
	for _ in 0 ..< 100 {
		testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
		ssa.edit_end(f)
	}
	testing.expect_value(t, f.arena.total_used, used)

	// The next one is still open when the function is destroyed. The test runner would see what is left.
	testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
	insert_at_end(t, f, 0, .Not, 8, {place(f, .Write, 0x10, B)})
	free_all(context.temp_allocator)
}

// --- a real program -----------------------------------------------------------------------------

@(private = "file")
Program :: struct {
	x:  Fixture,
	fs: facts.Store,
	a:  functions.Analysis,
}

@(private = "file")
program_init :: proc(t: ^testing.T, p: ^Program) -> bool {
	facts.store_init(&p.fs)
	functions.analysis_init(&p.a, &p.fs)
	if !testing.expect(t, fixture_init_hex(&p.x, MEDIA_UNIT_FW)) do return false
	testing.expect_value(t, session.add_seeds(&p.fs, &p.x.bin, &p.x.cfg), facts.Error.None)
	return testing.expect(t, functions.update(&p.a, &p.x.store, &p.fs).kind == .None)
}

@(private = "file")
program_destroy :: proc(p: ^Program) {
	functions.analysis_destroy(&p.a)
	facts.store_destroy(&p.fs)
	fixture_destroy(&p.x)
}

// The order of each block as plain lists, changed beside the function in the simplest way.
@(private = "file")
Model :: struct {
	phis, values: [][dynamic]ssa.Value_Id,
}

@(private = "file")
model_make :: proc(f: ^ssa.Function) -> (m: Model) {
	m.phis = make([][dynamic]ssa.Value_Id, len(f.blocks), context.temp_allocator)
	m.values = make([][dynamic]ssa.Value_Id, len(f.blocks), context.temp_allocator)
	for b, i in f.blocks {
		m.phis[i] = slice.clone_to_dynamic(b.phis[:], context.temp_allocator)
		m.values[i] = slice.clone_to_dynamic(b.values[:], context.temp_allocator)
	}
	return
}

@(private = "file")
index_of :: proc(list: []ssa.Value_Id, id: ssa.Value_Id) -> int {
	i, _ := slice.linear_search(list, id)
	return i
}

// Drops what the function has removed.
@(private = "file")
model_drop_removed :: proc(m: ^Model, f: ^ssa.Function) {
	for lists in ([2][][dynamic]ssa.Value_Id{m.phis, m.values}) do for &list in lists {
		#reverse for id, i in list do if f.values[id].kind == .Removed do ordered_remove(&list, i)
	}
}

@(private = "file")
expect_model :: proc(t: ^testing.T, m: ^Model, f: ^ssa.Function, loc := #caller_location) -> bool {
	for b, i in f.blocks {
		if !slice.equal(b.phis[:], m.phis[i][:]) || !slice.equal(b.values[:], m.values[i][:]) {
			return testing.expectf(t, false, "0x%x: block %d has another order", f.entry, i, loc = loc)
		}
	}
	return true
}

@(private = "file")
any_value :: proc(f: ^ssa.Function) -> ssa.Value_Id { return ssa.Value_Id(rand.int_max(len(f.values))) }

// A copy of the pure operation `old` before it, or in a wider value with other bits, takes its place.
// The function does the same as before. The new value of a copy goes into the model at the place of the old.
@(private = "file")
replace_by_equal :: proc(t: ^testing.T, m: ^Model, f: ^ssa.Function, old: ssa.Value_Id) -> (done: bool) {
	v := f.values[old]
	if v.kind != .Op || v.code == .Load || v.code == .Store || (v.code == .Extract && v.no_addr) do return false
	list := &m.values[v.block]
	copied, err := ssa.insert(f, old, v.code, v.bits, ssa.args(f, old), v.imm)
	if !testing.expectf(t, err == .None, "%v: %v", v, err) do return false
	inject_at(list, index_of(list[:], old), copied)
	if v.bits > 32 || rand.int_max(2) == 0 {
		testing.expect_value(t, ssa.replace(f, old, copied, basis = assume(f, u64(rand.int_max(4)))), ssa.Replace_Error.None)
		ordered_remove(list, index_of(list[:], old))
		return true
	}
	low := rand.int_max(2) == 0
	other := ssa.constant(f, rand.uint64(), v.bits)
	wide := insert(t, f, old, .Concat, 2 * v.bits, low ? {copied, other} : {other, copied})
	at := index_of(list[:], old)
	inject_at(list, at, wide)
	r := ssa.replace(f, old, wide, {low ? 0 : v.bits, v.bits})
	if r == .Carry_Asked_For do return false // the two new ones have no use then
	testing.expect_value(t, r, ssa.Replace_Error.None)
	list[at + 1] = ssa.resolve(f, old) // the piece is where the old one was
	return true
}

@(private = "file")
Memory :: struct {
	program: ^loader.Memory_Map,
	seed:    u64,
}

@(private = "file")
read_memory :: proc(user: rawptr, space: arch.Space_Id, addr: u64) -> (u8, bool) {
	x := (^Memory)(user)
	if space == avr.PMEM {
		v, ok := loader.read_u8(x.program, space, addr)
		return ok ? v : 0xFF, true
	}
	v := oracle_mix(x.seed ~ addr)
	return v >> 62 == 0 ? u8(v) : 0, true
}

@(private = "file")
record_access :: proc(user: rawptr, access: ir.Access) { append((^[dynamic]ir.Access)(user), access) }

@(private = "file")
Outcome :: struct {
	r:        ssa.Run_Result,
	m:        ir.Machine,
	accesses: [dynamic]ir.Access,
}

@(private = "file")
run_form :: proc(s: ^blocks.Store, of: ^ir.Machine, f: ^ssa.Function, stop: ssa.Stop, max_steps: int) -> ^Outcome {
	x := new(Outcome, context.temp_allocator)
	x.accesses = make([dynamic]ir.Access, context.temp_allocator)
	x.m = of^
	x.m.regs = slice.clone(of.regs, context.temp_allocator)
	x.m.written = make(map[ir.Mem_Key]u8, context.temp_allocator)
	for key, v in of.written do x.m.written[key] = v
	x.m.observer, x.m.observer_user = record_access, &x.accesses
	// Only this function has a form, all it calls runs from the flat IR.
	x.r = ssa.run(s, &x.m, proc(user: rawptr, entry: u64) -> ^ssa.Function {
		f := (^ssa.Function)(user)
		return f.entry == entry ? f : nil
	}, f, f.entry, stop, max_steps)
	return x
}

// Runs both from a few random states. What each does and leaves must be the same.
@(private = "file")
expect_same_runs :: proc(t: ^testing.T, p: ^Program, plain, edited: ^ssa.Function, ended: ^int) -> bool {
	memory := Memory{program = &p.x.bin.memory}
	m := &p.x.m
	m.backing, m.backing_user = read_memory, &memory
	defer m.backing_user = nil
	for _ in 0 ..< 3 {
		clear(&m.written)
		memory.seed = rand.uint64()
		for reg, i in m.arch.registers do if reg.parent == arch.REG_NONE do ir.write_reg(m, arch.Reg_Id(i), rand.int_max(2) == 0 ? rand.uint64() : u64(rand.int_max(3)))
		sp := u64(0x200 + rand.int_max(0x400))
		set_r(&p.x, 1, 0)
		for i in 0 ..< u64(p.x.cfg.profile.pc_bytes) do poke(&p.x, sp - i, u8(RETURN_SENTINEL / 2 >> (8 * i)))
		set_sp(&p.x, sp - u64(p.x.cfg.profile.pc_bytes))
		stop := ssa.Stop{RETURN_SENTINEL, sp}

		a := run_form(&p.x.store, m, plain, stop, 3000)
		b := run_form(&p.x.store, m, edited, stop, a.r.end == .Step_Limit ? 3000 : 100000) // it has more values
		n := min(len(a.accesses), len(b.accesses))
		if !testing.expectf(t, slice.equal(a.accesses[:n], b.accesses[:n]), "0x%x: other accesses", plain.entry) do return false
		if a.r.end == .Step_Limit do continue
		same := a.r.end == b.r.end && a.r.pc == b.r.pc && a.r.error == b.r.error && a.r.target == b.r.target &&
			len(a.accesses) == len(b.accesses) && a.m.intrinsics == b.m.intrinsics && len(a.m.written) == len(b.m.written)
		if a.r.end == .Reached_Stop || a.r.end == .Lift_Failed do same &&= slice.equal(a.m.regs, b.m.regs)
		for key, v in a.m.written do same &&= b.m.written[key] == v
		if !testing.expectf(t, same, "0x%x: %v, edited %v", plain.entry, a.r, b.r) do return false
		ended^ += 1
	}
	return true
}

// Edits that keep what the function does: equal values and unused ones are added, and those without a use removed.
@(test)
ssa_edit_random_equal_values :: proc(t: ^testing.T) {
	p: Program
	defer program_destroy(&p)
	if !program_init(t, &p) do return
	state := rand.create(20261229)
	context.random_generator = rand.default_random_generator(&state)
	replaced, unused, removed, ended, asked := 0, 0, 0, 0, 0
	for &fn in p.a.fns.list {
		free_all(context.temp_allocator)
		plain, plain_err := ssa.build(&p.x.store, &fn)
		defer ssa.destroy(plain)
		f, err := ssa.build(&p.x.store, &fn)
		defer ssa.destroy(f)
		if !testing.expect(t, plain_err.kind == .None && err.kind == .None) do return
		doms: ssa.Dominators
		{
			context.allocator = context.temp_allocator
			doms = ssa.find_dominators(f)
		}
		m := model_make(f)
		testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
		for round in 0 ..< 8 {
			for _ in 0 ..< 30 {
				id := any_value(f)
				if f.values[id].block == ssa.NO_BLOCK do continue
				if rand.int_max(3) > 0 {
					if replace_by_equal(t, &m, f, id) do replaced += 1
					continue
				}
				// Something that nobody needs, before a value or at the end of its block.
				v := f.values[id]
				if v.type != .Bits || v.bits > 32 do continue
				list := &m.values[v.block]
				if v.kind == .Phi || rand.int_max(2) == 0 {
					append(list, insert_at_end(t, f, v.block, .Concat, 2 * v.bits, {id, id}))
				} else if at := index_of(list[:], id) + 1; at < len(list) {
					inject_at(list, at, insert(t, f, list[at], .Xor, v.bits, {id, id}))
				} else {
					continue
				}
				unused += 1
			}
			if round % 3 == 2 {
				n, remove_err := ssa.remove_unused(f)
				testing.expect_value(t, remove_err, ssa.Edit_Error.None)
				removed += n
				model_drop_removed(&m, f)
			}

			// Who is before whom, against the lists.
			for _ in 0 ..< 20 {
				x, y := any_value(f), any_value(f)
				if rand.int_max(2) == 0 && f.values[x].block != ssa.NO_BLOCK && len(m.values[f.values[x].block]) > 0 do y = rand.choice(m.values[f.values[x].block][:])
				vx, vy := f.values[x], f.values[y]
				want := false
				switch {
				case vx.kind == .None || vx.kind == .Removed || vy.kind == .None || vy.kind == .Removed || vy.kind == .Const:
				case vx.kind == .Const:   want = true
				case vx.block != vy.block:
					want = ssa.is_reachable(&doms, vy.block) && ssa.dominates(&doms, vx.block, vy.block)
					testing.expect(t, !ssa.is_computed_before(f, nil, x, y))
				case vy.kind == .Phi:
				case vx.kind == .Phi:     want = true
				case:
					want = index_of(m.values[vx.block][:], x) < index_of(m.values[vx.block][:], y)
					asked += 1
				}
				testing.expectf(t, ssa.is_computed_before(f, &doms, x, y) == want, "0x%x: %d before %d", fn.entry, x, y)
			}

			// In the middle of the edit.
			ssa.edit_sync(f)
			invalid := ssa.validate(f)
			if !testing.expectf(t, invalid.kind == .None, "0x%x: %v", fn.entry, invalid) do return
			if !expect_model(t, &m, f) do return
		}
		ssa.edit_end(f)
		if !expect_model(t, &m, f) do return
		invalid := ssa.validate(f)
		testing.expectf(t, invalid.kind == .None, "0x%x: %v", fn.entry, invalid)
		invalid = ssa.validate_places(f, &p.x.store, &fn)
		testing.expectf(t, invalid.kind == .None, "0x%x: %v", fn.entry, invalid)
		if !expect_same_runs(t, &p, plain, f, &ended) do return
	}
	log.infof("%d replaced, %d unused added, %d removed, %d runs to the end, %d questions in one block", replaced, unused, removed, ended, asked)
	testing.expect(t, replaced > 3000 && unused > 1000 && removed > 1000 && ended > 100 && asked > 1000)
	free_all(context.temp_allocator)
}

// `remove_unused` as it is defined and not as it is done: which values stay, and what becomes of the places and origins
// of the others.
@(private = "file")
expect_unused_removed :: proc(t: ^testing.T, f: ^ssa.Function, loc := #caller_location) -> (removed: int) {
	context.allocator = context.temp_allocator
	needed := make([]bool, len(f.values))
	for &v, i in f.values do needed[i] = v.kind != .None && v.kind != .Removed && !ssa.is_pure(&v) // there are no divisions
	for b in f.blocks do for arg in b.term.args do needed[arg] = true
	for again := true; again; {
		again = false
		for need, i in needed do if need do for arg in ssa.args(f, ssa.Value_Id(i)) {
			again ||= !needed[arg]
			needed[arg] = true
		}
	}
	live := make([]bool, len(f.values))
	for v, i in f.values do live[i] = v.kind != .None && v.kind != .Removed
	places := slice.clone(f.places[:])
	origins := owners_of_origins(f)

	removed, _ = ssa.remove_unused(f)
	same, gone := true, 0
	for v, i in f.values[1:] {
		same &&= (v.kind != .Removed) == needed[i + 1]
		if live[i + 1] && !needed[i + 1] do gone += 1
	}
	for p, i in f.places[1:] {
		want := places[i + 1]
		if want.gone == .None && !needed[want.value] do want.value, want.gone, want.next, want.basis = ssa.NO_VALUE, .Unused, 0, 0
		same &&= p == want
	}
	for owner, i in owners_of_origins(f) do same &&= owner == (needed[origins[i]] ? origins[i] : ssa.NO_VALUE)
	testing.expectf(t, same && removed == gone, "0x%x: %d removed, not %d, or others", f.entry, removed, gone, loc = loc)
	return
}

@(private = "file")
owners_of_origins :: proc(f: ^ssa.Function) -> []ssa.Value_Id {
	owners := make([]ssa.Value_Id, len(f.origins), context.temp_allocator)
	for m, i in f.meta do for at := m.origins; at != 0; at = f.origins[at].next do owners[at] = ssa.Value_Id(i)
	return owners
}

// `remove_if_unused` for all values leaves only what a look at the whole function is needed for, and says who has lost
// a user.
@(test)
ssa_edit_remove_if_unused :: proc(t: ^testing.T) {
	p: Program
	defer program_destroy(&p)
	if !program_init(t, &p) do return
	count_users :: proc(f: ^ssa.Function) -> []int {
		n := make([]int, len(f.values), context.temp_allocator)
		for v, i in f.values do for use := v.users; use != 0; use = f.uses[use].next do n[i] += 1
		return n
	}
	total, in_cycles := 0, 0
	for &fn in p.a.fns.list {
		free_all(context.temp_allocator)
		whole, whole_err := ssa.build(&p.x.store, &fn)
		defer ssa.destroy(whole)
		f, err := ssa.build(&p.x.store, &fn)
		defer ssa.destroy(f)
		if !testing.expect(t, whole_err.kind == .None && err.kind == .None) do return
		// Some values become 0, so that phis are left that only use each other.
		for form in ([2]^ssa.Function{whole, f}) {
			for i in 1 ..< len(form.values) do if v := form.values[i]; i % 3 == 0 && v.kind == .Op && v.type == .Bits && ssa.is_pure(&v) {
				ssa.replace(form, ssa.Value_Id(i), ssa.constant(form, 0, v.bits))
			}
			phis := make([dynamic]ssa.Value_Id, context.temp_allocator)
			for v, i in form.values do if v.kind == .Phi do append(&phis, ssa.Value_Id(i))
			ssa.remove_trivial_phis(form, &phis)
		}
		all, _ := ssa.remove_unused(whole)

		before := count_users(f)
		work := make([dynamic]ssa.Value_Id, context.temp_allocator)
		lost := make([dynamic]ssa.Value_Id, context.temp_allocator)
		for i in 0 ..< len(f.values) do append(&work, ssa.Value_Id(i), ssa.Value_Id(i))
		testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
		removed, _ := ssa.remove_if_unused(f, &work, &lost)
		ssa.edit_end(f)
		testing.expect_value(t, len(work), 0)
		has_lost := make([]bool, len(f.values), context.temp_allocator)
		for id in lost do has_lost[id] = true
		same := true
		for n, i in count_users(f) {
			same &&= (n != before[i]) == has_lost[i]
			if n == 0 && f.values[i].kind == .Phi do same = false
		}
		testing.expectf(t, same, "0x%x: others have lost a user", fn.entry)
		invalid := ssa.validate(f)
		testing.expectf(t, invalid.kind == .None, "0x%x: %v", fn.entry, invalid)

		rest := expect_unused_removed(t, f)
		testing.expect_value(t, removed + rest, all)
		for v, i in f.values do same &&= v.kind == whole.values[i].kind
		testing.expectf(t, same && slice.equal(f.places[:], whole.places[:]), "0x%x: another function", fn.entry)
		total += removed
		in_cycles += rest
	}
	testing.expect(t, total > 1000 && in_cycles > 0, fmt.tprint(total, in_cycles))
	free_all(context.temp_allocator)
}

// Each list of `remove_if_unused` and of `remove_trivial_phis` that cannot grow is an error, and the form is a right one, but
// for trivial phis that are left.
@(test)
ssa_edit_removes_without_memory :: proc(t: ^testing.T) {
	// The phis of the second loop, where b and c change nothing, are both made from the one of the first loop.
	code := Code{
		{op(.Not, r(B), r(B))},
		{op(.Add, r(B), r(B), k(0)), branch(0x11)},
		{set(C, r(B)), op(.And, tmp(0), r(B), r(D))},
		{op(.Add, r(B), r(B), k(0)), op(.Add, r(C), r(C), k(0)), branch(0x13)},
		{ret()},
	}
	// Nothing uses b in the loop, so nothing uses what its phi stands for once that is gone.
	idle := Code{{op(.Not, r(B), r(B))}, {op(.Add, r(B), r(B), k(0)), branch(0x11)}, {set(B, k(1))}, {ret()}}
	Way :: enum { Unused, Phis, Idle_Phi }
	for way in Way do for fail_at := 1; ; fail_at += 1 {
		c: Case
		defer case_destroy(&c)
		if !case_init(t, &c, way == .Idle_Phi ? idle : code) do return
		f := c.f
		phis := way != .Unused
		start: ssa.Value_Id
		not := place(f, .Write, 0x10, B)
		if phis {
			start = place(f, .Phi, 0x11, B)
			testing.expect_value(t, ssa.replace(f, place(f, .Write, 0x11, B), start), ssa.Replace_Error.None)
			if way == .Phis do for reg in ([]arch.Reg_Id{B, C}) do testing.expect_value(t, ssa.replace(f, place(f, .Write, 0x13, reg), place(f, .Phi, 0x13, reg)), ssa.Replace_Error.None)
		} else {
			for v, i in f.values do if v.kind == .Op && v.code == .And do start = ssa.Value_Id(i)
		}
		failing := Failing_Allocator{backing = context.allocator}
		allocator := mem.Allocator{failing_allocator_proc, &failing}
		// Without any room, so that every growth is a call.
		work := make([dynamic]ssa.Value_Id, 1, 1, allocator)
		other := make([dynamic]ssa.Value_Id, 0, 0, allocator)
		defer { delete(work); delete(other) }
		failing.calls, failing.fail_at = 0, fail_at
		work[0] = start
		testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
		err: ssa.Edit_Error
		if phis do err = ssa.remove_trivial_phis(f, &work, &other)
		else do _, err = ssa.remove_if_unused(f, &work, &other)
		ssa.edit_end(f)
		if err == .None {
			testing.expect(t, fail_at > (way == .Idle_Phi ? 1 : 2) && f.values[start].kind == .Removed, fmt.tprint(way, fail_at))
			if way == .Phis do testing.expect(t, place(f, .Write, 0x13, C) == not && place(f, .Write, 0x13, B) == not)
			if phis do testing.expect_value(t, slice.contains(other[:], not), way == .Idle_Phi)
			expect_valid(t, &c)
			break
		}
		testing.expect_value(t, err, ssa.Edit_Error.Out_Of_Memory)
		if !phis do expect_valid(t, &c)
		if !testing.expect(t, fail_at < 20) do return
	}
	free_all(context.temp_allocator)
}

// Any replacement by something computed before, so that all kinds of values go, phis and pieces, too. That
// changes what the function does, but it stays a right form. The same steps outside of an edit give the same function.
@(test)
ssa_edit_random_replaces :: proc(t: ^testing.T) {
	p: Program
	defer program_destroy(&p)
	if !program_init(t, &p) do return
	state := rand.create(20261230)
	context.random_generator = rand.default_random_generator(&state)
	replaced, phis, removed := 0, 0, 0
	for &fn in p.a.fns.list {
		free_all(context.temp_allocator)
		slow, slow_err := ssa.build(&p.x.store, &fn)
		defer ssa.destroy(slow)
		f, err := ssa.build(&p.x.store, &fn)
		defer ssa.destroy(f)
		if !testing.expect(t, slow_err.kind == .None && err.kind == .None) do return
		testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
		for step in 0 ..< 120 {
			// `slow` has the order written back.
			old := any_value(slow)
			v := slow.values[old]
			if v.block == ssa.NO_BLOCK do continue
			list := slow.blocks[rand.int_max(2) == 0 ? v.block : 0].values[:]
			if v.kind == .Phi do list = slow.blocks[0].values[:len(slow.vars)]
			at, found := slice.linear_search(list, old)
			if found do list = list[:at]
			else if v.block == 0 do continue
			if len(list) == 0 do continue
			new := rand.choice(list)
			piece: ssa.Piece
			if wide := slow.values[new].bits; v.type == .Bits && wide > v.bits do piece = {u8(rand.int_max(int(wide - v.bits) + 1)), v.bits}
			basis := u64(rand.int_max(5))
			one := ssa.replace(slow, old, new, piece, .Trivial_Phis, assume(slow, basis))
			two := ssa.replace(f, old, new, piece, .Trivial_Phis, assume(f, basis))
			testing.expect_value(t, two, one)
			if one == .None {
				replaced += 1
				if v.kind == .Phi do phis += 1
			}
			if step % 40 == 39 {
				n := expect_unused_removed(t, slow)
				k, _ := ssa.remove_unused(f)
				testing.expect_value(t, k, n)
				removed += n
			}
		}
		for form in ([2]^ssa.Function{slow, f}) {
			work := make([dynamic]ssa.Value_Id, context.temp_allocator)
			for v, i in form.values do if v.kind == .Phi do append(&work, ssa.Value_Id(i))
			ssa.remove_trivial_phis(form, &work)
		}
		ssa.edit_end(f)
		invalid := ssa.validate(f)
		testing.expectf(t, invalid.kind == .None, "0x%x: %v", fn.entry, invalid)
		invalid = ssa.validate_places(f, &p.x.store, &fn)
		testing.expectf(t, invalid.kind == .None, "0x%x: %v", fn.entry, invalid)

		same := len(f.values) == len(slow.values) && slice.equal(f.uses[:], slow.uses[:]) && slice.equal(f.places[:], slow.places[:]) &&
			slice.equal(f.origins[:], slow.origins[:]) && slice.equal(f.meta[:], slow.meta[:])
		if same do for v, i in f.values {
			id := ssa.Value_Id(i)
			same &&= v.kind == slow.values[i].kind && v.users == slow.values[i].users && slice.equal(ssa.args(f, id), ssa.args(slow, id))
		}
		if same do for b, i in f.blocks do same &&= slice.equal(b.phis[:], slow.blocks[i].phis[:]) && slice.equal(b.values[:], slow.blocks[i].values[:])
		if !testing.expectf(t, same, "0x%x: another function than without an edit", fn.entry) do return
		for detail in ssa.Detail { // the printer takes such forms
			sb := strings.builder_make(context.temp_allocator)
			ssa.write_function(&sb, f, detail)
			testing.expect(t, strings.builder_len(sb) > 0)
		}
	}
	log.infof("%d replaced, %d of them phis, %d removed", replaced, phis, removed)
	testing.expect(t, replaced > 3000 && phis > 100 && removed > 1000)
	free_all(context.temp_allocator)
}

// --- time ---------------------------------------------------------------------------------------

// The work of a pass that replaces every operation of one long block by a copy, some as pieces, asks for the order,
// and leaves nothing used.
@(private = "file")
work_in_one_block :: proc(t: ^testing.T, n: int) -> (work: int, took: time.Duration) {
	code := make([][]ir.Op, n + 1, context.temp_allocator)
	for &ops, i in code[:n] {
		ops = make([]ir.Op, 3, context.temp_allocator)
		to := i % 2 == 0 ? B : C
		ops[0] = op(.Add, tmp(0), r(to), r(D))
		ops[1] = set(to, tmp(0))
		ops[2] = op(.Carry, r(Z), tmp(0), k(8))
	}
	code[n] = make([]ir.Op, 1, context.temp_allocator)
	code[n][0] = ret()
	c: Case
	defer case_destroy(&c)
	if !case_init(t, &c, code) do return
	f := c.f
	started := time.tick_now()
	testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
	out_of_order := 0
	for id := ssa.first_value(f, 0, .Values); id != ssa.NO_VALUE; {
		next := ssa.next_value(f, id)
		if next != ssa.NO_VALUE && !ssa.is_computed_before(f, nil, id, next) do out_of_order += 1
		if v := f.values[id]; v.kind == .Op {
			same := insert(t, f, id, v.code, v.bits, ssa.args(f, id), v.imm)
			testing.expect_value(t, ssa.replace(f, id, same), ssa.Replace_Error.None)
		}
		id = next
	}
	// All at one place, from both sides, where there is no room between two numbers after a while.
	entry := place(f, .Entry, START, A)
	low, high := entry, f.blocks[0].values[len(f.vars)]
	high = ssa.resolve(f, high)
	for i in 0 ..< n {
		x := insert(t, f, high, .Neg, 32, {entry})
		if i % 2 == 0 {
			if low != entry && !ssa.is_computed_before(f, nil, low, x) do out_of_order += 1
			low = x
		} else {
			high = x
		}
		if !ssa.is_computed_before(f, nil, entry, x) do out_of_order += 1
	}
	before := ssa.NO_VALUE
	for id := ssa.first_value(f, 0, .Values); id != ssa.NO_VALUE; id = ssa.next_value(f, id) {
		if before != ssa.NO_VALUE && (!ssa.is_computed_before(f, nil, before, id) || ssa.is_computed_before(f, nil, id, before)) do out_of_order += 1
		before = id
	}
	testing.expect_value(t, out_of_order, 0)
	for i in 1 ..< len(f.values) {
		id := ssa.Value_Id(i)
		if v := f.values[id]; v.kind == .Op && v.code == .Carry do testing.expect_value(t, ssa.replace(f, id, entry, {u8(i % 32), 1}), ssa.Replace_Error.None)
	}
	removed, _ := ssa.remove_unused(f)
	testing.expect(t, removed >= n - 1, fmt.tprint(removed))
	work = f.edit.work
	ssa.edit_end(f)
	took = time.tick_since(started)
	expect_valid(t, &c)
	return
}

// The same for the phis of one block: one per register, half of them replaced one by one, the rest unused.
@(private = "file")
work_in_many_phis :: proc(t: ^testing.T, n: int) -> (work: int, took: time.Duration) {
	registers := make([]arch.Register, N_REGISTERS + n, context.temp_allocator)
	copy(registers, fake_registers[:])
	for &reg, i in registers[N_REGISTERS:] do reg = {fmt.tprintf("x%d", i), 8, arch.REG_NONE, 0, false, false}
	each := make([]ir.Op, n + 1, context.temp_allocator)
	clear_all := make([]ir.Op, n, context.temp_allocator)
	for i in 0 ..< n {
		x := ir.reg(arch.Reg_Id(N_REGISTERS + i), 8)
		each[i] = op(.Not, x, x)
		clear_all[i] = op(.Copy, x, k(0))
	}
	each[n] = branch(START + 1)
	c: Case
	defer case_destroy(&c)
	if !case_init(t, &c, {{op(.Not, r(B), r(B))}, each, clear_all, {ret()}}, registers) do return
	f := c.f
	testing.expect(t, len(f.blocks[1].phis) >= n)
	started := time.tick_now()
	testing.expect_value(t, ssa.edit_begin(f), ssa.Edit_Error.None)
	#reverse for phi in f.blocks[1].phis[n / 2:] { // the lists of the block stay as they are for now
		if f.values[phi].type != .Bits do continue
		testing.expect_value(t, ssa.replace(f, phi, ssa.args(f, phi)[0], pass = .Trivial_Phis), ssa.Replace_Error.None)
	}
	removed, _ := ssa.remove_unused(f)
	testing.expect(t, removed >= n, fmt.tprint(removed))
	work = f.edit.work
	ssa.edit_end(f)
	took = time.tick_since(started)
	expect_valid(t, &c)
	testing.expect(t, len(f.blocks[1].phis) < 3)
	return
}

@(test)
ssa_edit_is_linear :: proc(t: ^testing.T) {
	small, small_time := work_in_one_block(t, 4000)
	large, large_time := work_in_one_block(t, 16000)
	log.infof("one block: work %d and %d, %v and %v", small, large, small_time, large_time)
	testing.expect(t, small > 4000 && large <= 6 * small, fmt.tprint(small, large))
	free_all(context.temp_allocator)

	small, small_time = work_in_many_phis(t, 500)
	large, large_time = work_in_many_phis(t, 2000)
	log.infof("phis: work %d and %d, %v and %v", small, large, small_time, large_time)
	testing.expect(t, small > 500 && large <= 6 * small, fmt.tprint(small, large))
	free_all(context.temp_allocator)
}
