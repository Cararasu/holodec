package tests

import "core:fmt"
import "core:log"
import "core:os"
import "core:strings"
import "core:testing"
import "core:time"
import "../src/arch"
import "../src/avr"
import "../src/blocks"
import "../src/facts"
import "../src/functions"
import "../src/ir"
import "../src/session"
import "../src/ssa"

// The SSA form of functions written by hand. Most are for a made-up architecture whose instructions are
// given as operations, so that every shape of control flow and of registers can be had.

@(private = "file")
A :: arch.Reg_Id(0) // 32 bits
@(private = "file")
AW :: arch.Reg_Id(1) // a[0:16]
@(private = "file")
AL :: arch.Reg_Id(2) // a[0:8]
@(private = "file")
AH :: arch.Reg_Id(3) // a[8:8]
@(private = "file")
Q :: arch.Reg_Id(4) // 64 bits
@(private = "file")
QD :: arch.Reg_Id(5) // q[0:32], a write clears the rest
@(private = "file")
QH :: arch.Reg_Id(6) // q[8:8], a write clears the rest
@(private = "file")
B :: arch.Reg_Id(7)
@(private = "file")
C :: arch.Reg_Id(8)
@(private = "file")
Z :: arch.Reg_Id(9) // a flag
@(private = "file")
SP :: arch.Reg_Id(10)

@(private = "file")
CODE :: arch.Space_Id(0)
@(private = "file")
DATA :: arch.Space_Id(1)

@(private = "file")
fake_registers := [?]arch.Register{
	{"a", 32, arch.REG_NONE, 0, false},
	{"aw", 16, 0, 0, false},
	{"al", 8, 0, 0, false},
	{"ah", 8, 0, 8, false},
	{"q", 64, arch.REG_NONE, 0, false},
	{"qd", 32, 4, 0, true},
	{"qh", 8, 4, 8, true},
	{"b", 8, arch.REG_NONE, 0, false},
	{"c", 8, arch.REG_NONE, 0, false},
	{"z", 1, arch.REG_NONE, 0, false},
	{"sp", 16, arch.REG_NONE, 0, false},
}

@(private = "file")
fake_spaces := [?]arch.Memory_Space{{name = "code", addr_bits = 16}, {name = "data", addr_bits = 16}}

@(private = "file")
fake_intrinsics := [?]string{"halt"}

@(private = "file")
fake_arch := arch.Architecture{
	name          = "fake",
	registers     = fake_registers[:],
	spaces        = fake_spaces[:],
	code_space    = CODE,
	code_bits     = 16,
	stack_pointer = SP,
	intrinsics    = fake_intrinsics[:],
}

@(private = "file")
Instr :: struct {
	ops:  []ir.Op,
	size: u32, // 0 is 1
}

// The instructions from address 0x10 on, one per address. Without operations and with size 0 it cannot be
// lifted; NOP is an empty one.
@(private = "file")
NOP :: Instr{size = 1}
@(private = "file")
BAD :: Instr{}
@(private = "file")
START :: u64(0x10)

@(private = "file")
Case :: struct {
	code: []Instr,
	arch: arch.Architecture,
	fe:   blocks.Frontend,
	s:    blocks.Store,
	fs:   facts.Store,
}

@(private = "file")
fake_lift :: proc(fe: ^blocks.Frontend, addr: u64, b: ^ir.Builder, text: ^strings.Builder) -> (size: u32, ok: bool) {
	code := (^Case)(fe.user).code
	if addr < START || addr >= START + u64(len(code)) do return 1, false
	i := code[addr - START]
	if i.size == 0 && len(i.ops) == 0 do return 1, false
	for op in i.ops {
		ir.emit(b, op)
		if op.dst.kind == .Temp do b.next_temp = max(b.next_temp, op.dst.index + 1)
	}
	return max(i.size, 1), true
}

// `c` must not move afterwards, and `code` must live as long.
@(private = "file")
case_init :: proc(c: ^Case, code: []Instr) {
	c.code = code
	c.arch = fake_arch
	c.fe = {arch = &c.arch, lift = fake_lift, user = c}
	blocks.store_init(&c.s, &c.fe)
	facts.store_init(&c.fs)
}

@(private = "file")
case_destroy :: proc(c: ^Case) {
	blocks.store_destroy(&c.s)
	facts.store_destroy(&c.fs)
}

// The function at `entry`, if `others` are entries, too.
@(private = "file")
function_at :: proc(s: ^blocks.Store, fs: ^facts.Store, entry: u64, others: []u64) -> functions.Function {
	entries := make(map[u64]bool, context.temp_allocator)
	entries[entry] = true
	for o in others do entries[o] = true
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	fn := functions.build(s, fs, entry, entries, &rs)
	fn.reads = rs
	return fn
}

// Builds and checks the form. The caller destroys it.
@(private = "file")
build :: proc(t: ^testing.T, s: ^blocks.Store, fs: ^facts.Store, entry: u64, others: []u64 = nil, loc := #caller_location) -> ^ssa.Function {
	fn := function_at(s, fs, entry, others)
	defer functions.function_destroy(&fn)
	f, err := ssa.build(s, &fn)
	if !testing.expectf(t, err.kind == .None, "0x%x: %v", entry, err, loc = loc) do return nil
	expect_sound(t, s, &fn, f, loc)
	return f
}

@(private = "file")
text_of :: proc(f: ^ssa.Function, detail := ssa.Detail.Short) -> string {
	sb := strings.builder_make(context.temp_allocator)
	ssa.write_function(&sb, f, detail)
	return strings.to_string(sb)
}

@(private = "file")
expect_text :: proc(t: ^testing.T, f: ^ssa.Function, want: string, detail := ssa.Detail.Short, loc := #caller_location) {
	got := text_of(f, detail)
	lines, _ := strings.replace_all(want, "\r\n", "\n", context.temp_allocator) // a checkout can have CRLF
	testing.expectf(t, got == strings.trim_left(lines, "\n"), "got:\n%s", got, loc = loc)
}

@(private = "file")
expect_form :: proc(t: ^testing.T, code: []Instr, want: string, others: []u64 = nil, detail := ssa.Detail.Short, loc := #caller_location) {
	c: Case
	case_init(&c, code)
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START, others, loc)
	defer ssa.destroy(f)
	if f != nil do expect_text(t, f, want, detail, loc)
}

// The value a place has now, NO_VALUE if there is no such place.
@(private = "file")
place :: proc(f: ^ssa.Function, kind: ssa.Place_Kind, addr: u64, reg: arch.Reg_Id) -> ssa.Value_Id {
	p, ok := ssa.find_place(f, kind, addr, reg)
	return ok ? p.value : ssa.NO_VALUE
}

// What has to hold for every function, as far as it shows without following dominance: every
// argument is alive and knows its user, and is computed before it if both are in one block, phis have one argument per edge and are not trivial, edges
// agree at both ends, and there is a place for every register at the entry, after every call and
// for every register write of every instruction.
@(private = "file")
expect_sound :: proc(t: ^testing.T, s: ^blocks.Store, fn: ^functions.Function, f: ^ssa.Function, loc := #caller_location) {
	alive :: proc(f: ^ssa.Function, id: ssa.Value_Id) -> bool {
		return id != ssa.NO_VALUE && int(id) < len(f.values) && f.values[id].kind != .Removed && f.values[id].kind != .None
	}
	// In how many lists of users each argument is; `uses` counts what is there.
	listed, uses := 0, 0
	for v, i in f.values {
		if v.kind == .Removed {
			testing.expect(t, alive(f, ssa.resolve(f, ssa.Value_Id(i))) && v.users == 0, loc = loc)
			continue
		}
		uses += int(v.n_args)
		for arg in ssa.args(f, ssa.Value_Id(i)) do testing.expectf(t, alive(f, arg), "0x%x: an argument of value %d is not alive", f.entry, i, loc = loc)
		prev: u32
		for use := v.users; use != 0; use = f.uses[use].next {
			listed += 1
			testing.expect_value(t, f.uses[use].prev, prev, loc = loc)
			prev = use
			user, block, is_val := ssa.user_value(f.uses[use].user)
			arg: ssa.Value_Id
			if is_val do arg = ssa.args(f, user)[use - f.values[user].first_use]
			else do arg = f.blocks[block].term.args[use - f.blocks[block].term.first_use]
			testing.expectf(t, int(arg) == i, "0x%x: value %d is not used where it says", f.entry, i, loc = loc)
		}
		if v.kind == .Phi {
			block := f.blocks[v.block]
			testing.expect_value(t, int(v.n_args), len(block.preds), loc = loc)
			first, second := ssa.NO_VALUE, ssa.NO_VALUE
			for arg in ssa.args(f, ssa.Value_Id(i)) {
				a := f.values[arg]
				testing.expect(t, a.type == v.type && a.bits == v.bits && (a.type != .Memory || a.space == v.space), "a phi of different types", loc = loc)
				if int(arg) == i || arg == first do continue
				if first == ssa.NO_VALUE do first = arg
				else do second = arg
			}
			testing.expectf(t, second != ssa.NO_VALUE, "0x%x: phi %d is trivial", f.entry, i, loc = loc)
		}
		if v.kind == .Op && (v.code == .Carry || v.code == .Overflow) {
			asked := f.values[ssa.args(f, ssa.Value_Id(i))[0]]
			testing.expect(t, asked.kind == .Op && (asked.code == .Add || asked.code == .Sub), "a carry of something else", loc = loc)
		}
	}
	index := make([]int, len(f.values), context.temp_allocator) // in the values of its block
	for b in f.blocks do for id, i in b.values do index[id] = i
	for b, i in f.blocks {
		for id in b.values do for arg in ssa.args(f, id) {
			a := f.values[arg]
			if a.kind == .Const || a.kind == .Phi || int(a.block) != i do continue
			testing.expectf(t, index[arg] < index[id], "0x%x: value %d is used before it is computed", f.entry, arg, loc = loc)
		}
		uses += len(b.term.args)
		testing.expect(t, b.term.kind != .None, "no terminator", loc = loc)
		testing.expect_value(t, len(b.preds) == 0, i == 0, loc = loc)
		for p in b.preds do testing.expect_value(t, f.blocks[p.block].term.succs[p.slot], ssa.Block_Id(i), loc = loc)
		for list, k in ([2][]ssa.Value_Id{b.phis[:], b.values[:]}) do for id in list {
			testing.expect(t, alive(f, id) && int(f.values[id].block) == i && (f.values[id].kind == .Phi) == (k == 0), loc = loc)
		}
	}
	testing.expect_value(t, listed, uses, loc = loc)
	testing.expect_value(t, f.unknown_exit, fn.unknown_exit, loc = loc)

	gone := 0
	for p, i in f.places[1:] {
		if p.gone != .None {
			testing.expect_value(t, p.value, ssa.NO_VALUE, loc = loc)
			gone += 1
		} else do testing.expectf(t, alive(f, p.value) && int(p.offset) + int(p.bits) <= int(f.values[p.value].bits), "0x%x: bad place %v", f.entry, p, loc = loc)
		if i == 0 do continue
		q := f.places[i] // the one before
		ordered := q.addr < p.addr || q.addr == p.addr && (q.kind < p.kind || q.kind == p.kind && q.reg < p.reg)
		testing.expectf(t, ordered, "0x%x: %v and %v are the same place or not sorted", f.entry, q, p, loc = loc)
	}
	chained := 0
	for m, i in f.meta do for at := m.places; at != 0; at = f.places[at].next {
		chained += 1
		testing.expect_value(t, int(f.places[at].value), i, loc = loc)
	}
	testing.expect_value(t, chained, len(f.places) - 1 - gone, loc = loc)

	for idx in fn.instrs {
		addr := s.instrs[idx].addr
		for op in blocks.instr_ops(s, idx) {
			if op.dst.kind != .Reg do continue
			p, found := ssa.find_place(f, .Write, addr, op.dst.reg)
			testing.expectf(t, found && p.bits == op.dst.bits && alive(f, p.value), "0x%x: no place for the write at 0x%x", f.entry, addr, loc = loc)
			root := arch.root_of(f.arch, op.dst.reg)
			p, found = ssa.find_place(f, .Write, addr, root)
			testing.expectf(t, found && p.bits == f.arch.registers[root].bits && alive(f, p.value), "0x%x: no place for the root written at 0x%x", f.entry, addr, loc = loc)
		}
	}
	for r, i in f.arch.registers {
		if r.parent != arch.REG_NONE do continue
		testing.expect(t, place(f, .Entry, f.entry, arch.Reg_Id(i)) != ssa.NO_VALUE, "no place at the entry", loc = loc)
		for v in f.values {
			if v.kind == .Call do testing.expect(t, place(f, .Call_Result, v.addr, arch.Reg_Id(i)) != ssa.NO_VALUE, "no place for a call result", loc = loc)
		}
	}
}

// --- short ways to write operations -------------------------------------------------------------

@(private = "file")
r :: proc(id: arch.Reg_Id) -> ir.Operand { return ir.reg(id, fake_registers[id].bits) }
@(private = "file")
tmp :: proc(index: u16, bits: u8 = 8) -> ir.Operand { return {kind = .Temp, index = index, bits = bits} }
@(private = "file")
k :: proc(v: u64, bits: u8 = 8) -> ir.Operand { return ir.imm(v, bits) }
@(private = "file")
op :: proc(code: ir.Op_Code, dst, a: ir.Operand, b := ir.Operand{}, c := ir.Operand{}) -> ir.Op {
	return {code = code, dst = dst, a = a, b = b, c = c}
}
@(private = "file")
set :: proc(id: arch.Reg_Id, v: ir.Operand) -> ir.Op { return op(.Copy, r(id), v) }
@(private = "file")
branch :: proc(to: u64) -> ir.Op { return {code = .Branch, a = r(Z), b = k(to, 16)} }
@(private = "file")
jump :: proc(to: u64, hint := ir.Flow_Hint.None) -> ir.Op { return {code = .Jump, a = k(to, 16), hint = hint} }
@(private = "file")
jump_to :: proc(target: ir.Operand, hint := ir.Flow_Hint.None) -> ir.Op { return {code = .Jump, a = target, hint = hint} }
@(private = "file")
ret :: proc() -> ir.Op { return jump_to(r(SP), .Return) }

// --- tests --------------------------------------------------------------------------------------

@(test)
ssa_straight_line :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {
		// The carry is asked for after both inputs and the register with the sum have changed.
		{ops = {
			op(.Add, tmp(0), r(B), r(C)), set(B, tmp(0)), set(C, k(5)), set(B, k(7)),
			op(.Carry, r(Z), tmp(0), k(8)), set(C, tmp(0)),
		}},
		{ops = {op(.Sub, r(B), r(B), r(C), r(Z)), {code = .Undefined, dst = r(Z)}}},
		{ops = {op(.Copy, r(C), r(B))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	expect_text(t, f, `
b0:  0x0010
  b.1 = add b.0, c.0
  z.1 = carry b.1, 8
  b.2 = sub 0x7, b.1, z.1
  return  b = b.2, c = b.2, ...
`)
	expect_text(t, f, `
b0:  0x0010
  entry  a.0, q.0, b.0, c.0, z.0, sp.0, code.0, data.0
  b.1 = add b.0, c.0
  z.1 = carry b.1, 8
  b.2 = sub 0x7:8, b.1, z.1
  z.2 = undefined
  return sp.0  a = a.0, q = q.0, b = b.2, c = b.2, z = z.2, sp = sp.0, code = code.0, data = data.0
`, .Complete)

	// The last write of an instruction counts; copies and constants have places, too.
	sum := place(f, .Write, 0x10, C)
	testing.expect(t, f.values[sum].code == .Add)
	seven := f.values[place(f, .Write, 0x10, B)]
	testing.expect(t, seven.kind == .Const && seven.imm == 7)
	testing.expect_value(t, place(f, .Write, 0x12, C), place(f, .Write, 0x11, B))
	_, found := ssa.find_place(f, .Write, 0x12, B)
	testing.expect(t, !found)

	// An origin has the register of the first write.
	o := f.origins[f.meta[sum].origins]
	testing.expect(t, o.addr == 0x10 && o.reg == B && o.offset == 0 && o.bits == 8 && o.next == 0, fmt.tprint(o))
}

@(test)
ssa_diamond :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {
		{ops = {branch(0x13)}},
		{ops = {set(B, k(1))}},
		{ops = {jump(0x14)}},
		{ops = {op(.Add, r(B), r(B), k(1))}},
		{ops = {{code = .Store, space = DATA, a = r(SP), b = r(B)}}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	expect_text(t, f, `
b0:  0x0010
  if z.0 goto b2 else b1
b1:  0x0011  from b0
  goto b3
b2:  0x0013  from b0
  b.1 = add b.0, 0x1
  goto b3
b3:  0x0014  from b1, b2
  b.2 = phi  b1: 0x1, b2: b.1
  store data[sp.0] = b.2
  return  b = b.2, ...
`)
	phi := place(f, .Phi, 0x14, B)
	testing.expect(t, f.values[phi].kind == .Phi && f.meta[phi].origins == 0)
	testing.expect_value(t, place(f, .Phi, 0x14, C), ssa.NO_VALUE)
}

// The form the user approved, sum_to of corpus/src/loops.c with -Os.
@(test)
ssa_loop :: proc(t: ^testing.T) {
	x: Fixture
	fixture_init(&x, {0xE030, 0xE020, 0x9700, 0xF411, 0x01C9, 0x9508, 0x0F28, 0x1F39, 0x9701, 0xCFF8}, base = 0xA6)
	defer fixture_destroy(&x)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	f := build(t, &x.store, &fs, 0xA6)
	defer ssa.destroy(f)
	if f == nil do return
	expect_text(t, f, SUM_TO)
	// Registers r24 and r25 become the copies of r18 and r19.
	testing.expect_value(t, place(f, .Write, 0xAE, arch.Reg_Id(24)), place(f, .Phi, 0xAA, arch.Reg_Id(18)))
	testing.expect_value(t, place(f, .Write, 0xAE, arch.Reg_Id(25)), place(f, .Phi, 0xAA, arch.Reg_Id(19)))
}

@(private = "file")
SUM_TO :: `
b0:  0x00a6
  goto b1
b1:  0x00aa  from b0, b3
  r18.1 = phi  b0: 0x0, b3: r18.2
  r19.1 = phi  b0: 0x0, b3: r19.2
  r24.1 = phi  b0: r24.0, b3: r24.3
  r25.1 = phi  b0: r25.0, b3: r25.3
  t1:16 = concat r24.1, r25.1
  t2:16 = sub t1, 0x0
  zf.1  = eq t2, 0x0
  r24.2 = t2[0:8]
  r25.2 = t2[8:8]
  t3    = not zf.1
  if t3 goto b3 else b2
b2:  0x00ae  from b1
  return  r18 = r18.1, r19 = r19.1, r24 = r18.1, r25 = r19.1, ...
b3:  0x00b2  from b1
  r18.2 = add r18.1, r24.2
  cf.1  = carry r18.2, 8
  r19.2 = add r19.1, r25.2, cf.1
  t4:16 = concat r24.2, r25.2
  t5:16 = sub t4, 0x1
  r24.3 = t5[0:8]
  r25.3 = t5[8:8]
  goto b1
`

@(test)
ssa_loop_to_the_entry :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {
		{ops = {op(.Add, r(B), r(B), k(1))}},
		{ops = {branch(0x10)}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	expect_text(t, f, `
b0:  0x0010
  goto b1
b1:  0x0010  from b0, b1
  b.1 = phi  b0: b.0, b1: b.2
  b.2 = add b.1, 0x1
  if z.0 goto b1 else b2
b2:  0x0012  from b1
  return  b = b.2, ...
`)
	testing.expect(t, f.blocks[0].kind == .Entry)
	// Three places with the same address and register.
	testing.expect_value(t, f.values[place(f, .Entry, 0x10, B)].kind, ssa.Kind.Entry)
	testing.expect_value(t, f.values[place(f, .Phi, 0x10, B)].kind, ssa.Kind.Phi)
	testing.expect_value(t, f.values[place(f, .Write, 0x10, B)].kind, ssa.Kind.Op)
}

@(test)
ssa_irreducible_loop :: proc(t: ^testing.T) {
	// b1 and b2 jump to each other, and b0 to both. b is written in one of them, z in none: its two
	// phis are redundant only together, which the construction leaves.
	expect_form(t, {
		{ops = {branch(0x13)}},
		{ops = {op(.Add, r(B), r(B), k(1))}},
		{ops = {jump(0x13)}},
		{ops = {branch(0x11)}},
		{ops = {ret()}},
	}, `
b0:  0x0010
  if z.0 goto b2 else b1
b1:  0x0011  from b0, b2
  b.1 = phi  b0: b.0, b2: b.3
  z.1 = phi  b0: z.0, b2: z.2
  b.2 = add b.1, 0x1
  goto b2
b2:  0x0013  from b0, b1
  b.3 = phi  b0: b.0, b1: b.2
  z.2 = phi  b0: z.0, b1: z.1
  if z.2 goto b1 else b3
b3:  0x0014  from b2
  return  b = b.3, ...
`)
}

@(test)
ssa_nested_trivial_phis :: proc(t: ^testing.T) {
	// Three loops in each other. c is only copied to b and back, so all phis for both but the ones
	// with the old b are trivial, each only after another one has gone. q is only read at the end.
	c: Case
	case_init(&c, {
		{ops = {set(B, r(C))}},
		NOP,
		NOP,
		{ops = {set(C, r(B))}},
		{ops = {branch(0x13)}},
		{ops = {set(B, r(C))}},
		{ops = {branch(0x12)}},
		{ops = {branch(0x11)}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	for b in f.blocks do testing.expect_value(t, len(b.phis), 0)
	entry := place(f, .Entry, 0x10, C)
	for addr in ([]u64{0x10, 0x15}) do testing.expect_value(t, place(f, .Write, addr, B), entry)
	testing.expect_value(t, place(f, .Write, 0x13, C), entry)
	made := 0
	for v in f.values do if v.kind == .Removed do made += 1
	testing.expect(t, made > 8, "no phis were made, so this tests nothing")
}

@(test)
ssa_both_edges_to_one_block :: proc(t: ^testing.T) {
	expect_form(t, {
		{ops = {branch(0x11)}},
		{ops = {op(.Add, r(B), r(B), k(1))}},
		{ops = {branch(0x11)}},
		{ops = {branch(0x14)}},
		{ops = {ret()}},
	}, `
b0:  0x0010
  if z.0 goto b1 else b1
b1:  0x0011  from b0, b0, b1
  b.1 = phi  b0: b.0, b0: b.0, b1: b.2
  b.2 = add b.1, 0x1
  if z.0 goto b1 else b2
b2:  0x0013  from b1
  if z.0 goto b3 else b3
b3:  0x0014  from b2, b2
  return  b = b.2, ...
`)
}

@(test)
ssa_shared_code :: proc(t: ^testing.T) {
	// 0x10 and 0x12 are functions, both run into 0x13.
	c: Case
	case_init(&c, {
		{ops = {set(B, k(1))}},
		{ops = {branch(0x13)}},
		{ops = {set(B, k(2))}},
		{ops = {op(.Add, r(B), r(B), r(C))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	first := build(t, &c.s, &c.fs, 0x10, {0x12})
	defer ssa.destroy(first)
	second := build(t, &c.s, &c.fs, 0x12, {0x10})
	defer ssa.destroy(second)
	if first == nil || second == nil do return
	expect_text(t, first, `
b0:  0x0010
  if z.0 goto b2 else b1
b1:  0x0012  from b0
  goto b2
b2:  0x0013  from b0, b1
  b.1 = phi  b0: 0x1, b1: 0x2
  b.2 = add b.1, c.0
  return  b = b.2, ...
`)
	expect_text(t, second, `
b0:  0x0012
  b.1 = add 0x2, c.0
  return  b = b.1, ...
`)
	testing.expect(t, place(first, .Write, 0x13, B) != ssa.NO_VALUE && place(second, .Write, 0x13, B) != ssa.NO_VALUE)
}

@(test)
ssa_calls :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {
		{ops = {op(.Sub, r(SP), r(SP), k(2, 16)), jump(0x20, .Call)}},
		{ops = {op(.Add, r(B), r(B), k(1))}},
		{ops = {jump_to(r(SP), .Call)}}, // computed
		{ops = {{code = .Intrinsic, a = k(0, 16)}}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	{
		f := build(t, &c.s, &c.fs, START, {0x20})
		defer ssa.destroy(f)
		if f == nil do return
		// c has what the calls left in it, and no list says so.
		expect_text(t, f, `
b0:  0x0010
  sp.1 = sub sp.0, 0x2
  call 0x0020  sp = sp.1, ...
  b.1  = result b
  sp.2 = result sp
  goto b1
b1:  0x0011  from b0
  b.2 = add b.1, 0x1
  call sp.2  b = b.2, ...
  goto b2
b2:  0x0013  from b1
  intrinsic halt
  return  ...
`)
		expect_text(t, f, `
b0:  0x0010
  entry  a.0, q.0, b.0, c.0, z.0, sp.0, code.0, data.0
  sp.1   = sub sp.0, 0x2:16
  call 0x0020  a = a.0, q = q.0, b = b.0, c = c.0, z = z.0, sp = sp.1, code = code.0, data = data.0
  a.1    = result a
  q.1    = result q
  b.1    = result b
  c.1    = result c
  z.1    = result z
  sp.2   = result sp
  code.1 = result code
  data.1 = result data
  goto b1
b1:  0x0011  from b0
  b.2    = add b.1, 0x1:8
  call sp.2  a = a.1, q = q.1, b = b.2, c = c.1, z = z.1, sp = sp.2, code = code.1, data = data.1
  a.2    = result a
  q.2    = result q
  b.3    = result b
  c.2    = result c
  z.2    = result z
  sp.3   = result sp
  code.2 = result code
  data.2 = result data
  goto b2
b2:  0x0013  from b1
  intrinsic halt  code.2, data.2
  code.3 = result code
  data.3 = result data
  return sp.3  a = a.2, q = q.2, b = b.3, c = c.2, z = z.2, sp = sp.3, code = code.3, data = data.3
`, .Complete)
		// The call itself writes sp before it, and leaves another value in it.
		testing.expect(t, f.values[place(f, .Write, 0x10, SP)].kind == .Op && f.values[place(f, .Call_Result, 0x10, SP)].kind == .Result)
	}

	// A call that does not return ends the block.
	_, err := facts.set_user(&c.fs, facts.make_key(.No_Return, facts.function(0x20)), facts.No_Return_Info{no_return = true})
	testing.expect_value(t, err, facts.Error.None)
	f := build(t, &c.s, &c.fs, START, {0x20})
	defer ssa.destroy(f)
	if f != nil do expect_text(t, f, `
b0:  0x0010
  sp.1 = sub sp.0, 0x2
  call 0x0020  sp = sp.1, ...
  no return
`)
}

@(test)
ssa_call_to_the_next_instruction :: proc(t: ^testing.T) {
	code := []Instr{
		{ops = {op(.Sub, r(SP), r(SP), k(2, 16)), jump(0x11, .Call)}},
		{ops = {op(.Add, r(B), r(B), k(1))}},
		{ops = {branch(0x11)}},
		{ops = {op(.Sub, r(SP), r(SP), k(2, 16)), jump(0x14, .Call)}},
		{ops = {ret()}},
	}
	// Straight-line code, once before the start of a block and once inside one.
	expect_form(t, code, `
b0:  0x0010
  goto b1
b1:  0x0011  from b0, b1
  b.1 = phi  b0: b.0, b1: b.2
  b.2 = add b.1, 0x1
  if z.0 goto b1 else b2
b2:  0x0013  from b1
  return  b = b.2, ...
`)
	// But a call if the next instruction is a function.
	expect_form(t, code[3:], `
b0:  0x0010
  sp.1 = sub sp.0, 0x2
  call 0x0014  sp = sp.1, ...
  goto b1
b1:  0x0011  from b0
  return  ...
`, others = {0x14}, detail = .Short)
	// The first call is the last instruction before another chain joins, at 0x13, but not the end of the
	// function's block, which has a real call there.
	expect_form(t, {
		{ops = {branch(0x12)}},
		{ops = {op(.Sub, r(SP), r(SP), k(2, 16)), jump(0x13, .Call)}, size = 2},
		NOP,
		NOP,
		{ops = {jump(0x40, .Call)}},
		{ops = {ret()}},
	}, `
b0:  0x0010
  if z.0 goto b2 else b1
b1:  0x0011  from b0
  sp.1 = sub sp.0, 0x2
  goto b3
b2:  0x0012  from b0
  goto b3
b3:  0x0013  from b1, b2
  sp.2 = phi  b1: sp.1, b2: sp.0
  call 0x0040  sp = sp.2, ...
  goto b4
b4:  0x0015  from b3
  return  ...
`)
}

@(test)
ssa_unknown_jump :: proc(t: ^testing.T) {
	expect_form(t, {
		{ops = {op(.Add, r(B), r(B), k(1))}},
		{ops = {op(.Concat, tmp(0, 16), r(B), r(C)), jump_to(tmp(0, 16))}},
	}, `
b0:  0x0010
  b.1   = add b.0, 0x1
  t1:16 = concat b.1, c.0
  unknown jump t1  b = b.1, ...
`)
	// A branch to a computed address: only that side is unknown.
	expect_form(t, {
		{ops = {{code = .Branch, a = r(Z), b = r(SP)}, set(B, k(1))}},
		{ops = {ret()}},
	}, `
b0:  0x0010
  if z.0 goto b3 else b1
b1:  0x0010  from b0
  goto b2
b2:  0x0011  from b1
  return  b = 0x1, ...
b3:  0x0010  from b0
  unknown jump sp.0  ...
`)
}

@(test)
ssa_code_that_cannot_be_lifted :: proc(t: ^testing.T) {
	expect_form(t, {BAD}, `
b0:  0x0010
  not lifted 0x0010  ...
`)
	// Running into it, jumping there, and one side of a branch.
	expect_form(t, {{ops = {set(B, k(1))}}, BAD}, `
b0:  0x0010
  not lifted 0x0011  b = 0x1, ...
`)
	expect_form(t, {{ops = {jump(0x40)}}}, `
b0:  0x0010
  not lifted 0x0040  ...
`)
	expect_form(t, {{ops = {branch(0x40)}}, {ops = {ret()}}}, `
b0:  0x0010
  if z.0 goto b2 else b1
b1:  0x0011  from b0
  return  ...
b2:  0x0010  from b0
  not lifted 0x0040  ...
`)
	expect_form(t, {{ops = {branch(0x12)}}, BAD, {ops = {ret()}}}, `
b0:  0x0010
  if z.0 goto b1 else b2
b1:  0x0012  from b0
  return  ...
b2:  0x0010  from b0
  not lifted 0x0011  ...
`)
	// After a call that returns.
	expect_form(t, {{ops = {jump(0x40, .Call)}}, BAD}, `
b0:  0x0010
  call 0x0040  ...
  not lifted 0x0011  ...
`)
}

@(test)
ssa_tail_calls :: proc(t: ^testing.T) {
	// One side of a branch inside an instruction, and the other side is a block.
	expect_form(t, {
		{ops = {branch(0x11), set(B, k(1)), jump(0x20)}},
		{ops = {ret()}},
	}, `
b0:  0x0010
  if z.0 goto b2 else b1
b1:  0x0010  from b0
  tail call 0x0020  b = 0x1, ...
b2:  0x0011  from b0
  return  ...
`, others = {0x20})
	// 0x12 is a function. The branch goes on there, so it has a block here, but the jump is a tail call.
	expect_form(t, {
		{ops = {branch(0x12)}},
		{ops = {jump(0x12)}},
		{ops = {ret()}},
	}, `
b0:  0x0010
  if z.0 goto b2 else b1
b1:  0x0011  from b0
  tail call 0x0012  ...
b2:  0x0012  from b0
  return  ...
`, others = {0x12})
}

@(test)
ssa_jump_targets :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {
		{ops = {op(.Add, tmp(0, 16), r(SP), k(1, 16)), jump_to(tmp(0, 16))}},
		{ops = {op(.Add, r(B), r(B), k(1))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	// 0x40 is another function, 0x50 cannot be lifted.
	key := facts.make_key(.Jump_Targets, facts.code(0x10))
	_, err := facts.set_user(&c.fs, key, facts.Targets{addrs = {0x12, 0x11, 0x40, 0x12}, complete = true})
	testing.expect_value(t, err, facts.Error.None)
	{
		f := build(t, &c.s, &c.fs, START, {0x40})
		defer ssa.destroy(f)
		if f == nil do return
		expect_text(t, f, `
b0:  0x0010
  t1:16 = add sp.0, 0x1
  switch t1  0x0012: b2, 0x0011: b1, 0x0040: b3
b1:  0x0011  from b0
  b.1 = add b.0, 0x1
  goto b2
b2:  0x0012  from b0, b1
  b.2 = phi  b0: b.0, b1: b.1
  return  b = b.2, ...
b3:  0x0010  from b0
  tail call 0x0040  ...
`)
		testing.expect(t, !f.unknown_exit)
	}
	_, err = facts.set_user(&c.fs, key, facts.Targets{addrs = {0x12, 0x50}, complete = false})
	testing.expect_value(t, err, facts.Error.None)
	f := build(t, &c.s, &c.fs, START, {0x40})
	defer ssa.destroy(f)
	if f == nil do return
	expect_text(t, f, `
b0:  0x0010
  t1:16 = add sp.0, 0x1
  switch t1  0x0012: b1, 0x0050: b2, else b3
b1:  0x0012  from b0
  return  ...
b2:  0x0010  from b0
  not lifted 0x0050  ...
b3:  0x0010  from b0
  unknown jump t1  ...
`)
	testing.expect(t, f.unknown_exit)
}

@(test)
ssa_switch_to_itself :: proc(t: ^testing.T) {
	// The jump closes the loop. Only then the phi for its target turns out to be trivial, and the
	// exit for the other targets is filled after that.
	c: Case
	case_init(&c, {NOP, {ops = {jump_to(r(SP))}}})
	defer case_destroy(&c)
	_, err := facts.set_user(&c.fs, facts.make_key(.Jump_Targets, facts.code(0x11)), facts.Targets{addrs = {0x11}, complete = false})
	testing.expect_value(t, err, facts.Error.None)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f != nil do expect_text(t, f, `
b0:  0x0010
  goto b1
b1:  0x0011  from b0, b1
  switch sp.0  0x0011: b1, else b2
b2:  0x0011  from b1
  unknown jump sp.0  ...
`)
}

@(test)
ssa_operations_after_a_branch :: proc(t: ^testing.T) {
	// The temporary and its carry are used in the next part of the instruction.
	c: Case
	case_init(&c, {
		{ops = {
			op(.Add, tmp(0), r(B), r(C)), set(C, k(1)), branch(0x11),
			op(.Carry, r(Z), tmp(0), k(8)), set(C, tmp(0)), branch(0x12), set(B, k(2)),
		}},
		{ops = {op(.Add, r(B), r(B), r(C))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	expect_text(t, f, `
b0:  0x0010
  c.1 = add b.0, c.0
  if z.0 goto b3 else b1
b1:  0x0010  from b0
  z.1 = carry c.1, 8
  if z.1 goto b4 else b2
b2:  0x0010  from b1
  goto b3
b3:  0x0011  from b0, b2
  b.1 = phi  b0: b.0, b2: 0x2
  c.2 = phi  b0: 0x1, b2: c.1
  b.2 = add b.1, c.2
  goto b4
b4:  0x0012  from b1, b3
  b.3 = phi  b1: b.0, b3: b.2
  c.3 = phi  b1: c.1, b3: c.2
  return  b = b.3, c = c.3, ...
`)
	testing.expect(t, f.values[place(f, .Write, 0x10, C)].code == .Add)
}

@(test)
ssa_places_before_a_branch :: proc(t: ^testing.T) {
	// Parts of a register written before a branch inside the instruction. The rest of it does not write
	// them, but the places are recorded there. Last the parts in the other order, without a branch.
	c: Case
	case_init(&c, {
		{ops = {op(.Not, r(AL), r(B)), branch(0x11), set(C, k(1))}},
		{ops = {op(.Not, r(AL), r(B)), op(.Neg, r(AH), r(B)), branch(0x12), set(C, k(1))}},
		{ops = {op(.Neg, r(AH), r(B)), op(.Not, r(AL), r(B))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	Want :: struct {
		addr:         u64,
		reg:          arch.Reg_Id,
		code:         ir.Op_Code,
		offset, bits: u8,
	}
	for w in ([]Want{
		{0x10, AL, .Not, 0, 8}, {0x10, A, .Concat, 0, 32},
		{0x11, AL, .Concat, 0, 8}, {0x11, AH, .Neg, 0, 8}, {0x11, A, .Concat, 0, 32},
		{0x12, AH, .Concat, 8, 8}, {0x12, AL, .Not, 0, 8}, {0x12, A, .Concat, 0, 32},
	}) {
		p, ok := ssa.find_place(f, .Write, w.addr, w.reg)
		if !testing.expectf(t, ok, "no place at 0x%x", w.addr) do continue
		testing.expectf(t, f.values[p.value].code == w.code && p.offset == w.offset && p.bits == w.bits, "%v: %v of %v", w, p, f.values[p.value])
	}
	testing.expect_value(t, place(f, .Write, 0x11, AL), place(f, .Write, 0x11, A))
}

@(test)
ssa_temporary_of_a_removed_phi :: proc(t: ^testing.T) {
	// The branch closes the loop in the middle of the instruction. Only then the phi for b turns out to
	// be trivial, and the temporary still has it.
	expect_form(t, {
		NOP,
		{ops = {set(Z, r(Z)), op(.Copy, tmp(0), r(B)), branch(0x11), op(.Not, r(C), tmp(0))}},
		{ops = {ret()}},
	}, `
b0:  0x0010
  goto b1
b1:  0x0011  from b0, b1
  if z.0 goto b1 else b2
b2:  0x0011  from b1
  c.1 = not b.0
  goto b3
b3:  0x0012  from b2
  return  c = c.1, ...
`)
}

@(test)
ssa_overlapping_instructions :: proc(t: ^testing.T) {
	// 0x10 is two long and has another instruction inside. Both run into 0x12, which nothing jumps
	// to, so both blocks of the function have it.
	c: Case
	case_init(&c, {
		{ops = {branch(0x13)}},
		{ops = {set(B, k(1))}, size = 3},
		BAD,
		{ops = {set(B, k(2))}},
		{ops = {op(.Add, r(B), r(B), r(C))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	fn := function_at(&c.s, &c.fs, START, nil)
	defer functions.function_destroy(&fn)
	total := 0
	for b in fn.blocks do total += len(b.instrs)
	testing.expect(t, total > len(fn.instrs), "no instruction is in two blocks, so this tests nothing")
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f != nil do expect_text(t, f, `
b0:  0x0010
  if z.0 goto b2 else b1
b1:  0x0011  from b0
  goto b3
b2:  0x0013  from b0
  goto b3
b3:  0x0014  from b1, b2
  b.1 = phi  b1: 0x1, b2: 0x2
  b.2 = add b.1, c.0
  return  b = b.2, ...
`)
}

@(test)
ssa_sub_registers :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {
		{ops = {op(.Add, r(AL), r(AH), r(B))}},
		{ops = {op(.Add, r(AH), r(AL), k(1))}},
		{ops = {set(AW, r(SP))}},
		{ops = {op(.ZExt, r(QD), r(AW))}},
		{ops = {op(.Not, r(QH), r(B))}},
		{ops = {op(.Not, r(AL), r(B)), op(.Neg, r(AH), r(B))}},
		{ops = {op(.Not, r(AL), r(C)), op(.Not, r(A), r(A))}},
		{ops = {op(.Neg, r(A), r(A)), op(.Not, r(AL), r(C))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	expect_text(t, f, `
b0:  0x0010
  t1:8   = a.0[8:8]
  al.1   = add t1, b.0
  t2:24  = a.0[8:24]
  a.1    = concat al.1, t2
  t3:8   = a.1[0:8]
  ah.1   = add t3, 0x1
  t4:8   = a.1[0:8]
  t5:16  = concat t4, ah.1
  t6:16  = a.1[16:16]
  a.2    = concat t5, t6
  t7:16  = a.2[16:16]
  a.3    = concat sp.0, t7
  qh.1   = not b.0
  t8:16  = concat 0x0, qh.1
  q.1    = zext t8
  al.2   = not b.0
  t9:24  = a.3[8:24]
  a.4    = concat al.2, t9
  ah.2   = neg b.0
  t10:8  = a.4[0:8]
  t11:16 = concat t10, ah.2
  t12:16 = a.4[16:16]
  a.5    = concat t11, t12
  al.3   = not c.0
  t13:24 = a.5[8:24]
  a.6    = concat al.3, t13
  a.7    = not a.6
  a.8    = neg a.7
  al.4   = not c.0
  t14:24 = a.8[8:24]
  a.9    = concat al.4, t14
  return  a = a.9, q = q.1, ...
`)

	Want :: struct {
		addr:         u64,
		reg:          arch.Reg_Id,
		code:         ir.Op_Code,
		offset, bits: u8,
		name:         arch.Reg_Id,
	}
	for w in ([]Want{
		{0x10, AL, .Add, 0, 8, AL}, {0x10, A, .Concat, 0, 32, A},
		{0x13, QD, .ZExt, 0, 32, QD}, {0x13, Q, .ZExt, 0, 64, Q},
		// al and ah in one instruction: al is a piece of what the register had after both.
		{0x15, AL, .Concat, 0, 8, A}, {0x15, AH, .Neg, 0, 8, AH}, {0x15, A, .Concat, 0, 32, A},
		// The part and then all of it, and the other way round.
		{0x16, AL, .Not, 0, 8, A}, {0x16, A, .Not, 0, 32, A},
		{0x17, AL, .Not, 0, 8, AL}, {0x17, A, .Concat, 0, 32, A},
	}) {
		p, ok := ssa.find_place(f, .Write, w.addr, w.reg)
		if !testing.expectf(t, ok, "no place at 0x%x", w.addr) do continue
		v := f.values[p.value]
		testing.expectf(t, v.code == w.code && v.reg == w.name && p.offset == w.offset && p.bits == w.bits, "%v: %v of %v", w, p, v)
	}
	copied, _ := ssa.find_place(f, .Write, 0x12, AW)
	testing.expect_value(t, copied.value, place(f, .Entry, 0x10, SP))
}

@(test)
ssa_memory :: proc(t: ^testing.T) {
	expect_form(t, {
		{ops = {{code = .Load, space = DATA, dst = r(B), a = r(SP)}}},
		{ops = {{code = .Store, space = DATA, a = r(SP), b = r(C)}}},
		{ops = {{code = .Load, space = CODE, dst = tmp(0), a = r(SP)}}}, // not used, but it stays
		{ops = {{code = .Load, space = DATA, dst = tmp(0, 16), a = r(SP)}, set(SP, tmp(0, 16))}},
		{ops = {branch(0x10)}},
		{ops = {{code = .Load, space = DATA, dst = tmp(0, 16), a = r(SP)}, jump_to(tmp(0, 16), .Return)}},
	}, `
b0:  0x0010
  entry  a.0, q.0, b.0, c.0, z.0, sp.0, code.0, data.0
  goto b1
b1:  0x0010  from b0, b1
  sp.1   = phi  b0: sp.0, b1: sp.2
  data.1 = phi  b0: data.0, b1: data.2
  b.1    = load data.1[sp.1]
  data.2 = store data.1[sp.1] = c.0
  t1:8   = load code.0[sp.1]
  sp.2   = load data.2[sp.1]
  if z.0 goto b1 else b2
b2:  0x0015  from b1
  t2:16 = load data.2[sp.2]
  return t2  a = a.0, q = q.0, b = b.1, c = c.0, z = z.0, sp = sp.2, code = code.0, data = data.2
`, detail = .Complete)
}

@(test)
ssa_intrinsic_after_a_join :: proc(t: ^testing.T) {
	// The phis for the spaces, which are made to read them, turn out to be trivial.
	expect_form(t, {
		{ops = {branch(0x12)}},
		NOP,
		{ops = {{code = .Intrinsic, a = k(0, 16)}}},
		{ops = {ret()}},
	}, `
b0:  0x0010
  if z.0 goto b2 else b1
b1:  0x0011  from b0
  goto b2
b2:  0x0012  from b0, b1
  intrinsic halt
  return  ...
`)
}

@(test)
ssa_replace :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {
		{ops = {op(.Add, tmp(0), r(B), r(C)), op(.Carry, r(Z), tmp(0), k(8)), set(B, tmp(0))}},
		{ops = {op(.Add, r(C), r(C), r(B))}},
		{ops = {op(.Add, r(AL), r(C), k(0))}}, // the same as c
		{ops = {op(.Add, tmp(0), r(C), r(B)), op(.Overflow, r(Z), tmp(0)), set(C, tmp(0))}},
		{ops = {{code = .Load, space = DATA, dst = r(B), a = r(SP)}}},
		{ops = {op(.Concat, r(SP), r(C), r(B))}},
		{ops = {branch(0x18)}},
		{ops = {op(.Neg, r(B), r(B))}},
		{ops = {op(.Not, r(C), r(B))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	sum := place(f, .Write, 0x10, B)
	second := place(f, .Write, 0x11, C)
	zero := place(f, .Write, 0x12, AL)
	asked := place(f, .Write, 0x13, C)
	load := place(f, .Write, 0x14, B)
	wide := place(f, .Write, 0x15, SP)
	phi := place(f, .Phi, 0x18, B)
	entry_b := place(f, .Entry, 0x10, B)
	before := text_of(f, .Complete)

	// Refused, and nothing has changed.
	five := ssa.constant(f, 5, 8)
	Refusal :: struct {
		old, new: ssa.Value_Id,
		piece:    ssa.Piece,
		err:      ssa.Replace_Error,
	}
	for w in ([]Refusal{
		{sum, sum, {}, .Same_Value},
		{sum, ssa.NO_VALUE, {}, .No_Value},
		{ssa.Value_Id(100000), sum, {}, .No_Value},
		{five, sum, {}, .Constant},
		{second, wide, {}, .Type_Mismatch},
		{second, wide, {9, 8}, .Bad_Piece},
		{second, wide, {0, 7}, .Bad_Piece},
		{sum, second, {}, .Cyclic},
		{sum, five, {}, .Carry_Asked_For},     // not an operation
		{sum, entry_b, {}, .Carry_Asked_For},
		{asked, zero, {}, .Carry_Asked_For},   // an Add of something else
		{asked, place(f, .Entry, 0x10, SP), {8, 8}, .Carry_Asked_For},
		{phi, five, {}, .No_Pass}, // its place would be gone without a reason
		{phi, place(f, .Entry, 0x10, SP), {8, 8}, .No_Pass},
	}) {
		err := ssa.replace(f, w.old, w.new, w.piece)
		testing.expectf(t, err == w.err, "%v: %v", w, err)
	}
	testing.expect(t, text_of(f, .Complete) == before, "a refused replace has changed something")

	// The origins and places go along.
	testing.expect_value(t, ssa.replace(f, zero, second), ssa.Replace_Error.None)
	testing.expect_value(t, ssa.resolve(f, zero), second)
	testing.expect_value(t, place(f, .Write, 0x12, AL), second)
	testing.expect_value(t, f.values[zero].kind, ssa.Kind.Removed)
	testing.expect_value(t, ssa.replace(f, zero, second), ssa.Replace_Error.No_Value)
	testing.expect_value(t, count_origins(f, second), 2)

	// A load stays, as it may have an effect, but nobody uses it.
	testing.expect_value(t, ssa.replace(f, load, five), ssa.Replace_Error.None)
	testing.expect_value(t, place(f, .Write, 0x14, B), five)
	testing.expect(t, f.values[load].kind == .Op && f.values[load].users == 0)

	// A phi place is gone with its phi, with the reason.
	testing.expect_value(t, ssa.replace(f, phi, five, pass = .Trivial_Phis), ssa.Replace_Error.None)
	p, found := ssa.find_place(f, .Phi, 0x18, B)
	testing.expect(t, found && p.value == ssa.NO_VALUE && p.gone == .Trivial_Phis)
	testing.expect_value(t, len(f.blocks[2].phis), 0)
	expect_still_sound(t, &c, f)
}

@(test)
ssa_replace_memory_and_names :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {
		{ops = {op(.Not, tmp(0), r(B)), {code = .Store, space = DATA, a = r(SP), b = tmp(0)}}},
		{ops = {op(.Not, r(C), r(B))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return

	memory: [2]ssa.Value_Id // at the entry
	store: ssa.Value_Id
	for v, i in f.values {
		if v.kind == .Entry && v.type == .Memory do memory[v.space] = ssa.Value_Id(i)
		if v.kind == .Op && v.code == .Store do store = ssa.Value_Id(i)
	}
	testing.expect_value(t, ssa.replace(f, memory[DATA], memory[CODE]), ssa.Replace_Error.Type_Mismatch)
	testing.expect_value(t, ssa.replace(f, store, memory[CODE]), ssa.Replace_Error.Type_Mismatch)

	// A value without a name gets that of the one it replaces.
	unnamed := ssa.args(f, store)[2]
	testing.expect_value(t, f.values[unnamed].reg, arch.REG_NONE)
	testing.expect_value(t, ssa.replace(f, place(f, .Write, 0x11, C), unnamed), ssa.Replace_Error.None)
	expect_text(t, f, `
b0:  0x0010
  c.1 = not b.0
  store data[sp.0] = c.1
  return  c = c.1, ...
`)
	expect_still_sound(t, &c, f)
}

// After changes to a function that was built from `c` without other entries.
@(private = "file")
expect_still_sound :: proc(t: ^testing.T, c: ^Case, f: ^ssa.Function, loc := #caller_location) {
	fn := function_at(&c.s, &c.fs, START, nil)
	defer functions.function_destroy(&fn)
	expect_sound(t, &c.s, &fn, f, loc)
}

@(private = "file")
count_origins :: proc(f: ^ssa.Function, id: ssa.Value_Id) -> (n: int) {
	for at := f.meta[id].origins; at != 0; at = f.origins[at].next do n += 1
	return
}

@(test)
ssa_replace_the_same_operation :: proc(t: ^testing.T) {
	// 0x11 and 0x12 are both b + c, 0x13 is it with a carry of 0, 0x14 with one, 0x15 is c - b.
	c: Case
	case_init(&c, {
		NOP,
		{ops = {op(.Add, tmp(0), r(B), r(C)), op(.Carry, r(Z), tmp(0), k(8)), set(AL, tmp(0))}},
		{ops = {op(.Add, tmp(0), r(C), r(B)), op(.Overflow, r(Z), tmp(0)), set(AL, tmp(0))}},
		{ops = {op(.Add, tmp(0), r(B), r(C), k(0, 1)), op(.Overflow, r(Z), tmp(0)), set(AL, tmp(0))}},
		{ops = {op(.Add, tmp(0), r(B), r(C), k(1, 1)), op(.Overflow, r(Z), tmp(0)), set(AL, tmp(0))}},
		{ops = {op(.Sub, tmp(0), r(C), r(B)), op(.Carry, r(Z), tmp(0), k(8)), set(AL, tmp(0))}},
		{ops = {op(.Sub, r(AL), r(B), r(C))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	first := place(f, .Write, 0x11, AL)
	at :: proc(f: ^ssa.Function, addr: u64) -> ssa.Value_Id { return place(f, .Write, addr, AL) }
	testing.expect_value(t, ssa.replace(f, at(f, 0x14), first), ssa.Replace_Error.Carry_Asked_For)
	testing.expect_value(t, ssa.replace(f, at(f, 0x15), at(f, 0x16)), ssa.Replace_Error.Carry_Asked_For)
	flag := f.values[place(f, .Write, 0x12, Z)]
	testing.expect_value(t, ssa.replace(f, at(f, 0x12), first), ssa.Replace_Error.None)
	testing.expect_value(t, ssa.replace(f, at(f, 0x13), first), ssa.Replace_Error.None)
	testing.expect_value(t, ssa.args(f, place(f, .Write, 0x12, Z))[0], first)
	testing.expect_value(t, flag.code, ir.Op_Code.Overflow)
	testing.expect_value(t, count_origins(f, first), 3)
	expect_still_sound(t, &c, f)
}

@(test)
ssa_replace_by_a_piece :: proc(t: ^testing.T) {
	// The two bytes of a sum become one 16-bit addition, as a later pass will do it.
	c: Case
	case_init(&c, {
		{ops = {op(.Add, r(SP), r(SP), k(0x101, 16))}},
		{ops = {op(.Add, r(B), r(B), k(1))}},
		{ops = {op(.Add, r(C), r(C), k(1))}},
		{ops = {op(.Xor, r(AL), r(B), r(C))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	wide := place(f, .Write, 0x10, SP)
	testing.expect_value(t, ssa.replace(f, place(f, .Write, 0x11, B), wide, {0, 8}), ssa.Replace_Error.None)
	testing.expect_value(t, ssa.replace(f, place(f, .Write, 0x12, C), wide, {8, 8}), ssa.Replace_Error.None)
	expect_text(t, f, `
b0:  0x0010
  sp.1  = add sp.0, 0x101
  b.1   = sp.1[0:8]
  c.1   = sp.1[8:8]
  al.1  = xor b.1, c.1
  t1:24 = a.0[8:24]
  a.1   = concat al.1, t1
  return  a = a.1, b = b.1, c = c.1, ...
`)
	p, _ := ssa.find_place(f, .Write, 0x12, C)
	testing.expect(t, p.value == wide && p.offset == 8 && p.bits == 8)
	testing.expect_value(t, count_origins(f, wide), 3)
	for at := f.meta[wide].origins; at != 0; at = f.origins[at].next {
		o := f.origins[at]
		if o.reg == C do testing.expect(t, o.addr == 0x12 && o.offset == 8 && o.bits == 8)
	}
	expect_still_sound(t, &c, f)
}

@(test)
ssa_replace_by_a_piece_of_a_piece :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {
		{ops = {op(.Not, r(A), r(A))}},
		{ops = {op(.Not, r(SP), r(SP))}},
		{ops = {op(.Not, r(C), r(B))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	a, sp := place(f, .Write, 0x10, A), place(f, .Write, 0x11, SP)
	testing.expect_value(t, ssa.replace(f, place(f, .Write, 0x12, C), sp, {8, 8}), ssa.Replace_Error.None)
	testing.expect_value(t, ssa.replace(f, sp, a, {8, 16}), ssa.Replace_Error.None)
	// c is the upper half of a[8:16].
	p, _ := ssa.find_place(f, .Write, 0x12, C)
	testing.expect(t, p.value == a && p.offset == 16 && p.bits == 8)
	testing.expect_value(t, count_origins(f, a), 3)
	for at := f.meta[a].origins; at != 0; at = f.origins[at].next {
		o := f.origins[at]
		if o.reg == C do testing.expect(t, o.addr == 0x12 && o.offset == 16 && o.bits == 8)
	}
	expect_still_sound(t, &c, f)
}

@(test)
ssa_replace_a_phi_by_a_piece :: proc(t: ^testing.T) {
	// The phi is computed before the block's values, so the piece must be, too.
	c: Case
	case_init(&c, {
		{ops = {op(.Not, r(SP), r(SP)), branch(0x12)}},
		{ops = {op(.Not, r(B), r(B))}},
		{ops = {op(.Not, r(C), r(B))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	phi, sp := place(f, .Phi, 0x12, B), place(f, .Write, 0x10, SP)
	testing.expect_value(t, ssa.replace(f, phi, sp, {8, 8}, .Trivial_Phis), ssa.Replace_Error.None)
	expect_text(t, f, `
b0:  0x0010
  sp.1 = not sp.0
  if z.0 goto b2 else b1
b1:  0x0011  from b0
  goto b2
b2:  0x0012  from b0, b1
  b.1 = sp.1[8:8]
  c.1 = not b.1
  return  b = b.1, c = c.1, ...
`)
	expect_still_sound(t, &c, f)
}

@(test)
ssa_replace_by_a_piece_keeps_the_width :: proc(t: ^testing.T) {
	// c is overwritten without having been read. al is used, and a load stays itself.
	c: Case
	case_init(&c, {
		{ops = {op(.Add, r(SP), r(SP), k(0x101, 16))}},
		{ops = {op(.Not, r(C), r(B))}},
		{ops = {op(.Not, r(AL), r(B))}},
		{ops = {{code = .Load, space = DATA, dst = r(C), a = r(SP)}}},
		{ops = {set(C, k(1))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	wide := place(f, .Write, 0x10, SP)
	unused, used, load := place(f, .Write, 0x11, C), place(f, .Write, 0x12, AL), place(f, .Write, 0x13, C)
	testing.expect(t, f.values[unused].users == 0 && f.values[used].users != 0 && f.values[load].users == 0)
	for old in ([]ssa.Value_Id{unused, used, load}) {
		testing.expect_value(t, ssa.replace(f, old, wide, {8, 8}), ssa.Replace_Error.None)
		testing.expect_value(t, f.values[ssa.resolve(f, old)].bits, 8)
	}
	for old in ([]ssa.Value_Id{unused, used}) {
		now := ssa.resolve(f, old)
		testing.expect(t, f.values[now].code == .Extract && f.values[now].imm == 8 && ssa.args(f, now)[0] == wide)
	}
	testing.expect_value(t, ssa.resolve(f, load), load)
	// The places know the piece themselves.
	p, _ := ssa.find_place(f, .Write, 0x11, C)
	testing.expect(t, p.value == wide && p.offset == 8 && p.bits == 8)
	expect_still_sound(t, &c, f)
}

@(test)
ssa_build_errors :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {{ops = {op(.Not, tmp(0), r(C)), set(B, tmp(0))}}, {ops = {op(.Not, r(B), r(B))}}, {ops = {ret()}}})
	defer case_destroy(&c)
	fn := function_at(&c.s, &c.fs, START, nil)
	defer functions.function_destroy(&fn)

	// An operation that the store would not have let in.
	idx, _ := blocks.get(&c.s, 0x11)
	bad := &c.s.ops[blocks.instr(&c.s, idx).first_op]
	good := bad^
	bad.code = .Invalid
	f, err := ssa.build(&c.s, &fn)
	testing.expect_value(t, err, ssa.Build_Error{kind = .Bad_Op, addr = 0x11})
	testing.expect(t, f == nil)
	// Numbers out of range, which must not be used as an index, operands that are missing, and a
	// temporary that only the instruction before has.
	for wrong in ([]ir.Op{
		op(.Not, r(B), ir.reg(99, 8)), op(.Not, ir.reg(99, 8), r(B)), op(.Copy, ir.reg(arch.REG_NONE, 8), r(B)),
		op(.Not, tmp(ir.MAX_TEMPS), r(B)), op(.Not, r(B), tmp(ir.MAX_TEMPS)), op(.Not, r(B), tmp(7)), op(.Not, r(B), tmp(0)),
		op(.Not, r(B), {}), op(.Not, {}, r(B)), op(.Add, r(B), r(B)),
		{code = .Load, space = 9, dst = r(B), a = r(SP)}, {code = .Store, space = 9, a = r(SP), b = r(B)},
	}) {
		bad^ = wrong
		f, err = ssa.build(&c.s, &fn)
		testing.expectf(t, err == {kind = .Bad_Op, addr = 0x11} && f == nil, "%v: %v", wrong, err)
	}
	bad^ = {code = .Jump, a = k(0x12, 16)} // in the middle of a block
	_, err = ssa.build(&c.s, &fn)
	testing.expect_value(t, err, ssa.Build_Error{kind = .Bad_Function, addr = 0x11})
	bad^ = good

	entry := fn.entry
	fn.entry = 0x11 // no block starts there
	_, err = ssa.build(&c.s, &fn)
	testing.expect_value(t, err, ssa.Build_Error{kind = .Bad_Function, addr = 0x11})
	fn.entry = entry

	registers := fake_registers
	c.arch.registers = registers[:]
	for wrong in ([]arch.Register{
		{"al", 8, AW, 0, false}, {"al", 8, A, 25, false}, {"al", 0, A, 0, false}, {"al", 8, 99, 0, false}, {"al", 65, arch.REG_NONE, 0, false},
	}) {
		registers[AL] = wrong
		_, err = ssa.build(&c.s, &fn)
		testing.expect_value(t, err, ssa.Build_Error{kind = .Bad_Register, reg = AL})
	}
}

@(test)
ssa_writes_what_it_must_show :: proc(t: ^testing.T) {
	load := ir.Op{code = .Load, space = DATA, dst = tmp(0, 16), a = r(SP)}
	// A load is not only for the return address if a flag comes from it, too, although that is hidden.
	expect_form(t, {{ops = {load, op(.Eq, r(Z), tmp(0, 16), k(0, 16)), jump_to(tmp(0, 16), .Return)}}}, `
b0:  0x0010
  t1:16 = load data[sp.0]
  return  ...
`)
	// The return address comes from the flag, which another exit has in its state.
	expect_form(t, {{ops = {
		load, op(.Eq, r(Z), tmp(0, 16), k(0, 16)), op(.ZExt, tmp(1, 16), r(Z)), op(.Eq, tmp(2, 1), r(B), k(0)),
		{code = .Branch, a = tmp(2, 1), b = k(0x40, 16)}, jump_to(tmp(1, 16), .Return),
	}}}, `
b0:  0x0010
  t1:16 = load data[sp.0]
  t2    = eq b.0, 0x0
  if t2 goto b2 else b1
b1:  0x0010  from b0
  return  ...
b2:  0x0010  from b0
  not lifted 0x0040  ...
`)
	// c has a value from the entry, but not its own.
	expect_form(t, {{ops = {set(C, r(B))}}, {ops = {ret()}}}, `
b0:  0x0010
  return  c = b.0, ...
`)
}

@(test)
ssa_text_goes_to_the_callers_builder :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {{ops = {op(.Not, r(AL), r(B))}}, {ops = {ret()}}})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	for detail in ssa.Detail {
		sb: strings.Builder // takes context.allocator when it is first written to
		ssa.write_function(&sb, f, detail)
		if !testing.expect(t, sb.buf.allocator == context.allocator, "the text is not in the caller's memory") do continue
		testing.expect_value(t, strings.to_string(sb), text_of(f, detail))
		strings.builder_destroy(&sb)
	}
}

// With a recursive construction these need a frame per block, which no stack has room for.
@(test)
ssa_long_chains :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	N :: 20000
	Shape :: enum {
		Line,     // every block has one predecessor
		Joins,    // every block can be skipped, so each has two predecessors
		Loop,     // the same in a loop, whose start is sealed last
		Copies,   // the same, and b goes through another register in every block
	}
	for shape in Shape {
		code := make([]Instr, N + 3)
		defer delete(code)
		ops := make([]ir.Op, 2 * len(code))
		defer delete(ops)
		for &i, n in code[:N] {
			o := ops[2 * n:][:2]
			next := START + u64(n) + 1
			switch shape {
			case .Line:
				o[1] = jump(next)
				i.ops = o[1:]
			case .Joins, .Loop:
				o[1] = branch(next + 1)
				i.ops = o[1:]
			case .Copies:
				o[0] = n % 2 == 0 ? set(B, r(C)) : set(C, r(B))
				o[1] = branch(next + 1)
				i.ops = o
			}
		}
		code[N] = NOP
		ops[2 * N] = shape == .Loop || shape == .Copies ? branch(START) : set(AL, r(B))
		code[N + 1].ops = ops[2 * N:][:1]
		ops[2 * N + 2] = ret()
		code[N + 2].ops = ops[2 * N + 2:][:1]

		c: Case
		case_init(&c, code)
		defer case_destroy(&c)
		fn := function_at(&c.s, &c.fs, START, nil)
		defer functions.function_destroy(&fn)
		testing.expect(t, len(fn.blocks) >= N)
		f, err := ssa.build(&c.s, &fn)
		defer ssa.destroy(f)
		if !testing.expect_value(t, err.kind, ssa.Build_Error_Kind.None) do continue
		if shape == .Copies do continue
		for b in f.blocks do testing.expect_value(t, len(b.phis), 0)
	}
	free_all(context.temp_allocator)
}

// The text of a function does not depend on the run, nor on the order in which its instructions got
// into the store.
@(test)
ssa_is_deterministic :: proc(t: ^testing.T) {
	texts: [2]string
	for &text, run in texts {
		x: Fixture
		if !testing.expect(t, fixture_init_hex(&x, MEDIA_UNIT_FW)) do return
		defer fixture_destroy(&x)
		if run == 1 do for addr := u64(0x3000); addr > 0; addr -= 2 do _, _ = blocks.get(&x.store, addr)
		sb := strings.builder_make(context.temp_allocator)
		build_all(t, &x, "media_unit_fw.hex", &sb)
		text = strings.to_string(sb)
	}
	testing.expect(t, len(texts[0]) > 1000000)
	testing.expect(t, texts[0] == texts[1])
	free_all(context.temp_allocator)
}

// Builds and checks every function of a program. The complete texts go to `sb` if it is given.
@(private = "file")
build_all :: proc(t: ^testing.T, x: ^Fixture, name: string, sb: ^strings.Builder = nil, loc := #caller_location) -> (count: int) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	testing.expect_value(t, session.add_seeds(&fs, &x.bin, &x.cfg), facts.Error.None, loc = loc)
	a: functions.Analysis
	functions.analysis_init(&a, &fs)
	defer functions.analysis_destroy(&a)
	err := functions.update(&a, &x.store, &fs)
	testing.expectf(t, err.kind == .None, "%s: %v", name, err, loc = loc)
	for &fn in a.fns.list {
		f, build_err := ssa.build(&x.store, &fn)
		defer ssa.destroy(f)
		if !testing.expectf(t, build_err.kind == .None, "%s, 0x%x: %v", name, fn.entry, build_err, loc = loc) do continue
		expect_sound(t, &x.store, &fn, f, loc)
		if sb != nil do ssa.write_function(sb, f, .Complete)
		count += 1
	}
	return
}

@(test)
ssa_builds_real_programs :: proc(t: ^testing.T) {
	{
		x: Fixture
		defer fixture_destroy(&x)
		if !testing.expect(t, fixture_init_hex(&x, MEDIA_UNIT_FW)) do return
		testing.expect_value(t, build_all(t, &x, "media_unit_fw.hex"), 199)
	}
	free_all(context.temp_allocator)

	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped the corpus: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	// Loops, recursion, calls and jumps through registers, and much stack use.
	for dev in Corpus_Device do for program in ([]string{"loops", "fibrec", "fnptr", "switch_dense", "structs"}) do for level in ([]string{"O0", "Os"}) {
		free_all(context.temp_allocator)
		path := corpus_output_path(dev, program, level, "elf", context.temp_allocator)
		data := corpus_read(t, path, context.temp_allocator) or_continue
		profile, known := avr.find_profile(corpus_device_names[dev])
		if !testing.expect(t, known) do return
		x: Fixture
		defer fixture_destroy(&x)
		if !testing.expectf(t, fixture_init_elf(&x, transmute([]u8)data, avr.config_for(profile)), "%s does not load", path) do continue
		testing.expectf(t, build_all(t, &x, path) > 5, "%s: hardly any functions", path)
	}

	// The approved form again, from the real file.
	x: Fixture
	defer fixture_destroy(&x)
	data := corpus_read(t, corpus_output_path(.Atmega328p, "loops", "Os", "elf", context.temp_allocator), context.temp_allocator) or_else ""
	if !testing.expect(t, fixture_init_elf(&x, transmute([]u8)data)) do return
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	f := build(t, &x.store, &fs, 0xA6)
	defer ssa.destroy(f)
	if f != nil do expect_text(t, f, SUM_TO)
}
