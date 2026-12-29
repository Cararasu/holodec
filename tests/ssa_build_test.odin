package tests

import "core:fmt"
import "core:log"
import "core:math/rand"
import "core:mem/virtual"
import "core:os"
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
import "../src/session"
import "../src/ssa"
import "../src/tables"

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
	{"a", 32, arch.REG_NONE, 0, false, false},
	{"aw", 16, 0, 0, false, false},
	{"al", 8, 0, 0, false, false},
	{"ah", 8, 0, 8, false, false},
	{"q", 64, arch.REG_NONE, 0, false, false},
	{"qd", 32, 4, 0, true, false},
	{"qh", 8, 4, 8, true, false},
	{"b", 8, arch.REG_NONE, 0, false, false},
	{"c", 8, arch.REG_NONE, 0, false, false},
	{"z", 1, arch.REG_NONE, 0, false, false},
	{"sp", 16, arch.REG_NONE, 0, false, false},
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

// The instructions from address 0x10 on (or Case.start), one per address. Without operations and with size 0 it cannot be
// lifted; NOP is an empty one.
@(private = "file")
NOP :: Instr{size = 1}
@(private = "file")
BAD :: Instr{}
@(private = "file")
START :: u64(0x10)

@(private = "file")
Case :: struct {
	code:  []Instr,
	start: u64, // the address of the first one
	arch:  arch.Architecture,
	fe:    blocks.Frontend,
	s:     blocks.Store,
	fs:    facts.Store,
}

@(private = "file")
fake_lift :: proc(fe: ^blocks.Frontend, addr: u64, b: ^ir.Builder, text: ^strings.Builder) -> (size: u32, ok: bool) {
	c := (^Case)(fe.user)
	if addr < c.start || addr >= c.start + u64(len(c.code)) do return 1, false
	i := c.code[addr - c.start]
	if i.size == 0 && len(i.ops) == 0 do return 1, false
	for op in i.ops {
		ir.emit(b, op)
		if op.dst.kind == .Temp do b.next_temp = max(b.next_temp, op.dst.index + 1)
	}
	return max(i.size, 1), true
}

// `c` must not move afterwards, and `code` must live as long.
@(private = "file")
case_init :: proc(c: ^Case, code: []Instr, start := START) {
	c.code, c.start = code, start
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
	expect_no_basis(t, f, loc)
	testing.expect_value(t, ssa.validate_built(f), ssa.Invalid{}, loc = loc)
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

// What has to hold for every function: the rules of the validator and of its text, and what is only so
// as long as no pass has changed the control flow.
@(private = "file")
expect_sound :: proc(t: ^testing.T, s: ^blocks.Store, fn: ^functions.Function, f: ^ssa.Function, loc := #caller_location) {
	err := ssa.validate(f)
	testing.expectf(t, err.kind == .None, "0x%x: %v", f.entry, err, loc = loc)
	err = ssa.validate_places(f, s, fn)
	testing.expectf(t, err.kind == .None, "0x%x: %v", f.entry, err, loc = loc)
	testing.expect_value(t, f.unknown_exit, fn.unknown_exit, loc = loc)
	for b, i in f.blocks do testing.expect_value(t, len(b.preds) == 0, i == 0, loc = loc)

	// Every register write that orders memory is a step of its own, and nothing else is.
	Write :: struct {
		addr, site: u64,
		var:        u32,
	}
	missing := make(map[Write]int)
	defer delete(missing)
	count :: proc(missing: ^map[Write]int, s: ^blocks.Store, f: ^ssa.Function, idx: u32, site: u64) {
		for op in blocks.instr_ops(s, idx) {
			if op.dst.kind != .Reg do continue
			for marked, i in f.arch.registers {
				if !marked.write_orders_memory || !arch.write_changes(f.arch, op.dst.reg, arch.Reg_Id(i)) do continue
				missing[{s.instrs[idx].addr, site, f.var_of[op.dst.reg]}] += 1
				break
			}
		}
	}
	for idx in fn.instrs do count(&missing, s, f, idx, s.instrs[idx].addr)
	jumps := make(map[u64]bool, context.temp_allocator) // blocks that overlap can end with the same one
	for b in fn.blocks {
		site := s.instrs[b.instrs[len(b.instrs) - 1]].addr
		if site in jumps do continue
		jumps[site] = true
		for idx in b.through do count(&missing, s, f, idx, site)
	}
	for v in f.values do if v.kind == .Ordered_Write do missing[{v.addr, v.site, u32(v.imm)}] -= 1
	wrong := 0
	for _, n in missing do if n != 0 do wrong += 1
	testing.expectf(t, wrong == 0, "0x%x: %d writes that order memory without their step", f.entry, wrong, loc = loc)
	for detail in ssa.Detail do expect_sound_text(t, f, detail, loc)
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

// Shared code that ends in a computed jump, and two jumps through it with targets of their own.
// In the temporary allocator.
@(private = "file")
code_through :: proc() -> []Instr {
	code := []Instr{
		{ops = {branch(0x12)}},
		{ops = {set(B, k(1)), jump(0x13)}},
		{ops = {jump(0x13)}},
		{ops = {op(.Add, r(B), r(B), r(C))}}, // the shared code
		{ops = {jump(0x17)}},
		{ops = {set(C, k(2))}},
		{ops = {ret()}},
		{ops = {op(.Add, tmp(0), r(B), k(1)), op(.Concat, tmp(1, 16), tmp(0), k(0)), set(AH, k(5)), jump_to(tmp(1, 16))}},
	}
	for &i in code do i.ops = slice.clone(i.ops, context.temp_allocator)
	return slice.clone(code, context.temp_allocator)
}

@(private = "file")
through_init :: proc(t: ^testing.T, c: ^Case) -> (fn: functions.Function, f: ^ssa.Function) {
	case_init(c, code_through())
	_, err := facts.set_user(&c.fs, facts.make_key(.Jump_Targets, facts.code(0x11)), facts.Targets{addrs = {0x16, 0x15}, complete = true})
	testing.expect_value(t, err, facts.Error.None)
	_, err = facts.set_user(&c.fs, facts.make_key(.Jump_Targets, facts.code(0x12)), facts.Targets{addrs = {0x16}, complete = false})
	testing.expect_value(t, err, facts.Error.None)
	fn = function_at(&c.s, &c.fs, START, {})
	build_err: ssa.Build_Error
	f, build_err = ssa.build(&c.s, &fn)
	testing.expectf(t, build_err.kind == .None, "%v", build_err)
	return
}

// Instructions with a branch before their jump. A way is only one that control always goes, so none of them can be on
// it.
@(test)
ssa_way_with_branches :: proc(t: ^testing.T) {
	maybe := branch(0x14)
	somewhere := maybe // a branch to a computed target
	somewhere.b = r(AW)
	set_c := set(C, k(2))
	Row :: struct {
		site, middle, end: []ir.Op, // 0x10: jumps to 0x11, that to 0x12, and that to a computed target
		is_way:            bool,
	}
	first, second, last := jump(0x11), jump(0x12), jump_to(r(AW))
	rows := [?]Row{
		{{first}, {second}, {last}, true},
		{{set_c, first}, {set_c, second}, {set_c, last}, true},
		{{maybe, first}, {second}, {last}, false},
		{{somewhere, first}, {second}, {last}, false},
		{{maybe, ret()}, {second}, {last}, false},
		{{maybe, last}, {second}, {last}, false},
		{{last}, {second}, {last}, false},
		{{maybe}, {second}, {last}, false}, // goes on at 0x11 if not
		{{first}, {maybe, second}, {last}, false},
		{{first}, {somewhere, second}, {last}, false},
		{{first}, {maybe}, {last}, false},
		{{first}, {somewhere}, {last}, false},
		{{first}, {second}, {maybe, last}, false},
		{{first}, {second}, {somewhere, last}, false},
		{{first}, {second}, {maybe, ret()}, false},
		{{first}, {second}, {ret()}, false},
	}
	for row, i in rows {
		c: Case
		case_init(&c, {{ops = row.site}, {ops = row.middle}, {ops = row.end}, NOP, {ops = {ret()}}})
		defer case_destroy(&c)
		idx, ok := blocks.get(&c.s, START)
		if !testing.expectf(t, ok, "row %d", i) do continue
		way := blocks.way_of(&c.s, idx)
		testing.expectf(t, len(way) == (row.is_way ? 2 : 0), "row %d: a way of %d", i, len(way))
	}
}

@(test)
ssa_jumps_through_shared_code :: proc(t: ^testing.T) {
	c: Case
	fn, f := through_init(t, &c)
	defer case_destroy(&c)
	defer functions.function_destroy(&fn)
	defer ssa.destroy(f)
	if f == nil do return
	expect_sound(t, &c.s, &fn, f)
	expect_text(t, f, `
b0:  0x0010
  if z.0 goto b2 else b1
b1:  0x0011  from b0
  b.1   = add 0x1, c.0
  t1:8  = add b.1, 0x1
  t2:16 = concat t1, 0x0
  t3:8  = a.0[0:8]
  t4:16 = concat t3, 0x5
  t5:16 = a.0[16:16]
  a.1   = concat t4, t5
  switch t2 through 0x0013  0x0016: b4, 0x0015: b3
b2:  0x0012  from b0
  b.2    = add b.0, c.0
  t6:8   = add b.2, 0x1
  t7:16  = concat t6, 0x0
  t8:8   = a.0[0:8]
  t9:16  = concat t8, 0x5
  t10:16 = a.0[16:16]
  a.2    = concat t9, t10
  switch t7 through 0x0013  0x0016: b4, else b5
b3:  0x0015  from b1
  goto b4
b4:  0x0016  from b1, b2, b3
  a.3 = phi  b1: a.1, b2: a.2, b3: a.1
  b.3 = phi  b1: b.1, b2: b.2, b3: b.1
  c.1 = phi  b1: c.0, b2: c.0, b3: 0x2
  return  a = a.3, b = b.3, c = c.1, ...
b5:  0x0012  from b2
  unknown jump t7  a = a.2, b = b.2, ...
`)

	// The shared code is there once for each jump, with a definition of its own.
	x, x_found := ssa.find_place(f, .Write, 0x13, B, site = 0x11)
	y, y_found := ssa.find_place(f, .Write, 0x13, B, site = 0x12)
	if testing.expect(t, x_found && y_found) {
		testing.expect(t, x.value != y.value)
		for p, i in ([2]^ssa.Place{x, y}) {
			v := f.values[p.value]
			site := u64(0x11 + i)
			testing.expect(t, v.code == .Add && v.addr == 0x13 && v.site == site && f.origins[f.meta[p.value].origins].site == site)
		}
	}
	// Sites without a copy, after and before those with one.
	for site in ([]u64{0x13, 0x10}) {
		_, found := ssa.find_place(f, .Write, 0x13, B, site)
		testing.expectf(t, !found, "a definition of the shared code for 0x%x", site)
	}
	_, found := ssa.find_place(f, .Write, 0x13, B)
	testing.expect(t, !found, "a definition of the shared code that is no copy")
	// A write to a part of a register, in the last instruction.
	_, found = ssa.find_place(f, .Write, 0x17, A, site = 0x12)
	testing.expect(t, found)

	// Without targets both are jumps to somewhere unknown.
	for addr in ([]u64{0x11, 0x12}) {
		_, err := facts.set_user(&c.fs, facts.make_key(.Jump_Targets, facts.code(addr)), facts.Targets{complete = true})
		testing.expect_value(t, err, facts.Error.None)
	}
	g := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(g)
	if g != nil do expect_text(t, g, `
b0:  0x0010
  if z.0 goto b2 else b1
b1:  0x0011  from b0
  b.1   = add 0x1, c.0
  t1:8  = add b.1, 0x1
  t2:16 = concat t1, 0x0
  t3:8  = a.0[0:8]
  t4:16 = concat t3, 0x5
  t5:16 = a.0[16:16]
  a.1   = concat t4, t5
  unknown jump t2 through 0x0013  a = a.1, b = b.1, ...
b2:  0x0012  from b0
  b.2    = add b.0, c.0
  t6:8   = add b.2, 0x1
  t7:16  = concat t6, 0x0
  t8:8   = a.0[0:8]
  t9:16  = concat t8, 0x5
  t10:16 = a.0[16:16]
  a.2    = concat t9, t10
  unknown jump t7 through 0x0013  a = a.2, b = b.2, ...
`)
	free_all(context.temp_allocator)
}

// Everything that an instruction of shared code makes is there for each jump, and says for which.
@(test)
ssa_memory_in_shared_code :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {
		{ops = {branch(0x12)}},
		{ops = {jump(0x13)}},
		{ops = {jump(0x13)}},
		{ops = {{code = .Load, space = DATA, dst = r(B), a = r(SP)}, set(Z, k(1, 1)), {code = .Store, space = DATA, a = r(SP), b = r(C)}}},
		{ops = {{code = .Intrinsic, a = k(0, 16)}, op(.Concat, tmp(0, 16), r(B), k(0)), jump_to(tmp(0, 16))}},
	})
	defer case_destroy(&c)
	registers := fake_registers
	registers[Z].write_orders_memory = true
	c.arch.registers = registers[:]
	for site in ([]u64{0x11, 0x12}) {
		_, err := facts.set_user(&c.fs, facts.make_key(.Jump_Targets, facts.code(site)), facts.Targets{addrs = {START}, complete = true})
		testing.expect_value(t, err, facts.Error.None)
	}
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	Made :: struct {
		addr, site: u64,
		kind:       ssa.Kind,
	}
	count := make(map[Made]int, context.temp_allocator)
	for v, i in f.values {
		if v.no_addr || v.kind == .None do continue
		count[{v.addr, v.site, v.kind}] += 1
		for at := f.meta[i].origins; at != 0; at = f.origins[at].next do testing.expect_value(t, f.origins[at].site, v.site)
	}
	for site in ([]u64{0x11, 0x12}) {
		testing.expect_value(t, count[{0x13, site, .Op}], 2)
		testing.expect_value(t, count[{0x13, site, .Ordered_Write}], 1)
		testing.expect_value(t, count[{0x13, site, .Result}], 3) // z and both spaces
		testing.expect_value(t, count[{0x14, site, .Intrinsic}], 1)
		testing.expect_value(t, count[{0x14, site, .Result}], 2)
		testing.expect_value(t, count[{0x14, site, .Op}], 1)
	}
	testing.expect_value(t, len(count), 12)
	free_all(context.temp_allocator)
}

// The first procedure that has to find it: `validate` looks only at the function, `validate_places` at its
// code, too, and `validate_built` finds what a pass may do.
@(private = "file")
Found_By :: enum {
	Validate,
	Places,
	Built,
}

@(test)
ssa_validate_shared_code :: proc(t: ^testing.T) {
	first :: proc(f: ^ssa.Function, addr, site: u64) -> ^ssa.Value {
		for &v in f.values do if v.addr == addr && v.site == site && !v.no_addr do return &v
		return nil
	}
	origin :: proc(f: ^ssa.Function, addr, site: u64) -> ^ssa.Origin {
		for &o in f.origins[1:] do if o.addr == addr && o.site == site do return &o
		return nil
	}
	for wrong, i in ([]struct {
		by:     Found_By,
		kind:   ssa.Invalid_Kind,
		damage: proc(f: ^ssa.Function),
	}{
		{.Built, .None, proc(f: ^ssa.Function) {}},
		// A copy for the other jump, for one that has none, and one that says it is none.
		{.Built, .Bad_Site, proc(f: ^ssa.Function) { first(f, 0x13, 0x11).site = 0x12 }},
		{.Places, .Bad_Site, proc(f: ^ssa.Function) { first(f, 0x13, 0x11).site = 0x10 }},
		{.Places, .Bad_Site, proc(f: ^ssa.Function) { first(f, 0x13, 0x11).site = 0x13 }},
		{.Places, .Bad_Site, proc(f: ^ssa.Function) { for &v in f.values do if v.addr != v.site do v.site = v.addr }},
		// It is no instruction of the shared code.
		{.Places, .Bad_Site, proc(f: ^ssa.Function) { first(f, 0x13, 0x11).addr = 0x12 }},
		{.Validate, .Bad_Site, proc(f: ^ssa.Function) {
			for &v in f.values do if v.kind == .Entry {
				v.site = 0x10
				break
			}
		}},
		// The same for what a value comes from. One that is in another copy is missing in its own.
		{.Places, .Bad_Origin, proc(f: ^ssa.Function) { origin(f, 0x13, 0x11).site = 0x13 }},
		{.Places, .Bad_Origin, proc(f: ^ssa.Function) { origin(f, 0x13, 0x11).addr = 0x12 }},
		{.Places, .Bad_Place, proc(f: ^ssa.Function) { origin(f, 0x13, 0x11).site = 0x12 }},
		// An intermediate result has no place.
		{.Built, .Bad_Origin, proc(f: ^ssa.Function) {
			for &o in f.origins[1:] do if o.addr == 0x17 && o.site == 0x11 && o.reg == arch.REG_NONE do o.site = 0x12
		}},
		// Only register writes can be of a copy.
		{.Validate, .Bad_Site, proc(f: ^ssa.Function) { for &p in f.places do if p.kind == .Entry do p.site = 0x11 }},
		// The places are those of the shared code, for each of the jumps, and lead to the values of that copy.
		{.Places, .Missing_Place, proc(f: ^ssa.Function) { for &p in f.places do if p.addr == 0x17 && p.site == 0x12 do p.site = 0x18 }},
		{.Places, .Bad_Place, proc(f: ^ssa.Function) {
			x, _ := ssa.find_place(f, .Write, 0x13, B, site = 0x11)
			y, _ := ssa.find_place(f, .Write, 0x13, B, site = 0x12)
			x.value, y.value = y.value, x.value
			relink_places(f)
		}},
		// A jump through shared code is a computed jump, leads where the function says, and none is missing.
		{.Validate, .Bad_Terminator, proc(f: ^ssa.Function) { f.blocks[0].term.through = 0x13 }},
		{.Places, .Bad_Terminator, proc(f: ^ssa.Function) { f.blocks[1].term.through = 0x14 }},
		{.Places, .Bad_Terminator, proc(f: ^ssa.Function) { f.blocks[1].term.through = nil }},
		{.Places, .Bad_Terminator, proc(f: ^ssa.Function) { for &b in f.blocks do b.term.through = nil }},
		{.Places, .Bad_Terminator, proc(f: ^ssa.Function) { f.blocks[5].term.through = 0x13 }}, // for any other target
		// It stands in another block than its instruction, before or after it.
		{.Built, .Bad_Site, proc(f: ^ssa.Function) { v := first(f, 0x13, 0x11); v.addr, v.site = 0x10, 0x10 }},
		{.Built, .Bad_Site, proc(f: ^ssa.Function) { v := first(f, 0x13, 0x11); v.addr, v.site = 0x15, 0x15 }},
		// What a pass may do. It has decided a switch, which is no computed jump any more.
		{.Built, .None, proc(f: ^ssa.Function) {
			cut_edge(f, 1, 1)
			f.blocks[1].term = {kind = .Goto, addr = 0x11, succs = f.blocks[1].term.succs}
			relink_users(f)
		}},
		// It has joined the block with the next one, so that it ends with another jump.
		{.Built, .Bad_Site, proc(f: ^ssa.Function) {
			f.blocks[1].term.addr = 0x15
			f.blocks[1].term.through = nil
		}},
		// It has found that the other copy has the same value. That has the origins and places of both then.
		{.Built, .Bad_Origin, proc(f: ^ssa.Function) {
			x, _ := ssa.find_place(f, .Write, 0x13, B, site = 0x11)
			ssa.replace(f, x.value, entry_of(f, 0), {8, 8})
		}},
	}) {
		c: Case
		fn, f := through_init(t, &c)
		defer case_destroy(&c)
		defer functions.function_destroy(&fn)
		defer ssa.destroy(f)
		if f == nil do return
		wrong.damage(f)
		by := Found_By.Validate
		got := ssa.validate(f)
		if got.kind == .None do by, got = .Places, ssa.validate_places(f, &c.s, &fn)
		if got.kind == .None do by, got = .Built, ssa.validate_built(f)
		testing.expectf(t, by == wrong.by && got.kind == wrong.kind, "number %d: %v got %v, want %v by %v", i, by, got, wrong.kind, wrong.by)
	}
	free_all(context.temp_allocator)
}

// Which writes compute what the register holds then, so that its value must come from the instruction.
@(test)
ssa_validate_origin_of_a_write :: proc(t: ^testing.T) {
	registers := fake_registers
	registers[C].write_orders_memory = true
	for row, i in ([]struct {
		ops:      []ir.Op,
		reg:      arch.Reg_Id,
		computed: bool,
	}{
		{{set(B, r(C))}, B, false},
		{{set(B, k(3))}, B, false},
		{{op(.Add, r(B), r(B), k(1))}, B, true},
		{{op(.Add, tmp(0), r(B), k(1)), op(.Copy, tmp(1), tmp(0)), set(B, tmp(1))}, B, true},
		{{op(.Copy, tmp(0), k(3)), set(B, tmp(0))}, B, false},
		{{set(B, r(AL))}, B, true}, // taken out of the root
		{{op(.Add, r(C), r(B), k(1)), set(B, r(C))}, B, true},
		{{set(C, k(3))}, C, true}, // orders the memory
		// A part is put together with the rest, and what was written to the other part before is taken out of that.
		{{set(AL, k(3))}, A, true},
		{{set(AL, k(3))}, AL, false},
		{{set(AL, k(3)), set(AH, k(4))}, AL, true},
	}) {
		c: Case
		case_init(&c, {NOP, {ops = row.ops}, {ops = {ret()}}})
		defer case_destroy(&c)
		c.arch.registers = registers[:]
		fn := function_at(&c.s, &c.fs, START, {})
		defer functions.function_destroy(&fn)
		f, err := ssa.build(&c.s, &fn)
		if !testing.expectf(t, err.kind == .None, "row %d: %v", i, err) do continue
		defer ssa.destroy(f)
		testing.expectf(t, ssa.validate_places(f, &c.s, &fn) == {}, "row %d", i)
		p, found := ssa.find_place(f, .Write, START + 1, row.reg)
		if !testing.expectf(t, found, "row %d: no place", i) do continue
		p.value = entry_of(f, 0) // that is from 0x10
		got := ssa.validate_places(f, &c.s, &fn)
		testing.expectf(t, got.kind == (row.computed ? .Bad_Place : .None), "row %d: %v", i, got)
	}
}

@(test)
ssa_replace_in_shared_code :: proc(t: ^testing.T) {
	// The Extract that users get instead of a piece is of the same copy.
	c: Case
	fn, f := through_init(t, &c)
	defer case_destroy(&c)
	defer functions.function_destroy(&fn)
	defer ssa.destroy(f)
	if f == nil do return
	p, found := ssa.find_place(f, .Write, 0x13, B, site = 0x11)
	if !testing.expect(t, found) do return
	old := p.value
	testing.expect_value(t, ssa.replace(f, old, entry_of(f, 0), {8, 8}), ssa.Replace_Error.None)
	piece := f.values[ssa.resolve(f, old)]
	testing.expect(t, piece.code == .Extract && piece.addr == 0x13 && piece.site == 0x11)
	expect_sound(t, &c.s, &fn, f)
	free_all(context.temp_allocator)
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
	fn := function_at(&c.s, &c.fs, c.start, nil)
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

// --- what values rest on ------------------------------------------------------------------------

// Nothing makes an assumption while a form is built.
@(private = "file")
expect_no_basis :: proc(t: ^testing.T, f: ^ssa.Function, loc := #caller_location) {
	n := len(f.bases.sets)
	for u in f.uses do if u.basis != 0 do n += 1
	for p in f.places do if p.basis != 0 do n += 1
	for m in f.meta do if m.basis != 0 do n += 1
	testing.expectf(t, n == 0, "0x%x: %d bases", f.entry, n, loc = loc)
}

// The sets of made-up assumptions, one per bit.
@(private = "file")
assume :: proc(f: ^ssa.Function, set: u64) -> facts.Basis_Id {
	list := make([dynamic]facts.Basis_Entry, context.temp_allocator)
	for i in 0 ..< u64(64) {
		if set & (1 << i) != 0 do append(&list, facts.Basis_Entry{key = facts.make_key(.Stack_Delta, facts.function(i)), source = .Heuristic})
	}
	return facts.basis_of(&f.bases, list[:])
}

@(private = "file")
assumed :: proc(f: ^ssa.Function, id: facts.Basis_Id) -> (set: u64) {
	for e in facts.basis_entries(&f.bases, id) do set |= 1 << e.key.subject.addr
	return
}

@(private = "file")
expect_arg :: proc(t: ^testing.T, f: ^ssa.Function, id: ssa.Value_Id, nth: int, value: ssa.Value_Id, set: u64, loc := #caller_location) {
	testing.expect_value(t, ssa.args(f, id)[nth], value, loc = loc)
	testing.expect_value(t, assumed(f, ssa.arg_basis(f, id, nth)), set, loc = loc)
}

@(private = "file")
expect_place :: proc(t: ^testing.T, f: ^ssa.Function, kind: ssa.Place_Kind, addr: u64, reg: arch.Reg_Id, value: ssa.Value_Id, set: u64, loc := #caller_location) {
	p, found := ssa.find_place(f, kind, addr, reg)
	testing.expect(t, found && p.value == value, fmt.tprint(p^), loc = loc)
	testing.expect_value(t, assumed(f, p.basis), set, loc = loc)
}

@(private = "file")
expect_resolved :: proc(t: ^testing.T, f: ^ssa.Function, id, value: ssa.Value_Id, set: u64, loc := #caller_location) {
	for _ in 0 ..< 2 { // the second time the way is shorter
		last, basis := ssa.resolve_with_basis(f, id)
		testing.expect_value(t, last, value, loc = loc)
		testing.expect_value(t, assumed(f, basis), set, loc = loc)
	}
}

@(test)
ssa_replace_with_a_basis :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {
		{ops = {op(.Not, r(SP), r(SP))}},
		{ops = {op(.Not, r(B), r(B))}},
		{ops = {op(.Neg, r(C), r(B))}},
		{ops = {op(.Xor, r(AL), r(B), r(C))}},
		{ops = {op(.Or, r(AH), r(C), r(C))}},
		{ops = {{code = .Load, space = DATA, dst = r(QH), a = r(SP)}}},
		{ops = {op(.Not, r(C), r(C))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	sp, b, neg := place(f, .Write, 0x10, SP), place(f, .Write, 0x11, B), place(f, .Write, 0x12, C)
	xor, or, load := place(f, .Write, 0x13, AL), place(f, .Write, 0x14, AH), place(f, .Write, 0x15, QH)
	last := place(f, .Write, 0x16, C)
	entry_b := place(f, .Entry, 0x10, B)
	before := text_of(f, .Complete)

	testing.expect_value(t, ssa.replace(f, neg, b, basis = 1), ssa.Replace_Error.Unknown_Basis)
	testing.expect(t, text_of(f, .Complete) == before, "a refused replace has changed something")

	// Whole, and only what moves: `b` had uses and a place before.
	testing.expect_value(t, ssa.replace(f, neg, b, basis = assume(f, 1)), ssa.Replace_Error.None)
	expect_arg(t, f, xor, 0, b, 0)
	expect_arg(t, f, xor, 1, b, 1)
	expect_arg(t, f, or, 0, b, 1)
	expect_place(t, f, .Write, 0x11, B, b, 0)
	expect_place(t, f, .Write, 0x12, C, b, 1)
	expect_resolved(t, f, neg, b, 1)
	expect_resolved(t, f, b, b, 0)

	// By a piece: the Extract is a piece of the new value without any assumption, that it stands for `b` needs one.
	testing.expect_value(t, ssa.replace(f, b, sp, {8, 8}, basis = assume(f, 2)), ssa.Replace_Error.None)
	piece := ssa.args(f, xor)[0]
	expect_arg(t, f, piece, 0, sp, 0)
	expect_arg(t, f, xor, 0, piece, 2)
	expect_arg(t, f, xor, 1, piece, 3)
	expect_place(t, f, .Write, 0x11, B, sp, 2)
	expect_place(t, f, .Write, 0x12, C, sp, 3)
	expect_place(t, f, .Write, 0x10, SP, sp, 0)

	// Again, by something else. Without looking at `neg` in between, so there is a way of three.
	testing.expect_value(t, ssa.replace(f, piece, entry_b, basis = assume(f, 4)), ssa.Replace_Error.None)
	expect_arg(t, f, xor, 0, entry_b, 6)
	expect_arg(t, f, xor, 1, entry_b, 7)
	expect_place(t, f, .Write, 0x12, C, sp, 3) // of the wide value, which is not concerned
	testing.expect_value(t, ssa.resolve(f, neg), entry_b)
	expect_resolved(t, f, neg, entry_b, 7)
	expect_resolved(t, f, b, entry_b, 6)
	expect_resolved(t, f, piece, entry_b, 4)

	// Without a basis what is there stays.
	five := ssa.constant(f, 5, 8)
	testing.expect_value(t, ssa.replace(f, last, five), ssa.Replace_Error.None)
	expect_place(t, f, .Write, 0x16, C, five, 0)
	expect_resolved(t, f, last, five, 0)
	testing.expect_value(t, ssa.replace(f, or, xor, basis = assume(f, 16)), ssa.Replace_Error.None)
	expect_place(t, f, .Write, 0x14, AH, xor, 16)

	// The use of a terminator.
	term := &f.blocks[0].term
	at, _ := slice.linear_search(term.args, sp)
	testing.expect_value(t, ssa.replace(f, sp, place(f, .Entry, 0x10, SP), basis = assume(f, 32)), ssa.Replace_Error.None)
	testing.expect_value(t, assumed(f, f.uses[term.first_use + u32(at)].basis), 32)

	// A load stays, so it is still itself, but its place and uses have moved.
	testing.expect_value(t, ssa.replace(f, load, five, basis = assume(f, 8)), ssa.Replace_Error.None)
	expect_place(t, f, .Write, 0x15, QH, five, 8)
	expect_resolved(t, f, load, load, 0)
	expect_still_sound(t, &c, f)
}

@(test)
ssa_replace_the_same_operation_with_a_basis :: proc(t: ^testing.T) {
	// A carry asks about 0x12 and nothing about 0x14. All are sums of the same two only because of assumptions.
	c: Case
	case_init(&c, {
		{ops = {op(.Not, r(C), r(B))}},
		{ops = {op(.Add, r(AL), r(B), r(C))}},
		{ops = {op(.Neg, tmp(1), r(B)), op(.Add, tmp(0), tmp(1), r(B)), op(.Carry, r(Z), tmp(0), k(8)), set(QH, tmp(0))}},
		NOP,
		{ops = {op(.Add, r(AH), r(B), r(C))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	first, asked, other := place(f, .Write, 0x11, AL), place(f, .Write, 0x12, QH), place(f, .Write, 0x14, AH)
	not, neg, flag := place(f, .Write, 0x10, C), ssa.args(f, asked)[0], place(f, .Write, 0x12, Z)
	entry_c := place(f, .Entry, 0x10, C)

	testing.expect_value(t, ssa.replace(f, asked, first), ssa.Replace_Error.Carry_Asked_For)
	testing.expect_value(t, ssa.replace(f, neg, entry_c, basis = assume(f, 1)), ssa.Replace_Error.None)
	testing.expect_value(t, ssa.replace(f, not, entry_c, basis = assume(f, 2)), ssa.Replace_Error.None)
	// Now the operands are the same, the other way round.
	testing.expect_value(t, ssa.replace(f, asked, first, basis = assume(f, 4)), ssa.Replace_Error.None)
	expect_arg(t, f, flag, 0, first, 7)
	expect_place(t, f, .Write, 0x12, QH, first, 7)
	expect_resolved(t, f, asked, first, 7)
	// Nobody asks for the carry, so what the caller says is all.
	testing.expect_value(t, ssa.replace(f, other, first, basis = assume(f, 8)), ssa.Replace_Error.None)
	expect_place(t, f, .Write, 0x14, AH, first, 8)
	expect_still_sound(t, &c, f)
}

@(private = "file")
remove_trivial :: proc(f: ^ssa.Function, phis: ..ssa.Value_Id) {
	work := make([dynamic]ssa.Value_Id, context.temp_allocator)
	append(&work, ..phis)
	ssa.remove_trivial_phis(f, &work)
}

@(test)
ssa_trivial_phis_with_a_basis :: proc(t: ^testing.T) {
	// c is not b, not b again, and b negated on the ways to the two phis.
	c: Case
	case_init(&c, {
		{ops = {op(.Not, r(C), r(B)), branch(0x12)}},
		{ops = {op(.Not, r(C), r(B))}},
		{ops = {op(.Xor, r(AL), r(C), r(B)), branch(0x14)}},
		{ops = {op(.Neg, r(C), r(B))}},
		{ops = {op(.Xor, r(AH), r(C), r(B))}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	not, again, neg := place(f, .Write, 0x10, C), place(f, .Write, 0x11, C), place(f, .Write, 0x13, C)
	phi, second := place(f, .Phi, 0x12, C), place(f, .Phi, 0x14, C)
	xor, last := place(f, .Write, 0x12, AL), place(f, .Write, 0x14, AH)

	// Two arguments are left, so nothing happens.
	remove_trivial(f, phi)
	testing.expect_value(t, f.values[phi].kind, ssa.Kind.Phi)

	entry_b := place(f, .Entry, 0x10, B)
	testing.expect_value(t, ssa.replace(f, again, not, basis = assume(f, 1)), ssa.Replace_Error.None)
	testing.expect_value(t, ssa.replace(f, not, entry_b, basis = assume(f, 2)), ssa.Replace_Error.None)
	testing.expect_value(t, ssa.replace(f, neg, entry_b, basis = assume(f, 4)), ssa.Replace_Error.None)
	remove_trivial(f, phi) // and with it the second one
	expect_arg(t, f, xor, 0, entry_b, 3)
	expect_arg(t, f, xor, 1, entry_b, 0)
	expect_arg(t, f, last, 0, entry_b, 7)
	expect_resolved(t, f, phi, entry_b, 3)
	expect_resolved(t, f, second, entry_b, 7)
	for addr in ([]u64{0x12, 0x14}) {
		p, found := ssa.find_place(f, .Phi, addr, C)
		testing.expect(t, found && p.gone == .Trivial_Phis && p.basis == 0, fmt.tprint(p^))
	}
	expect_still_sound(t, &c, f)
}

// An argument that is the phi itself counts, too: without its basis the loop would change the value.
@(test)
ssa_trivial_phi_of_a_loop_with_a_basis :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {
		NOP,
		{ops = {op(.Not, r(C), r(B))}},
		{ops = {op(.Neg, r(B), r(B))}},
		{ops = {branch(0x11)}},
		{ops = {ret()}},
	})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	phi, not, neg, entry_b := place(f, .Phi, 0x11, B), place(f, .Write, 0x11, C), place(f, .Write, 0x12, B), place(f, .Entry, 0x10, B)
	testing.expect_value(t, ssa.replace(f, neg, phi, basis = assume(f, 1)), ssa.Replace_Error.None)
	expect_place(t, f, .Write, 0x12, B, phi, 1)
	remove_trivial(f, phi)
	expect_arg(t, f, not, 0, entry_b, 1)
	expect_place(t, f, .Write, 0x12, B, entry_b, 1)
	expect_resolved(t, f, neg, entry_b, 1)
	expect_resolved(t, f, phi, entry_b, 1)
	expect_still_sound(t, &c, f)
}

// Many replacements of a real program with random bases, against plain lists of what each use, place and
// replaced value rests on.
@(test)
ssa_random_replaces_with_a_basis :: proc(t: ^testing.T) {
	x: Fixture
	if !testing.expect(t, fixture_init_hex(&x, MEDIA_UNIT_FW)) do return
	defer fixture_destroy(&x)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	testing.expect_value(t, session.add_seeds(&fs, &x.bin, &x.cfg), facts.Error.None)
	a: functions.Analysis
	functions.analysis_init(&a, &fs)
	defer functions.analysis_destroy(&a)
	testing.expect(t, functions.update(&a, &x.store, &fs).kind == .None)

	Step :: struct {
		by:  ssa.Value_Id,
		set: u64,
	}
	state := rand.create(20261228)
	context.random_generator = rand.default_random_generator(&state)
	replaced, long_ways := 0, 0
	for &fn in a.fns.list {
		free_all(context.temp_allocator)
		f, err := ssa.build(&x.store, &fn)
		defer ssa.destroy(f)
		if !testing.expect_value(t, err.kind, ssa.Build_Error_Kind.None) do return
		if len(f.values) > 1500 do continue // enough others
		uses := make([dynamic]u64, len(f.uses), context.temp_allocator)
		places := make([]u64, len(f.places), context.temp_allocator)
		steps := make(map[ssa.Value_Id]Step, context.temp_allocator)
		for v, i in f.values do if v.kind == .Removed do steps[ssa.Value_Id(i)] = {by = v.args[0]} // by `build`

		way :: proc(steps: map[ssa.Value_Id]Step, id: ssa.Value_Id) -> (last: ssa.Value_Id, set: u64, n: int) {
			last = id
			for {
				step := steps[last] or_break
				last, set, n = step.by, set | step.set, n + 1
			}
			return
		}

		for _ in 0 ..< 300 {
			old := ssa.Value_Id(rand.int_max(len(f.values)))
			v := f.values[old]
			if v.kind == .Removed {
				last, set, n := way(steps, old)
				got, basis := ssa.resolve_with_basis(f, old)
				if !testing.expect(t, got == last && assumed(f, basis) == set) do return
				if n > 1 do long_ways += 1
				continue
			}
			if v.block == ssa.NO_BLOCK do continue
			// Before it in its block, or at the entry.
			list := f.blocks[rand.int_max(2) == 0 ? v.block : FIRST].values[:]
			if v.kind == .Phi do list = f.blocks[FIRST].values[:len(f.vars)]
			at, found := slice.linear_search(list, old)
			if found do list = list[:at]
			else if v.block == FIRST do continue
			if len(list) == 0 do continue
			new := rand.choice(list)
			piece: ssa.Piece
			if wide := f.values[new].bits; v.type == .Bits && wide > v.bits do piece = {u8(rand.int_max(int(wide - v.bits) + 1)), v.bits}

			set := rand.int_max(3) == 0 ? 0 : u64(1) << uint(rand.int_max(12))
			use_list := make([dynamic]u32, context.temp_allocator)
			place_list := make([dynamic]u32, context.temp_allocator)
			for use := v.users; use != 0; use = f.uses[use].next do append(&use_list, use)
			for p := f.meta[old].places; p != 0; p = f.places[p].next do append(&place_list, p)

			if ssa.replace(f, old, new, piece, .Trivial_Phis, assume(f, set)) != .None do continue
			replaced += 1
			for use in use_list do uses[use] |= set
			for p in place_list do places[p] = f.places[p].gone != .None ? 0 : places[p] | set
			for len(uses) < len(f.uses) do append(&uses, 0)
			if f.values[old].kind == .Removed do steps[old] = {f.values[old].args[0], set}
		}

		wrong := 0
		for u, i in f.uses do if assumed(f, u.basis) != uses[i] do wrong += 1
		for p, i in f.places do if assumed(f, p.basis) != places[i] do wrong += 1
		for id in 1 ..< len(f.values) {
			last, set, _ := way(steps, ssa.Value_Id(id))
			got, basis := ssa.resolve_with_basis(f, ssa.Value_Id(id))
			if got != last || assumed(f, basis) != set do wrong += 1
		}
		testing.expectf(t, wrong == 0, "0x%x: %d wrong bases", fn.entry, wrong)

		work := make([dynamic]ssa.Value_Id, context.temp_allocator)
		for b in f.blocks do append(&work, ..b.phis[:])
		ssa.remove_trivial_phis(f, &work)
		invalid := ssa.validate(f)
		testing.expectf(t, invalid.kind == .None, "0x%x: %v", fn.entry, invalid)
	}
	testing.expectf(t, replaced > 1000 && long_ways > 50, "%d replaced, %d ways of several steps", replaced, long_ways)
	free_all(context.temp_allocator)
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
		{"al", 8, AW, 0, false, false}, {"al", 8, A, 25, false, false}, {"al", 0, A, 0, false, false}, {"al", 8, 99, 0, false, false}, {"al", 65, arch.REG_NONE, 0, false, false},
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

// The text as data for forms that no real program has; see ssa_text_test.odin.
@(test)
ssa_text_of_made_up_functions :: proc(t: ^testing.T) {
	load := ir.Op{code = .Load, space = DATA, dst = tmp(0, 16), a = r(SP)}
	halt := ir.Op{code = .Intrinsic, a = k(0)}
	for code in ([][]Instr{
		// A loop to the entry, a flag in the state, sub-registers, an intrinsic.
		{{ops = {load, op(.Eq, r(Z), tmp(0, 16), k(0, 16)), op(.Not, r(AH), r(B)), branch(START)}}, {ops = {halt, set(QH, r(C))}}, {ops = {ret()}}},
		{{ops = {jump_to(r(AW))}}}, // unknown jump
		{BAD},                      // not lifted, in a block that is not code
		{{ops = {branch(0x40)}}, {ops = {jump(0x50)}}},
	}) {
		c: Case
		case_init(&c, code)
		defer case_destroy(&c)
		ssa.destroy(build(t, &c.s, &c.fs, START)) // checks the text, too
	}
	free_all(context.temp_allocator)
}

// The address of the one line that defines `id`.
@(private = "file")
expect_line_addr :: proc(t: ^testing.T, f: ^ssa.Function, id: ssa.Value_Id, want: Maybe(u64), loc := #caller_location) {
	text, err := ssa.function_text(f, .Short, context.temp_allocator)
	testing.expect_value(t, err, nil, loc = loc)
	found := 0
	for l in text.lines {
		if l.value != id do continue
		testing.expect_value(t, l.addr, want, loc = loc)
		found += 1
	}
	testing.expect_value(t, found, 1, loc = loc)
}

// The Extract that `replace` puts in the place of a value has the address of that, or none like it.
@(test)
ssa_text_address_of_a_piece :: proc(t: ^testing.T) {
	// Of an instruction. At 0, too.
	for start in ([]u64{0, START}) {
		c: Case
		case_init(&c, {
			{ops = {op(.Not, tmp(0, 16), r(SP)), op(.Not, r(B), r(B)), op(.Not, r(SP), tmp(0, 16))}},
			{ops = {op(.Not, r(C), r(B))}},
			{ops = {ret()}},
		}, start)
		defer case_destroy(&c)
		f := build(t, &c.s, &c.fs, start)
		defer ssa.destroy(f)
		if f == nil do return
		old, not_c := place(f, .Write, start, B), place(f, .Write, start + 1, C)
		wide := ssa.args(f, place(f, .Write, start, SP))[0]
		testing.expect_value(t, ssa.replace(f, old, wide, {8, 8}), ssa.Replace_Error.None)
		expect_still_sound(t, &c, f)
		expect_line_addr(t, f, ssa.resolve(f, old), start)
		expect_line_addr(t, f, not_c, start + 1)
	}

	// Of a phi, also when the piece has got origins from another value.
	{
		c: Case
		case_init(&c, {
			{ops = {op(.Not, r(SP), r(SP)), branch(0x12)}},
			{ops = {op(.Not, r(B), r(B))}},
			{ops = {op(.Not, r(C), r(B))}},
			{ops = {op(.Not, r(AH), r(C))}},
			{ops = {ret()}},
		})
		defer case_destroy(&c)
		f := build(t, &c.s, &c.fs, START)
		defer ssa.destroy(f)
		if f == nil do return
		phi := place(f, .Phi, 0x12, B)
		testing.expect_value(t, ssa.replace(f, phi, place(f, .Write, 0x10, SP), {8, 8}, .Trivial_Phis), ssa.Replace_Error.None)
		piece := ssa.resolve(f, phi)
		expect_still_sound(t, &c, f)
		expect_line_addr(t, f, piece, nil)
		expect_line_addr(t, f, place(f, .Write, 0x12, C), 0x12)
		testing.expect_value(t, ssa.replace(f, place(f, .Write, 0x13, AH), piece), ssa.Replace_Error.None)
		testing.expect(t, count_origins(f, piece) > 0)
		expect_still_sound(t, &c, f)
		expect_line_addr(t, f, piece, nil)
	}

	// Of a value at the entry.
	{
		c: Case
		case_init(&c, {{ops = {op(.Not, r(C), r(B))}}, {ops = {ret()}}})
		defer case_destroy(&c)
		f := build(t, &c.s, &c.fs, START)
		defer ssa.destroy(f)
		if f == nil do return
		not_c := place(f, .Write, 0x10, C)
		testing.expect_value(t, ssa.replace(f, place(f, .Entry, 0x10, B), place(f, .Entry, 0x10, A), {8, 8}), ssa.Replace_Error.None)
		expect_still_sound(t, &c, f)
		expect_line_addr(t, f, ssa.args(f, not_c)[0], nil)
	}
	free_all(context.temp_allocator)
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
		One_Exit, // every block can go to the last one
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
			case .One_Exit:
				o[1] = branch(START + N + 2)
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
		// Nor may the validator recurse.
		testing.expect_value(t, ssa.validate(f), ssa.Invalid{})
		testing.expect_value(t, ssa.validate_places(f, &c.s, &fn), ssa.Invalid{})
		if shape == .Copies || shape == .One_Exit do continue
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
	jump_tables: tables.Updater
	tables.updater_init(&jump_tables, &fs)
	err := tables.update(&jump_tables, &a, &x.store, &fs)
	testing.expectf(t, err.kind == .None, "%s: %v", name, err, loc = loc)
	for &fn in a.fns.list {
		f, build_err := ssa.build(&x.store, &fn)
		defer ssa.destroy(f)
		if !testing.expectf(t, build_err.kind == .None, "%s, 0x%x: %v", name, fn.entry, build_err, loc = loc) do continue
		expect_sound(t, &x.store, &fn, f, loc)
		expect_no_basis(t, f, loc)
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

	// A protected section that avr-gcc makes: it sets up a stack frame with interrupts off.
	y: Fixture
	defer fixture_destroy(&y)
	data = corpus_read(t, corpus_output_path(.Atmega328p, "structs", "Os", "elf", context.temp_allocator), context.temp_allocator) or_else ""
	if !testing.expect(t, fixture_init_elf(&y, transmute([]u8)data)) do return
	g := build(t, &y.store, &fs, 0xE4)
	defer ssa.destroy(g)
	if g == nil do return
	text := text_of(g)
	section, _ := strings.replace_all(FRAME_SETUP, "\r\n", "\n", context.temp_allocator)
	testing.expectf(t, strings.contains(text, section), "got:\n%s", text)
	free_all(context.temp_allocator)
}

// rec_swap of corpus/src/structs.c with -Os: in r0, SREG; cli; out SPH, r29; out SREG, r0; out SPL, r28.
@(private = "file")
FRAME_SETUP :: `
  r0.1   = concat t8, if.0
  set if.1 = 0x0
  t9:8   = sp.2[0:8]
  sp.3   = concat t9, r29.2
  tf.1   = r0.1[6:1]
  set if.2 = r0.1[7:1]
  t10:8  = sp.3[8:8]
  sp.4   = concat r28.2, t10
`

// One test per device, so that they run beside each other.
@(test)
ssa_builds_the_corpus_atmega328p :: proc(t: ^testing.T) { build_corpus(t, .Atmega328p) }
@(test)
ssa_builds_the_corpus_atmega2560 :: proc(t: ^testing.T) { build_corpus(t, .Atmega2560) }
@(test)
ssa_builds_the_corpus_attiny85 :: proc(t: ^testing.T) { build_corpus(t, .Attiny85) }

// Every function of every build for a device.
@(private = "file")
build_corpus :: proc(t: ^testing.T, dev: Corpus_Device) {
	for_each_corpus_build(t, dev, proc(t: ^testing.T, x: ^Fixture, name: string) -> int { return build_all(t, x, name) })
}

// Calls `check` with every build for a device, whose name is that of the file. It returns the number of functions.
// The temporary allocator is cleared after each. Without the corpus there is nothing to do.
for_each_corpus_build :: proc(t: ^testing.T, dev: Corpus_Device, check: proc(t: ^testing.T, x: ^Fixture, name: string) -> int) {
	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	testing.set_fail_timeout(t, 120 * time.Second)
	toolchain_text := corpus_read(t, CORPUS_TOOLCHAIN) or_else ""
	defer delete(toolchain_text)
	skips, skips_ok := corpus_parse_skips(toolchain_text)
	defer delete(skips)
	if !testing.expectf(t, skips_ok, "%s: malformed skip line", CORPUS_TOOLCHAIN) do return
	profile, known := avr.find_profile(corpus_device_names[dev])
	if !testing.expect(t, known) do return
	arena: virtual.Arena // for the names
	defer virtual.arena_destroy(&arena)
	programs, listed := corpus_programs(t, virtual.arena_allocator(&arena))
	if !listed do return

	builds, count := 0, 0
	for program in programs {
		if corpus_is_skipped(skips, dev, program) do continue
		for level in corpus_levels {
			free_all(context.temp_allocator)
			path := corpus_output_path(dev, program, level, "elf", context.temp_allocator)
			data := corpus_read(t, path, context.temp_allocator) or_continue
			x: Fixture
			defer fixture_destroy(&x)
			if !testing.expectf(t, fixture_init_elf(&x, transmute([]u8)data, avr.config_for(profile)), "%s does not load", path) do continue
			n := check(t, &x, path)
			testing.expectf(t, n > 5, "%s: hardly any functions", path)
			builds += 1
			count += n
		}
	}
	free_all(context.temp_allocator)
	log.infof("%s: %d functions of %d builds", corpus_device_names[dev], count, builds)
}

// --- writes that order memory accesses ----------------------------------------------------------

// A program for the made-up architecture, where writes to ah and z order memory accesses. It is in the
// temporary allocator.
@(private = "file")
ordered_case_init :: proc(c: ^Case) {
	i :: proc(ops: ..ir.Op) -> Instr { return {ops = slice.clone(ops, context.temp_allocator)} }
	code := [?]Instr{
		i({code = .Load, space = DATA, dst = r(B), a = r(SP)}, set(Z, k(1, 1))),
		i({code = .Store, space = DATA, a = r(SP), b = r(B)}),
		i(set(AL, r(B))), // not a part of ah
		i(op(.ZExt, r(AW), r(C))),
		i(ret()),
	}
	case_init(c, slice.clone(code[:], context.temp_allocator))
	c.arch.registers = slice.clone(fake_registers[:], context.temp_allocator)
	c.arch.registers[AH].write_orders_memory = true
	c.arch.registers[Z].write_orders_memory = true
}

@(test)
ssa_ordered_writes :: proc(t: ^testing.T) {
	c: Case
	ordered_case_init(&c)
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	expect_text(t, f, `
b0:  0x0010
  b.1   = load data[sp.0]
  set z.1 = 0x1
  store data[sp.0] = b.1
  t1:24 = a.0[8:24]
  a.1   = concat b.1, t1
  aw.1  = zext c.0
  t2:16 = a.1[16:16]
  a.2   = concat aw.1, t2
  set a.3 = a.2
  return  a = a.3, b = b.1, ...
`)
	// Both spaces go through every step, and the last store.
	expect_text(t, f, `
b0:  0x0010
  entry  a.0, q.0, b.0, c.0, z.0, sp.0, code.0, data.0
  b.1    = load data.0[sp.0]
  set z.1 = 0x1:1  code.0, data.0
  code.1 = result code
  data.1 = result data
  data.2 = store data.1[sp.0] = b.1
  t1:24  = a.0[8:24]
  a.1    = concat b.1, t1
  aw.1   = zext c.0
  t2:16  = a.1[16:16]
  a.2    = concat aw.1, t2
  set a.3 = a.2  code.1, data.2
  code.2 = result code
  data.3 = result data
  return sp.0  a = a.3, q = q.0, b = b.1, c = c.0, z = z.1, sp = sp.0, code = code.2, data = data.3
`, .Complete)

	// The places have the new values; that of a part is a piece of the root's.
	flag, whole := place(f, .Write, 0x10, Z), place(f, .Write, 0x13, A)
	testing.expect(t, f.values[flag].kind == .Result && f.values[whole].kind == .Result)
	part, found := ssa.find_place(f, .Write, 0x13, AW)
	testing.expect(t, found && part.value == whole && part.offset == 0 && part.bits == 16)

	// The step stays, whatever happens to its result.
	step := ssa.args(f, flag)[0]
	testing.expect(t, f.values[step].kind == .Ordered_Write && !ssa.is_pure(&f.values[step]) && !ssa.is_pure(&f.values[flag]))
	testing.expect_value(t, ssa.replace(f, step, flag), ssa.Replace_Error.No_Value)
	testing.expect_value(t, ssa.replace(f, flag, ssa.constant(f, 1, 1)), ssa.Replace_Error.None)
	testing.expect(t, slice.contains(f.blocks[0].values[:], step) && slice.contains(f.blocks[0].values[:], flag))
	testing.expect(t, strings.contains(text_of(f), "\n  set z.1 = 0x1\n"))
	expect_still_sound(t, &c, f)

	// The memory that a step gives cannot be replaced, not even by itself from before the step.
	before := text_of(f, .Complete)
	refused := 0
	for id in slice.clone(f.blocks[0].values[:], context.temp_allocator) {
		v := f.values[id]
		if v.kind != .Result || v.type != .Memory do continue
		testing.expect_value(t, ssa.replace(f, id, memory_at_entry(f, v.space)), ssa.Replace_Error.Orders_Memory)
		refused += 1
	}
	testing.expect_value(t, refused, 4)
	testing.expect(t, text_of(f, .Complete) == before, "a refused replace has changed something")
	expect_still_sound(t, &c, f)
	free_all(context.temp_allocator)
}

// The bit is only written into the line of the step if nothing else uses it.
@(test)
ssa_ordered_write_of_a_shared_bit :: proc(t: ^testing.T) {
	bit := op(.Extract, tmp(0, 1), r(B), k(7))
	jump_if := ir.Op{code = .Branch, a = tmp(0, 1), b = k(0x12, 16)}
	for shared in ([]bool{true, false}) {
		if !shared do jump_if = branch(0x12)
		c: Case
		case_init(&c, {{ops = {bit, set(Z, tmp(0, 1)), jump_if}}, NOP, {ops = {ret()}}})
		defer case_destroy(&c)
		c.arch.registers = slice.clone(fake_registers[:], context.temp_allocator)
		c.arch.registers[Z].write_orders_memory = true
		f := build(t, &c.s, &c.fs, START)
		defer ssa.destroy(f)
		if f == nil do return
		expect_text(t, f, shared ? `
b0:  0x0010
  z.1 = b.0[7:1]
  set z.2 = z.1
  if z.1 goto b2 else b1
b1:  0x0011  from b0
  goto b2
b2:  0x0012  from b0, b1
  return  ...
` : `
b0:  0x0010
  set z.1 = b.0[7:1]
  if z.1 goto b2 else b1
b1:  0x0011  from b0
  goto b2
b2:  0x0012  from b0, b1
  return  ...
`)
	}
	free_all(context.temp_allocator)
}

@(private = "file")
QL :: arch.Reg_Id(len(fake_registers)) // q[0:8]

// Which writes change which registers.
@(test)
register_write_changes :: proc(t: ^testing.T) {
	Row :: struct {
		written, other: arch.Reg_Id,
		changes:        bool,
	}
	for row in ([]Row{
		{A, A, true}, {A, AH, true}, {AH, A, true}, {AW, AH, true}, {AH, AW, true}, {AL, AW, true},
		{AL, AH, false}, {AH, AL, false}, {A, B, false}, {B, AL, false}, {AL, QD, false},
		{QH, QD, true}, {QD, QH, true},
		{QH, QL, true}, // it does not overlap, but clears the rest
		{QL, QH, false},
	}) {
		a := fake_arch
		registers := make([dynamic]arch.Register, context.temp_allocator)
		append(&registers, ..fake_registers[:])
		append(&registers, arch.Register{name = "ql", bits = 8, parent = Q}) // keeps the rest
		a.registers = registers[:]
		got := arch.write_changes(&a, row.written, row.other)
		testing.expectf(t, got == row.changes, "%s, %s: %v", registers[row.written].name, registers[row.other].name, got)
	}
	free_all(context.temp_allocator)
}

@(test)
ssa_validate_ordered_writes :: proc(t: ^testing.T) {
	step :: proc(f: ^ssa.Function) -> ssa.Value_Id { return find(f, .Ordered_Write) }
	// Results are after their step in the block: the register, then the spaces.
	result :: proc(f: ^ssa.Function, nth: int) -> ssa.Value_Id {
		at, _ := slice.linear_search(f.blocks[0].values[:], find(f, .Ordered_Write))
		return f.blocks[0].values[at + 1 + nth]
	}
	// Leads the result for the register to another variable, one that it can be the result for.
	lead_to :: proc(f: ^ssa.Function, id: ssa.Value_Id, reg: arch.Reg_Id) {
		v := &f.values[id]
		v.imm, v.reg, v.bits = u64(f.var_of[reg]), reg, f.arch.registers[reg].bits
	}
	for damage, i in ([]Damage{
		proc(f: ^ssa.Function) -> ssa.Invalid { return {} },
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.values[step(f)].type, f.values[step(f)].bits = .Bits, 1
			return wrong(f, .Bad_Value, step(f))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { return has_no_address(f, step(f)) },
		// A register whose writes order nothing, a space, and no variable.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.values[step(f)].imm = u64(f.var_of[B])
			return wrong(f, .Bad_Value, step(f))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.values[step(f)].imm = u64(ssa.space_var(f, DATA))
			return wrong(f, .Bad_Value, step(f))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.values[step(f)].imm = 99
			return wrong(f, .Bad_Value, step(f))
		},
		// Another one that does, but is not what the argument is for.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.values[step(f)].imm = u64(f.var_of[A])
			return wrong(f, .Wrong_Width, step(f))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.values[step(f)].n_args -= 1
			return wrong(f, .Argument_Count, step(f))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Dead_Argument, step(f), 0, ssa.NO_VALUE) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, step(f), 0, ssa.constant(f, 1, 8)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Type, step(f), 0, memory_at_entry(f, DATA)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Type, step(f), 1, ssa.constant(f, 1, 1)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Space, step(f), 1, memory_at_entry(f, DATA)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Space, step(f), 2, memory_at_entry(f, CODE)) },
		// The results.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			lead_to(f, result(f, 0), B)
			return wrong(f, .Bad_Result, result(f, 0))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			lead_to(f, result(f, 0), A)
			return wrong(f, .Bad_Result, result(f, 0))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := result(f, 0)
			at, _ := slice.linear_search(f.blocks[0].values[:], id)
			ordered_remove(&f.blocks[0].values, at)
			return wrong(f, .Bad_Result, f.blocks[0].values[at]) // where the register should be
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			at, _ := slice.linear_search(f.blocks[0].values[:], step(f))
			ordered_remove(&f.blocks[0].values, at + 3)
			return wrong(f, .Bad_Result, step(f))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			at, _ := slice.linear_search(f.blocks[0].values[:], step(f))
			slice.swap(f.blocks[0].values[:], at + 2, at + 3)
			return wrong(f, .Bad_Result, result(f, 1))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			first := result(f, 0)
			at, _ := slice.linear_search(f.blocks[0].values[:], step(f))
			slice.swap(f.blocks[0].values[:], at, at + 1)
			return wrong(f, .Not_Dominated, first)
		},
	}) {
		c: Case
		ordered_case_init(&c)
		defer case_destroy(&c)
		f := build(t, &c.s, &c.fs, START)
		defer ssa.destroy(f)
		if f == nil do return
		want := damage(f)
		got := ssa.validate(f)
		testing.expectf(t, got == want, "number %d: got %v, want %v", i, got, want)
	}
	free_all(context.temp_allocator)
}

// cli and out SREG around accesses, as for a variable that an interrupt changes.
@(test)
ssa_protected_section :: proc(t: ^testing.T) {
	x: Fixture
	fixture_init(&x, {
		0xB60F,         // in r0, SREG
		0x94F8,         // cli
		0x9180, 0x0100, // lds r24, 0x100
		0x9380, 0x0101, // sts 0x101, r24
		0xBE0F,         // out SREG, r0
		0x9190, 0x0102, // lds r25, 0x102
		0x9508,         // ret
	})
	defer fixture_destroy(&x)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	f := build(t, &x.store, &fs, BASE)
	defer ssa.destroy(f)
	if f == nil do return
	expect_text(t, f, `
b0:  0x0100
  t1:2  = concat cf.0, zf.0
  t2:3  = concat t1, nf.0
  t3:4  = concat t2, vf.0
  t4:5  = concat t3, sf.0
  t5:6  = concat t4, hf.0
  t6:7  = concat t5, tf.0
  r0.1  = concat t6, if.0
  set if.1 = 0x0
  r24.1 = load dmem[0x100]
  store dmem[0x101] = r24.1
  set if.2 = r0.1[7:1]
  r25.1 = load dmem[0x102]
  return  r0 = r0.1, r24 = r24.1, r25 = r25.1, ...
`)
	// Every access and step takes the memory that the one before it left.
	memory := memory_at_entry(f, avr.DMEM)
	program := memory_at_entry(f, avr.PMEM)
	steps, accesses := 0, 0
	for id in f.blocks[0].values {
		v := &f.values[id]
		a := ssa.args(f, id)
		#partial switch v.kind {
		case .Op:
			if v.code != .Load && v.code != .Store do continue
			testing.expect_value(t, a[0], memory)
			if v.code == .Store do memory = id
			accesses += 1
		case .Ordered_Write:
			testing.expect(t, a[1] == program && a[2] == memory)
			steps += 1
		case .Result:
			if v.type == .Memory && v.space == avr.DMEM do memory = id
			if v.type == .Memory && v.space == avr.PMEM do program = id
		}
	}
	// Three loads and stores, and the two loads of the return address.
	testing.expect(t, steps == 2 && accesses == 5, fmt.tprint(steps, accesses))
	free_all(context.temp_allocator)
}

// Every way of the lifter to write the I flag, and what must not count as one.
@(test)
ssa_every_write_of_the_interrupt_flag :: proc(t: ^testing.T) {
	low_sreg := avr.DEFAULT_CONFIG
	low_sreg.profile.io.sreg = 0x1F // no device has it where sbi and cbi reach it
	Row :: struct {
		text:  string,
		words: []u16,
		cfg:   avr.Config,
		steps: int,
		value: int, // of a constant, else -1
	}
	for row in ([]Row{
		{"sei", {0x9478}, avr.DEFAULT_CONFIG, 1, 1}, // the same as bset 7
		{"cli", {0x94F8}, avr.DEFAULT_CONFIG, 1, 0}, // bclr 7
		{"reti", {0x9518}, avr.DEFAULT_CONFIG, 1, 1},
		{"out SREG, r0", {0xBE0F}, avr.DEFAULT_CONFIG, 1, -1},
		{"sts 0x5F, r0", {0x9200, 0x005F}, avr.DEFAULT_CONFIG, 1, -1},
		{"sbi SREG, 7", {0x9AFF}, low_sreg, 1, -1},
		{"cbi SREG, 0", {0x98F8}, low_sreg, 1, -1},
		{"sec", {0x9408}, avr.DEFAULT_CONFIG, 0, -1},
		{"clt", {0x94E8}, avr.DEFAULT_CONFIG, 0, -1},
		{"out SPL, r28", {0xBFCD}, avr.DEFAULT_CONFIG, 0, -1},
		{"sbi 0x1F, 7", {0x9AFF}, avr.DEFAULT_CONFIG, 0, -1},
	}) {
		words := make([dynamic]u16, context.temp_allocator)
		append(&words, ..row.words)
		append(&words, 0x9508)
		x: Fixture
		fixture_init(&x, words[:], row.cfg)
		defer fixture_destroy(&x)
		fs: facts.Store
		facts.store_init(&fs)
		defer facts.store_destroy(&fs)
		f := build(t, &x.store, &fs, BASE)
		defer ssa.destroy(f)
		if f == nil do return
		steps := 0
		for v in f.values do if v.kind == .Ordered_Write do steps += 1
		testing.expectf(t, steps == row.steps, "%s: %d steps", row.text, steps)
		testing.expectf(t, strings.count(text_of(f), "\n  set if.") == row.steps, "%s:\n%s", row.text, text_of(f))
		if row.steps == 0 || steps == 0 do continue
		new := f.values[place(f, .Write, BASE, avr.flag_reg(.I))]
		if !testing.expectf(t, new.kind == .Result && f.values[new.args[0]].kind == .Ordered_Write, "%s: %v", row.text, new) do continue
		to := f.values[ssa.args(f, new.args[0])[0]]
		testing.expectf(t, (to.kind == .Const) == (row.value >= 0) && (row.value < 0 || to.imm == u64(row.value)), "%s: %v", row.text, to)
	}
	free_all(context.temp_allocator)
}

// --- the validator ------------------------------------------------------------------------------

// Something of everything, for the tests that damage it. 0x40 and 0x60 are other functions. The code is
// in the temporary allocator. The caller destroys all three.
@(private = "file")
zoo_init :: proc(t: ^testing.T, c: ^Case, loc := #caller_location) -> (fn: functions.Function, f: ^ssa.Function) {
	i :: proc(ops: ..ir.Op) -> Instr { return {ops = slice.clone(ops, context.temp_allocator)} }
	code := [?]Instr{
		i(op(.Add, tmp(0), r(B), r(C)), op(.Carry, r(Z), tmp(0), k(8)), set(B, tmp(0))),
		i(op(.Sub, tmp(0), r(B), r(C), r(Z)), op(.Overflow, tmp(1, 1), tmp(0)), op(.ZExt, tmp(2), tmp(1, 1)), op(.Xor, r(C), tmp(0), tmp(2))),
		i(op(.Not, r(AH), r(B)), {code = .Undefined, dst = r(Q)}, op(.Add, tmp(0, 1), r(Z), k(1, 1))),
		i({code = .Load, space = DATA, dst = r(B), a = r(SP)}, {code = .Store, space = DATA, a = r(SP), b = r(C)}),
		i(op(.Shl, r(C), r(C), r(SP))),
		i(op(.ULt, r(Z), r(B), r(C)), branch(0x17)),
		i(op(.And, r(B), r(B), k(1)), op(.Or, r(C), r(C), k(2))),
		i(op(.Neg, r(B), r(B)), op(.Mul, r(C), r(C), k(3))), // three edges come here
		i(branch(0x17)),
		i({code = .Intrinsic, a = k(0, 16)}),
		i(op(.Sub, r(SP), r(SP), k(2, 16)), jump(0x40, .Call)),
		i(jump_to(r(SP))), // to one of the next two, or elsewhere
		i(ret()),
		i(jump(0x60)),
	}
	case_init(c, slice.clone(code[:], context.temp_allocator))
	_, err := facts.set_user(&c.fs, facts.make_key(.Jump_Targets, facts.code(0x1B)), facts.Targets{addrs = {0x1C, 0x1D}, complete = false})
	testing.expect_value(t, err, facts.Error.None, loc = loc)
	fn = function_at(&c.s, &c.fs, START, {0x40, 0x60})
	f = build(t, &c.s, &c.fs, START, {0x40, 0x60}, loc)
	return
}

// Its blocks.
@(private = "file")
FIRST :: ssa.Block_Id(0) // branches to SIDE and LOOP
@(private = "file")
SIDE :: ssa.Block_Id(1)
@(private = "file")
LOOP :: ssa.Block_Id(2) // from FIRST, SIDE and itself, with phis for b and c
@(private = "file")
CALL :: ssa.Block_Id(3) // the intrinsic and the call
@(private = "file")
JUMP :: ssa.Block_Id(4) // the switch
@(private = "file")
RETURN :: ssa.Block_Id(5)
@(private = "file")
TAIL :: ssa.Block_Id(6)
@(private = "file")
ELSEWHERE :: ssa.Block_Id(7)

@(private = "file")
find :: proc(f: ^ssa.Function, kind: ssa.Kind, nth := 0) -> ssa.Value_Id {
	n := nth
	for v, i in f.values {
		if v.kind != kind || i == 0 do continue
		if n == 0 do return ssa.Value_Id(i)
		n -= 1
	}
	panic("no such value")
}

@(private = "file")
find_op :: proc(f: ^ssa.Function, code: ir.Op_Code, nth := 0) -> ssa.Value_Id {
	n := nth
	for v, i in f.values {
		if v.kind != .Op || v.code != code do continue
		if n == 0 do return ssa.Value_Id(i)
		n -= 1
	}
	panic("no such operation")
}

// The entry value of a variable.
@(private = "file")
entry_of :: proc(f: ^ssa.Function, var: int) -> ssa.Value_Id { return f.blocks[0].values[var] }
@(private = "file")
memory_at_entry :: proc(f: ^ssa.Function, space: arch.Space_Id) -> ssa.Value_Id { return entry_of(f, ssa.space_var(f, space)) }

@(private = "file")
wrong :: proc(f: ^ssa.Function, kind: ssa.Invalid_Kind, id: ssa.Value_Id, arg := 0) -> ssa.Invalid {
	return {kind = kind, value = id, block = f.values[id].block, arg = arg}
}

// Gives argument `i` of an operation another value, and says what is wrong with it.
@(private = "file")
wrong_arg :: proc(f: ^ssa.Function, kind: ssa.Invalid_Kind, id: ssa.Value_Id, i: int, to: ssa.Value_Id) -> ssa.Invalid {
	ssa.args(f, id)[i] = to
	return wrong(f, kind, id, i)
}

@(private = "file")
wrong_term_arg :: proc(f: ^ssa.Function, kind: ssa.Invalid_Kind, block: ssa.Block_Id, i: int, to: ssa.Value_Id) -> ssa.Invalid {
	f.blocks[block].term.args[i] = to
	return {kind = kind, block = block, arg = i}
}

@(private = "file")
wrong_place :: proc(f: ^ssa.Function, kind: ssa.Invalid_Kind, p: ssa.Place) -> ssa.Invalid {
	block := int(p.value) < len(f.values) ? f.values[p.value].block : ssa.NO_BLOCK
	return {kind = kind, value = p.value, block = block, place = p.kind, addr = p.addr, site = p.site, reg = p.reg}
}

// Makes the lists of users what the arguments say.
@(private = "file")
relink_users :: proc(f: ^ssa.Function) {
	add :: proc(f: ^ssa.Function, user: ssa.User, list: []ssa.Value_Id) -> u32 {
		first := u32(len(f.uses))
		for arg, i in list {
			at, head := first + u32(i), f.values[arg].users
			append(&f.uses, ssa.Use{user = user, next = head})
			if head != 0 do f.uses[head].prev = at
			f.values[arg].users = at
		}
		return first
	}
	resize(&f.uses, 1)
	for &v in f.values do v.users = 0
	for &v, i in f.values {
		if v.kind != .Removed do v.first_use = add(f, ssa.User(i), ssa.args(f, ssa.Value_Id(i)))
	}
	for &b, i in f.blocks do b.term.first_use = add(f, ssa.User(i) | ssa.User(1 << 31), b.term.args)
}

// Makes the lists of places what the table says.
@(private = "file")
relink_places :: proc(f: ^ssa.Function) {
	for &m in f.meta do m.places = 0
	for &p, i in f.places {
		if p.value == ssa.NO_VALUE do continue
		p.next = f.meta[p.value].places
		f.meta[p.value].places = u32(i)
	}
}

// Takes an edge out, with the arguments of the phis, but not out of the lists of users.
@(private = "file")
cut_edge :: proc(f: ^ssa.Function, from: ssa.Block_Id, slot: u32) {
	to := &f.blocks[f.blocks[from].term.succs[slot]]
	ordered_remove(&f.blocks[from].term.succs, int(slot))
	at, _ := slice.linear_search(to.preds[:], ssa.Pred{from, slot})
	ordered_remove(&to.preds, at)
	for phi in to.phis {
		v := &f.values[phi]
		list := ssa.args(f, phi)
		copy(list[at:], list[at + 1:])
		v.n_args -= 1
		if int(v.n_args) > len(v.args) do v.list = list[:v.n_args]
		else do copy(v.args[:], list[:v.n_args])
	}
	for &b in f.blocks do for &p in b.preds do if p.block == from && p.slot > slot do p.slot -= 1
}

// Takes a use out of the list of its value.
@(private = "file")
unlink_use :: proc(f: ^ssa.Function, use: u32, value: ssa.Value_Id) {
	u := f.uses[use]
	if u.prev != 0 do f.uses[u.prev].next = u.next
	else do f.values[value].users = u.next
	if u.next != 0 do f.uses[u.next].prev = u.prev
}

// Each makes one thing wrong in the zoo and returns what `validate` has to say to it.
@(private = "file")
Damage :: proc(f: ^ssa.Function) -> ssa.Invalid

@(private = "file")
has_address :: proc(f: ^ssa.Function, id: ssa.Value_Id) -> ssa.Invalid {
	f.values[id].no_addr = false
	return wrong(f, .Bad_Value, id)
}

@(private = "file")
has_no_address :: proc(f: ^ssa.Function, id: ssa.Value_Id) -> ssa.Invalid {
	f.values[id].addr, f.values[id].site, f.values[id].no_addr = 0, 0, true
	return wrong(f, .Bad_Value, id)
}

@(private = "file")
expect_damage :: proc(t: ^testing.T, damages: []Damage, loc := #caller_location) {
	for damage, i in damages {
		c: Case
		fn, f := zoo_init(t, &c, loc)
		defer case_destroy(&c)
		defer functions.function_destroy(&fn)
		defer ssa.destroy(f)
		if f == nil do return
		want := damage(f)
		got := ssa.validate(f)
		testing.expectf(t, got == want, "number %d: got %v, want %v", i, got, want, loc = loc)
	}
	free_all(context.temp_allocator)
}

// Makes one of the removed values one that nothing used.
@(private = "file")
unused :: proc(f: ^ssa.Function) -> ssa.Value_Id {
	id := find(f, .Removed)
	f.values[id].args[0] = ssa.NO_VALUE
	return id
}

@(test)
ssa_validate_values :: proc(t: ^testing.T) {
	expect_damage(t, {
		// Number 0 is no value.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.values[0].kind = .Const
			return wrong(f, .Bad_Value, ssa.NO_VALUE)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.values[0].type = .Bits
			return wrong(f, .Bad_Value, ssa.NO_VALUE)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.values[0].bits = 8
			return wrong(f, .Bad_Value, ssa.NO_VALUE)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.values[0].reg = B
			return wrong(f, .Bad_Value, ssa.NO_VALUE)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // or a removed value could lead over it to a live one
			f.values[0].args[0] = entry_of(f, 0)
			f.values[find(f, .Removed)].args[0] = ssa.NO_VALUE
			return wrong(f, .Bad_Value, ssa.NO_VALUE)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.values[0].n_args = 1
			return wrong(f, .Bad_Value, ssa.NO_VALUE)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.values[0].users = 1
			return wrong(f, .Bad_Value, ssa.NO_VALUE)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.values[0].block = FIRST
			return wrong(f, .Bad_Value, ssa.NO_VALUE)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			clear(&f.values)
			return {kind = .Bad_Value, block = ssa.NO_BLOCK}
		},

		// What replaced a value.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Removed)
			f.values[id].users = 1
			return wrong(f, .Bad_Removed, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Removed)
			f.values[id].no_addr = false
			return wrong(f, .Bad_Removed, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Removed)
			f.values[id].addr = 2
			return wrong(f, .Bad_Removed, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Removed)
			f.values[id].site = 2
			return wrong(f, .Bad_Removed, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.values[find(f, .Removed)].args[0] = ssa.NO_VALUE // as nothing uses it
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // and one that it had replaced
			f.values[find(f, .Removed)].args[0] = ssa.NO_VALUE
			f.values[find(f, .Removed, 1)].args[0] = find(f, .Removed)
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // it is no value all the same
			return wrong_arg(f, .Dead_Argument, find_op(f, .Xor), 1, unused(f))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := unused(f)
			f.values[id].users = 1
			return wrong(f, .Bad_Removed, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Removed)
			f.values[id].args[0] = 100000
			return wrong(f, .Bad_Removed, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			x, y := find(f, .Removed), find(f, .Removed, 1)
			f.values[x].args[0], f.values[y].args[0] = y, x
			return wrong(f, .Bad_Removed, x)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // two to one place, one over the other
			x, y := find(f, .Removed), find(f, .Removed, 1)
			f.values[y].args[0] = x
			return {}
		},

		// Types and widths of the value itself.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Undefined)
			f.values[id].kind = .None
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Undefined)
			f.values[id].type, f.values[id].bits, f.values[id].reg = .None, 0, arch.REG_NONE
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Undefined)
			f.values[id].bits, f.values[id].reg = 0, arch.REG_NONE
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Undefined)
			f.values[id].bits, f.values[id].reg = 65, arch.REG_NONE
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Store)
			f.values[id].bits = 8
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Undefined)
			f.values[id].reg = 99
			return wrong(f, .Bad_Value, id)
		},
		// The register of its name: of another width, for a memory, and not that of the variable.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Undefined)
			f.values[id].reg = B
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Store)
			f.values[id].reg = B
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := entry_of(f, 2)
			f.values[id].reg = C
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Phi)
			f.values[id].reg = AL
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := place(f, .Call_Result, 0x1A, B)
			f.values[id].reg = arch.REG_NONE
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Entry)
			f.values[id].bits = 8
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := memory_at_entry(f, DATA)
			f.values[id].space = CODE
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Phi)
			f.values[id].imm = 99
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Call)
			f.values[id].type, f.values[id].bits = .Bits, 8
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Intrinsic)
			f.values[id].type, f.values[id].bits = .Bits, 8
			return wrong(f, .Bad_Value, id)
		},

		// Whether an instruction made it.
		proc(f: ^ssa.Function) -> ssa.Invalid { return has_address(f, ssa.constant(f, 1, 8)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return has_address(f, find(f, .Entry)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { // no call is in code that a jump runs through
			id := find(f, .Call)
			f.values[id].site = 0x1B
			return wrong(f, .Bad_Site, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { return has_address(f, find(f, .Phi)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return has_no_address(f, find(f, .Call)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return has_no_address(f, find(f, .Intrinsic)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return has_no_address(f, find(f, .Result)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return has_no_address(f, find_op(f, .Undefined)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { // a piece can be of a phi, and then it has none
			has_no_address(f, find_op(f, .Extract))
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Phi)
			f.values[id].addr = 0x10
			return wrong(f, .Bad_Value, id)
		},

		// Constants.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := ssa.constant(f, 1, 8)
			f.values[id].type, f.values[id].bits = .Memory, 0
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := ssa.constant(f, 1, 8)
			f.values[id].imm = 0x101
			f.consts[{0x101, 8}] = id
			return wrong(f, .Bad_Constant, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := ssa.constant(f, 1, 8)
			f.values[id].imm = 77
			return wrong(f, .Bad_Constant, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // a second one of the same value
			id := ssa.Value_Id(len(f.values))
			append(&f.values, f.values[ssa.constant(f, 1, 8)])
			return wrong(f, .Bad_Constant, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.consts[{77, 8}] = ssa.constant(f, 1, 8)
			return {kind = .Bad_Constant, block = ssa.NO_BLOCK}
		},

		// The block that a value names.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := ssa.constant(f, 1, 8)
			f.values[id].block = FIRST
			return wrong(f, .Wrong_Block, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Undefined)
			f.values[id].block = ssa.NO_BLOCK
			return wrong(f, .Wrong_Block, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Undefined)
			f.values[id].block = 99
			return wrong(f, .Wrong_Block, id)
		},

		// Arguments.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Not)
			f.values[id].code = .Copy
			return wrong(f, .Bad_Operation, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Xor)
			f.values[id].n_args = 1
			return wrong(f, .Argument_Count, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // only an Add or Sub has a third
			id := find_op(f, .Xor)
			f.values[id].n_args = 3
			f.values[id].args[2] = ssa.constant(f, 1, 1)
			return wrong(f, .Argument_Count, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Phi)
			f.values[id].n_args -= 1
			return wrong(f, .Argument_Count, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Call)
			f.values[id].list = f.values[id].list[1:]
			return wrong(f, .Argument_Count, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Call)
			f.values[id].n_args -= 1
			return wrong(f, .Argument_Count, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Intrinsic)
			f.values[id].n_args -= 1
			return wrong(f, .Argument_Count, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Result)
			f.values[id].n_args = 0
			return wrong(f, .Argument_Count, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Dead_Argument, find_op(f, .Xor), 1, ssa.NO_VALUE) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Dead_Argument, find_op(f, .Xor), 1, find(f, .Removed)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Dead_Argument, find_op(f, .Xor), 1, 100000) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, find(f, .Phi), 1, ssa.constant(f, 1, 16)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Type, find(f, .Result), 0, entry_of(f, 0)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Type, find_op(f, .Not), 0, find(f, .Call)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, find(f, .Call), 0, ssa.constant(f, 1, 8)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, find(f, .Call), 1, ssa.constant(f, 1, 8)) },
		proc(f: ^ssa.Function) -> ssa.Invalid {
			return wrong_arg(f, .Wrong_Space, find(f, .Call), 1 + ssa.space_var(f, DATA), memory_at_entry(f, CODE))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Space, find(f, .Intrinsic), 1, memory_at_entry(f, CODE)) },
	})
}

@(test)
ssa_validate_operations :: proc(t: ^testing.T) {
	expect_damage(t, {
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Not)
			f.values[id].type, f.values[id].bits, f.values[id].reg = .Memory, 0, arch.REG_NONE
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Store)
			f.values[id].type, f.values[id].bits = .Bits, 8
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Load)
			f.values[id].space = 9
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Load)
			f.values[id].bits, f.values[id].reg = 4, arch.REG_NONE
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Space, find_op(f, .Load), 0, memory_at_entry(f, CODE)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Type, find_op(f, .Load), 0, entry_of(f, 0)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, find_op(f, .Load), 1, ssa.constant(f, 1, 8)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Space, find_op(f, .Store), 0, memory_at_entry(f, CODE)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, find_op(f, .Store), 1, ssa.constant(f, 1, 8)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Type, find_op(f, .Store), 2, memory_at_entry(f, DATA)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, find_op(f, .Store), 2, ssa.constant(f, 1, 1)) },

		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, find_op(f, .Not), 0, ssa.constant(f, 1, 16)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, find_op(f, .Neg), 0, ssa.constant(f, 1, 16)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, find_op(f, .ZExt), 0, ssa.constant(f, 1, 8)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Type, find_op(f, .ZExt), 0, memory_at_entry(f, DATA)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { // 24 bits from 8 on, of 32
			id := find_op(f, .Extract)
			for f.values[id].bits + u8(f.values[id].imm) != 32 do id += 1
			f.values[id].imm += 1
			return wrong(f, .Out_Of_Range, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // the sum wraps around
			id := find_op(f, .Extract)
			f.values[id].imm = max(u64)
			return wrong(f, .Out_Of_Range, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Type, find_op(f, .Extract), 0, memory_at_entry(f, DATA)) },
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Concat)
			f.values[id].bits += 1
			f.values[id].reg = arch.REG_NONE
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Type, find_op(f, .Concat), 0, memory_at_entry(f, DATA)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Type, find_op(f, .Concat), 1, memory_at_entry(f, DATA)) },

		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Carry)
			f.values[id].bits, f.values[id].reg = 8, arch.REG_NONE
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Not_Add_Or_Sub, find_op(f, .Carry), 0, find_op(f, .Not)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { // no operation at all, whatever its code says
			f.values[ssa.constant(f, 1, 8)].code = .Add
			return wrong_arg(f, .Not_Add_Or_Sub, find_op(f, .Overflow), 0, ssa.constant(f, 1, 8))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Carry)
			f.values[id].imm = 0
			return wrong(f, .Out_Of_Range, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Carry)
			f.values[id].imm = 9
			return wrong(f, .Out_Of_Range, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, find_op(f, .Overflow), 0, find_op(f, .Add, 1)) }, // 1 bit

		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, find_op(f, .Xor), 0, ssa.constant(f, 1, 16)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, find_op(f, .Xor), 1, ssa.constant(f, 1, 16)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, find_op(f, .Sub), 2, ssa.constant(f, 1, 8)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, find_op(f, .Shl), 0, ssa.constant(f, 1, 16)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Type, find_op(f, .Shl), 1, memory_at_entry(f, DATA)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Type, find_op(f, .ULt), 0, memory_at_entry(f, DATA)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, find_op(f, .ULt), 1, ssa.constant(f, 1, 16)) },
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .ULt)
			f.values[id].bits, f.values[id].reg = 8, arch.REG_NONE
			return wrong(f, .Bad_Value, id)
		},
	})
}

@(test)
ssa_validate_blocks :: proc(t: ^testing.T) {
	expect_damage(t, {
		proc(f: ^ssa.Function) -> ssa.Invalid {
			clear(&f.blocks)
			resize(&f.values, 1)
			clear(&f.consts)
			return {kind = .No_Terminator, block = ssa.NO_BLOCK}
		},

		// Values in the wrong list, in none, and in two.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			b := &f.blocks[LOOP]
			inject_at(&b.phis, 0, b.values[0])
			ordered_remove(&b.values, 0)
			return wrong(f, .Misplaced_Phi, b.phis[0])
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			b := &f.blocks[LOOP]
			inject_at(&b.values, 0, pop(&b.phis))
			return wrong(f, .Misplaced_Phi, b.values[0])
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			b := &f.blocks[SIDE]
			id := pop(&b.values)
			return wrong(f, .Wrong_Block, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			b := &f.blocks[SIDE]
			append(&b.values, b.values[0])
			return wrong(f, .Wrong_Block, b.values[0])
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := pop(&f.blocks[SIDE].values)
			append(&f.blocks[LOOP].values, id)
			want := wrong(f, .Wrong_Block, id)
			want.block = LOOP // where it is
			return want
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			append(&f.blocks[SIDE].values, find(f, .Removed))
			return {kind = .Wrong_Block, value = find(f, .Removed), block = SIDE}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			append(&f.blocks[SIDE].values, 100000)
			return {kind = .Wrong_Block, value = 100000, block = SIDE}
		},

		// One phi per variable, in order.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			b := &f.blocks[LOOP]
			b.phis[0], b.phis[1] = b.phis[1], b.phis[0]
			return wrong(f, .Phi_Order, b.phis[1])
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			b := &f.blocks[LOOP]
			again := ssa.Value_Id(len(f.values))
			append(&f.values, f.values[b.phis[0]])
			inject_at(&b.phis, 1, again)
			return wrong(f, .Phi_Order, again)
		},

		// One Entry value and one result per variable, in order.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			list := f.blocks[FIRST].values[:]
			list[0], list[1] = list[1], list[0]
			return wrong(f, .Bad_Entry, list[0])
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			ordered_remove(&f.blocks[FIRST].values, len(f.vars) - 1)
			return {kind = .Bad_Entry}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			again := ssa.Value_Id(len(f.values))
			append(&f.values, f.values[entry_of(f, 0)])
			f.values[again].block = SIDE
			append(&f.blocks[SIDE].values, again)
			return wrong(f, .Bad_Entry, again)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			list := f.blocks[CALL].values[:]
			n := len(list)
			list[n - 1], list[n - 2] = list[n - 2], list[n - 1]
			return wrong(f, .Bad_Result, list[n - 2])
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			pop(&f.blocks[CALL].values)
			return wrong(f, .Bad_Result, find(f, .Call))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // in another block than the call
			id := pop(&f.blocks[CALL].values)
			inject_at(&f.blocks[JUMP].values, 0, id)
			f.values[id].block = JUMP
			return wrong(f, .Bad_Result, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Intrinsic)
			list := &f.blocks[CALL].values
			at, _ := slice.linear_search(list[:], id)
			ordered_remove(list, at + 2)
			return wrong(f, .Bad_Result, id)
		},

		// A call changes the registers, so its results are between it and the next one.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			list := f.blocks[CALL].values[:]
			at, _ := slice.linear_search(list, find(f, .Call))
			list[at], list[at + 1] = list[at + 1], list[at]
			return wrong(f, .Bad_Result, list[at])
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			call_again(f)
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			call_again(f)
			list := &f.blocks[CALL].values
			at, _ := slice.linear_search(list[:], find(f, .Call, 1))
			late := list[at - 1]
			ordered_remove(list, at - 1)
			append(list, late)
			return wrong(f, .Bad_Result, late)
		},
		// An access or an intrinsic does not change them.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			late := pop(&f.blocks[CALL].values)
			load := ssa.Value_Id(len(f.values))
			v := f.values[find_op(f, .Load)]
			v.block, v.reg = CALL, arch.REG_NONE
			append(&f.values, v)
			append(&f.meta, ssa.Meta{})
			append(&f.blocks[CALL].values, load, late)
			relink_users(f)
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			list := &f.blocks[CALL].values
			late := pop(list)
			at, _ := slice.linear_search(list[:], find(f, .Intrinsic))
			n := 1 + len(f.arch.spaces)
			intrinsic := slice.clone(list[at:][:n], context.temp_allocator)
			remove_range(list, at, at + n)
			// The call takes the memory from before now.
			before := ssa.args(f, intrinsic[0])
			copy(ssa.args(f, find(f, .Call))[1 + ssa.space_var(f, 0):], before)
			append(list, ..intrinsic)
			append(list, late)
			relink_users(f)
			return {}
		},
	})
}

// Appends a copy of the call in CALL, with its results.
@(private = "file")
call_again :: proc(f: ^ssa.Function) {
	first := find(f, .Call)
	list := &f.blocks[CALL].values
	at, _ := slice.linear_search(list[:], first)
	again := ssa.Value_Id(len(f.values))
	for id in slice.clone(list[at:], context.temp_allocator) {
		append(&f.values, f.values[id])
		append(&f.meta, ssa.Meta{})
		new := ssa.Value_Id(len(f.values) - 1)
		if id != first do ssa.args(f, new)[0] = again
		append(list, new)
	}
	relink_users(f)
}

// What the registers hold at the entry is read before a call changes them.
@(test)
ssa_validate_entry_after_a_call :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {{ops = {jump(0x40, .Call)}}, {ops = {ret()}}})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START, {0x40})
	defer ssa.destroy(f)
	if f == nil do return
	list := f.blocks[FIRST].values[:]
	last := len(f.vars) - 1
	testing.expect_value(t, list[last + 1], find(f, .Call))
	list[last], list[last + 1] = list[last + 1], list[last]
	testing.expect_value(t, ssa.validate(f), wrong(f, .Bad_Entry, list[last + 1]))
}

@(test)
ssa_validate_control_flow :: proc(t: ^testing.T) {
	expect_damage(t, {
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[SIDE].term.kind = .None
			return {kind = .No_Terminator, block = SIDE}
		},
		// What kind of block.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[SIDE].kind = .Entry
			return {kind = .Bad_Block, block = SIDE}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[FIRST].kind = .Rest
			return {kind = .Bad_Block, block = FIRST}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // there is more than one way to it
			f.blocks[LOOP].kind = .Rest
			return {kind = .Bad_Block, block = LOOP}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[SIDE].kind = .Exit
			return {kind = .Bad_Block, block = SIDE}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			loop_unreachable(f)
			f.blocks[FIRST].kind = .Exit
			return {kind = .Bad_Block, block = FIRST}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[FIRST].addr += 1
			return {kind = .Bad_Block, block = FIRST}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // these fit
			f.blocks[FIRST].kind, f.blocks[SIDE].kind = .Entry, .Rest
			return {}
		},
		// Numbers of successors, arguments and cases.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			append(&f.blocks[SIDE].term.succs, LOOP)
			return {kind = .Bad_Terminator, block = SIDE}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[LOOP].term.args = nil
			return {kind = .Bad_Terminator, block = LOOP}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[LOOP].term.cases = f.blocks[JUMP].term.cases
			return {kind = .Bad_Terminator, block = LOOP}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			cut_edge(f, JUMP, 2)
			cut_edge(f, JUMP, 1)
			return {kind = .Bad_Terminator, block = JUMP}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			cut_edge(f, JUMP, 2)
			cut_edge(f, JUMP, 1)
			f.blocks[JUMP].term.cases = nil
			return {kind = .Bad_Terminator, block = JUMP}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[RETURN].term.args = f.blocks[RETURN].term.args[1:]
			return {kind = .Bad_Terminator, block = RETURN}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[RETURN].term.kind, f.blocks[RETURN].term.exit = .No_Return, .None
			f.blocks[RETURN].term.args = nil
			return {kind = .Bad_Terminator, block = RETURN}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			cases := f.blocks[JUMP].term.cases
			cases[1] = cases[0]
			return {kind = .Bad_Terminator, block = JUMP}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // any other target is not one that is known
			term := &f.blocks[JUMP].term
			last := &f.blocks[ELSEWHERE].preds[0]
			first := &f.blocks[term.succs[0]].preds[0]
			term.succs[0], term.succs[2] = term.succs[2], term.succs[0]
			first.slot, last.slot = last.slot, first.slot
			return {kind = .Bad_Terminator, block = JUMP}
		},

		// What kind of exit.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[RETURN].term.exit = .None
			return {kind = .Bad_Exit, block = RETURN}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[SIDE].term.exit = .Return
			return {kind = .Bad_Exit, block = SIDE}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[TAIL].term.args[0] = entry_of(f, ssa.space_var(f, 0) - 1) // sp
			return {kind = .Bad_Exit, block = TAIL}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[ELSEWHERE].term.exit = .Not_Lifted
			return {kind = .Bad_Exit, block = ELSEWHERE}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.unknown_exit = false
			return {kind = .Unknown_Exit, block = ssa.NO_BLOCK}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[ELSEWHERE].term.exit = .Return
			return {kind = .Unknown_Exit, block = ssa.NO_BLOCK}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // also unknown
			cut_edge(f, JUMP, 2)
			f.blocks[ELSEWHERE].term.exit = .Not_Lifted
			f.blocks[ELSEWHERE].term.args[0] = ssa.constant(f, 1, 16)
			relink_users(f)
			return {}
		},

		// Arguments.
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_term_arg(f, .Dead_Argument, LOOP, 0, find(f, .Removed)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_term_arg(f, .Wrong_Width, LOOP, 0, ssa.constant(f, 1, 8)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_term_arg(f, .Wrong_Width, JUMP, 0, ssa.constant(f, 1, 8)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_term_arg(f, .Wrong_Width, RETURN, 0, ssa.constant(f, 1, 8)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_term_arg(f, .Wrong_Width, RETURN, 2, ssa.constant(f, 1, 8)) },
		proc(f: ^ssa.Function) -> ssa.Invalid {
			return wrong_term_arg(f, .Wrong_Space, RETURN, 1 + ssa.space_var(f, DATA), memory_at_entry(f, CODE))
		},

		// Edges.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[SIDE].term.succs[0] = 99
			return {kind = .Bad_Edge, block = SIDE}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // consistent, but the first block has no predecessors
			f.blocks[RETURN].term = {kind = .Goto, succs = f.blocks[RETURN].term.succs}
			append(&f.blocks[RETURN].term.succs, FIRST)
			append(&f.blocks[FIRST].preds, ssa.Pred{RETURN, 0})
			return {kind = .Bad_Edge, block = FIRST}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[SIDE].preds[0].block = 99
			return {kind = .Bad_Edge, block = SIDE}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.blocks[SIDE].preds[0].slot = 99
			return {kind = .Bad_Edge, block = SIDE}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // the edge to the other block
			f.blocks[SIDE].preds[0].slot = 0
			return {kind = .Bad_Edge, block = SIDE}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			append(&f.blocks[SIDE].preds, f.blocks[SIDE].preds[0])
			return {kind = .Bad_Edge, block = SIDE}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			pop(&f.blocks[SIDE].preds)
			return {kind = .Bad_Edge, block = FIRST}
		},
	})
}

// Only inside one switch may no target be there twice.
@(test)
ssa_validate_two_switches :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {{ops = {jump_to(r(SP))}}, {ops = {jump_to(r(SP))}}, {ops = {ret()}}})
	defer case_destroy(&c)
	for addr in ([]u64{0x10, 0x11}) {
		_, err := facts.set_user(&c.fs, facts.make_key(.Jump_Targets, facts.code(addr)), facts.Targets{addrs = {0x11, 0x12}, complete = true})
		testing.expect_value(t, err, facts.Error.None)
	}
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	testing.expect_value(t, len(f.blocks[0].term.cases), 2)
	testing.expect_value(t, len(f.blocks[1].term.cases), 2)
}

@(test)
ssa_validate_order :: proc(t: ^testing.T) {
	expect_damage(t, {
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Phi)
			for &arg in ssa.args(f, id) do arg = arg == id ? id : entry_of(f, 2) // b
			return wrong(f, .Trivial_Phi, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Phi)
			for &arg in ssa.args(f, id) do arg = id
			return wrong(f, .Trivial_Phi, id)
		},
		// Inside one block: later, by itself, and by the terminator, which is after all.
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Not_Dominated, find_op(f, .Xor), 0, find_op(f, .Shl)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Not_Dominated, find_op(f, .Xor), 1, find_op(f, .Xor)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { // also a result before its intrinsic
			list := f.blocks[CALL].values[:]
			at, _ := slice.linear_search(list, find(f, .Intrinsic))
			list[at], list[at + 1] = list[at + 1], list[at]
			return wrong(f, .Not_Dominated, list[at])
		},
		// In a block that comes later, and on the other way here.
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Not_Dominated, find_op(f, .Xor), 0, find_op(f, .And)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Not_Dominated, find_op(f, .Neg), 0, find_op(f, .And)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_term_arg(f, .Not_Dominated, RETURN, 3, find_op(f, .And)) },
		// A phi's argument has to be there at the end of the block that the edge is from. The first is
		// from FIRST, the second from SIDE.
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Not_Dominated, find(f, .Phi), 0, find_op(f, .And)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Not_Dominated, find(f, .Phi), 1, find_op(f, .Neg)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { // one of the first block over the second edge
			ssa.args(f, find(f, .Phi))[1] = find_op(f, .Xor)
			relink_users(f)
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // another phi of the same block, over the edge of the loop
			ssa.args(f, find(f, .Phi))[2] = find(f, .Phi, 1)
			relink_users(f)
			return {}
		},

		// Without its edge SIDE cannot be reached. It keeps its edge to LOOP and the phis' arguments.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			side_unreachable(f)
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // also if it is the rest of an instruction
			side_unreachable(f)
			f.blocks[SIDE].kind = .Rest
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // what it uses says nothing
			side_unreachable(f)
			ssa.args(f, find_op(f, .And))[0] = find_op(f, .Neg)
			relink_users(f)
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // nor does what comes over an edge from there
			side_unreachable(f)
			ssa.args(f, find(f, .Phi))[1] = find_op(f, .Neg)
			relink_users(f)
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // but nobody else can use what is in it
			side_unreachable(f)
			return wrong_arg(f, .Not_Dominated, find_op(f, .Neg), 0, find_op(f, .And))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // not even the first block
			side_unreachable(f)
			ssa.args(f, find_op(f, .Xor))[0] = find_op(f, .And)
			relink_users(f)
			return wrong(f, .Not_Dominated, find_op(f, .Xor))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // nor a phi over the edge from there
			side_unreachable(f)
			ssa.args(f, find(f, .Phi))[0] = find_op(f, .And)
			relink_users(f)
			return wrong(f, .Not_Dominated, find(f, .Phi))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // nor its terminator
			loop_unreachable(f)
			for id in f.blocks[LOOP].phis do for &arg in ssa.args(f, id) do arg = id
			f.blocks[FIRST].term.args[3] = find_op(f, .And) // b
			relink_users(f)
			return {kind = .Not_Dominated, block = FIRST, arg = 3}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // and its arguments have to be values
			side_unreachable(f)
			return wrong_arg(f, .Dead_Argument, find_op(f, .And), 0, ssa.NO_VALUE)
		},
		// A loop that cannot be reached: LOOP and everything after it.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			loop_unreachable(f)
			for id in f.blocks[LOOP].phis do for &arg in ssa.args(f, id) do arg = id
			relink_users(f)
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // there a phi can be trivial
			loop_unreachable(f)
			return {}
		},
	})
}

// A pass decides the branch before a loop, so that nothing comes in. The phi is left with the value that
// the loop computes from it, and `replace` cannot take that for the phi.
@(test)
ssa_validate_a_loop_that_is_cut_off :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, {{ops = {branch(0x14)}}, {ops = {op(.Add, r(B), r(B), k(1))}}, {ops = {branch(0x11)}}, {ops = {ret()}}, {ops = {ret()}}})
	defer case_destroy(&c)
	f := build(t, &c.s, &c.fs, START)
	defer ssa.destroy(f)
	if f == nil do return
	cut_edge(f, FIRST, 1)
	f.blocks[FIRST].term.kind, f.blocks[FIRST].term.args = .Goto, nil
	relink_users(f)
	phi, sum := find(f, .Phi), find_op(f, .Add)
	if !testing.expect(t, slice.equal(ssa.args(f, phi), []ssa.Value_Id{sum}) && ssa.args(f, sum)[0] == phi) do return
	testing.expect_value(t, ssa.validate(f), ssa.Invalid{})
	testing.expect_value(t, ssa.replace(f, phi, sum, pass = .Trivial_Phis), ssa.Replace_Error.Cyclic)
	testing.expect_value(t, ssa.validate(f), ssa.Invalid{})
}

@(private = "file")
side_unreachable :: proc(f: ^ssa.Function) {
	cut_edge(f, FIRST, 1)
	f.blocks[FIRST].term.kind, f.blocks[FIRST].term.args = .Goto, nil
	relink_users(f)
}

// FIRST ends the function, and SIDE is a loop with itself.
@(private = "file")
loop_unreachable :: proc(f: ^ssa.Function) {
	side_unreachable(f)
	cut_edge(f, FIRST, 0)
	cut_edge(f, SIDE, 0)
	first, side := &f.blocks[FIRST].term, &f.blocks[SIDE]
	append(&side.term.succs, SIDE)
	append(&side.preds, ssa.Pred{SIDE, 0})
	first.kind, first.exit = .Exit, .Return
	first.args = make([]ssa.Value_Id, 1 + len(f.vars), context.temp_allocator)
	first.args[0] = ssa.constant(f, 0, 16)
	copy(first.args[1:], f.blocks[FIRST].values[:len(f.vars)])
	relink_users(f)
}

@(test)
ssa_validate_users :: proc(t: ^testing.T) {
	expect_damage(t, {
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Not)
			f.uses[f.values[id].users].prev = 1
			return wrong(f, .Bad_Users, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Not)
			f.values[id].users = 100000
			return wrong(f, .Bad_Users, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // a user that is none
			id := find_op(f, .Not)
			f.uses[f.values[id].users].user = ssa.User(find(f, .Removed))
			return wrong(f, .Bad_Users, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Not)
			f.uses[f.values[id].users].user = 100000
			return wrong(f, .Bad_Users, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Not)
			f.uses[f.values[id].users].user = 99 | ssa.User(1 << 31)
			return wrong(f, .Bad_Users, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // the use is before the arguments of its user, and after them
			id := find_op(f, .Not)
			f.uses[f.values[id].users].user = ssa.User(find_op(f, .Neg))
			return wrong(f, .Bad_Users, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Not)
			f.uses[f.values[id].users].user = ssa.User(find_op(f, .Xor))
			return wrong(f, .Bad_Users, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // an argument that was not changed with `replace`
			id := find_op(f, .Xor)
			was := ssa.args(f, id)[0]
			ssa.args(f, id)[0] = entry_of(f, 2)
			return wrong(f, .Bad_Users, was)
		},
		// Arguments that are in no list, of a value and of a terminator.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Xor)
			unlink_use(f, f.values[id].first_use + 1, ssa.args(f, id)[1])
			return wrong(f, .Bad_Users, id, 1)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			term := f.blocks[LOOP].term
			unlink_use(f, term.first_use, term.args[0])
			return {kind = .Bad_Users, block = LOOP}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Xor)
			f.values[id].first_use = 100000
			for arg, i in ssa.args(f, id) do unlink_use(f, u32(find_use(f, id, i)), arg)
			return wrong(f, .Bad_Users, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // the same argument, but it is the use of somebody else
			id, other := find_op(f, .Not), find_op(f, .Sub)
			unlink_use(f, f.values[id].first_use, ssa.args(f, id)[0])
			f.values[id].first_use = f.values[other].first_use
			return wrong(f, .Bad_Users, id)
		},
		// Bases that are not in the table, which has none: of an argument, and of one of a terminator.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Xor)
			f.uses[f.values[id].first_use + 1].basis = 1
			return wrong(f, .Bad_Basis, id, 1)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.uses[f.blocks[RETURN].term.first_use + 2].basis = max(facts.Basis_Id)
			return {kind = .Bad_Basis, block = RETURN, arg = 2}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // with it all is well
			f.uses[f.values[find_op(f, .Xor)].first_use + 1].basis = assume(f, 1)
			return {}
		},
	})
}

@(private = "file")
find_use :: proc(f: ^ssa.Function, user: ssa.Value_Id, nth: int) -> int {
	n := nth
	for u, i in f.uses {
		if i == 0 || u.user != ssa.User(user) do continue
		if n == 0 do return i
		n -= 1
	}
	panic("no such use")
}

@(test)
ssa_validate_origins :: proc(t: ^testing.T) {
	expect_damage(t, {
		proc(f: ^ssa.Function) -> ssa.Invalid {
			pop(&f.meta)
			return {kind = .Bad_Meta, block = ssa.NO_BLOCK}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // only what is replaced has a basis of its own
			id := find_op(f, .Not)
			f.meta[id].basis = assume(f, 1)
			return wrong(f, .Bad_Basis, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.meta[0].basis = assume(f, 1)
			return {kind = .Bad_Basis, block = ssa.NO_BLOCK}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find(f, .Removed)
			f.meta[id].basis = 1
			return wrong(f, .Bad_Basis, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.meta[find(f, .Removed)].basis = assume(f, 1)
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			gone, id := find(f, .Removed), find_op(f, .Not)
			f.meta[gone].origins, f.meta[id].origins = f.meta[id].origins, 0
			return wrong(f, .Bad_Origin, gone)
		},

		// What nothing uses.
		proc(f: ^ssa.Function) -> ssa.Invalid { // that is no reason for it to be equal to something
			id := unused(f)
			f.meta[id].basis = assume(f, 1)
			return wrong(f, .Bad_Basis, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // its origins are in the list of values[0]
			id := unused(f)
			f.meta[id].origins, f.meta[find_op(f, .Not)].origins = f.meta[find_op(f, .Not)].origins, 0
			return wrong(f, .Bad_Origin, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			unused(f)
			f.meta[0].origins, f.meta[find_op(f, .Not)].origins = f.meta[find_op(f, .Not)].origins, 0
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // but only if there is such a value
			f.meta[0].origins, f.meta[find_op(f, .Not)].origins = f.meta[find_op(f, .Not)].origins, 0
			return {kind = .Bad_Origin, block = ssa.NO_BLOCK}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			unused(f)
			f.meta[0].origins, f.meta[find_op(f, .Not)].origins = f.meta[find_op(f, .Not)].origins, 0
			o := &f.origins[f.meta[0].origins]
			o.offset = 64
			return {kind = .Bad_Origin, block = ssa.NO_BLOCK, addr = o.addr, site = o.site, reg = o.reg}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			unused(f)
			f.meta[0].origins = f.meta[find_op(f, .Not)].origins // in two lists
			return wrong(f, .Bad_Origin, find_op(f, .Not))
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Not)
			f.meta[id].origins = 100000
			return wrong(f, .Bad_Origin, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // in two lists
			id := find_op(f, .Neg)
			f.meta[id].origins = f.meta[find_op(f, .Not)].origins
			return wrong(f, .Bad_Origin, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // in none
			f.meta[find_op(f, .Neg)].origins = 0
			return {kind = .Bad_Origin, block = ssa.NO_BLOCK}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Not)
			o := &f.origins[f.meta[id].origins]
			o.offset = 1
			want := wrong(f, .Bad_Origin, id)
			want.addr, want.site, want.reg = o.addr, o.site, o.reg
			return want
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Not)
			o := &f.origins[f.meta[id].origins]
			o.reg = 99
			want := wrong(f, .Bad_Origin, id)
			want.addr, want.site, want.reg = o.addr, o.site, 99
			return want
		},
	})
}

@(private = "file")
find_place_index :: proc(f: ^ssa.Function, kind: ssa.Place_Kind, reg: arch.Reg_Id) -> int {
	for p, i in f.places do if i != 0 && p.kind == kind && p.reg == reg do return i
	panic("no such place")
}

@(test)
ssa_validate_table :: proc(t: ^testing.T) {
	expect_damage(t, {
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.places[1], f.places[2] = f.places[2], f.places[1]
			relink_places(f)
			return wrong_place(f, .Place_Order, f.places[2])
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			inject_at(&f.places, 2, f.places[1])
			relink_places(f)
			return wrong_place(f, .Place_Order, f.places[2])
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			p := &f.places[len(f.places) - 1]
			p.reg = 99
			return wrong_place(f, .Bad_Place, p^)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			p := &f.places[find_place_index(f, .Write, AH)]
			p.gone = .Trivial_Phis
			return wrong_place(f, .Bad_Place, p^)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			p := &f.places[find_place_index(f, .Write, AH)]
			p.value = ssa.NO_VALUE
			relink_places(f)
			return {kind = .Dead_Place, block = ssa.NO_BLOCK, place = .Write, addr = p.addr, site = p.site, reg = AH}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			p := &f.places[find_place_index(f, .Write, AH)]
			p.value = find(f, .Removed)
			relink_places(f)
			return wrong_place(f, .Dead_Place, p^)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			p := &f.places[find_place_index(f, .Write, AH)]
			p.bits = 7
			return wrong_place(f, .Bad_Place, p^)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			p := &f.places[find_place_index(f, .Write, AH)]
			p.offset = 1
			return wrong_place(f, .Bad_Place, p^)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			p := &f.places[find_place_index(f, .Write, AH)]
			p.basis = 1
			return wrong_place(f, .Bad_Basis, p^)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // it is no value, so nothing that could rest on something
			p := &f.places[find_place_index(f, .Write, AH)]
			p.value, p.gone, p.basis = ssa.NO_VALUE, .Trivial_Phis, assume(f, 1)
			relink_places(f)
			return wrong_place(f, .Bad_Basis, p^)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			f.places[find_place_index(f, .Write, AH)].basis = assume(f, 1)
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // unused, but there is no such value
			p := &f.places[find_place_index(f, .Write, AH)]
			p.value, p.gone = ssa.NO_VALUE, .Unused
			relink_places(f)
			return wrong_place(f, .Bad_Place, p^)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			unused(f)
			p := &f.places[find_place_index(f, .Write, AH)]
			p.value, p.gone = ssa.NO_VALUE, .Unused
			relink_places(f)
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // not marked
			p := &f.places[find_place_index(f, .Write, AH)]
			p.value = unused(f)
			relink_places(f)
			return wrong_place(f, .Dead_Place, p^)
		},

		// The lists.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Not)
			f.meta[id].places = 100000
			return wrong(f, .Place_List, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Not)
			f.meta[id].places = f.meta[find_op(f, .Neg)].places
			return wrong(f, .Place_List, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // one that is gone is in no list
			at := find_place_index(f, .Write, AH)
			f.places[at].value, f.places[at].gone = ssa.NO_VALUE, .Trivial_Phis
			relink_places(f)
			f.meta[0].places = u32(at)
			return wrong(f, .Place_List, ssa.NO_VALUE)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Not)
			f.places[f.meta[id].places].next = f.meta[id].places
			return wrong(f, .Place_List, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			id := find_op(f, .Not)
			f.meta[id].places = 0
			return wrong_place(f, .Place_List, f.places[find_place_index(f, .Write, AH)])
		},

		// Definitions that the function shows, without a place.
		proc(f: ^ssa.Function) -> ssa.Invalid { return drop_place(f, find_place_index(f, .Entry, Q)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return drop_place(f, find_place_index(f, .Call_Result, Q)) },
		proc(f: ^ssa.Function) -> ssa.Invalid {
			at := find_place_index(f, .Phi, B)
			phi := f.places[at].value
			want := drop_place(f, at)
			want.value, want.block = phi, LOOP
			return want
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // a phi's place that leads elsewhere
			at := find_place_index(f, .Phi, B)
			phi := f.places[at].value
			f.places[at].value = find_op(f, .Neg)
			relink_places(f)
			return {kind = .Missing_Place, value = phi, block = LOOP, place = .Phi, addr = 0x17, site = 0x17, reg = B}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // one of a register write can be gone
			p := &f.places[find_place_index(f, .Write, AH)]
			p.value, p.gone = ssa.NO_VALUE, .Trivial_Phis
			relink_places(f)
			return {}
		},

		// Places for no definition.
		proc(f: ^ssa.Function) -> ssa.Invalid { return add_place(f, .Entry) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return add_place(f, .Phi) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return add_place(f, .Call_Result) },
		proc(f: ^ssa.Function) -> ssa.Invalid { // unless they are gone
			_ = add_gone_place(f, .Phi)
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // that needs the code
			_ = add_gone_place(f, .Call_Result)
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { return add_gone_place(f, .Entry) }, // the entry stays where it is
		proc(f: ^ssa.Function) -> ssa.Invalid { // that needs the code
			_ = add_place(f, .Write)
			return {}
		},
	})
}

@(private = "file")
drop_place :: proc(f: ^ssa.Function, at: int) -> ssa.Invalid {
	p := f.places[at]
	ordered_remove(&f.places, at)
	relink_places(f)
	return {kind = .Missing_Place, block = ssa.NO_BLOCK, place = p.kind, addr = p.addr, site = p.site, reg = p.reg}
}

// For b at the end of the table, where nothing is.
@(private = "file")
add_place :: proc(f: ^ssa.Function, kind: ssa.Place_Kind) -> ssa.Invalid {
	p := ssa.Place{addr = 0xFFFF, site = 0xFFFF, kind = kind, reg = B, value = entry_of(f, 2), bits = 8}
	append(&f.places, p)
	relink_places(f)
	return wrong_place(f, .Unexpected_Place, p)
}

@(private = "file")
add_gone_place :: proc(f: ^ssa.Function, kind: ssa.Place_Kind) -> ssa.Invalid {
	_ = add_place(f, kind)
	p := &f.places[len(f.places) - 1]
	p.value, p.gone = ssa.NO_VALUE, .Trivial_Phis
	relink_places(f)
	return wrong_place(f, .Unexpected_Place, p^)
}

@(test)
ssa_validate_places_of_the_code :: proc(t: ^testing.T) {
	for damage, i in ([]Damage{
		proc(f: ^ssa.Function) -> ssa.Invalid { return {} },
		proc(f: ^ssa.Function) -> ssa.Invalid { return drop_place(f, find_place_index(f, .Write, Q)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return drop_place(f, find_place_index(f, .Write, AH)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return drop_place(f, find_place_index(f, .Write, A)) }, // the root of ah
		proc(f: ^ssa.Function) -> ssa.Invalid { return drop_place(f, find_place_index(f, .Call_Result, Q)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return add_place(f, .Write) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return add_place(f, .Call_Result) },
		proc(f: ^ssa.Function) -> ssa.Invalid { // marked, so it is there
			p := &f.places[find_place_index(f, .Write, AH)]
			p.value, p.gone = ssa.NO_VALUE, .Trivial_Phis
			relink_places(f)
			return {}
		},
		// Marked, but the code has no such definition.
		proc(f: ^ssa.Function) -> ssa.Invalid { return add_gone_place(f, .Write) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return add_gone_place(f, .Call_Result) },
		// What a pass has cut off or removed is still in the code.
		proc(f: ^ssa.Function) -> ssa.Invalid {
			side_unreachable(f)
			for &p in f.places[1:] do if p.addr == 0x16 do p.value, p.gone = ssa.NO_VALUE, .Trivial_Phis
			relink_places(f)
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid {
			for &p in f.places[1:] do if p.kind == .Call_Result do p.value, p.gone = ssa.NO_VALUE, .Trivial_Phis
			relink_places(f)
			return {}
		},
	}) {
		c: Case
		fn, f := zoo_init(t, &c)
		defer case_destroy(&c)
		defer functions.function_destroy(&fn)
		defer ssa.destroy(f)
		if f == nil do return
		want := damage(f)
		got := ssa.validate_places(f, &c.s, &fn)
		testing.expectf(t, got == want, "number %d: got %v, want %v", i, got, want)
	}
	free_all(context.temp_allocator)
}

// Whether a value of one block can be used in another is compared with the plain meaning of it: there
// is no way from the first block to the use that avoids the definition.
@(test)
ssa_validate_dominance_on_random_graphs :: proc(t: ^testing.T) {
	state := rand.create(20261226)
	context.random_generator = rand.default_random_generator(&state)
	refused, accepted, cut_off := 0, 0, 0
	for graph in 0 ..< 200 {
		defer free_all(context.temp_allocator)
		// Every instruction computes something and jumps anywhere, or goes on, or both.
		N :: 12
		code: [N + 1]Instr
		ops: [N + 1][2]ir.Op
		for &o, i in ops {
			to := START + u64(rand.int_max(N + 1))
			o[0] = op(.Not, r(AL), r(B))
			o[1] = i == N ? ret() : rand.int_max(3) == 0 ? jump(to) : branch(to)
			code[i].ops = o[:]
		}
		c: Case
		case_init(&c, code[:])
		defer case_destroy(&c)
		f := build(t, &c.s, &c.fs, START)
		defer ssa.destroy(f)
		if f == nil do return

		// In every second one a pass has decided some branches, so that blocks cannot be reached.
		if graph % 2 == 1 {
			for &b, i in f.blocks {
				if b.term.kind != .Branch || rand.int_max(3) != 0 do continue
				cut_edge(f, ssa.Block_Id(i), u32(rand.int_max(2)))
				b.term.kind, b.term.args = .Goto, nil
			}
			relink_users(f)
			if !testing.expect_value(t, validate_without_trivial_phis(t, f), ssa.Invalid{}) do return
		}
		reachable := reachable_without(f, ssa.NO_BLOCK)

		nots := make([dynamic]ssa.Value_Id, context.temp_allocator)
		for v, i in f.values do if v.kind == .Op && v.code == .Not do append(&nots, ssa.Value_Id(i))
		for def in nots {
			a := f.values[def].block
			avoiding := reachable_without(f, a)
			for use in nots {
				if use == def do continue
				b := f.values[use].block
				was := ssa.args(f, use)[0]
				want := wrong(f, .Not_Dominated, use)
				if !avoiding[b] do want = {}
				if want.kind == .None do accepted += 1
				else do refused += 1
				if !reachable[a] && reachable[b] do cut_off += 1
				ssa.args(f, use)[0] = def
				relink_users(f)
				got := ssa.validate(f)
				ssa.args(f, use)[0] = was
				if !testing.expectf(t, got == want, "got %v, want %v, %d in b%d by b%d in\n%s", got, want, def, a, b, text_of(f)) do return
			}
		}
	}
	testing.expectf(
		t, refused > 1000 && accepted > 1000 && cut_off > 100,
		"%d refused, %d of them from unreachable blocks, %d accepted", refused, cut_off, accepted,
	)
}

// Removes the phis that have become trivial, one after the other, and returns what else is wrong.
@(private = "file")
validate_without_trivial_phis :: proc(t: ^testing.T, f: ^ssa.Function, loc := #caller_location) -> ssa.Invalid {
	for {
		invalid := ssa.validate(f)
		if invalid.kind != .Trivial_Phi do return invalid
		only := invalid.value
		for arg in ssa.args(f, invalid.value) do if arg != invalid.value do only = arg
		err := ssa.replace(f, invalid.value, only, pass = .Trivial_Phis)
		if !testing.expect_value(t, err, ssa.Replace_Error.None, loc = loc) do return invalid
	}
}

@(private = "file")
reachable_without :: proc(f: ^ssa.Function, without: ssa.Block_Id) -> []bool {
	seen := make([]bool, len(f.blocks), context.temp_allocator)
	work := make([dynamic]ssa.Block_Id, context.temp_allocator)
	append(&work, FIRST)
	for len(work) > 0 {
		b := pop(&work)
		if b == without || seen[b] do continue
		seen[b] = true
		append(&work, ..f.blocks[b].term.succs[:])
	}
	return seen
}

// Whatever `replace` lets through as long as `new` is computed before `old` leaves a valid function,
// but for phis that have become trivial.
@(test)
ssa_valid_after_random_replaces :: proc(t: ^testing.T) {
	x: Fixture
	if !testing.expect(t, fixture_init_hex(&x, MEDIA_UNIT_FW)) do return
	defer fixture_destroy(&x)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	testing.expect_value(t, session.add_seeds(&fs, &x.bin, &x.cfg), facts.Error.None)
	a: functions.Analysis
	functions.analysis_init(&a, &fs)
	defer functions.analysis_destroy(&a)
	testing.expect(t, functions.update(&a, &x.store, &fs).kind == .None)

	state := rand.create(20261226)
	context.random_generator = rand.default_random_generator(&state)
	whole, pieces := 0, 0
	for &fn in a.fns.list {
		free_all(context.temp_allocator)
		f, err := ssa.build(&x.store, &fn)
		defer ssa.destroy(f)
		if !testing.expect_value(t, err.kind, ssa.Build_Error_Kind.None) do return
		for _ in 0 ..< 200 {
			old := ssa.Value_Id(rand.int_max(len(f.values)))
			v := f.values[old]
			if v.block == ssa.NO_BLOCK do continue
			// Before it in its block, or at the entry.
			list := f.blocks[rand.int_max(2) == 0 ? v.block : FIRST].values[:]
			if v.kind == .Phi do list = f.blocks[FIRST].values[:len(f.vars)]
			at, found := slice.linear_search(list, old)
			if found do list = list[:at]
			else if v.block == FIRST do continue
			if len(list) == 0 do continue
			new := rand.choice(list)
			bits, wide := v.bits, f.values[new].bits
			if v.type == .Bits && wide > bits {
				piece := ssa.Piece{u8(rand.int_max(int(wide - bits) + 1)), bits}
				if ssa.replace(f, old, new, piece, .Trivial_Phis) == .None do pieces += 1
			} else {
				if ssa.replace(f, old, new, pass = .Trivial_Phis) == .None do whole += 1
			}
		}
		invalid := validate_without_trivial_phis(t, f)
		testing.expectf(t, invalid.kind == .None, "0x%x: %v", fn.entry, invalid)
		invalid = ssa.validate_places(f, &x.store, &fn)
		testing.expectf(t, invalid.kind == .None, "0x%x: %v", fn.entry, invalid)
		for detail in ssa.Detail do expect_sound_text(t, f, detail)
	}
	testing.expectf(t, whole > 1000 && pieces > 1000, "%d values and %d pieces replaced", whole, pieces)
	free_all(context.temp_allocator)
}

// --- phis of no variable -------------------------------------------------------------------------

// Puts one phi in the place of those for b and c at the start of LOOP.
@(private = "file")
join_phis_of_loop :: proc(f: ^ssa.Function) -> ssa.Value_Id {
	b := f.blocks[LOOP]
	p, q := b.phis[0], b.phis[1]
	assert(ssa.edit_begin(f) == .None)
	list: [3]ssa.Value_Id
	for &arg, i in list do arg, _ = ssa.insert_at_end(f, b.preds[i].block, .Concat, 16, {ssa.args(f, p)[i], ssa.args(f, q)[i]})
	id, err := ssa.insert_phi(f, LOOP, 16, list[:])
	assert(err == .None && ssa.replace(f, p, id, {0, 8}) == .None && ssa.replace(f, q, id, {8, 8}) == .None)
	ssa.edit_end(f)
	assert(ssa.validate(f) == {})
	return id
}

@(test)
ssa_validate_phis_of_no_variable :: proc(t: ^testing.T) {
	expect_damage(t, {
		proc(f: ^ssa.Function) -> ssa.Invalid { // it has no register
			id := join_phis_of_loop(f)
			f.values[id].reg = SP // of its width
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // nor is it a memory
			id := join_phis_of_loop(f)
			f.values[id].type, f.values[id].bits, f.values[id].space = .Memory, 0, DATA
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // other numbers are variables
			id := join_phis_of_loop(f)
			f.values[id].imm = ssa.NO_VAR - 1
			return wrong(f, .Bad_Value, id)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { return has_address(f, join_phis_of_loop(f)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Width, join_phis_of_loop(f), 1, ssa.constant(f, 1, 8)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { return wrong_arg(f, .Wrong_Type, join_phis_of_loop(f), 2, memory_at_entry(f, DATA)) },
		proc(f: ^ssa.Function) -> ssa.Invalid { // it comes after those of the variables
			phis := &f.blocks[LOOP].phis
			assert(ssa.edit_begin(f) == .None)
			id, _ := ssa.insert_phi(f, LOOP, 8, ssa.args(f, phis[0]))
			ssa.edit_end(f)
			assert(ssa.validate(f) == {} && phis[2] == id)
			phis[1], phis[2] = phis[2], phis[1]
			return wrong(f, .Phi_Order, phis[2])
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // two of them may be in any order
			phis := &f.blocks[LOOP].phis
			assert(ssa.edit_begin(f) == .None)
			for nth in 0 ..< 2 do ssa.insert_phi(f, LOOP, 8, ssa.args(f, phis[nth]))
			ssa.edit_end(f)
			phis[2], phis[3] = phis[3], phis[2]
			return {}
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // the place of a phi of another block
			id := join_phis_of_loop(f)
			_ = add_place(f, .Phi)
			p := &f.places[len(f.places) - 1]
			p.value = id
			relink_places(f)
			return wrong_place(f, .Unexpected_Place, p^)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // a part of a register has no phi
			join_phis_of_loop(f)
			p := &f.places[find_place_index(f, .Phi, B)]
			p.reg = AH
			return wrong_place(f, .Unexpected_Place, p^)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // both have the low bits
			join_phis_of_loop(f)
			f.places[find_place_index(f, .Phi, C)].offset = 0
			relink_places(f)
			return wrong_place(f, .Bad_Place, f.places[find_place_index(f, .Phi, B)]) // the second one in the list
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // or one bit of them
			join_phis_of_loop(f)
			f.places[find_place_index(f, .Phi, C)].offset = 7
			relink_places(f)
			return wrong_place(f, .Bad_Place, f.places[find_place_index(f, .Phi, B)])
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // of three, the first and the last one have a bit together
			id := join_phis_of_loop(f)
			b, c := find_place_index(f, .Phi, B), find_place_index(f, .Phi, C)
			p := ssa.Place{addr = f.places[c].addr, site = f.places[c].site, kind = .Phi, reg = Z, value = id, offset = 7, bits = 1}
			if old, found := ssa.find_place(f, .Phi, p.addr, Z); found do old^ = p
			else do inject_at(&f.places, c + 1, p)
			relink_places(f)
			assert(f.places[f.places[f.meta[id].places].next].reg == C) // it is between them
			return wrong_place(f, .Bad_Place, f.places[b])
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // it leads to a value that is no phi
			join_phis_of_loop(f)
			p := &f.places[find_place_index(f, .Phi, B)]
			p.value = find_op(f, .Neg)
			relink_places(f)
			return wrong_place(f, .Unexpected_Place, p^)
		},
		proc(f: ^ssa.Function) -> ssa.Invalid { // what is written there is not the same, and can have any of the bits
			id := join_phis_of_loop(f)
			p := &f.places[find_place_index(f, .Write, AH)]
			p.value, p.offset = id, 4
			relink_places(f)
			return {}
		},
	})
}
