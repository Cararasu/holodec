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
import "../src/loader"
import "../src/session"
import "../src/ssa"
import "../src/tables"

// Jump tables on made-up code: instructions given as operations, one per address from START on, and a file with
// only the tables, which start at TABLE. At the end, the corpus.

@(private = "file")
I :: arch.Reg_Id(0)
@(private = "file")
J :: arch.Reg_Id(1)
@(private = "file")
K :: arch.Reg_Id(2)
@(private = "file")
N :: arch.Reg_Id(3) // 0 at every entry
@(private = "file")
E :: arch.Reg_Id(4) // 0 at every entry
@(private = "file")
W :: arch.Reg_Id(5) // 16 bits
@(private = "file")
C :: arch.Reg_Id(6) // a flag
@(private = "file")
SP :: arch.Reg_Id(7)
@(private = "file")
Q :: arch.Reg_Id(8) // 64 bits
@(private = "file")
QL :: arch.Reg_Id(9) // q[0:8]
@(private = "file")
U :: arch.Reg_Id(10) // 5 bits
@(private = "file")
V :: arch.Reg_Id(11) // 5 bits
@(private = "file")
L :: arch.Reg_Id(12) // 5 bits, the lower half of an index
@(private = "file")
H :: arch.Reg_Id(13) // 5 bits, the upper half

@(private = "file")
CODE :: arch.Space_Id(0)
@(private = "file")
DATA :: arch.Space_Id(1)

@(private = "file")
fake_registers := [?]arch.Register{
	{"i", 8, arch.REG_NONE, 0, false, false},
	{"j", 8, arch.REG_NONE, 0, false, false},
	{"k", 8, arch.REG_NONE, 0, false, false},
	{"n", 8, arch.REG_NONE, 0, false, false},
	{"e", 8, arch.REG_NONE, 0, false, false},
	{"w", 16, arch.REG_NONE, 0, false, false},
	{"c", 1, arch.REG_NONE, 0, false, false},
	{"sp", 16, arch.REG_NONE, 0, false, false},
	{"q", 64, arch.REG_NONE, 0, false, false},
	{"ql", 8, 8, 0, false, false},
	{"u", 5, arch.REG_NONE, 0, false, false},
	{"v", 5, arch.REG_NONE, 0, false, false},
	{"l", 5, arch.REG_NONE, 0, false, false},
	{"h", 5, arch.REG_NONE, 0, false, false},
}
@(private = "file")
fake_zeros := [?]arch.Reg_Id{N, E}
@(private = "file")
fake_spaces := [?]arch.Memory_Space{{name = "code", addr_bits = 16}, {name = "data", addr_bits = 16}}
@(private = "file")
fake_big_spaces := [?]arch.Memory_Space{{name = "code", addr_bits = 16, big_endian = true}, {name = "data", addr_bits = 16}}

@(private = "file")
START :: u64(0x10)
@(private = "file")
TABLE :: u64(0x1000)

@(private = "file")
Case :: struct {
	code:   [][]ir.Op, // nil cannot be lifted
	wide:   u64, // the address of an instruction of 2 bytes, if there is one
	filler: u64, // so many more after `code` that do nothing, and then a return
	arch:   arch.Architecture,
	mem:    loader.Memory_Map,
	fe:     blocks.Frontend,
	s:      blocks.Store,
	fs:     facts.Store,
}

@(private = "file")
fake_lift :: proc(fe: ^blocks.Frontend, addr: u64, b: ^ir.Builder, text: ^strings.Builder) -> (size: u32, ok: bool) {
	c := (^Case)(fe.user)
	if addr < START do return 1, false
	at := addr - START
	if at >= u64(len(c.code)) {
		at -= u64(len(c.code))
		if at > c.filler do return 1, false
		if at == c.filler do ir.emit(b, ret()[0])
		return 1, true
	}
	if c.code[at] == nil do return 1, false
	for op in c.code[at] {
		ir.emit(b, op)
		if op.dst.kind == .Temp do b.next_temp = max(b.next_temp, op.dst.index + 1)
	}
	return addr == c.wide ? 2 : 1, true
}

// `c` must not move afterwards, and `code` must live as long.
@(private = "file")
case_init :: proc(c: ^Case, code: [][]ir.Op, table: []u8, base := TABLE, filler := u64(0)) {
	c.code = code
	c.filler = filler
	c.arch = {
		name = "fake", registers = fake_registers[:], spaces = fake_spaces[:], code_space = CODE, code_bits = 16,
		stack_pointer = SP, zero_at_entry = fake_zeros[:],
	}
	if len(table) > 0 do loader.add_segment(&c.mem, {space = CODE, base = base, data = slice.clone(table), perms = {.Read}})
	c.fe = {arch = &c.arch, mem = &c.mem, lift = fake_lift, user = c}
	blocks.store_init(&c.s, &c.fe)
	facts.store_init(&c.fs)
}

@(private = "file")
case_destroy :: proc(c: ^Case) {
	blocks.store_destroy(&c.s)
	facts.store_destroy(&c.fs)
	loader.memory_destroy(&c.mem)
}

// Looks at the jump at `jump` in the function at START, twice: as it is, and with a found list as a fact, which
// makes the jump a switch and adds the code of the cases. Both must give the same.
@(private = "file")
find :: proc(t: ^testing.T, c: ^Case, jump: u64, loc := #caller_location) -> tables.Result {
	r := find_once(t, c, jump, loc = loc)
	if r.refusal != .None do return r
	key := facts.make_key(.Jump_Targets, facts.code(jump))
	id, err := facts.add(&c.fs, key, facts.Targets{addrs = r.targets, complete = true}, .Proven)
	testing.expect_value(t, err, facts.Error.None, loc = loc)
	with_cases := find_once(t, c, jump, loc = loc)
	defer tables.result_destroy(&with_cases)
	testing.expectf(t, with_cases.refusal == .None && slice.equal(with_cases.targets, r.targets) && slice.equal(with_cases.assumed, r.assumed) && slice.equal(with_cases.left_out, r.left_out) && with_cases.only_type == r.only_type && with_cases.source == r.source,
		"with cases: %v, without: %v", with_cases, r, loc = loc)
	facts.retract(&c.fs, id)
	return r
}

@(private = "file")
find_once :: proc(t: ^testing.T, c: ^Case, jump: u64, any_size := false, done: ^tables.Done = nil, loc := #caller_location) -> tables.Result {
	entries := make(map[u64]bool, context.temp_allocator)
	entries[START] = true
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	fn := functions.build(&c.s, &c.fs, START, entries, &rs)
	fn.reads = rs
	defer functions.function_destroy(&fn)
	f, err := ssa.build(&c.s, &fn)
	if !testing.expectf(t, err.kind == .None, "%v", err, loc = loc) do return {refusal = .No_Jump}
	defer ssa.destroy(f)
	invalid := ssa.validate(f)
	if invalid.kind == .None do invalid = ssa.validate_places(f, &c.s, &fn)
	if invalid.kind == .None do invalid = ssa.validate_built(f)
	testing.expectf(t, invalid.kind == .None, "%v", invalid, loc = loc)

	reads: facts.Read_Set
	facts.read_set_init(&reads)
	defer facts.read_set_destroy(&reads)
	lifted := len(c.s.instrs)
	r := tables.find(f, &c.s, &c.fs, &reads, jump, any_size = any_size, done = done)
	testing.expect_value(t, len(c.s.instrs), lifted, loc = loc)
	if r.refusal != .None do testing.expect(t, r.targets == nil && r.assumed == nil && r.left_out == nil, "a refusal with results", loc = loc)
	testing.expect(t, (len(r.left_out) == 0 && !r.only_type) || r.source == .Heuristic, "a guess that nobody can switch off", loc = loc)
	return r
}

@(private = "file")
expect_targets :: proc(t: ^testing.T, code: [][]ir.Op, table: []u8, jump: u64, want: []u64, filler := u64(0), loc := #caller_location) {
	c: Case
	case_init(&c, code, table, filler = filler)
	defer case_destroy(&c)
	r := find(t, &c, jump, loc = loc)
	defer tables.result_destroy(&r)
	testing.expectf(t, r.refusal == .None && slice.equal(r.targets, want), "%v", r, loc = loc)
	testing.expect(t, len(r.assumed) == 0 && len(r.left_out) == 0 && !r.only_type && r.source == .Calling_Convention, "nothing had to be assumed", loc = loc)
}

@(private = "file")
expect_refusal :: proc(t: ^testing.T, code: [][]ir.Op, table: []u8, jump: u64, want: tables.Refusal, filler := u64(0), loc := #caller_location) {
	c: Case
	case_init(&c, code, table, filler = filler)
	defer case_destroy(&c)
	r := find(t, &c, jump, loc = loc)
	defer tables.result_destroy(&r)
	testing.expectf(t, r.refusal == want, "%v, want %v", r, want, loc = loc)
}

// A list with a check that is left out. `note` is without its first part, "" if nobody asks.
@(private = "file")
expect_weaker :: proc(t: ^testing.T, code: [][]ir.Op, table: []u8, jump: u64, want, left_out: []u64, note := "", given: []Given = {}, filler := u64(0), loc := #caller_location) {
	c: Case
	case_init(&c, code, table, filler = filler)
	defer case_destroy(&c)
	for f in given {
		_, err := facts.add(&c.fs, facts.make_key(.Location_Value, f.subject), facts.Const_Value{f.value}, f.source)
		testing.expect_value(t, err, facts.Error.None, loc = loc)
	}
	r := find(t, &c, jump, loc = loc)
	defer tables.result_destroy(&r)
	testing.expectf(t, r.refusal == .None && slice.equal(r.targets, want) && slice.equal(r.left_out, left_out), "%v", r, loc = loc)
	testing.expect_value(t, r.source, len(left_out) > 0 ? facts.Source.Heuristic : .Calling_Convention, loc = loc)
	if note == "" do return
	sb := strings.builder_make(context.temp_allocator)
	tables.write_note(&sb, &r, &c.arch)
	testing.expect_value(t, strings.to_string(sb), strings.concatenate({"jump table, assumes its index is limited to its length", note}, context.temp_allocator), loc = loc)
}

// A list whose end is that of the type of its index if `only_type`, and otherwise one like any other.
@(private = "file")
expect_end :: proc(t: ^testing.T, code: [][]ir.Op, table: []u8, jump: u64, want: []u64, only_type: bool, filler := u64(0), loc := #caller_location) {
	c: Case
	case_init(&c, code, table, filler = filler)
	defer case_destroy(&c)
	r := find(t, &c, jump, loc = loc)
	defer tables.result_destroy(&r)
	testing.expectf(t, r.refusal == .None && slice.equal(r.targets, want) && r.only_type == only_type, "%v, want %x and %v", r, want, only_type, loc = loc)
	testing.expect_value(t, r.source, only_type ? facts.Source.Heuristic : .Calling_Convention, loc = loc)
	sb := strings.builder_make(context.temp_allocator)
	tables.write_note(&sb, &r, &c.arch)
	testing.expect_value(t, strings.to_string(sb), only_type ? "jump table, assumes its index is limited to its length, nothing but the type of its index may limit it" : "jump table, assumes its index is limited to its length", loc = loc)
}

// --- short ways to write operations. All of it is in the temporary allocator ---------------------

@(private = "file")
reg :: proc(id: arch.Reg_Id) -> ir.Operand { return ir.reg(id, fake_registers[id].bits) }
@(private = "file")
tmp :: proc(index: u16, bits: u8 = 8) -> ir.Operand { return {kind = .Temp, index = index, bits = bits} }
@(private = "file")
k :: proc(v: u64, bits: u8 = 8) -> ir.Operand { return ir.imm(v, bits) }
@(private = "file")
op :: proc(code: ir.Op_Code, dst, a: ir.Operand, b := ir.Operand{}, c := ir.Operand{}) -> ir.Op {
	return {code = code, dst = dst, a = a, b = b, c = c}
}
@(private = "file")
do_ops :: proc(ops: ..ir.Op) -> []ir.Op {
	if len(ops) == 0 do return make([]ir.Op, 0, context.temp_allocator)
	return slice.clone(ops, context.temp_allocator)
}
@(private = "file")
load :: proc(space: arch.Space_Id, dst, addr: ir.Operand) -> ir.Op { return {code = .Load, space = space, dst = dst, a = addr} }
@(private = "file")
branch :: proc(to: u64, on := C) -> []ir.Op { return do_ops({code = .Branch, a = reg(on), b = k(to, 16)}) }
@(private = "file")
go :: proc(to: u64) -> []ir.Op { return do_ops({code = .Jump, a = k(to, 16)}) }
@(private = "file")
jump_to :: proc(target: ir.Operand) -> ir.Op { return {code = .Jump, a = target} }
@(private = "file")
ret :: proc() -> []ir.Op { return do_ops({code = .Jump, a = reg(SP), hint = .Return}) }
@(private = "file")
nop :: proc() -> []ir.Op { return do_ops(op(.Copy, reg(K), k(0))) }
// Unlike `nop`, it leaves all that programs use as it is.
@(private = "file")
empty :: proc() -> []ir.Op { return do_ops(op(.Copy, reg(SP), reg(SP))) }
// c = reg < n
@(private = "file")
below :: proc(id: arch.Reg_Id, n: u64) -> []ir.Op {
	return do_ops(op(.Sub, tmp(0), reg(id), k(n)), op(.Carry, reg(C), tmp(0), k(8)))
}
// Jumps to the byte at TABLE + reg.
@(private = "file")
dispatch :: proc(id: arch.Reg_Id, table := TABLE) -> []ir.Op {
	return do_ops(
		op(.ZExt, tmp(0, 16), reg(id)), op(.Add, tmp(1, 16), tmp(0, 16), k(table, 16)),
		load(CODE, tmp(2), tmp(1, 16)), op(.ZExt, tmp(3, 16), tmp(2)), jump_to(tmp(3, 16)),
	)
}
@(private = "file")
code :: proc(list: ..[]ir.Op) -> [][]ir.Op { return slice.clone(list, context.temp_allocator) }

@(private = "file")
FOUR := []u8{0x16, 0x14, 0x15, 0x14, 0, 0, 0, 0}

// if (i < 4) goto *table[i]
@(private = "file")
simple :: proc() -> [][]ir.Op {
	return code(below(I, 4), branch(0x13), ret(), dispatch(I), nop(), nop(), ret())
}

// --- tests --------------------------------------------------------------------------------------

@(test)
tables_condition_or_mask :: proc(t: ^testing.T) {
	expect_targets(t, simple(), FOUR, 0x13, {0x14, 0x15, 0x16})
	// The other side of the branch.
	expect_targets(t, code(do_ops(op(.ULt, reg(C), k(3), reg(I))), branch(0x13), dispatch(I), ret(), nop(), nop(), ret()), FOUR, 0x12, {0x14, 0x15, 0x16})
	mask :: proc(m: u64) -> []ir.Op { return do_ops(op(.And, reg(I), reg(I), k(m))) }
	many := slice.concatenate([][]u8{{0x12, 0x13}, slice.clone([]u8{0..<254 = 0x14}, context.temp_allocator)}, context.temp_allocator)
	expect_targets(t, code(mask(7), dispatch(I), nop(), nop(), ret()), many, 0x11, {0x12, 0x13, 0x14})
	expect_targets(t, code(mask(1), dispatch(I), nop(), nop(), ret()), many, 0x11, {0x12, 0x13})

	// Nothing limits these, although every target would do.
	expect_refusal(t, code(nop(), dispatch(I), nop(), nop(), ret()), many, 0x11, .Unlimited)
	expect_refusal(t, code(mask(0xFE), dispatch(I), nop(), nop(), ret()), many, 0x11, .Unlimited)
	expect_refusal(t, code(mask(0xFF), dispatch(I), nop(), nop(), ret()), many, 0x11, .Unlimited)
	expect_refusal(t, code(do_ops(op(.Shl, reg(I), reg(I), k(1))), dispatch(I), nop(), nop(), ret()), many, 0x11, .Unlimited)
	expect_refusal(t, code(do_ops(op(.LShr, reg(I), reg(I), k(1))), dispatch(I), nop(), nop(), ret()), many, 0x11, .Unlimited)
	expect_refusal(t, code(do_ops(op(.Add, reg(I), reg(I), reg(I))), dispatch(I), nop(), nop(), ret()), many, 0x11, .Unlimited)
	// The low byte of a wide register is not a mask.
	expect_refusal(t, code(do_ops(op(.Copy, reg(I), reg(QL))), dispatch(I), nop(), nop(), ret()), many, 0x11, .Unlimited)
	// A condition that leaves nearly everything.
	expect_refusal(t, code(do_ops(op(.Ne, reg(C), reg(I), k(0))), branch(0x13), ret(), dispatch(I), ret()), {0..<256 = 0x14}, 0x13, .Unlimited)
	expect_refusal(t, code(below(I, 128), branch(0x13), ret(), dispatch(I), ret()), {0..<256 = 0x14}, 0x13, .Unlimited)
	expect_targets(t, code(below(I, 127), branch(0x13), ret(), dispatch(I), ret()), {0..<256 = 0x14}, 0x13, {0x14})
	// A condition about bits that the target does not use limits nothing.
	expect_refusal(t, code(do_ops(op(.Extract, reg(C), reg(Q), k(12))), branch(0x13), ret(), do_ops(op(.Copy, reg(I), reg(QL))), dispatch(I), ret()), {0..<256 = 0x15}, 0x14, .Unlimited)
	// One limited index does not limit the other.
	both := do_ops(op(.Add, tmp(0), reg(I), reg(J)), op(.ZExt, tmp(1, 16), tmp(0)), op(.Add, tmp(2, 16), tmp(1, 16), k(START, 16)), jump_to(tmp(2, 16)))
	expect_refusal(t, code(below(I, 4), branch(0x13), ret(), both), {}, 0x13, .Unlimited, filler = 300)
}

@(test)
tables_without_a_load :: proc(t: ^testing.T) {
	// The target is computed, as for a table of jumps.
	to := do_ops(op(.ZExt, tmp(0, 16), reg(I)), op(.Add, tmp(1, 16), tmp(0, 16), k(0x14, 16)), jump_to(tmp(1, 16)))
	expect_targets(t, code(below(I, 3), branch(0x13), ret(), to), {}, 0x13, {0x14, 0x15, 0x16}, filler = 2)
	expect_refusal(t, code(below(I, 4), branch(0x13), ret(), to), {}, 0x13, .Not_Lifted, filler = 2)
}

// The bits that matter include a sign that is only seen in the copies of it.
@(test)
tables_copies_of_the_sign :: proc(t: ^testing.T) {
	to := []ir.Op{op(.Add, tmp(4, 16), tmp(3, 16), k(0x11, 16)), jump_to(tmp(4, 16))}
	extended := []ir.Op{op(.SExt, tmp(0, 16), reg(I)), op(.And, tmp(1, 16), tmp(0, 16), k(0x101, 16)), op(.LShr, tmp(2, 16), tmp(1, 16), k(7)), op(.Or, tmp(5, 16), tmp(2, 16), tmp(1, 16)), op(.And, tmp(3, 16), tmp(5, 16), k(3, 16))}
	program := code(slice.concatenate([][]ir.Op{extended, to}, context.temp_allocator))
	expect_refusal(t, program, {}, 0x10, .Unlimited, filler = 4) // a mask after a calculation
	low: Case
	case_init(&low, program, {}, filler = 4)
	defer case_destroy(&low)
	list := find_once(t, &low, 0x10, any_size = true)
	defer tables.result_destroy(&list)
	testing.expectf(t, slice.equal(list.targets, []u64{0x11, 0x12, 0x13, 0x14}), "%v", list)
	// The shift copies bit 7 to bit 5.
	shifted := []ir.Op{op(.AShr, tmp(0), reg(I), k(3)), op(.And, tmp(1), tmp(0), k(0x22)), op(.LShr, tmp(2), tmp(1), k(1)), op(.ZExt, tmp(3, 16), tmp(2))}
	c: Case
	case_init(&c, code(slice.concatenate([][]ir.Op{shifted, to}, context.temp_allocator)), {}, filler = 0x20)
	defer case_destroy(&c)
	r := find_once(t, &c, 0x10, any_size = true)
	defer tables.result_destroy(&r)
	testing.expectf(t, slice.equal(r.targets, []u64{0x11, 0x12, 0x21, 0x22}), "%v", r)
	// Bit 7, and whether i + i overflows, which also needs bit 6.
	both := []ir.Op{op(.Add, tmp(0), reg(I), reg(I)), op(.Overflow, tmp(1, 1), tmp(0)), op(.Extract, tmp(2, 1), reg(I), k(7)), op(.Concat, tmp(5, 2), tmp(1, 1), tmp(2, 1)), op(.ZExt, tmp(3, 16), tmp(5, 2))}
	o: Case
	case_init(&o, code(slice.concatenate([][]ir.Op{both, to}, context.temp_allocator)), {}, filler = 4)
	defer case_destroy(&o)
	four := find_once(t, &o, 0x10, any_size = true)
	defer tables.result_destroy(&four)
	testing.expectf(t, slice.equal(four.targets, []u64{0x11, 0x12, 0x13, 0x14}), "%v", four)
}

@(test)
tables_no_jump_to_look_at :: proc(t: ^testing.T) {
	expect_refusal(t, simple(), FOUR, 0x12, .No_Jump) // a return
	expect_refusal(t, simple(), FOUR, 0x11, .No_Jump) // a branch
	expect_refusal(t, simple(), FOUR, 0x99, .No_Jump)
	constant := do_ops(op(.Add, tmp(0, 16), k(0x10, 16), k(1, 16)), jump_to(tmp(0, 16)))
	expect_refusal(t, code(constant, ret()), {}, 0x10, .Not_A_Table)
	// A branch with a computed target.
	target := do_ops(op(.And, tmp(0), reg(I), k(1)), op(.ZExt, tmp(1, 16), tmp(0)), ir.Op{code = .Branch, a = reg(C), b = tmp(1, 16)})
	expect_refusal(t, code(target, ret()), {}, 0x10, .No_Jump)

	// A jump that nothing leads to any more, as after a pass that cuts an edge.
	c: Case
	case_init(&c, simple(), FOUR)
	defer case_destroy(&c)
	entries := make(map[u64]bool, context.temp_allocator)
	entries[START] = true
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	fn := functions.build(&c.s, &c.fs, START, entries, &rs)
	fn.reads = rs
	defer functions.function_destroy(&fn)
	f, _ := ssa.build(&c.s, &fn)
	defer ssa.destroy(f)
	clear(&f.blocks[0].term.succs)
	reads: facts.Read_Set
	facts.read_set_init(&reads)
	defer facts.read_set_destroy(&reads)
	r := tables.find(f, &c.s, &c.fs, &reads, 0x13)
	testing.expect_value(t, r.refusal, tables.Refusal.No_Jump)
}

@(test)
tables_index_of_two_registers :: proc(t: ^testing.T) {
	// if (j:i < 300), as a compare with borrow
	table := make([]u8, 400, context.temp_allocator)
	slice.fill(table, 0x15)
	table[299] = 0x16
	slice.fill(table[300:], 0)
	compare := do_ops(op(.Sub, tmp(0), reg(I), k(300 & 0xFF)), op(.Carry, reg(C), tmp(0), k(8)), op(.Sub, tmp(1), reg(J), k(1), reg(C)), op(.Carry, reg(C), tmp(1), k(8)))
	to := do_ops(op(.Concat, tmp(0, 16), reg(I), reg(J)), op(.Add, tmp(1, 16), tmp(0, 16), k(TABLE, 16)), load(CODE, tmp(2), tmp(1, 16)), op(.ZExt, tmp(3, 16), tmp(2)), jump_to(tmp(3, 16)))
	expect_targets(t, code(compare, branch(0x13), ret(), to, ret(), nop(), ret()), table, 0x13, {0x15, 0x16})
	expect_refusal(t, code(compare, nop(), nop(), to, ret(), nop(), ret()), table, 0x13, .Unlimited)

	// One bit more than the limit, and the same with a mask that leaves fewer bits.
	three :: proc(mask: u64) -> []ir.Op {
		return do_ops(
			op(.And, tmp(0), reg(K), k(mask)), op(.Xor, tmp(1), reg(I), reg(J)), op(.Xor, tmp(2), tmp(1), tmp(0)), op(.And, tmp(3), tmp(2), k(0xFF)),
			op(.ULt, tmp(4, 1), tmp(3), k(4)), op(.ZExt, tmp(5, 16), tmp(4, 1)), op(.Add, tmp(6, 16), tmp(5, 16), k(0x11, 16)), jump_to(tmp(6, 16)),
		)
	}
	expect_refusal(t, code(three(1), ret(), ret()), {}, 0x10, .Too_Many_Unknowns)
	expect_refusal(t, code(three(0), ret(), ret()), {}, 0x10, .Unlimited)
}

@(test)
tables_targets_that_are_wrong :: proc(t: ^testing.T) {
	expect_refusal(t, simple(), {0x14, 0x14, 0x14, 0x99}, 0x13, .Not_Lifted)
	expect_refusal(t, code(below(I, 4), branch(0x13), ret(), dispatch(I), nop(), nil, ret()), FOUR, 0x13, .Not_Lifted)
	// The file ends inside the table, or starts there.
	expect_refusal(t, simple(), {0x14, 0x14, 0x14}, 0x13, .Unreadable)
	c: Case
	case_init(&c, simple(), {0x14, 0x14, 0x14}, base = TABLE + 1)
	defer case_destroy(&c)
	r := find(t, &c, 0x13)
	testing.expect_value(t, r.refusal, tables.Refusal.Unreadable)

	// The walk goes on behind the table, into the cases.
	inside: Case
	case_init(&inside, code(below(I, 4), branch(0x13), ret(), dispatch(I, 0x12), nop(), nop(), ret()), {0x14, 0x14, 0x14, 0x14}, base = 0x12)
	defer case_destroy(&inside)
	r = find(t, &inside, 0x13)
	testing.expect_value(t, r.refusal, tables.Refusal.Reads_Code)

	divide := do_ops(op(.And, tmp(0), reg(I), k(3)), op(.UDiv, tmp(1), k(12), tmp(0)), op(.ZExt, tmp(2, 16), tmp(1)), jump_to(tmp(2, 16)))
	expect_refusal(t, code(divide), {}, 0x10, .Not_Computed, filler = 20)
}

@(test)
tables_too_many_targets :: proc(t: ^testing.T) {
	direct :: proc(mask: u64) -> [][]ir.Op {
		return code(do_ops(op(.And, tmp(0, 16), reg(W), k(mask, 16)), op(.Add, tmp(1, 16), tmp(0, 16), k(0x12, 16)), jump_to(tmp(1, 16))))
	}
	c: Case
	case_init(&c, direct(0x0FFF), {}, filler = 0x3000)
	defer case_destroy(&c)
	r := find(t, &c, 0x10)
	defer tables.result_destroy(&r)
	testing.expectf(t, r.refusal == .None && len(r.targets) == 4096 && r.targets[0] == 0x12 && r.targets[4095] == 0x1011, "%v, %d", r.refusal, len(r.targets))
	expect_refusal(t, direct(0x1FFF), {}, 0x10, .Too_Many_Targets, filler = 0x3000)
}

@(test)
tables_how_memory_is_read :: proc(t: ^testing.T) {
	// Two bytes at once, over the end of the space, in both orders.
	wide := do_ops(op(.ZExt, tmp(0, 16), reg(I)), op(.Shl, tmp(1, 16), tmp(0, 16), k(1, 16)), op(.Add, tmp(2, 16), tmp(1, 16), k(0xFFFD, 16)), load(CODE, tmp(3, 16), tmp(2, 16)), jump_to(tmp(3, 16)))
	for big in ([]bool{false, true}) {
		c: Case
		case_init(&c, code(below(I, 2), branch(0x13), ret(), wide, nop(), nop(), ret()), big ? {0, 0x14, 0} : {0x14, 0, 0x15}, base = 0xFFFD)
		defer case_destroy(&c)
		loader.add_segment(&c.mem, {space = CODE, base = 0, data = slice.clone([]u8{big ? 0x15 : 0}), perms = {.Read}})
		if big do c.arch.spaces = fake_big_spaces[:]
		r := find(t, &c, 0x13)
		defer tables.result_destroy(&r)
		testing.expectf(t, r.refusal == .None && slice.equal(r.targets, []u64{0x14, 0x15}), "%v", r)
	}

	// The first contents of data memory are no constants, not even at a constant address.
	c: Case
	fixed := do_ops(load(DATA, tmp(0), k(TABLE, 16)), op(.And, tmp(1), tmp(0), k(3)), op(.ZExt, tmp(2, 16), tmp(1)), op(.Add, tmp(3, 16), tmp(2, 16), k(0x11, 16)), jump_to(tmp(3, 16)))
	case_init(&c, code(fixed, nop(), nop(), nop(), ret()), {})
	defer case_destroy(&c)
	loader.add_segment(&c.mem, {space = DATA, base = TABLE, data = slice.clone([]u8{1}), perms = {.Read}})
	r := find(t, &c, 0x10)
	defer tables.result_destroy(&r)
	testing.expectf(t, slice.equal(r.targets, []u64{0x11, 0x12, 0x13, 0x14}), "%v", r)
}

@(test)
tables_conditions_that_do_not_count :: proc(t: ^testing.T) {
	SAME := []u8{0..<256 = 0x16}
	// Both sides meet before the jump.
	expect_refusal(t, code(below(I, 4), branch(0x13), nop(), dispatch(I), ret(), ret(), ret()), SAME, 0x13, .Unlimited)
	// Both sides are the same edge from the start.
	expect_refusal(t, code(below(I, 4), branch(0x12), dispatch(I), ret(), ret(), ret(), ret()), SAME, 0x12, .Unlimited)
	// Another way leads to the good side: c is tested first, and goes there without the check.
	expect_refusal(t, code(branch(0x14), below(I, 4), branch(0x14), ret(), dispatch(I), ret(), ret()), SAME, 0x14, .Unlimited)
	// It leads there from behind the jump's block, which can only be after the check.
	expect_targets(t, code(below(I, 4), branch(0x13), ret(), dispatch(I), go(0x13), nop(), ret()), {0x14, 0x15, 0x14, 0x16}, 0x13, {0x14, 0x15, 0x16})
	// It is about something else.
	expect_refusal(t, code(below(J, 4), branch(0x13), ret(), dispatch(I), ret(), ret(), ret()), SAME, 0x13, .Unlimited)
	either := do_ops(op(.Add, tmp(0), reg(I), reg(J)), op(.ULt, reg(C), tmp(0), k(4)))
	expect_refusal(t, code(either, branch(0x13), ret(), dispatch(I), ret(), ret(), ret()), SAME, 0x13, .Unknown_Condition)
	// So also with a mask: which of the 4 there are is up to j. If both ways go on, the condition says nothing.
	only := do_ops(op(.And, tmp(0), reg(I), k(3)), op(.ZExt, tmp(1, 16), tmp(0)), op(.Add, tmp(2, 16), tmp(1, 16), k(0x13, 16)), jump_to(tmp(2, 16)))
	expect_targets(t, code(either, branch(0x12), only, nop(), nop(), nop(), ret()), {}, 0x12, {0x13, 0x14, 0x15, 0x16})
	expect_weaker(t, code(either, branch(0x13), go(0x18), only, nop(), nop(), nop(), nop(), ret()), {}, 0x13, {0x13, 0x14, 0x15, 0x16}, {0x11})
	// Two together, one after the other.
	expect_targets(t, code(below(I, 4), branch(0x13), ret(), do_ops(op(.ULt, reg(C), k(1), reg(I))), branch(0x16), ret(), dispatch(I), ret(), ret()), {0x99, 0x99, 0x17, 0x18, 0x99}, 0x16, {0x17, 0x18})
	expect_refusal(t, code(below(I, 4), branch(0x13), ret(), do_ops(op(.ULt, reg(C), k(8), reg(I))), branch(0x16), ret(), dispatch(I), ret(), ret()), SAME, 0x16, .No_Values)
	// Both use one sum.
	add := do_ops(op(.Add, reg(I), reg(I), k(1)))
	expect_targets(t, code(add, below(I, 4), branch(0x14), ret(), do_ops(op(.ULt, reg(C), k(1), reg(I))), branch(0x17), ret(), dispatch(I), ret(), ret()), {0x99, 0x99, 0x18, 0x19, 0x99}, 0x17, {0x18, 0x19})
	// The second one reads the table, too, which only the first one keeps inside the file.
	looks := do_ops(op(.ZExt, tmp(0, 16), reg(I)), op(.Add, tmp(1, 16), tmp(0, 16), k(TABLE, 16)), load(CODE, tmp(2), tmp(1, 16)), op(.ULt, reg(C), tmp(2), k(0x99)))
	expect_targets(t, code(below(I, 4), branch(0x13), ret(), looks, branch(0x16), ret(), dispatch(I), ret(), ret()), {0x18, 0x99, 0x17, 0x99}, 0x16, {0x17, 0x18})
}

// if (i < 8) goto *first[i]; and in the case of 2 to 4: goto *second[i - 2]
@(test)
tables_case_of_another_switch :: proc(t: ^testing.T) {
	look :: proc(t: ^testing.T, value: arch.Reg_Id, before: []ir.Op, loc := #caller_location) -> tables.Result {
		c: Case
		table := []u8{0x17, 0x17, 0x15, 0x15, 0x15, 0x17, 0x17, 0x17, 0x17, 0x18, 0x19, 0x1A, 0x1A, 0x1A, 0x1A, 0x1A}
		case_init(&c, code(below(I, 8), branch(0x13), ret(), before, dispatch(value), nop(), dispatch(I, TABLE + 6), ret(), ret(), ret(), ret()), table)
		defer case_destroy(&c)
		_, err := facts.add(&c.fs, facts.make_key(.Jump_Targets, facts.code(0x14)), facts.Targets{addrs = {0x15, 0x17}, complete = true}, .Proven)
		testing.expect_value(t, err, facts.Error.None)
		return find(t, &c, 0x16, loc = loc)
	}
	r := look(t, I, nop())
	defer tables.result_destroy(&r)
	testing.expectf(t, r.refusal == .None && slice.equal(r.targets, []u64{0x17, 0x18, 0x19}), "%v", r)
	// goto *first[i ^ v] says something about i, too, but nobody knows v. That i < 8 is the limit then: second[-2] to second[5].
	unknown := look(t, K, do_ops(op(.ZExt, tmp(0), reg(V)), op(.Xor, reg(K), reg(I), tmp(0))))
	defer tables.result_destroy(&unknown)
	testing.expectf(t, slice.equal(unknown.targets, []u64{0x17, 0x18, 0x19, 0x1A}) && slice.equal(unknown.left_out, []u64{0x14}), "%v", unknown)
	// goto *first[v] has nothing to do with i.
	other := look(t, K, do_ops(op(.ZExt, reg(K), reg(V))))
	defer tables.result_destroy(&other)
	testing.expectf(t, other.refusal == .Not_Lifted || other.refusal == .None && len(other.targets) == 4, "%v", other)
}

// i < j or the like, which nobody can try out. The other checks have to limit the table.
@(test)
tables_checks_that_are_left_out :: proc(t: ^testing.T) {
	table := make([]u8, 0x2000, context.temp_allocator)
	for &v, i in table do v = 0x60 + u8(i % 16)
	FULL := []u64{0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F}
	compare :: proc(c: ir.Op_Code, a, b: arch.Reg_Id) -> []ir.Op { return do_ops(op(c, reg(C), reg(a), reg(b))) }
	i_j, to := compare(.ULt, I, J), dispatch(I)
	mask_7 := do_ops(op(.And, reg(I), reg(I), k(7)))
	look :: proc(t: ^testing.T, table: []u8, jump: u64, want, left_out: []u64, note: string, program: ..[]ir.Op, given: []Given = {}, loc := #caller_location) {
		expect_weaker(t, code(..program), table, jump, want, left_out, note = note, given = given, filler = 0x80, loc = loc)
	}
	refused :: proc(t: ^testing.T, table: []u8, jump: u64, program: ..[]ir.Op, loc := #caller_location) {
		expect_refusal(t, code(..program), table, jump, .Unknown_Condition, filler = 0x80, loc = loc)
	}
	AT_11, AT_14 :: ", leaves out the check at 0x0011", ", leaves out the check at 0x0014"

	// In both orders, and with a mask before or behind it.
	look(t, table, 0x16, FULL[:4], {0x11}, AT_11, i_j, branch(0x13), ret(), below(I, 4), branch(0x16), ret(), to)
	look(t, table, 0x16, FULL[:4], {0x14}, AT_14, below(I, 4), branch(0x13), ret(), i_j, branch(0x16), ret(), to)
	look(t, table, 0x14, FULL[:8], {0x11}, AT_11, i_j, branch(0x13), ret(), mask_7, to)
	look(t, table, 0x14, FULL[:8], {0x12}, ", leaves out the check at 0x0012", mask_7, i_j, branch(0x14), ret(), to)
	// It also takes something out if it is no check of the length.
	look(t, table, 0x16, FULL[:4], {0x11}, AT_11, compare(.Ne, I, J), branch(0x13), ret(), below(I, 4), branch(0x16), ret(), to)
	// All others count, not only the one that is the limit.
	look(t, table, 0x19, {0x60, 0x61, 0x63}, {0x14}, AT_14, do_ops(op(.Ne, reg(C), reg(I), k(2))), branch(0x13), ret(), i_j, branch(0x16), ret(), below(I, 4), branch(0x19), ret(), to)

	// Nothing else is a limit. Then the first reason stays: it is what is missing.
	refused(t, table, 0x13, i_j, branch(0x13), ret(), to)
	refused(t, table, 0x16, i_j, branch(0x13), ret(), below(I, 128), branch(0x16), ret(), to)
	refused(t, table, 0x16, i_j, branch(0x13), ret(), below(J, 4), branch(0x16), ret(), to)
	refused(t, table, 0x16, i_j, branch(0x13), ret(), do_ops(op(.And, tmp(0), reg(I), k(0x81)), op(.Eq, reg(C), tmp(0), k(1))), branch(0x16), ret(), to)

	// A check of j alone has nothing to do with the index, whatever is known about i and j.
	look(t, table, 0x19, FULL[:4], {0x11}, AT_11, i_j, branch(0x13), ret(), below(J, 9), branch(0x16), ret(), below(I, 4), branch(0x19), ret(), to)

	// It brings in no bits. With all of q, there would be too many, and that bit 12 is 1 would be a condition.
	low := do_ops(op(.Copy, reg(I), reg(QL)))
	q_j := do_ops(op(.ZExt, tmp(0, 64), reg(J)), op(.ULt, reg(C), tmp(0, 64), reg(Q)))
	bit_12 := do_ops(op(.Extract, reg(C), reg(Q), k(12)))
	look(t, table, 0x1A, FULL[:4], {0x11}, AT_11, q_j, branch(0x13), ret(), bit_12, branch(0x16), ret(), low, below(I, 4), branch(0x1A), ret(), to)
	// A check that is used does bring them in, and then one of these with j is left out, too.
	q_13 := do_ops(op(.Extract, tmp(0, 13), reg(Q), k(0)), op(.ULt, reg(C), tmp(0, 13), k(4, 13)))
	high_j := do_ops(op(.Extract, tmp(0, 4), reg(Q), k(9)), op(.ZExt, tmp(1), tmp(0, 4)), op(.ULt, reg(C), tmp(1), reg(J)))
	look(t, table, 0x17, FULL[:4], {0x11}, AT_11, high_j, branch(0x13), ret(), q_13, branch(0x16), ret(), low, to)
	look(t, table, 0x17, FULL[:4], {0x14}, AT_14, q_13, branch(0x13), ret(), high_j, branch(0x16), ret(), low, to)
	look(t, table, 0x17, FULL[:4], {0x14}, AT_14, q_13, branch(0x13), ret(), q_j, branch(0x16), ret(), low, to)
	expect_targets(t, code(high_j, branch(0x13), ret(), below(QL, 4), branch(0x16), ret(), low, to), table, 0x17, FULL[:4], filler = 0x80)

	// n:i < 4 is a check of i if n is 0, which only the attempt with assumptions knows. Whoever leaves it out before that gets the 8 of the mask.
	masked := indexed(tmp(1, 16), op(.And, tmp(0), reg(I), k(7)), op(.ZExt, tmp(1, 16), tmp(0)))
	with_n := do_ops(op(.Sub, tmp(0), reg(I), k(4)), op(.Carry, tmp(1, 1), tmp(0), k(8)), op(.Sub, tmp(2), reg(N), k(0), tmp(1, 1)), op(.Carry, reg(C), tmp(2), k(8)))
	look(t, table, 0x16, FULL[:4], {0x11}, AT_ENTRY + AT_11, i_j, branch(0x13), ret(), with_n, branch(0x16), ret(), masked)
	look(t, table, 0x16, FULL[:4], {0x14}, AT_ENTRY + AT_14, with_n, branch(0x13), ret(), i_j, branch(0x16), ret(), masked)
	// The same for one that only looks as if j mattered: i < 4 + (j & n)
	j_and_n := do_ops(op(.And, tmp(0), reg(J), reg(N)), op(.Add, tmp(1), tmp(0), k(4)), op(.ULt, reg(C), reg(I), tmp(1)))
	look(t, table, 0x16, FULL[:4], {0x14}, AT_ENTRY + AT_14, j_and_n, branch(0x13), ret(), i_j, branch(0x16), ret(), masked)
	// i < j + n is left out with n as without it. Nothing that is used needs n then, so nobody has to know about it.
	plus_n := do_ops(op(.Add, tmp(0), reg(J), reg(N)), op(.ULt, reg(C), reg(I), tmp(0)))
	look(t, table, 0x13, FULL[:8], {0x11}, AT_11, plus_n, branch(0x13), ret(), masked)
	look(t, table, 0x16, FULL[:4], {0x11}, AT_11, plus_n, branch(0x13), ret(), below(I, 4), branch(0x16), ret(), to)
	// If it works without n = 0, too, that is only assumed for a shorter list.
	either_n := indexed(tmp(3, 16), op(.And, tmp(0), reg(I), k(1)), op(.And, tmp(1), reg(N), k(2)), op(.Or, tmp(2), tmp(0), tmp(1)), op(.ZExt, tmp(3, 16), tmp(2)))
	look(t, table, 0x13, FULL[:2], {0x11}, AT_ENTRY + AT_11, i_j, branch(0x13), ret(), either_n)
	look(t, table, 0x13, FULL[2:4], {0x11}, ", n = 2" + AT_11, i_j, branch(0x13), ret(), either_n, given = {{facts.function(START, facts.register_loc(N)), 2, .User}})
	same_n := indexed(tmp(3, 16), op(.And, tmp(0), reg(I), k(3)), op(.And, tmp(1), reg(N), k(2)), op(.Or, tmp(2), tmp(0), tmp(1)), op(.ZExt, tmp(3, 16), tmp(2)))
	look(t, table, 0x13, FULL[:4], {0x11}, AT_11, i_j, branch(0x13), ret(), same_n)
	// (i & 3) + (j & n & 1) * 4: only if n can be anything, j is a part of the index, and (i & 3) < (j & 3) a check that can be used. Of the two lists
	// that have an entry which the other one does not have, the one counts that assumes nothing and leaves out less.
	with_j := indexed(tmp(6, 16), op(.And, tmp(0), reg(N), k(1)), op(.And, tmp(1), reg(J), k(1)), op(.And, tmp(5), tmp(0), tmp(1)), op(.Shl, tmp(2), tmp(5), k(2)), op(.And, tmp(3), reg(I), k(3)), op(.Or, tmp(4), tmp(2), tmp(3)), op(.ZExt, tmp(6, 16), tmp(4)))
	low_of_j := do_ops(op(.And, tmp(0), reg(I), k(3)), op(.And, tmp(1), reg(J), k(3)), op(.ULt, reg(C), tmp(0), tmp(1)))
	look(t, table, 0x16, {0x60, 0x61, 0x62, 0x64, 0x65, 0x66}, {0x11}, AT_11, compare(.ULt, I, K), branch(0x13), ret(), low_of_j, branch(0x16), ret(), with_j)
	// What a call leaves in n is not assumed if the function does not follow the convention. Then n is something else like j.
	look(t, table, 0x14, FULL[:8], {0x12}, ", leaves out the check at 0x0012", call_far(), with_n, branch(0x14), ret(), masked, given = {{facts.function(START, facts.register_loc(N)), 1, .User}})
	look(t, table, 0x14, FULL[:4], {}, AFTER, call_far(), with_n, branch(0x14), ret(), masked)

	// What j or n is made from does not matter, as long as it is not the index. If it is, there is no list: see tables_conditions_on_derived_values.
	from_memory := do_ops(load(DATA, tmp(0), k(0x20, 16)), op(.ULt, reg(C), reg(I), tmp(0)))
	look(t, table, 0x16, FULL[:4], {0x11}, AT_11, from_memory, branch(0x13), ret(), below(I, 4), branch(0x16), ret(), to)
	at_i := do_ops(op(.ZExt, tmp(0, 16), reg(I)), load(DATA, tmp(1), tmp(0, 16)), op(.ULt, reg(C), reg(I), tmp(1)))
	refused(t, table, 0x16, at_i, branch(0x13), ret(), below(I, 4), branch(0x16), ret(), to)
	refused(t, table, 0x19, i_j, branch(0x13), ret(), at_i, branch(0x16), ret(), below(I, 4), branch(0x19), ret(), to)
	// A computed index, with a check of it and one of a part of it.
	look(t, table, 0x17, FULL[:12], {0x12}, ", leaves out the check at 0x0012", sum_of_two(), compare(.ULt, I, K), branch(0x14), ret(), below_16(12), branch(0x17), ret(), indexed(reg(W)))

	// Several, by their addresses, and no more than 8.
	for count in ([]int{3, 8, 9, 12}) {
		program := make([dynamic][]ir.Op, context.temp_allocator)
		left_out := make([dynamic]u64, context.temp_allocator)
		note := strings.builder_make(context.temp_allocator)
		strings.write_string(&note, ", leaves out the checks at")
		for i in 0 ..< count {
			here := START + u64(len(program))
			append(&program, i_j, branch(here + 3), ret())
			append(&left_out, here + 1)
			if i < 8 do fmt.sbprintf(&note, i == 0 ? " 0x%04x" : ", 0x%04x", here + 1)
		}
		if count > 8 do fmt.sbprintf(&note, " and %d more", count - 8)
		append(&program, mask_7, to)
		look(t, table, START + u64(len(program)) - 1, FULL[:8], left_out[:], strings.to_string(note), ..program[:])
	}
}

// `x > 0` for a signed byte ends the table where the type ends, and `x < 10` where the programmer wants it to. Only the source and the note differ.
@(test)
tables_end_of_the_type :: proc(t: ^testing.T) {
	// Each entry is the number of its slot, so the list shows which there are.
	SLOTS :: u64(0x100)
	table := make([]u8, 0x2000, context.temp_allocator)
	for &v, i in table do v = u8(i)
	wide := make([]u8, 0x2000, context.temp_allocator)
	for &v, i in wide do v = 0x60 + u8(i % 16)
	// The targets for the numbers from `first` to `last`, which can go over 255. The byte is made a target by adding SLOTS.
	numbers :: proc(first, last: int) -> []u64 {
		list := make([dynamic]u64, context.temp_allocator)
		for i in first ..= last do append(&list, SLOTS + u64(i) & 255)
		slice.sort(list[:])
		return list[:]
	}
	at :: proc(index: ir.Operand) -> []ir.Op {
		return do_ops(op(.ZExt, tmp(20, 16), index), op(.Add, tmp(21, 16), tmp(20, 16), k(TABLE, 16)), load(CODE, tmp(22), tmp(21, 16)), op(.ZExt, tmp(23, 16), tmp(22)), op(.Add, tmp(24, 16), tmp(23, 16), k(SLOTS, 16)), jump_to(tmp(24, 16)))
	}
	look :: proc(t: ^testing.T, table: []u8, first, last: int, only_type: bool, index: []ir.Op, checks: ..[]ir.Op, jump: []ir.Op = nil, loc := #caller_location) {
		program := make([dynamic][]ir.Op, context.temp_allocator)
		append(&program, index)
		for c in checks do append(&program, c, branch(START + u64(len(program)) + 3), ret())
		append(&program, jump == nil ? at(reg(J)) : jump)
		expect_end(t, code(..program[:]), table, START + u64(len(program)) - 1, numbers(first, last), only_type, filler = 2 * SLOTS, loc = loc)
	}
	x := reg(J)
	c := reg(C)
	is :: proc(ops: ..ir.Op) -> []ir.Op { return do_ops(..ops) }
	not :: proc(n: u64) -> []ir.Op { return do_ops(op(.Ne, reg(C), reg(J), k(n))) }
	above_minus_1, not_negative := is(op(.SLt, c, k(0xFF), x)), is(op(.SLe, c, k(0), x))
	// (int8_t)(x + n) >= 0
	sign_of_sum :: proc(n: u64) -> []ir.Op { return do_ops(op(.Add, tmp(0), reg(J), k(n)), op(.SLe, reg(C), k(0), tmp(0))) }
	// The bits `mask` of n * x + m are not 0, or are `n`, in 16 bits
	bits_of :: proc(factor, plus, mask, n: u64) -> []ir.Op {
		return do_ops(op(.ZExt, tmp(0, 16), reg(J)), op(.Mul, tmp(1, 16), tmp(0, 16), k(factor, 16)), op(.Add, tmp(2, 16), tmp(1, 16), k(plus, 16)), op(.And, tmp(3, 16), tmp(2, 16), k(mask, 16)), op(.Eq, reg(C), tmp(3, 16), k(n, 16)))
	}
	// The index is j itself, or a sum of which nothing else is known.
	for index in ([][]ir.Op{nop(), do_ops(op(.Add, reg(J), reg(I), reg(QL)))}) {
		// One check, or an exclusion with a check of the sign
		look(t, table, 1, 127, true, index, is(op(.SLt, c, k(0), x)))
		look(t, table, 32, 127, true, index, is(op(.SLe, c, k(32), x)))
		look(t, table, 128, 155, true, index, is(op(.SLt, c, x, k(0x9C)))) // x < -100
		look(t, table, 201, 255, true, index, is(op(.ULt, c, k(200), x)))
		look(t, table, 1, 127, true, index, not_negative, not(0))
		look(t, table, 0, 126, true, index, not_negative, not(127))
		look(t, table, 1, 127, true, index, not(0), above_minus_1)
		// The same for an unsigned byte is 128 <= x < 156. Both numbers are chosen then.
		look(t, table, 128, 155, false, index, is(op(.ULe, c, k(128), x)), below(J, 156))
		look(t, table, 128, 155, false, index, below(J, 156), is(op(.ULe, c, k(128), x)))
		look(t, table, 128, 155, true, index, is(op(.SLt, c, x, k(0))), is(op(.SLt, c, x, k(0x9C))))
		// Without x != 0 and the like, half or more would be left, also if somebody has chosen the end.
		look(t, table, 2, 128, true, index, below(J, 129), not(0), not(1))
		look(t, table, 2, 128, true, index, is(op(.ULe, c, k(2), x)), below(J, 130), not(129))
		// The sign of x + 1 and of x - 1. The end is that of x + 1.
		look(t, table, 1, 126, true, index, sign_of_sum(1), sign_of_sum(0xFF))
		// Bits that are lost, and a square: 256 <= x + 100, 1024 <= 5 * x, 32768 <= x * x
		look(t, table, 156, 255, true, index, bits_of(1, 100, 0x100, 0x100))
		look(t, table, 205, 255, true, index, bits_of(5, 0, 0x400, 0x400))
		look(t, table, 182, 255, true, index, is(op(.ZExt, tmp(0, 16), x), op(.Mul, tmp(1, 16), tmp(0, 16), tmp(0, 16)), op(.SLt, c, tmp(1, 16), k(0, 16))))
		// A known limit: 256 <= 3 * x < 512 has no end of a type.
		look(t, table, 86, 170, false, index, bits_of(3, 0, 0x300, 0x100))

		// With a second check that is a limit, in both orders, the end is chosen. An exclusion makes no difference, also at the end.
		for second in ([][]ir.Op{is(op(.SLt, c, k(0), x)), not_negative}) {
			first := second[0].code == .SLt ? 1 : 0
			look(t, table, first, 9, false, index, second, is(op(.SLt, c, x, k(10))))
			look(t, table, first, 9, false, index, is(op(.SLt, c, x, k(10))), second)
			look(t, table, first, 8, false, index, not(9), second, is(op(.SLt, c, x, k(10))))
		}
		look(t, table, 0, 126, false, index, below(J, 127))
		look(t, table, 0, 8, false, index, not(9), below(J, 10))
		look(t, table, 5, 14, false, index, is(op(.Sub, tmp(0), x, k(5)), op(.ULt, c, tmp(0), k(10))))
		// These go from below 0 to above it. With x as an unsigned index, that would be both ends of the table.
		at_signed := at(x)
		at_signed[0], at_signed[1] = op(.SExt, tmp(20, 16), x), op(.Add, tmp(21, 16), tmp(20, 16), k(TABLE + 0x100, 16))
		look(t, table, 247, 259, false, index, is(op(.SLt, c, k(0xF6), x)), is(op(.SLt, c, x, k(4))), jump = at_signed)
		look(t, table, 252, 259, false, index, is(op(.Add, tmp(0), x, k(4)), op(.ULt, c, tmp(0), k(8))), jump = at_signed)
		look(t, table, 1, 9, false, index, sign_of_sum(0xFF), below(J, 10)) // only the begin is that of a sign
		// x - 32 < 96: the end is the highest signed number for x, but not for x - 32. It counts if that is what the jump uses.
		minus_32 := is(op(.Sub, tmp(0), x, k(32)), op(.Copy, reg(K), tmp(0)), op(.ULt, c, tmp(0), k(96)))
		look(t, table, 0, 95, false, index, minus_32, jump = at(reg(K)))
		look(t, table, 32, 127, true, index, minus_32)
		// k = x - 1, and k is the index. Only checks of k say where it ends, but those of x still say what is left.
		k_is := is(op(.Sub, reg(K), x, k(1)))
		at_k := at(reg(K))
		k_above_0, k_below_100 := is(op(.SLt, c, k(0), reg(K))), is(op(.SLt, c, reg(K), k(100)))
		x_above_0, not_200 := is(op(.SLt, c, k(0), x)), not(200)
		look(t, table, 1, 127, true, index, k_is, k_above_0, jump = at_k)
		look(t, table, 1, 127, true, index, k_is, not_200, k_above_0, jump = at_k)
		look(t, table, 1, 127, true, index, k_is, k_above_0, not_200, jump = at_k)
		look(t, table, 0, 99, false, index, k_is, k_below_100, x_above_0, jump = at_k)
		look(t, table, 0, 99, false, index, k_is, x_above_0, k_below_100, jump = at_k)
		look(t, table, 1, 58, false, index, k_is, k_above_0, below(J, 60), jump = at_k)
		look(t, table, 128, 155, true, index, k_is, is(op(.SLt, c, reg(K), k(0x9C))), jump = at_k) // k < -100
		look(t, table, 1, 127, true, index, k_is, not(129), k_above_0, jump = at_k) // that takes k = 128 away, which is no end
		// k = x ^ 0x55. k < 10 leaves gaps in x, so for x alone there is only x >= 64, with the end of the type.
		look(t, table, 0, 9, false, index, is(op(.Xor, reg(K), x, k(0x55))), is(op(.ULt, c, reg(K), k(10))), is(op(.SLe, c, k(64), x)), jump = at_k)
		// A known limit: k is checked, but x is used.
		look(t, table, 2, 128, false, index, k_is, k_above_0)
	}
	// k = x - 10, and a check of its carry is x < 10. The index is k + 10. For k it ends at 255, and nobody can tell that from 4 bytes that end at -1.
	at_x := slice.concatenate([][]ir.Op{{op(.Add, tmp(25), reg(K), k(10))}, at(tmp(25))}, context.temp_allocator)
	look(t, table, 0, 9, true, nop(), is(op(.Sub, tmp(0), x, k(10)), op(.Copy, reg(K), tmp(0)), op(.Carry, c, tmp(0), k(8))), jump = at_x)
	// k = x ^ 3, and (k ^ 3) < 10 leaves gaps in k, but that is x < 10. The end is that of k: 11.
	expect_end(t, code(is(op(.Xor, reg(K), x, k(3))), is(op(.Xor, tmp(0), reg(K), k(3)), op(.ULt, c, tmp(0), k(10))), branch(0x14), ret(), at(reg(K))), table, 0x14, slice.concatenate([][]u64{numbers(0, 7), numbers(10, 11)}, context.temp_allocator), false, filler = 2 * SLOTS)
	// k = x - 1, and only some bits of k are checked. The row is that of k all the same: these end at 127, though that is 128 for x. 8 <= k < 16 is an end.
	some_of_k :: proc(mask: u64, code: ir.Op_Code, n: u64) -> []ir.Op { return do_ops(op(.And, tmp(0), reg(K), k(mask)), op(code, reg(C), k(n), tmp(0))) }
	k_is, at_k := is(op(.Sub, reg(K), x, k(1))), at(reg(K))
	look(t, table, 8, 127, true, k_is, some_of_k(0xF8, .SLt, 0), jump = at_k)
	look(t, table, 64, 127, true, k_is, some_of_k(0xFE, .SLe, 64), jump = at_k)
	look(t, table, 8, 15, false, k_is, some_of_k(0xF8, .Eq, 8), jump = at_k)
	look(t, table, 8, 99, false, k_is, some_of_k(0xF8, .SLt, 0), is(op(.SLt, c, reg(K), k(100))), jump = at_k)
	// Also if the check of k would be an end.
	look(t, table, 0, 9, true, k_is, is(op(.ULt, tmp(0, 1), reg(K), k(10)), op(.Ne, tmp(1, 1), x, k(200)), op(.And, c, tmp(0, 1), tmp(1, 1))), jump = at_k)
	// x < 128 && x >= 47 && x < 129. The checks are looked at from the jump back. If the last two alone are a limit, the end is that of x < 129.
	below_type, at_least_47, below_129 := below(J, 128), is(op(.ULe, c, k(47), x)), below(J, 129)
	look(t, table, 47, 127, false, nop(), below_type, at_least_47, below_129)
	look(t, table, 47, 127, true, nop(), below_129, at_least_47, below_type)
	not_k := is(op(.Ne, c, x, reg(K)))
	expect_weaker(t, code(not_k, branch(0x13), ret(), below_type, branch(0x16), ret(), at_least_47, branch(0x19), ret(), below_129, branch(0x1C), ret(), at(x)), table, 0x1C, numbers(47, 127), {0x11}, filler = 2 * SLOTS)
	expect_refusal(t, code(not_k, branch(0x13), ret(), below_129, branch(0x16), ret(), at_least_47, branch(0x19), ret(), below_type, branch(0x1C), ret(), at(x)), table, 0x1C, .Unknown_Condition, filler = 2 * SLOTS)
	// (k > 0) & (x != 200) in one: more than k, and not a carry of it. That is no check of k alone, so nobody knows where it ends k.
	look(t, table, 1, 127, true, k_is, is(op(.SLt, tmp(0, 1), k(0), reg(K)), op(.Ne, tmp(1, 1), x, k(200)), op(.And, c, tmp(0, 1), tmp(1, 1))), jump = at_k)
	// table[(uint8_t)(2 * x)], an index of 7 bits. Its highest one is not the sign of x, so 63 is a number like any other.
	doubled :: proc(first, last: int) -> []u64 {
		list := make([]u64, last - first + 1, context.temp_allocator)
		for &v, i in list do v = SLOTS + 2 * u64(first + i)
		return list
	}
	in_2x :: proc(t: ^testing.T, table: []u8, first, last: int, only_type: bool, checks: ..[]ir.Op, loc := #caller_location) {
		program := make([dynamic][]ir.Op, context.temp_allocator)
		for check in checks do append(&program, check, branch(START + u64(len(program)) + 3), ret())
		append(&program, at(tmp(25)))
		program[len(program) - 1] = slice.concatenate([][]ir.Op{{op(.Add, tmp(25), reg(J), reg(J))}, program[len(program) - 1]}, context.temp_allocator)
		expect_end(t, code(..program[:]), table, START + u64(len(program)) - 1, doubled(first, last), only_type, filler = 2 * SLOTS, loc = loc)
	}
	sign_of_2x := is(op(.Add, tmp(0), x, x), op(.SLe, c, k(0), tmp(0)))
	in_2x(t, table, 32, 63, false, is(op(.Sub, tmp(0), x, k(32)), op(.ULt, c, tmp(0), k(32))))
	in_2x(t, table, 64, 80, false, is(op(.Sub, tmp(0), x, k(64)), op(.ULt, c, tmp(0), k(17))))
	// The sign ends it. x < 100 turns 64 + 128 away, but not 64. And 2 * x != 126 takes one entry away, though that are two numbers.
	in_2x(t, table, 5, 63, true, is(op(.ULe, c, k(5), x)), below(J, 100), sign_of_2x)
	in_2x(t, table, 0, 62, true, below(J, 200), sign_of_2x, is(op(.Add, tmp(0), x, x), op(.Ne, c, tmp(0), k(126))))

	// Two tables, one with a limit from the type and one with a real one: the note is about both.
	same := slice.clone([]u8{0 ..< 0x400 = 0x60}, context.temp_allocator)
	entry :: proc(id: arch.Reg_Id, n: u16) -> []ir.Op { return do_ops(op(.ZExt, tmp(n, 16), reg(id)), op(.Add, tmp(n + 1, 16), tmp(n, 16), k(TABLE + u64(n) * 0x40, 16)), load(CODE, tmp(n + 2), tmp(n + 1, 16))) }
	for ids in ([][2]arch.Reg_Id{{J, K}, {K, J}}) {
		two := slice.concatenate([][]ir.Op{entry(ids[0], 0), entry(ids[1], 4), {op(.And, tmp(8), tmp(2), tmp(6)), op(.ZExt, tmp(9, 16), tmp(8)), jump_to(tmp(9, 16))}}, context.temp_allocator)
		expect_end(t, code(is(op(.SLt, c, k(0), x)), branch(0x13), ret(), below(K, 10), branch(0x16), ret(), two), same, 0x16, {0x60}, true, filler = 0x100)
		expect_end(t, code(below(J, 9), branch(0x13), ret(), below(K, 10), branch(0x16), ret(), two), same, 0x16, {0x60}, false, filler = 0x100)
	}

	// table_1[x] and table_2[x - 1], behind x - 1 > 0. The end of the second one is that of the type.
	for ids in ([][2]arch.Reg_Id{{J, K}, {K, J}}) {
		two := slice.concatenate([][]ir.Op{entry(ids[0], 0), entry(ids[1], 4), {op(.And, tmp(8), tmp(2), tmp(6)), op(.ZExt, tmp(9, 16), tmp(8)), jump_to(tmp(9, 16))}}, context.temp_allocator)
		expect_end(t, code(is(op(.Sub, reg(K), x, k(1)), op(.SLt, c, k(0), reg(K))), branch(0x13), ret(), two), same, 0x13, {0x60}, true, filler = 0x100)
	}

	// i with its sign in w, as an int. Only i ends it, whatever number w is compared with: there is no 128 to 199.
	signed := is(op(.SExt, tmp(0, 16), reg(I)), op(.Extract, tmp(1), tmp(0, 16), k(8)), op(.Concat, reg(W), reg(I), tmp(1)))
	from :: proc(first, n: u64) -> []u64 {
		list := make([]u64, min(n, 16), context.temp_allocator)
		for &v, i in list do v = 0x60 + (first + u64(i)) % 16
		slice.sort(list)
		return list
	}
	w_above_0 := is(op(.SLt, reg(C), k(0, 16), reg(W)))
	w_below :: proc(n: u64) -> []ir.Op { return do_ops(op(.SLt, reg(C), reg(W), k(n, 16))) }
	in_w :: proc(t: ^testing.T, table: []u8, want: []u64, only_type: bool, checks: ..[]ir.Op, loc := #caller_location) {
		program := make([dynamic][]ir.Op, context.temp_allocator)
		append(&program, checks[0])
		for check in checks[1:] do append(&program, check, branch(START + u64(len(program)) + 3), ret())
		append(&program, indexed(reg(W)))
		expect_end(t, code(..program[:]), table, START + u64(len(program)) - 1, want, only_type, filler = 0x100, loc = loc)
	}
	in_w(t, wide, from(1, 127), true, signed, w_above_0)
	in_w(t, wide, from(1, 127), true, signed, w_above_0, w_below(200))
	in_w(t, wide, from(1, 11), false, signed, w_above_0, w_below(12))
	// The numbers below 0 are far from the end, though they come soon after it as numbers without a sign.
	in_w(t, wide, from(2, 126), true, signed, is(op(.ULt, reg(C), reg(W), k(0x7FFF, 16))), is(op(.ULe, reg(C), k(2, 16), reg(W))))
	in_w(t, wide, from(2, 9), false, signed, is(op(.ULt, reg(C), reg(W), k(11, 16))), is(op(.ULe, reg(C), k(2, 16), reg(W))))
	// Checks of i and of w: what is left is that of both, and the end is that of its own check.
	i_above_0 := is(op(.SLt, reg(C), k(0), reg(I)))
	in_w(t, wide, from(1, 99), false, signed, i_above_0, w_below(100))
	in_w(t, wide, from(1, 127), true, signed, i_above_0, w_below(200))
	// Between 127 and 0xFF80 there is nothing, so the second check is one of the sign.
	in_w(t, wide, from(32, 96), true, signed, is(op(.ULt, reg(C), k(31, 16), reg(W))), is(op(.ULt, reg(C), reg(W), k(0xFF80, 16))))
	// Of the 256 numbers that w can be, w < 129 leaves more than half, so it is only short because of 0 and 1. That there are 65536 for an int is no matter.
	w_not :: proc(n: u64) -> []ir.Op { return do_ops(op(.Ne, reg(C), reg(W), k(n, 16))) }
	in_w(t, wide, from(2, 127), true, is(op(.ZExt, reg(W), reg(I))), w_below(129), w_not(0), w_not(1))
	// w - 1 < 200 and 3 < w - 1, after w != 5. What there is of w - 1 also has to be asked if only the sum w is known, and not what it is made of.
	sum := is(op(.Add, tmp(1), reg(I), reg(QL)), op(.SExt, reg(W), tmp(1)))
	dec := is(op(.Sub, reg(W), reg(W), k(1, 16)))
	expect_end(t, code(sum, is(op(.Ne, reg(C), reg(W), k(5, 16))), branch(0x14), ret(), dec, is(op(.SLt, reg(C), k(3, 16), reg(W))), branch(0x18), ret(), is(op(.ULt, reg(C), reg(W), k(200, 16))), branch(0x1B), ret(), indexed(reg(W))), wide, 0x1B, from(5, 122), true, filler = 0x100)
	// w = i - 20, and w < 10: that is i < 30, and i begins at 0, or at -128 if it has a sign: w + 148 is i + 128 then.
	from_minus_20 := is(op(.ZExt, tmp(0, 16), reg(I)), op(.Sub, reg(W), tmp(0, 16), k(20, 16)))
	signed_plus_39 := is(op(.SExt, tmp(0, 16), reg(I)), op(.Add, reg(W), tmp(0, 16), k(39, 16)))
	in_w_plus :: proc(t: ^testing.T, table: []u8, want: []u64, only_type: bool, first: []ir.Op, plus: u64, checks: ..[]ir.Op, loc := #caller_location) {
		program := make([dynamic][]ir.Op, context.temp_allocator)
		append(&program, first)
		for check in checks do append(&program, check, branch(START + u64(len(program)) + 3), ret())
		append(&program, indexed(tmp(9, 16), op(.Add, tmp(9, 16), reg(W), k(plus, 16))))
		expect_end(t, code(..program[:]), table, START + u64(len(program)) - 1, want, only_type, filler = 0x100, loc = loc)
	}
	in_w_plus(t, wide, from(0, 30), false, from_minus_20, 20, w_below(10))
	in_w_plus(t, wide, from(0, 13), false, from_minus_20, 20, w_below(0xFFF9)) // -7
	in_w_plus(t, wide, from(0, 126), true, signed_plus_39, 89, w_below(37))
	// 210 <= w + 60 without a sign is w < -60, as there is no w from 150 on: it lets 32767 through, but not 127, the highest w that there is.
	for index in ([][]ir.Op{signed, sum}) {
		in_w_plus(t, wide, from(0, 68), true, index, 128, w_below(100), is(op(.Add, tmp(0, 16), reg(W), k(60, 16)), op(.ULe, reg(C), k(210, 16), tmp(0, 16))))
	}
	// The address of an entry of 2 bytes loses the sign of w, and numbers of more than 15 bits are others. -1 is not near 0x7FFE.
	in_pairs :: proc(t: ^testing.T, table: []u8, want: []u64, only_type: bool, first: []ir.Op, checks: ..[]ir.Op, loc := #caller_location) {
		program := make([dynamic][]ir.Op, context.temp_allocator)
		append(&program, first)
		for check in checks do append(&program, check, branch(START + u64(len(program)) + 3), ret())
		append(&program, indexed(tmp(9, 16), op(.Add, tmp(9, 16), reg(W), reg(W))))
		expect_end(t, code(..program[:]), table, START + u64(len(program)) - 1, want, only_type, filler = 0x100, loc = loc)
	}
	even := []u64{0x60, 0x62, 0x64, 0x66, 0x68, 0x6A, 0x6C, 0x6E}
	at_least_2 := is(op(.ULe, reg(C), k(2, 16), reg(W)))
	in_pairs(t, wide, even, true, signed, is(op(.ULt, reg(C), reg(W), k(0x7FFF, 16))), at_least_2)
	in_pairs(t, wide, even, true, signed, w_above_0)
	// The same if the negative ones are 0x7F80 to 0x7FFF: these are not near 199, either.
	in_pairs(t, wide, even, true, is(op(.SExt, tmp(0, 16), reg(I)), op(.And, reg(W), tmp(0, 16), k(0x7FFF, 16))), w_below(200), at_least_2)
	// w = i + 1 for a byte without a sign, and w < 4 with one. Nothing says that w is not below 0, but it never is.
	plus_1 := is(op(.ZExt, tmp(0, 16), reg(I)), op(.Add, reg(W), tmp(0, 16), k(1, 16)))
	in_pairs(t, wide, {0x62, 0x64, 0x66}, false, plus_1, w_below(4))
	// (w & 0x80FE) == 4 leaves gaps, but not among the numbers that w can be.
	in_pairs(t, wide, {0x68, 0x6A}, false, is(op(.SExt, tmp(0, 16), reg(I)), op(.Add, reg(W), tmp(0, 16), k(1, 16))), is(op(.And, tmp(0, 16), reg(W), k(0x80FE, 16)), op(.Eq, reg(C), tmp(0, 16), k(4, 16))))
	expect_end(t, code(signed, is(op(.SLt, reg(C), reg(W), k(0xFF9C, 16))), branch(0x14), ret(), indexed(tmp(9, 16), op(.Add, tmp(9, 16), reg(W), k(128, 16)))), wide, 0x14, from(0, 28), true, filler = 0x100) // w < -100
	// w = i - 20, but the check has two bytes more, as gcc -O0 does it. They come from the carry of w, so the number that is compared goes on where w
	// ends. It has all bits of w also with w & 0xFFF8, through the carry.
	in_long :: proc(mask: u64, code: ir.Op_Code, n: u64) -> []ir.Op {
		return do_ops(op(.SExt, tmp(0, 16), reg(I)), op(.Sub, tmp(1, 16), tmp(0, 16), k(20, 16)), op(.Carry, tmp(2, 1), tmp(1, 16), k(16)), op(.AShr, tmp(3, 16), tmp(0, 16), k(15)), op(.Sub, tmp(4, 16), tmp(3, 16), k(0, 16), tmp(2, 1)), op(.Copy, reg(W), tmp(1, 16)),
			op(.And, tmp(5, 16), tmp(1, 16), k(mask, 16)), op(.Concat, tmp(6, 32), tmp(5, 16), tmp(4, 16)), op(code, reg(C), tmp(6, 32), k(n, 32)))
	}
	in_w(t, wide, from(0, 12), false, nop(), in_long(0xFFFF, .ULt, 12))
	in_w(t, wide, from(8, 8), false, nop(), in_long(0xFFF8, .Eq, 8))
	// w = i - 32 in two halves, and only the carry of the upper one is checked. That is i < 32, but for w it is the end of the type: -1.
	carry_of_halves := is(op(.Sub, tmp(0), reg(I), k(32)), op(.Carry, tmp(1, 1), tmp(0), k(8)), op(.Sub, tmp(2), k(0), k(0), tmp(1, 1)), op(.Carry, reg(C), tmp(2), k(8)), op(.Concat, reg(W), tmp(0), tmp(2)))
	in_w_plus(t, wide, from(0, 32), true, nop(), 32, carry_of_halves)
	// w = i + 5 with the sign of i, and only its lower byte is checked: (int8_t)w > 100. That is no check of w: its upper byte has the carry.
	low_of_sum := is(op(.Add, tmp(0), reg(I), k(5)), op(.Carry, tmp(1, 1), tmp(0), k(8)), op(.AShr, tmp(2), reg(I), k(7)), op(.Add, tmp(3), tmp(2), k(0), tmp(1, 1)), op(.Concat, reg(W), tmp(0), tmp(3)), op(.SLt, reg(C), k(100), tmp(0)))
	in_w(t, wide, from(101, 27), true, nop(), low_of_sum)
	// case 32 ... 127, with x - 32 as the index: 95 is there, and nothing behind it. So it is the type of x that ends it, or whoever wrote 127 knew that. For
	// case 32 ... 126 the check refuses 95.
	in_w(t, wide, from(0, 95), false, slice.concatenate([][]ir.Op{signed, {op(.Sub, tmp(5, 16), reg(W), k(32, 16)), op(.Copy, reg(W), tmp(5, 16))}}, context.temp_allocator), below_16(95))
	in_w(t, wide, from(0, 96), true, slice.concatenate([][]ir.Op{signed, {op(.Sub, tmp(5, 16), reg(W), k(32, 16)), op(.Copy, reg(W), tmp(5, 16))}}, context.temp_allocator), below_16(96))
	// All that is there of w is odd: 12 is the first number behind the end, and there is no 12.
	odd := is(op(.ZExt, tmp(0, 16), reg(I)), op(.Add, tmp(1, 16), tmp(0, 16), tmp(0, 16)), op(.Or, reg(W), tmp(1, 16), k(1, 16)))
	in_w(t, wide, {0x61, 0x63, 0x65, 0x67, 0x69, 0x6B}, false, odd, below_16(13))

	// y is a byte with its sign, and k = y + 3 is compared as 4 bytes. y ends k at 130, whatever y is made of: with y = 100 - i, the next i after the last
	// one that is left is k = 5, but that is before the begin. table[k] and table[k + 125] end at the same number.
	long_3 := []ir.Op{op(.SExt, tmp(0, 16), reg(K)), op(.Add, tmp(1, 16), tmp(0, 16), k(3, 16)), op(.Carry, tmp(2, 1), tmp(1, 16), k(16)), op(.AShr, tmp(3, 16), tmp(0, 16), k(15)), op(.Add, tmp(4, 16), tmp(3, 16), k(0, 16), tmp(2, 1)), op(.Copy, reg(W), tmp(1, 16)),
		op(.Concat, tmp(6, 32), tmp(1, 16), tmp(4, 16))}
	long :: proc(k_is: []ir.Op, code: ir.Op_Code, n: u64) -> []ir.Op { return slice.concatenate([][]ir.Op{k_is, {op(code, reg(C), k(n, 32), tmp(6, 32))}}, context.temp_allocator) }
	minus_i := is(op(.Sub, reg(K), k(100), reg(I)))
	for y, i in ([][]ir.Op{is(op(.Sub, reg(K), reg(I), k(1))), minus_i, is(op(.Add, reg(K), reg(I), reg(QL))), is(op(.Xor, reg(K), reg(I), k(0x55)))}) {
		// y > 3, which only the type ends, and k < 30 as 4 bytes.
		in_w(t, wide, from(7, 23), false, y, is(op(.SLt, reg(C), k(3), reg(K))), slice.concatenate([][]ir.Op{long_3, {op(.SLt, reg(C), tmp(6, 32), k(30, 32))}}, context.temp_allocator))
		in_w(t, wide, from(7, 23), false, y, slice.concatenate([][]ir.Op{long_3, {op(.SLt, reg(C), tmp(6, 32), k(30, 32))}}, context.temp_allocator), is(op(.SLt, reg(C), k(3), reg(K))))
		if i > 1 do continue // without that check, nothing says for a sum and an exclusive or that y is an index
		in_w(t, wide, from(6, 125), true, y, long(long_3, .SLt, 5))
		in_w(t, wide, from(6, 25), false, y, long(long_3, .SLt, 5), w_below(31))
		in_w_plus(t, wide, from(0, 25), false, y, 0xFFFA, long(long_3, .SLt, 5), w_below(31))
		// If a check has to be left out, that one is the more likely end.
		expect_refusal(t, code(y, long(long_3, .SLt, 5), branch(0x14), ret(), is(op(.SExt, tmp(0, 16), x), op(.SLt, reg(C), reg(W), tmp(0, 16))), branch(0x17), ret(), indexed(reg(W))), wide, 0x17, .Unknown_Condition, filler = 0x100)
	}
	// y = 200 - i without a sign and k < 9: that is an end, though the next i is y = 255.
	unsigned_3 := []ir.Op{op(.ZExt, tmp(0, 16), reg(K)), op(.Add, tmp(1, 16), tmp(0, 16), k(3, 16)), op(.Carry, tmp(2, 1), tmp(1, 16), k(16)), op(.Add, tmp(4, 16), k(0, 16), k(0, 16), tmp(2, 1)), op(.Copy, reg(W), tmp(1, 16)), op(.Concat, tmp(6, 32), tmp(1, 16), tmp(4, 16)), op(.SLt, reg(C), tmp(6, 32), k(9, 32))}
	in_w(t, wide, from(3, 6), false, is(op(.Sub, reg(K), k(200), reg(I))), unsigned_3)
	// k = 2 * w as 4 bytes, behind w > 3. The numbers w and w + 0x8000 give the same two bytes, but k < 30 refuses only one of them: that is an end all the same.
	twice := is(op(.Add, tmp(0, 16), reg(W), reg(W)), op(.Carry, tmp(1, 1), tmp(0, 16), k(16)), op(.AShr, tmp(2, 16), reg(W), k(15)), op(.Add, tmp(3, 16), tmp(2, 16), tmp(2, 16), tmp(1, 1)), op(.Concat, tmp(4, 32), tmp(0, 16), tmp(3, 16)), op(.Copy, reg(W), tmp(0, 16)), op(.SLt, reg(C), tmp(4, 32), k(30, 32)))
	in_w(t, wide, {0x60, 0x62, 0x64, 0x66, 0x68, 0x6A, 0x6C, 0x6E}, false, nop(), is(op(.SLt, reg(C), k(3, 16), reg(W))), twice)
	// k = i + 56 has no carry, and k > 205. The check of the carry refuses k = 0, but that is the other end of the table. The same for w >= -9 as 4 bytes.
	in_w_plus(t, wide, from(0, 9), true, minus_i, 9, slice.concatenate([][]ir.Op{long_3, {op(.ULe, reg(C), k(0xFFFFFFF7, 32), tmp(6, 32))}}, context.temp_allocator))
	no_carry := is(op(.Add, tmp(0), reg(I), k(56)), op(.Copy, reg(K), tmp(0)), op(.Carry, tmp(1, 1), tmp(0), k(8)), op(.Not, reg(C), tmp(1, 1)))
	look(t, table, 206, 255, true, nop(), no_carry, is(op(.ULt, c, k(205), reg(K))), jump = at_k)
	big := make([]u8, 0x8000, context.temp_allocator)
	for &v, i in big do v = 0x60 + u8(i % 16)
	// w = (int)i + 128 in halves, and i < -56 in one calculation with a check of w that is never true. That looks at more than w, so it names no end. For i it begins at the lowest number.
	in_halves :: proc(x: ir.Operand, n: u64) -> []ir.Op {
		return do_ops(op(.AShr, tmp(1), x, k(7)), op(.Add, tmp(2), x, k(n & 255)), op(.Carry, tmp(3, 1), tmp(2), k(8)), op(.Add, tmp(4), tmp(1), k(n >> 8), tmp(3, 1)), op(.Copy, reg(K), tmp(2)), op(.Copy, reg(J), tmp(4)))
	}
	from_halves := indexed(tmp(9, 16), op(.Concat, tmp(9, 16), reg(K), reg(J)))
	w_or_i := is(op(.Concat, tmp(0, 16), reg(K), reg(J)), op(.SLt, tmp(1, 1), tmp(0, 16), k(0x8000, 16)), op(.And, tmp(2), reg(I), k(0xFE)), op(.SLt, tmp(3, 1), tmp(2), k(200)), op(.Or, reg(C), tmp(1, 1), tmp(3, 1)))
	expect_end(t, code(in_halves(reg(I), 128), w_or_i, branch(0x14), ret(), from_halves), wide, 0x14, from(0, 72), true, filler = 0x100)
	// k >> 3 is the index, and the check is about k & 0xF8. Two others make the lower bits of k, and nobody needs to know them: with them, there would be
	// too many values to go through all.
	upper_bits := is(op(.Add, tmp(0), reg(J), reg(QL)), op(.LShr, tmp(1), tmp(0), k(5)), op(.Xor, tmp(2), reg(I), reg(E)), op(.And, tmp(3), tmp(2), k(0xF8)), op(.Or, reg(K), tmp(1), tmp(3)))
	below_6 := is(op(.And, tmp(0), reg(K), k(0xF8)), op(.ULt, reg(C), tmp(0), k(0x30)))
	expect_end(t, code(upper_bits, below_6, branch(0x14), ret(), indexed(tmp(9, 16), op(.LShr, tmp(8), reg(K), k(3)), op(.ZExt, tmp(9, 16), tmp(8)))), wide, 0x14, from(0, 6), false, filler = 0x100)
	// k is i with bit 7 set, k < 134, and the index are the bits below that one. The next k is 134 and refused. There is no k = 6 without that bit.
	expect_end(t, code(is(op(.Or, reg(K), reg(I), k(128))), below(K, 134), branch(0x14), ret(), indexed(tmp(9, 16), op(.And, tmp(8), reg(K), k(127)), op(.ZExt, tmp(9, 16), tmp(8)))), wide, 0x14, from(0, 6), false, filler = 0x100)
	// k is half of a sum, minus 100, k >= -100 and k < -50. The first check takes nothing away that there is, but it says that the table does not begin
	// at the lowest negative number. So the second one is an end.
	half_sum := is(op(.Add, tmp(0), reg(I), reg(J)), op(.LShr, tmp(1), tmp(0), k(1)), op(.Sub, reg(K), tmp(1), k(100)))
	look(t, table, 156, 205, false, half_sum, is(op(.SLe, c, k(156), reg(K))), is(op(.SLt, c, reg(K), k(206))), jump = at_k)
	look(t, table, 156, 205, true, half_sum, is(op(.SLt, c, reg(K), k(206))), jump = at_k)
	// x >= 0 and x < 20 by the flags of x - 20, and w = (int)x - 20 needs the carry of that, too. No byte of w is what both have in common, so nobody can tell
	// where the check ends w. But it is about all of x, so it is a limit whether x is the byte i or a sum.
	by_flags := is(op(.Sub, tmp(0), reg(E), k(20)), op(.Overflow, tmp(1, 1), tmp(0)), op(.Extract, tmp(2, 1), tmp(0), k(7)), op(.Xor, reg(C), tmp(1, 1), tmp(2, 1)), op(.Carry, tmp(3, 1), tmp(0), k(8)), op(.AShr, tmp(4), reg(E), k(7)), op(.Sub, tmp(5), tmp(4), k(0), tmp(3, 1)), op(.Concat, reg(W), tmp(0), tmp(5)))
	for x_is in ([][]ir.Op{is(op(.Copy, reg(E), reg(I))), is(op(.Add, reg(E), reg(I), reg(QL)))}) {
		in_w_plus(t, wide, from(0, 20), true, x_is, 20, is(op(.SLe, reg(C), k(0), reg(E))), by_flags)
	}

	// ql is the lower byte of q, so nobody sees that bit 7 of it is a sign. But after 127 the address goes back to that of -128. Without the sign in the
	// address, 128 is the next entry: a known limit.
	expect_end(t, code(is(op(.SLt, c, k(0), reg(QL))), branch(0x13), ret(), indexed(tmp(9, 16), op(.SExt, tmp(9, 16), reg(QL)))), wide, 0x13, from(1, 127), true, filler = 0x100)
	expect_end(t, code(is(op(.SLt, c, k(0), reg(QL))), branch(0x13), ret(), indexed(tmp(9, 16), op(.ZExt, tmp(9, 16), reg(QL)))), wide, 0x13, from(1, 127), false, filler = 0x100)
	// y = 2 * x + 3 is a signed byte and always odd, so its lowest number is -127, and `y < -5` begins there. goto *table[-y].
	odd_numbers :: proc(first, last: int) -> []u64 {
		list := make([dynamic]u64, context.temp_allocator)
		for i := first; i <= last; i += 2 do append(&list, SLOTS + u64(i))
		return list[:]
	}
	for source in ([][]ir.Op{is(op(.Copy, tmp(0), reg(I))), is(op(.Add, tmp(0), reg(I), reg(QL)))}) {
		y_is := slice.concatenate([][]ir.Op{source, {op(.Add, tmp(1), tmp(0), tmp(0)), op(.Add, reg(K), tmp(1), k(3))}}, context.temp_allocator)
		at_minus_y := slice.concatenate([][]ir.Op{{op(.Sub, tmp(25), k(0), reg(K))}, at(tmp(25))}, context.temp_allocator)
		y_below :: proc(n: u64) -> []ir.Op { return do_ops(op(.SLt, reg(C), reg(K), k(n))) }
		y_not_9 := is(op(.Ne, c, reg(K), k(0xF7))) // -9
		y_program :: proc(checks: ..[]ir.Op) -> [][]ir.Op {
			program := make([dynamic][]ir.Op, context.temp_allocator)
			append(&program, checks[0])
			for check in checks[1:len(checks) - 1] do append(&program, check, branch(START + u64(len(program)) + 3), ret())
			append(&program, checks[len(checks) - 1])
			return code(..program[:])
		}
		expect_end(t, y_program(y_is, y_below(0xFB), at_minus_y), table, 0x14, odd_numbers(7, 127), true, filler = 2 * SLOTS)
		expect_end(t, y_program(y_is, y_below(0xFD), y_below(30), at_minus_y), table, 0x17, odd_numbers(5, 127), true, filler = 2 * SLOTS)
		without_9 := slice.concatenate([][]u64{odd_numbers(7, 7), odd_numbers(11, 127)}, context.temp_allocator)
		expect_end(t, y_program(y_is, y_below(0xFB), y_not_9, at_minus_y), table, 0x17, without_9, true, filler = 2 * SLOTS)
		expect_refusal(t, y_program(y_is, is(op(.SLt, c, reg(K), x)), y_below(0xFB), at_minus_y), table, 0x17, .Unknown_Condition, filler = 2 * SLOTS)
		// -127 <= y takes only one number away, like y != -128, so it does not say where the table begins. -99 <= y does.
		expect_end(t, y_program(y_is, is(op(.SLe, c, k(0x81), reg(K))), y_below(0xFB), at_minus_y), table, 0x17, odd_numbers(7, 127), true, filler = 2 * SLOTS)
		expect_end(t, y_program(y_is, is(op(.SLe, c, k(0x9D), reg(K))), y_below(0xFB), at_minus_y), table, 0x17, odd_numbers(7, 99), false, filler = 2 * SLOTS)
	}
	// y = 4 * x + 3 begins at -125. -126 <= y takes nothing away that there is, but two numbers of the type: that is a chosen begin, and then y < -5 is an end.
	four_x := is(op(.Mul, tmp(0), reg(I), k(4)), op(.Add, reg(K), tmp(0), k(3)))
	by_4 := make([dynamic]u64, context.temp_allocator)
	for n in 0 ..= 29 do append(&by_4, SLOTS + 9 + 4 * u64(n))
	minus_k := slice.concatenate([][]ir.Op{{op(.Sub, tmp(25), k(0), reg(K))}, at(tmp(25))}, context.temp_allocator)
	expect_end(t, code(four_x, is(op(.SLt, c, reg(K), k(0xFB))), branch(0x14), ret(), minus_k), table, 0x14, by_4[:], true, filler = 2 * SLOTS)
	expect_end(t, code(four_x, is(op(.SLe, c, k(0x82), reg(K))), branch(0x14), ret(), is(op(.SLt, c, reg(K), k(0xFB))), branch(0x17), ret(), minus_k), table, 0x17, by_4[:], false, filler = 2 * SLOTS)
	// y = f * (x | m) + n, and y < end
	uneven :: proc(t: ^testing.T, table: []u8, m, f, n: u64, end: int, only_type: bool, loc := #caller_location) {
		want := make([dynamic]u64, context.temp_allocator)
		for y in -128 ..< end do for x in u64(0) ..< 256 do if ((x | m) * f + n) & 255 == u64(y + 256) {
			append(&want, SLOTS + u64(y + 256))
			break
		}
		y_is := do_ops(op(.Or, tmp(0), reg(I), k(m)), op(.Mul, tmp(1), tmp(0), k(f)), op(.Add, reg(K), tmp(1), k(n)))
		expect_end(t, code(y_is, do_ops(op(.SLt, reg(C), reg(K), k(u64(end + 256)))), branch(0x14), ret(), at(reg(K))), table, 0x14, want[:], only_type, filler = 2 * SLOTS, loc = loc)
	}
	// -127 to -120, but no -128: the numbers follow each other, so that is a begin like any other.
	uneven(t, table, 248, 1, 137, -124, false)
	// -57, -49, 23, 31, 39, 111, 119, 127: the widest hole decides, and that is neither the first nor the last one.
	uneven(t, table, 199, 245, 12, -50, true)
	// A known limit: here -93 is where the type begins, as the number before it is 115. But 34 numbers are missing below it, and never more than 31 in between.
	uneven(t, table, 0x8F, 249, 252, -87, false)
	// w = 2 * i - 20 for a byte without a sign, and w < 10. That begins at -20, and the many numbers of an int below that are no hole like the odd ones.
	in_w_plus(t, wide, {0x60, 0x62, 0x64, 0x66, 0x68, 0x6A, 0x6C, 0x6E}, false, is(op(.ZExt, tmp(0, 16), reg(I)), op(.Add, tmp(1, 16), tmp(0, 16), tmp(0, 16)), op(.Sub, reg(W), tmp(1, 16), k(20, 16))), 20, w_below(10))
	// A known limit: y = 100 - i begins at -128, and w = (int)y + 41 at -87. The checks are asked by the numbers of i and of w, and neither begins at its lowest one.
	in_w_plus(t, wide, from(0, 93), false, slice.concatenate([][]ir.Op{minus_i, {op(.SExt, tmp(0, 16), reg(K)), op(.Add, reg(W), tmp(0, 16), k(41, 16))}}, context.temp_allocator), 87, w_below(6))
	in_w_plus(t, wide, from(0, 93), true, is(op(.SExt, tmp(0, 16), reg(I)), op(.Add, reg(W), tmp(0, 16), k(41, 16))), 87, w_below(6))
	// A known limit: long k = (int8_t)i + 3 and 2 * k > 11, but only the lower byte of k is the index. After 130 it goes on to 131, which is k = -125, and the
	// check refuses that.
	twice_k := is(op(.SExt, tmp(0, 16), reg(I)), op(.Add, tmp(1, 16), tmp(0, 16), k(3, 16)), op(.Carry, tmp(2, 1), tmp(1, 16), k(16)), op(.AShr, tmp(3, 16), tmp(0, 16), k(15)), op(.Add, tmp(4, 16), tmp(3, 16), k(0, 16), tmp(2, 1)),
		op(.Extract, reg(K), tmp(1, 16), k(0)), op(.Extract, reg(E), tmp(1, 16), k(8)), op(.Concat, tmp(5, 16), reg(K), reg(E)), op(.Concat, tmp(6, 32), tmp(5, 16), tmp(4, 16)), op(.Add, tmp(7, 32), tmp(6, 32), tmp(6, 32)), op(.SLt, reg(C), k(11, 32), tmp(7, 32)))
	look(t, table, 6, 130, false, nop(), twice_k, jump = at_k)

	// The addresses run backwards, or two entries have changed places.
	for n in u64(6) ..= 7 {
		in_w_from :: proc(t: ^testing.T, table: []u8, want: []u64, n: u64, index: ir.Op) {
			expect_end(t, code(do_ops(op(.ULt, reg(C), reg(I), k(n))), branch(0x13), ret(), indexed(tmp(9, 16), op(.ZExt, tmp(8, 16), reg(I)), index)), table, 0x13, want, false, filler = 0x100)
		}
		in_w_from(t, wide, from(9 - n, n), n, op(.Sub, tmp(9, 16), k(8, 16), tmp(8, 16)))
		in_w_from(t, wide, n == 6 ? from(0, 6) : {0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x67}, n, op(.Xor, tmp(9, 16), tmp(8, 16), k(1, 16)))
	}
	// (x & 127) != 127 refuses two numbers, but each of them alone: that is a hole at the end of x > 0, as x != 127 is.
	hole_127 := is(op(.And, tmp(0), x, k(127)), op(.Ne, c, tmp(0), k(127)))
	look(t, table, 1, 126, true, nop(), is(op(.SLt, c, k(0), x)), hole_127)
	look(t, table, 1, 126, true, nop(), hole_127, is(op(.SLt, c, k(0), x)))
	// x - 1 < 254 refuses 255 and 0, and these follow each other.
	look(t, table, 200, 254, false, nop(), is(op(.Sub, tmp(0), x, k(1)), op(.ULt, c, tmp(0), k(254))), is(op(.ULe, c, k(200), x)))

	// If a check has been left out, that one is the more likely end.
	expect_refusal(t, code(is(op(.ULt, c, x, reg(K))), branch(0x13), ret(), is(op(.SLt, c, k(0), x)), branch(0x16), ret(), at(x)), table, 0x16, .Unknown_Condition, filler = 2 * SLOTS)

	// To look for a better reason costs no list: 2^16 combinations, and of 64 operations for each, the checks have 44 and 37.
	slow :: proc(n: int, code: ir.Op_Code, limit: u64) -> []ir.Op {
		ops := make([dynamic]ir.Op, context.temp_allocator)
		append(&ops, op(.Copy, tmp(0, 16), reg(W)))
		for i in 0 ..< u16(n) do append(&ops, op(.Add, tmp(i + 1, 16), tmp(i, 16), k(0, 16)))
		append(&ops, op(code, reg(C), tmp(u16(n), 16), k(limit, 16)))
		return ops[:]
	}
	high := is(op(.SLt, reg(C), k(0x7EFF, 16), reg(W)))
	in_w(t, big, from(0, 16), true, nop(), high)
	in_w(t, big, from(0, 16), false, nop(), slow(42, .ULt, 0x7F80), high)
	in_w(t, big, from(0, 16), true, nop(), slow(42, .ULt, 0x7F80), slow(35, .Ne, 5), high)
	in_w(t, big, from(0, 16), false, nop(), slow(42, .ULt, 0x7F80), high, slow(35, .Ne, 5)) // the last one was needed before, and that does not count
	// The same for the two bytes of an entry: that w - 1 is the index is looked at once for both, with 30 operations for each number.
	two_bytes := is(op(.Add, tmp(0, 16), reg(W), k(TABLE, 16)), load(CODE, tmp(1), tmp(0, 16)), op(.Add, tmp(2, 16), tmp(0, 16), k(1, 16)), load(CODE, tmp(3), tmp(2, 16)), op(.And, tmp(4), tmp(1), tmp(3)), op(.ZExt, tmp(5, 16), tmp(4)), jump_to(tmp(5, 16)))
	expect_end(t, code(is(op(.Sub, reg(W), reg(W), k(1, 16))), slow(30, .ULt, 100), branch(0x14), ret(), two_bytes), same, 0x14, {0x60}, false, filler = 0x100)
	// The sign is that of the upper one of two registers.
	in_w(t, big, from(0, 16), true, is(op(.Concat, reg(W), reg(J), reg(K))), high)
}

// A check of x for the test below, or one that also needs y.
@(private = "file")
Weaker_Kind :: enum {
	Below,      // x < n
	At_Least,   // n <= x
	Not,        // x != n
	With_Zero,  // the same as Below for n:x, where the register n is 0 by convention
	Only_Y,     // y < n
	Below_Y,    // from here on with y: x < y
	Up_To_Y,    // x <= y
	At_Least_Y, // y <= x
	Not_Y,      // x != y
	Sum,        // x + y < n
	Difference, // x - y < n
}
@(private = "file")
Weaker_Check :: struct {
	kind: Weaker_Kind,
	n:    u64,
}
@(private = "file")
weaker_passes :: proc(c: Weaker_Check, x, y: u64) -> bool {
	switch c.kind {
	case .Below, .With_Zero: return x < c.n
	case .At_Least:          return c.n <= x
	case .Not:               return x != c.n
	case .Only_Y:            return y < c.n
	case .Below_Y:           return x < y
	case .Up_To_Y:           return x <= y
	case .At_Least_Y:        return y <= x
	case .Not_Y:             return x != y
	case .Sum:               return (x + y) & 255 < c.n
	case .Difference:        return (x - y) & 255 < c.n
	}
	return false
}

// goto *table[x & mask] behind checks of x, and of x and a y of which the program says nothing. Only the programmer knows that it is between
// two numbers, and the table has just the entries that this leaves. So the list must be what the checks of x alone leave, if that is
// limited, and none otherwise. One in four programs has no y, and then an end that only the type gives is enough, too. It never misses a real entry, but is too long if one of the checks with y was the tighter one. How often?
@(test)
tables_random_checks_left_out :: proc(t: ^testing.T) {
	SEEDS :: u64(#config(TABLES_WEAKER_SEEDS, 4000))
	FROM :: u64(#config(TABLES_WEAKER_FROM, 1))
	REAL, BEHIND :: 0x80, 0xA0
	lists, longer, twice, refused, with_zero, masked, only_lower, without_y, ends_of_type, both: int
	kinds, longer_with: [Weaker_Kind]int
	for seed in FROM ..< FROM + SEEDS {
		free_all(context.temp_allocator)
		gen := rand.create(seed)
		context.random_generator = rand.default_random_generator(&gen)
		mask := u64(255)
		if rand.int_max(3) == 0 do mask = rand.choice([]u64{7, 15, 31, 63})
		checks := make([]Weaker_Check, 1 + rand.int_max(4), context.temp_allocator)
		with_y := rand.int_max(4) > 0
		for &c, i in checks {
			c.kind = !with_y ? rand.choice([]Weaker_Kind{.Below, .Below, .Below, .At_Least, .Not, .With_Zero}) : i == 0 ? Weaker_Kind(int(Weaker_Kind.Below_Y) + rand.int_max(6)) : rand.choice([]Weaker_Kind{.Below, .Below, .Below, .At_Least, .Not, .With_Zero, .Only_Y, .Below_Y, .Not_Y})
			c.n = 1 + u64(rand.int_max(40))
			if c.kind == .Below && rand.int_max(with_y ? 6 : 2) == 0 do c.n = u64(rand.choice([]int{127, 128, 129, 200}))
			if c.kind == .At_Least do c.n = u64(rand.int_max(with_y ? 10 : 256))
		}
		rand.shuffle(checks)
		y_from := u64(rand.int_max(4))
		y_to := y_from + u64(rand.int_max(40))

		real, rest: [256]bool
		passing, first, last := 0, 0, 0
		bounded := 0 // so many without the x != n, up to `highest`
		highest := 0
		for x in u64(0) ..< 256 {
			own, within := true, true
			for c in checks do if c.kind < .Only_Y && c.kind != .Not && !weaker_passes(c, x, 0) do within = false
			if within {
				bounded += 1
				highest = int(x)
			}
			for c in checks do if c.kind < .Only_Y && !weaker_passes(c, x, 0) do own = false
			if !own do continue
			if passing == 0 do first = int(x)
			passing += 1
			last = int(x)
			rest[x & mask] = true
			ys: for y in y_from ..= y_to {
				for c in checks do if !weaker_passes(c, x, y) do continue ys
				real[x & mask] = true
				break
			}
		}
		if !slice.contains(real[:], true) do continue // it never gets to the jump
		table: [0x100]u8
		for &v, i in table do v = real[i] ? u8(REAL + rand.int_max(8)) : u8(BEHIND + rand.int_max(16))

		program := make([dynamic][]ir.Op, context.temp_allocator)
		left_out := make([dynamic]u64, context.temp_allocator)
		// In every third program without a mask, x is i + n. That has to make no difference. (After a sum, a mask is no limit.)
		index := I
		if seed % 3 == 0 && mask == 255 {
			index = K
			append(&program, do_ops(op(.Add, reg(K), reg(I), k(1 + seed % 255))))
		}
		x, y := reg(index), reg(J)
		for c in checks {
			n := k(c.n)
			ops: []ir.Op
			switch c.kind {
			case .Below:      ops = below(index, c.n)
			case .At_Least:   ops = do_ops(op(.ULe, reg(C), n, x))
			case .Not:        ops = do_ops(op(.Ne, reg(C), x, n))
			case .With_Zero:  ops = do_ops(op(.Sub, tmp(0), x, n), op(.Carry, tmp(1, 1), tmp(0), k(8)), op(.Sub, tmp(2), reg(N), k(0), tmp(1, 1)), op(.Carry, reg(C), tmp(2), k(8)))
			case .Only_Y:     ops = below(J, c.n)
			case .Below_Y:    ops = do_ops(op(.ULt, reg(C), x, y))
			case .Up_To_Y:    ops = do_ops(op(.ULe, reg(C), x, y))
			case .At_Least_Y: ops = do_ops(op(.ULe, reg(C), y, x))
			case .Not_Y:      ops = do_ops(op(.Ne, reg(C), x, y))
			case .Sum:        ops = do_ops(op(.Add, tmp(0), x, y), op(.ULt, reg(C), tmp(0), n))
			case .Difference: ops = do_ops(op(.Sub, tmp(0), x, y), op(.ULt, reg(C), tmp(0), n))
			}
			here := START + u64(len(program))
			if c.kind >= .Below_Y do append(&left_out, here + 1)
			append(&program, ops, branch(here + 3), ret())
		}
		append(&program, indexed(tmp(1, 16), op(.And, tmp(0), x, k(mask)), op(.ZExt, tmp(1, 16), tmp(0))))
		// The checks of x leave what is between two numbers, and at times without one of these.
		limited := mask != 255 || 2 * (last - first + 1) < 256
		only_type := mask == 255 && (2 * bounded >= 256 || highest == 127 || highest == 255)
		// Some of the checks can name an end behind that of the type, as x < 129 does in x < 128 && x >= 47 && x < 129. Whether `find` sees that
		// depends on their order, so both answers are right.
		either := false
		if only_type do for some in 1 ..< 1 << uint(len(checks)) {
			n, end := 0, 0
			next: for x in u64(0) ..< 256 {
				for c, i in checks do if some & (1 << uint(i)) != 0 && (c.kind >= .Only_Y || c.kind == .Not || !weaker_passes(c, x, 0)) do continue next
				n += 1
				end = int(x)
			}
			if n > 0 && 2 * n < 256 && end != 127 && end != 255 do either = true
		}
		want: [0x100]bool
		for yes, i in rest do if yes do want[table[i]] = true

		c: Case
		case_init(&c, program[:], table[:], filler = 0x100)
		defer case_destroy(&c)
		r := find_once(t, &c, START + u64(len(program)) - 1)
		defer tables.result_destroy(&r)
		if either {
			both += 1
			only_type = with_y ? r.refusal != .None : r.only_type
		}
		if !limited || (with_y && only_type) {
			refused += 1
			testing.expectf(t, r.refusal == (with_y ? tables.Refusal.Unknown_Condition : .Unlimited), "seed %d: %v without a limit: %v", seed, r, checks)
			continue
		}
		listed: [0x100]bool
		for to in r.targets do listed[to] = true
		testing.expectf(t, r.refusal == .None && listed == want && r.only_type == only_type && r.source == (with_y || only_type ? facts.Source.Heuristic : .Calling_Convention) && slice.equal(r.left_out, left_out[:]), "seed %d: %v, want left out %x: %v, mask %d", seed, r, left_out, checks, mask)
		zeros := false
		for c in checks do if c.kind == .With_Zero do zeros = true
		testing.expectf(t, (len(r.assumed) == 1) == zeros, "seed %d: %v: %v", seed, r.assumed, checks)
		if !with_y {
			without_y += 1
			if only_type do ends_of_type += 1
			continue
		}
		lists += 1
		if zeros do with_zero += 1
		if mask != 255 do masked += 1
		n_real, n_rest := slice.count(real[:], true), slice.count(rest[:], true)
		highest_real, _ := slice.linear_search_reverse(real[:], true)
		highest_rest, _ := slice.linear_search_reverse(rest[:], true)
		for kind in Weaker_Kind.Below_Y ..= max(Weaker_Kind) {
			has := false
			for c in checks do if c.kind == kind do has = true
			if !has do continue
			kinds[kind] += 1
			if highest_rest > highest_real do longer_with[kind] += 1
		}
		if highest_rest > highest_real {
			longer += 1
			if n_rest >= 2 * n_real do twice += 1
		} else if n_rest > n_real do only_lower += 1
	}
	log.infof("%d lists, %d go on behind the end of the table (%d of them at least twice as long), %d have more only before it; %d refused, %d with a zero, %d with a mask; with each check %v, longer %v; %d lists without a y, %d of them end where the type does; %d can be both",
		lists, longer, twice, only_lower, refused, with_zero, masked, kinds, longer_with, without_y, ends_of_type, both)
	testing.expect(t, SEEDS != 4000 || (lists > 1000 && longer > 300 && lists - longer > 300 && refused > 300 && with_zero > 150 && masked > 300 && without_y > 300 && ends_of_type > 20))
}

// Conditions on what is made from the index, but not only by calculations.
@(test)
tables_conditions_on_derived_values :: proc(t: ^testing.T) {
	SAME := []u8{0..<256 = 0x18}
	mask := do_ops(op(.And, tmp(9), reg(I), k(3)), op(.ZExt, tmp(1, 16), tmp(9)), op(.Add, tmp(2, 16), tmp(1, 16), k(TABLE, 16)), load(CODE, tmp(3), tmp(2, 16)), op(.ZExt, tmp(4, 16), tmp(3)), jump_to(tmp(4, 16)))
	// j is i or i + 1.
	expect_refusal(t, code(do_ops(op(.Copy, reg(J), reg(I))), branch(0x13), do_ops(op(.Add, reg(J), reg(J), k(1))), below(J, 2), branch(0x16), ret(), mask, ret(), ret()), SAME, 0x16, .Unknown_Condition)
	// if (known[i] < 2), in data memory
	expect_refusal(t, code(do_ops(op(.ZExt, tmp(0, 16), reg(I)), load(DATA, reg(J), tmp(0, 16))), nop(), nop(), below(J, 2), branch(0x16), ret(), mask, ret(), ret()), SAME, 0x16, .Unknown_Condition)
	// What was stored at a fixed address says nothing that is seen: the address is not made from i. A known limit.
	stored := do_ops({code = .Store, space = DATA, a = k(0x20, 16), b = reg(I)}, load(DATA, reg(J), k(0x20, 16)))
	expect_targets(t, code(stored, nop(), nop(), below(J, 2), branch(0x16), ret(), mask, ret(), ret()), SAME, 0x16, {0x18})
	// An outer loop over i with a check, and an inner one that goes on with i. The i of the check is made from the one of an
	// earlier round of the inner loop, which is not the one that the jump uses.
	next := do_ops(op(.Add, reg(I), reg(I), k(1)))
	expect_targets(t, code(below(I, 200), branch(0x13), ret(), mask, next, go(0x13), next, go(0x10)), {0x14, 0x16, 0x12, 0x14}, 0x13, {0x12, 0x14, 0x16})
	// So is a j that holds the i of the last round.
	expect_targets(t, code(below(J, 200), branch(0x13), ret(), mask, do_ops(op(.Copy, reg(J), reg(I)), op(.Add, reg(I), reg(I), k(1))), go(0x10)), {0x14, 0x12, 0x12, 0x14}, 0x13, {0x12, 0x14})
}

@(test)
tables_index_that_changes :: proc(t: ^testing.T) {
	SAME := []u8{0..<256 = 0x18}
	add := do_ops(op(.Add, reg(I), reg(I), k(1)))
	// On every way: the calculation has it.
	expect_targets(t, code(below(I, 4), branch(0x13), ret(), add, dispatch(I), ret(), ret(), ret(), ret()), {0x99, 0x15, 0x16, 0x17, 0x18, 0x99}, 0x14, {0x15, 0x16, 0x17, 0x18})
	// On one way: a phi.
	expect_refusal(t, code(below(I, 4), branch(0x13), ret(), branch(0x15, on = C), add, dispatch(I), ret(), ret(), ret()), SAME, 0x15, .Unlimited)
	// The check is before a loop that counts on.
	loop := code(below(I, 4), branch(0x13), ret(), add, dispatch(I), ret(), ret(), ret(), go(0x13))
	expect_refusal(t, code(..slice.concatenate([][][]ir.Op{loop[:4], {branch(0x18, on = C)}, {dispatch(I)}, {ret(), ret(), go(0x13)}}, context.temp_allocator)), SAME, 0x15, .Unlimited)
	// If only a case leads back, the way is not known before the jump is. So a list has to be checked again in the
	// form that has its cases.
	c: Case
	case_init(&c, loop, SAME)
	defer case_destroy(&c)
	without := find_once(t, &c, 0x14)
	defer tables.result_destroy(&without)
	testing.expectf(t, slice.equal(without.targets, []u64{0x18}), "%v", without)
	facts.add(&c.fs, facts.make_key(.Jump_Targets, facts.code(0x14)), facts.Targets{addrs = without.targets, complete = true}, .Proven)
	with_cases := find_once(t, &c, 0x14)
	testing.expect_value(t, with_cases.refusal, tables.Refusal.Unlimited)
	// A check of the last round, with a new value since.
	fetch := do_ops(load(DATA, reg(I), reg(W)))
	expect_refusal(t, code(fetch, below(I, 4), branch(0x14), ret(), fetch, dispatch(I), ret(), ret(), go(0x10)), SAME, 0x15, .Unlimited)
	// The whole switch in a loop, over a new value in each round, and over a phi.
	LOOP := []u8{0x15, 0x16, 0x17, 0x15, 0x99}
	expect_targets(t, code(fetch, below(I, 4), branch(0x14), ret(), dispatch(I), ret(), go(0x10), go(0x11)), LOOP, 0x14, {0x15, 0x16, 0x17})
	expect_targets(t, code(nop(), below(I, 4), branch(0x14), ret(), dispatch(I), ret(), add, go(0x11)), LOOP, 0x14, {0x15, 0x16, 0x17})
	// Two loads of one place are two unknowns.
	read_j := do_ops(load(DATA, reg(J), reg(W)))
	expect_refusal(t, code(fetch, below(I, 4), branch(0x14), ret(), read_j, dispatch(J), ret(), ret(), ret()), SAME, 0x15, .Unlimited)
}

@(test)
tables_two_switches :: proc(t: ^testing.T) {
	c: Case
	case_init(&c, code(
		below(I, 2), branch(0x13), ret(), dispatch(I),
		below(J, 2), branch(0x17), ret(), dispatch(J, TABLE + 0x10), // a case of the first one
		ret(), ret(),
	), {0 = 0x14, 1 = 0x18, 0x10 = 0x18, 0x11 = 0x19})
	defer case_destroy(&c)
	r := find_once(t, &c, 0x17)
	testing.expect_value(t, r.refusal, tables.Refusal.No_Jump) // that code is not known yet
	first := find(t, &c, 0x13)
	defer tables.result_destroy(&first)
	testing.expectf(t, slice.equal(first.targets, []u64{0x14, 0x18}), "%v", first)
	facts.add(&c.fs, facts.make_key(.Jump_Targets, facts.code(0x13)), facts.Targets{addrs = first.targets, complete = true}, .Proven)
	second := find(t, &c, 0x17)
	defer tables.result_destroy(&second)
	testing.expectf(t, slice.equal(second.targets, []u64{0x18, 0x19}), "%v", second)

	// Two that share one jump: the address of the table is a phi.
	at :: proc(table: u64) -> []ir.Op { return do_ops(op(.ZExt, tmp(0, 16), reg(I)), op(.Add, reg(W), tmp(0, 16), k(table, 16))) }
	shared := do_ops(load(CODE, tmp(0), reg(W)), op(.ZExt, tmp(1, 16), tmp(0)), jump_to(tmp(1, 16)))
	expect_refusal(t, code(below(I, 4), branch(0x13), ret(), branch(0x16, on = C), at(TABLE), go(0x17), at(TABLE + 4), shared, ret()), {0..<8 = 0x18}, 0x17, .Unlimited)
}

@(test)
tables_x_minus_x :: proc(t: ^testing.T) {
	// k is not known, and too much together with i and j if it counted.
	index := do_ops(op(.And, tmp(0), reg(I), k(3)), op(.Concat, tmp(1, 16), reg(J), reg(K)), op(.Concat, tmp(2, 32), tmp(1, 16), tmp(1, 16)))
	to :: proc(list: []ir.Op, bit: ir.Op, base: u64) -> []ir.Op {
		tail := []ir.Op{bit, op(.ZExt, tmp(9, 16), tmp(8, 1)), op(.Add, tmp(10, 16), tmp(9, 16), k(base, 16)), jump_to(tmp(10, 16))}
		return slice.concatenate([][]ir.Op{list, tail}, context.temp_allocator)
	}
	borrow := slice.concatenate([][]ir.Op{index, {op(.ULt, tmp(3, 1), tmp(0), k(2)), op(.Sub, tmp(4, 32), tmp(2, 32), tmp(2, 32), tmp(3, 1))}}, context.temp_allocator)
	expect_targets(t, code(to(borrow, op(.Extract, tmp(8, 1), tmp(4, 32), k(20)), 0x11), ret(), ret()), {}, 0x10, {0x11, 0x12})
	expect_targets(t, code(to(borrow, op(.Carry, tmp(8, 1), tmp(4, 32), k(32)), 0x11), ret(), ret()), {}, 0x10, {0x11, 0x12})
	expect_targets(t, code(to(borrow, op(.Carry, tmp(8, 1), tmp(4, 32), k(5)), 0x11), ret(), ret()), {}, 0x10, {0x11, 0x12})
	expect_targets(t, code(to(borrow, op(.Overflow, tmp(8, 1), tmp(4, 32)), 0x11), ret(), ret()), {}, 0x10, {0x11})
	plain := do_ops(op(.Concat, tmp(1, 16), reg(J), reg(K)), op(.Xor, tmp(2, 16), tmp(1, 16), tmp(1, 16)), op(.And, tmp(3), reg(I), k(1)), op(.ZExt, tmp(4, 16), tmp(3)),
		op(.Or, tmp(5, 16), tmp(4, 16), tmp(2, 16)), op(.Add, tmp(6, 16), tmp(5, 16), k(0x11, 16)), jump_to(tmp(6, 16)))
	expect_targets(t, code(plain, ret(), ret()), {}, 0x10, {0x11, 0x12})
	// x + x and x - y do depend on x.
	twice := slice.concatenate([][]ir.Op{index, {op(.Add, tmp(4, 32), tmp(2, 32), tmp(2, 32))}}, context.temp_allocator)
	expect_refusal(t, code(to(twice, op(.Carry, tmp(8, 1), tmp(4, 32), k(32)), 0x11), ret(), ret()), {}, 0x10, .Unlimited)

	// The claim behind it, for every width and place that can be asked about.
	for bits in ([]u8{1, 2, 8, 16, 64}) do for c in u64(0) ..= 1 {
		want := ir.carries(.Sub, 0, 0, -c)
		for i in 0 ..< 200 {
			x := (i == 0 ? ~u64(0) : u64(rand.uint64())) & ir.mask(bits)
			got := ir.carries(.Sub, x, x, x - x - c)
			testing.expect_value(t, ir.eval_overflow(got, bits), ir.eval_overflow(want, bits))
			for n in 1 ..= u64(bits) do testing.expect_value(t, ir.eval_carry(got, n), c)
		}
	}
}

// goto *table[i + n:e] for i < 4, where n and e are 0 by convention
@(private = "file")
assuming :: proc() -> [][]ir.Op {
	to := do_ops(op(.Concat, tmp(0, 16), reg(N), reg(E)), op(.ZExt, tmp(1, 16), reg(I)), op(.Add, tmp(2, 16), tmp(0, 16), tmp(1, 16)),
		op(.Add, tmp(3, 16), tmp(2, 16), k(TABLE, 16)), load(CODE, tmp(4), tmp(3, 16)), op(.ZExt, tmp(5, 16), tmp(4)), jump_to(tmp(5, 16)))
	return code(below(I, 4), branch(0x13), ret(), to, nop(), nop(), ret())
}

@(test)
tables_assumed_zeros :: proc(t: ^testing.T) {
	Fact :: struct {
		subject: facts.Subject,
		value:   u64,
		source:  facts.Source,
	}
	here :: proc(reg: arch.Reg_Id) -> facts.Subject { return facts.function(START, facts.register_loc(reg)) }
	all :: proc(reg: arch.Reg_Id) -> facts.Subject { return facts.global(facts.register_loc(reg)) }
	TWO := []u8{0x14, 0x14, 0x14, 0x15, 0x16, 0x16, 0x16, 0x16}
	cases := []struct {
		given:   []Fact,
		refusal: tables.Refusal,
		targets: []u64,
		source:  facts.Source,
		note:    string,
	}{
		{{}, .None, {0x14, 0x15}, .Calling_Convention, "jump table, assumes its index is limited to its length, n = 0, e = 0"},
		{{{here(N), 4, .User}}, .None, {0x16}, .Calling_Convention, "jump table, assumes its index is limited to its length, n = 4, e = 0"},
		{{{here(N), 4, .User}, {here(E), 0, .User}}, .None, {0x16}, .Calling_Convention, "jump table, assumes its index is limited to its length, n = 4, e = 0"},
		{{{here(N), 4, .Heuristic}}, .None, {0x16}, .Heuristic, "jump table, assumes its index is limited to its length, n = 4, e = 0"},
		{{{all(N), 4, .Binary_Metadata}, {all(E), 0, .Proven}}, .None, {0x16}, .Calling_Convention, "jump table, assumes its index is limited to its length, n = 4, e = 0"},
		{{{here(N), 4, .User}, {all(N), 0, .User}}, .None, {0x16}, .Calling_Convention, "jump table, assumes its index is limited to its length, n = 4, e = 0"},
		{{{here(N), 4, .Heuristic}, {all(N), 0, .User}}, .None, {0x14, 0x15}, .Calling_Convention, "jump table, assumes its index is limited to its length, n = 0, e = 0"},
		{{{here(E), 1, .User}}, .Unreadable, {}, .Heuristic, ""},
		{{{here(N), 0x304, .User}}, .None, {0x16}, .Calling_Convention, "jump table, assumes its index is limited to its length, n = 4, e = 0"}, // more than fits
		// About another function, another register and another time.
		{{{facts.function(0x14, facts.register_loc(N)), 4, .User}, {here(I), 0, .User}, {facts.code(START, facts.register_loc(N)), 4, .User}}, .None, {0x14, 0x15}, .Calling_Convention, "jump table, assumes its index is limited to its length, n = 0, e = 0"},
	}
	for x, i in cases {
		c: Case
		case_init(&c, assuming(), TWO)
		defer case_destroy(&c)
		for f in x.given {
			_, err := facts.add(&c.fs, facts.make_key(.Location_Value, f.subject), facts.Const_Value{f.value}, f.source)
			testing.expect_value(t, err, facts.Error.None)
		}
		r := find(t, &c, 0x13)
		defer tables.result_destroy(&r)
		testing.expectf(t, r.refusal == x.refusal && slice.equal(r.targets, x.targets), "%d: %v", i, r)
		if r.refusal != .None do continue
		sb := strings.builder_make(context.temp_allocator)
		tables.write_note(&sb, &r, &c.arch)
		testing.expectf(t, r.source == x.source && strings.to_string(sb) == x.note, "%d: %v, %s", i, r.source, strings.to_string(sb))
	}
}

@(test)
tables_zeros_that_are_not_assumed :: proc(t: ^testing.T) {
	SAME := []u8{0..<256 = 0x16}
	// Only a condition needs it: j:i < 4 with n as the upper byte. Without the zero the condition says nothing.
	c: Case
	compare := do_ops(op(.Sub, tmp(0), reg(I), k(4)), op(.Carry, tmp(1, 1), tmp(0), k(8)), op(.Sub, tmp(2), k(0), reg(N), tmp(1, 1)), op(.Carry, reg(C), tmp(2), k(8)))
	case_init(&c, code(compare, branch(0x13), ret(), dispatch(I), nop(), nop(), ret()), FOUR)
	defer case_destroy(&c)
	r := find(t, &c, 0x13)
	defer tables.result_destroy(&r)
	testing.expectf(t, slice.equal(r.targets, []u64{0x14, 0x15, 0x16}) && r.source == .Calling_Convention && len(r.assumed) == 1 && r.assumed[0].reg == N, "%v", r)

	// A check of a register says that it is not 0. If it is not known yet that e = 0 is needed, that counts for nothing. A check
	// that holds is no reason to name n.
	with_e := do_ops(op(.And, tmp(0), reg(I), k(1)), op(.Or, tmp(1), tmp(0), reg(E)), op(.ZExt, tmp(2, 16), tmp(1)), op(.Add, tmp(3, 16), tmp(2, 16), k(0x14, 16)), jump_to(tmp(3, 16)))
	without_e := do_ops(op(.And, tmp(0), reg(I), k(1)), op(.ZExt, tmp(2, 16), tmp(0)), op(.Add, tmp(3, 16), tmp(2, 16), k(0x14, 16)), jump_to(tmp(3, 16)))
	for checked in ([]arch.Reg_Id{N, E}) do for how in ([]ir.Op_Code{.Eq, .Ne}) {
		contradiction: Case
		case_init(&contradiction, code(do_ops(op(how, reg(C), reg(checked), k(0))), branch(0x13), ret(), with_e, ret(), ret()), {})
		defer case_destroy(&contradiction)
		held := find(t, &contradiction, 0x13)
		defer tables.result_destroy(&held)
		if how == .Ne do testing.expectf(t, held.refusal == .No_Values, "%v", held)
		else do testing.expectf(t, slice.equal(held.targets, []u64{0x14, 0x15}) && len(held.assumed) == 1 && held.assumed[0].reg == E, "%v", held)
		expect_targets(t, code(do_ops(op(how, reg(C), reg(checked), k(0))), branch(0x13), ret(), without_e, ret(), ret()), {}, 0x13, {0x14, 0x15})
	}
	// n & e is 0 if one of them is, but which one? Both are named: if only one were, or none, nobody would know what the list rests on.
	both: Case
	n_and_e := do_ops(op(.And, tmp(0), reg(I), k(1)), op(.And, tmp(4), reg(N), reg(E)), op(.Or, tmp(1), tmp(0), tmp(4)), op(.ZExt, tmp(2, 16), tmp(1)), op(.Add, tmp(3, 16), tmp(2, 16), k(0x11, 16)), jump_to(tmp(3, 16)))
	case_init(&both, code(n_and_e, ret(), ret()), {})
	defer case_destroy(&both)
	named := find(t, &both, 0x10)
	defer tables.result_destroy(&named)
	testing.expectf(t, slice.equal(named.targets, []u64{0x11, 0x12}) && len(named.assumed) == 2 && named.assumed[0].reg == N && named.assumed[1].reg == E, "%v", named)
	// n != 0, with something unknown that gets lost.
	lost_j := do_ops(op(.And, tmp(0), reg(J), k(0)), op(.Or, tmp(1), tmp(0), reg(N)), op(.Ne, reg(C), tmp(1), k(0)))
	expect_refusal(t, code(lost_j, branch(0x13), ret(), with_e, ret(), ret()), {}, 0x13, .No_Values)
	// A check that depends on nothing at all, and does not hold.
	expect_refusal(t, code(do_ops(op(.Eq, reg(C), k(1), k(2))), branch(0x13), ret(), without_e, ret(), ret()), {}, 0x13, .No_Values)

	// What an instruction has left in it is not 0 by convention. For a call see tables_zeros_after_calls.
	expect_refusal(t, code(do_ops(load(DATA, reg(N), reg(W))), or_n(), ret(), ret(), ret(), ret(), ret()), SAME, 0x11, .Unlimited)

	// A register whose bits get lost on the way was not needed.
	lost: Case
	cleared := do_ops(op(.And, tmp(0), reg(N), k(0)), op(.Or, tmp(1), tmp(0), reg(E)), op(.And, tmp(2), reg(I), k(1)), op(.Add, tmp(3), tmp(2), tmp(1)), op(.ZExt, tmp(4, 16), tmp(3)), op(.Add, tmp(5, 16), tmp(4, 16), k(0x11, 16)), jump_to(tmp(5, 16)))
	case_init(&lost, code(cleared, ret(), ret()), {})
	defer case_destroy(&lost)
	one := find(t, &lost, 0x10)
	defer tables.result_destroy(&one)
	testing.expectf(t, slice.equal(one.targets, []u64{0x11, 0x12}) && len(one.assumed) == 1 && one.assumed[0].reg == E, "%v", one)

	// Nothing is assumed if it works without, also if such a register is part of it.
	with_n := do_ops(op(.And, tmp(0), reg(N), k(3)), op(.ZExt, tmp(1, 16), tmp(0)), op(.Add, tmp(2, 16), tmp(1, 16), k(0x11, 16)), jump_to(tmp(2, 16)))
	expect_targets(t, code(with_n, ret(), ret(), ret(), ret()), {}, 0x10, {0x11, 0x12, 0x13, 0x14})
	// An architecture without such registers.
	plain: Case
	case_init(&plain, assuming(), FOUR)
	defer case_destroy(&plain)
	plain.arch.zero_at_entry = nil
	refused := find(t, &plain, 0x13)
	testing.expect_value(t, refused.refusal, tables.Refusal.Too_Many_Unknowns)
}

// goto *table[(i & 1) | n]
@(private = "file")
or_n :: proc() -> []ir.Op {
	return do_ops(op(.And, tmp(0), reg(I), k(1)), op(.Or, tmp(1), tmp(0), reg(N)), op(.ZExt, tmp(2, 16), tmp(1)), op(.Add, tmp(3, 16), tmp(2, 16), k(TABLE, 16)),
		load(CODE, tmp(4), tmp(3, 16)), op(.ZExt, tmp(5, 16), tmp(4)), jump_to(tmp(5, 16)))
}

// What `or_n` gives with n = 0, for programs of up to 0x40 instructions with a call of 0x50. `note` is without its first part.
@(private = "file")
expect_zeros :: proc(t: ^testing.T, program: [][]ir.Op, note: string, refusal := tables.Refusal.None, targets := []u64{0x60, 0x61}, source := facts.Source.Calling_Convention, given: []Given = {}, ordered := false, loc := #caller_location) {
	c: Case
	table: [256]u8
	for &v, i in table do v = u8(0x60 + i % 8)
	case_init(&c, program, table[:], filler = 0x60)
	defer case_destroy(&c)
	registers := fake_registers
	registers[N].write_orders_memory = ordered
	c.arch.registers = registers[:]
	for f in given {
		_, err := facts.add(&c.fs, facts.make_key(.Location_Value, f.subject), facts.Const_Value{f.value}, f.source)
		testing.expect_value(t, err, facts.Error.None, loc = loc)
	}
	jump := START + u64(len(program) - 1)
	r := find(t, &c, jump, loc = loc)
	defer tables.result_destroy(&r)
	testing.expectf(t, r.refusal == refusal, "%v, want %v", r, refusal, loc = loc)
	if r.refusal != .None || refusal != .None do return
	sb := strings.builder_make(context.temp_allocator)
	tables.write_note(&sb, &r, &c.arch)
	got := strings.trim_prefix(strings.to_string(sb), "jump table, assumes its index is limited to its length")
	weakest := facts.Source.Calling_Convention
	for a in r.assumed do weakest = min(weakest, a.source)
	testing.expectf(t, slice.equal(r.targets, targets) && r.source == source && weakest == source && got == note, "%v (%s)", r, got, loc = loc)
}
@(private = "file")
Given :: struct {
	subject: facts.Subject,
	value:   u64,
	source:  facts.Source,
}
@(private = "file")
AT_ENTRY :: ", n = 0"
@(private = "file")
AFTER :: ", n = 0 after calls"
@(private = "file")
BOTH :: ", n = 0 also after calls"
@(private = "file")
call_far :: proc() -> []ir.Op { return do_ops(ir.Op{code = .Jump, a = k(0x50, 16), hint = .Call}) }
@(private = "file")
set_n :: proc(v: u64) -> []ir.Op { return do_ops(op(.Copy, reg(N), k(v))) }
@(private = "file")
n_op :: proc(c: ir.Op_Code, b: ir.Operand) -> []ir.Op { return do_ops(op(c, reg(N), reg(N), b)) }

@(test)
tables_zeros_after_calls :: proc(t: ^testing.T) {
	call, to := call_far(), or_n()
	fetch := do_ops(load(DATA, reg(N), reg(W)))
	expect_zeros(t, code(call, to), AFTER)
	expect_zeros(t, code(nop(), to), AT_ENTRY)
	// What changes it before the call does not matter. What does so after it is not taken to be 0, but can be computed.
	expect_zeros(t, code(fetch, call, to), AFTER)
	expect_zeros(t, code(call, fetch, to), "", .Unlimited)
	expect_zeros(t, code(call, n_op(.Add, k(2)), to), AFTER, targets = {0x62, 0x63})
	// Another register that a call leaves has no such number.
	expect_zeros(t, code(call, do_ops(op(.Copy, reg(N), reg(J))), to), "", .Unlimited)
	// The result of an ordered write is an unknown, whatever was written.
	expect_zeros(t, code(set_n(0), to), "")
	expect_zeros(t, code(set_n(0), to), "", .Unlimited, ordered = true)
	expect_zeros(t, code(set_n(0), call, to), AFTER, ordered = true)

	// Only a condition needs it: i < 4, with n as the upper byte.
	compare := do_ops(op(.Sub, tmp(0), reg(I), k(4)), op(.Carry, tmp(1, 1), tmp(0), k(8)), op(.Sub, tmp(2), k(0), reg(N), tmp(1, 1)), op(.Carry, reg(C), tmp(2), k(8)))
	expect_zeros(t, code(call, compare, branch(0x14), ret(), dispatch(I)), AFTER, targets = {0x60, 0x61, 0x62, 0x63})
	// The program says that it is not 0.
	expect_zeros(t, code(call, do_ops(op(.Ne, reg(C), reg(N), k(0))), branch(0x14), ret(), to), "", .No_Values)
}

@(test)
tables_zeros_that_meet :: proc(t: ^testing.T) {
	call, to := call_far(), or_n()
	clear := n_op(.Xor, reg(N))
	// if (c) x
	either :: proc(x, to: []ir.Op) -> [][]ir.Op { return code(branch(0x12), x, to) }
	expect_zeros(t, either(call, to), BOTH)
	expect_zeros(t, either(set_n(0), to), AT_ENTRY)
	expect_zeros(t, either(clear, to), AT_ENTRY)
	expect_zeros(t, either(n_op(.Or, reg(N)), to), AT_ENTRY)
	expect_zeros(t, either(set_n(1), to), "", .Unlimited)
	expect_zeros(t, either(n_op(.Add, k(1)), to), "", .Unlimited)
	expect_zeros(t, either(do_ops(load(DATA, reg(N), reg(W))), to), "", .Unlimited)
	expect_zeros(t, either(do_ops(op(.Copy, reg(N), reg(J))), to), "", .Unlimited)
	expect_zeros(t, either(set_n(0), to), "", .Unlimited, ordered = true)
	// 0 / 0 is no number, and a load from the file is not taken for one, although this gives 0.
	expect_zeros(t, either(n_op(.UDiv, reg(N)), to), "", .Unlimited)
	expect_zeros(t, either(do_ops(load(CODE, reg(N), k(TABLE + 0x80, 16)), op(.Sub, reg(N), reg(N), k(0x60))), to), "", .Unlimited)

	// Only numbers: nothing is assumed. x ^ x is one whatever x is.
	two :: proc(x, y, to: []ir.Op) -> [][]ir.Op { return code(branch(0x13), x, go(0x14), y, to) }
	expect_zeros(t, two(set_n(0), clear, to), "")
	expect_zeros(t, two(set_n(2), do_ops(op(.Xor, reg(N), reg(N), reg(N)), op(.Add, reg(N), reg(N), k(2))), to), "", targets = {0x62, 0x63})
	expect_zeros(t, two(set_n(0), set_n(1), to), "", .Unlimited)
	expect_zeros(t, two(call, clear, to), AFTER)
	expect_zeros(t, two(call, set_n(1), to), "", .Unlimited)
	// A carry of numbers is one, and one of x - x, too.
	carry := do_ops(op(.Sub, tmp(0), reg(J), reg(J)), op(.Carry, tmp(1, 1), tmp(0), k(8)), op(.Sub, tmp(2), k(1), k(2)), op(.Carry, tmp(3, 1), tmp(2), k(8)), op(.Concat, tmp(4, 2), tmp(1, 1), tmp(3, 1)), op(.ZExt, reg(N), tmp(4, 2)))
	expect_zeros(t, two(set_n(2), carry, to), "", targets = {0x62, 0x63})
	// Of two such registers only the one that is needed is named.
	from_e := do_ops(op(.Copy, reg(N), reg(E)))
	expect_zeros(t, two(from_e, clear, to), ", e = 0")
	expect_zeros(t, code(branch(0x13), call, go(0x14), from_e, to), ", n = 0 after calls, e = 0")

	// n + j + 2, where nothing is known about j yet when n is, and the other way round. j comes from two ways, too.
	for sum in ([]ir.Op{op(.Add, reg(N), reg(N), reg(J)), op(.Add, reg(N), reg(J), reg(N))}) {
		n_or_j := code(branch(0x13), do_ops(op(.Or, reg(J), reg(N), reg(N))), go(0x14), do_ops(op(.Add, reg(J), reg(N), k(0))),
			branch(0x17), set_n(2), go(0x18), do_ops(sum, op(.Add, reg(N), reg(N), k(2))), to)
		expect_zeros(t, n_or_j, AT_ENTRY, targets = {0x62, 0x63})
		n_or_j[7] = do_ops(op(.Or, reg(K), reg(N), k(2)), op(.Or, reg(N), reg(K), reg(J)))
		expect_zeros(t, n_or_j, AT_ENTRY, targets = {0x62, 0x63})
	}
	// Two phis of the same values.
	expect_zeros(t, code(do_ops(op(.Copy, reg(K), reg(N))), branch(0x13), do_ops(op(.Copy, reg(K), k(0)), op(.Copy, reg(N), k(0))), do_ops(op(.Or, reg(N), reg(N), reg(K))), to), AT_ENTRY)

	// Loops, where a phi depends on itself. The last instruction before the jump leads back.
	loop :: proc(first, body, to: []ir.Op) -> [][]ir.Op { return code(first, nop(), body, branch(0x11), to) }
	expect_zeros(t, loop(nop(), do_ops(op(.Copy, reg(K), reg(I))), to), AT_ENTRY) // no phi
	expect_zeros(t, loop(nop(), call, to), AFTER) // it is on every way
	head :: proc(first, body, to: []ir.Op) -> [][]ir.Op { return code(first, branch(0x14), body, go(0x11), to) }
	expect_zeros(t, head(nop(), call, to), BOTH)
	expect_zeros(t, head(call, call, to), AFTER)
	expect_zeros(t, head(nop(), n_op(.Or, reg(N)), to), AT_ENTRY)
	expect_zeros(t, head(set_n(0), n_op(.Add, reg(N)), to), "")
	expect_zeros(t, head(set_n(0), n_op(.Add, k(1)), to), "", .Unlimited)
	expect_zeros(t, head(call, n_op(.Add, k(1)), to), "", .Unlimited)
	expect_zeros(t, head(set_n(3), n_op(.Sub, k(1)), to), "", .Unlimited)
	// n = 2, or n = 0 and then n + 2 in a loop. The sum is 2 as long as only the first way into the loop has been looked at, and it has
	// to be taken back with n, or the phi behind the loop would be 2. The same with a sum that a call is part of.
	after_loop :: proc(other, first, body, to: []ir.Op) -> [][]ir.Op { return code(other, branch(0x15), first, body, branch(0x13), to) }
	expect_zeros(t, after_loop(set_n(2), set_n(0), n_op(.Add, k(2)), to), "", .Unlimited)
	expect_zeros(t, after_loop(set_n(2), call, n_op(.Add, k(2)), to), "", .Unlimited)
	expect_zeros(t, after_loop(set_n(2), set_n(2), n_op(.Or, k(2)), to), "", targets = {0x62, 0x63})
	// Two loops, one in the other, and what the inner one does to n gets to the outer one.
	nested :: proc(inner, to: []ir.Op) -> [][]ir.Op { return code(nop(), branch(0x16), branch(0x15), inner, go(0x12), go(0x11), to) }
	expect_zeros(t, nested(call, to), BOTH)
	expect_zeros(t, nested(clear, to), AT_ENTRY)
	expect_zeros(t, nested(n_op(.Add, k(1)), to), "", .Unlimited)

	// A condition on such a phi, and one on a phi that is nothing.
	compare := do_ops(op(.Sub, tmp(0), reg(I), k(4)), op(.Carry, tmp(1, 1), tmp(0), k(8)), op(.Sub, tmp(2), k(0), reg(N), tmp(1, 1)), op(.Carry, reg(C), tmp(2), k(8)))
	FIRST_FOUR := []u64{0x60, 0x61, 0x62, 0x63}
	expect_zeros(t, code(branch(0x12), call, compare, branch(0x15), ret(), dispatch(I)), BOTH, targets = FIRST_FOUR)
	expect_zeros(t, code(branch(0x12), clear, compare, branch(0x15), ret(), dispatch(I)), AT_ENTRY, targets = FIRST_FOUR)
	expect_zeros(t, code(branch(0x12), set_n(1), compare, branch(0x15), ret(), dispatch(I)), "", .Unknown_Condition)
	// n is made from the index, but it is 0 all the same: no condition on something derived.
	cleared_i := do_ops(op(.Xor, reg(N), reg(I), reg(I)))
	expect_zeros(t, code(branch(0x12), cleared_i, compare, branch(0x15), ret(), dispatch(I)), AT_ENTRY, targets = FIRST_FOUR)
	// A check that always holds is no reason to name it.
	expect_zeros(t, code(branch(0x12), call, do_ops(op(.Eq, reg(C), reg(N), k(0))), branch(0x15), ret(), do_ops(op(.Copy, reg(N), k(0))), to), "")
}

@(test)
tables_zeros_after_calls_by_facts :: proc(t: ^testing.T) {
	here := facts.function(START, facts.register_loc(N))
	all := facts.global(facts.register_loc(N))
	after := code(call_far(), or_n())
	either := code(branch(0x12), call_far(), or_n())
	TWO := []u64{0x62, 0x63}
	// A global fact is about every place.
	expect_zeros(t, after, ", n = 2 after calls", targets = TWO, given = {{all, 2, .User}})
	expect_zeros(t, either, ", n = 2 also after calls", targets = TWO, given = {{all, 2, .User}})
	expect_zeros(t, after, AFTER, source = .Heuristic, given = {{all, 0, .Heuristic}})
	expect_zeros(t, after, ", n = 2 after calls", targets = TWO, given = {{all, 0x102, .User}}) // more than fits
	expect_zeros(t, after, ", n = 2 after calls", targets = TWO, given = {{all, 2, .User}, {here, 5, .User}})
	// One about this function is about its entry. A call leaves 0 only if it does not say something else.
	expect_zeros(t, after, "", .Unlimited, given = {{here, 2, .User}})
	expect_zeros(t, after, "", .Unlimited, given = {{here, 2, .Heuristic}})
	expect_zeros(t, either, "", .Unlimited, given = {{here, 2, .User}})
	expect_zeros(t, after, AFTER, given = {{here, 0, .Heuristic}})
	expect_zeros(t, after, AFTER, given = {{here, 0x100, .User}})
	expect_zeros(t, after, AFTER, given = {{facts.function(0x50, facts.register_loc(N)), 2, .User}, {facts.function(START, facts.register_loc(E)), 2, .User}})
	// The entry has the weaker source, and only the answer that needs it gets it.
	expect_zeros(t, either, BOTH, source = .Heuristic, given = {{here, 0, .Heuristic}})
	expect_zeros(t, code(nop(), or_n()), AT_ENTRY, source = .Heuristic, given = {{here, 0, .Heuristic}})
	expect_zeros(t, either, BOTH, source = .Heuristic, given = {{all, 0, .Heuristic}, {here, 0, .User}})
	// Two numbers: they make no phi, unless one is changed.
	expect_zeros(t, either, "", .Unlimited, given = {{here, 2, .User}, {all, 0, .User}})
	changed := code(branch(0x13), call_far(), go(0x14), n_op(.Sub, k(2)), or_n())
	expect_zeros(t, changed, ", n = 2, n = 0 after calls", given = {{here, 2, .User}, {all, 0, .User}})
	changed = code(branch(0x13), call_far(), go(0x14), n_op(.Add, k(2)), or_n())
	expect_zeros(t, changed, ", n = 0, n = 2 after calls", targets = TWO, source = .Heuristic, given = {{here, 0, .User}, {all, 2, .Heuristic}})
}

// The walk through phis is not part of MAX_WALK, and an attempt walks every value only once. The other walks are.
@(test)
tables_walk_through_phis :: proc(t: ^testing.T) {
	look :: proc(t: ^testing.T, program: [][]ir.Op) -> tables.Refusal {
		c: Case
		case_init(&c, program, {0..<256 = u8(START)})
		defer case_destroy(&c)
		r := find_once(t, &c, START + u64(len(program) - 1))
		defer tables.result_destroy(&r)
		return r.refusal
	}
	long := make([dynamic]ir.Op, context.temp_allocator)
	append(&long, op(.Copy, reg(N), k(0)))
	for _ in 0 ..< 40_000 do append(&long, op(.Add, reg(N), reg(N), k(0)))
	testing.expect_value(t, look(t, code(branch(0x12), long[:], or_n())), tables.Refusal.None)
	// n is 0 at first in the loop, and all that is made from it is taken back when it comes around as 1.
	long[0] = op(.Add, reg(N), reg(N), k(1))
	testing.expect_value(t, look(t, code(set_n(0), branch(0x14), long[:], go(0x11), or_n())), tables.Refusal.Unlimited)
	// The same calculation in the index itself is too long.
	testing.expect_value(t, look(t, code(long[:], or_n())), tables.Refusal.Too_Long)
	// Each phi is made from the one before, and the target needs all of them, the last one first.
	DIAMONDS :: 1500
	list := make([dynamic][]ir.Op, context.temp_allocator)
	for i in 0 ..< DIAMONDS {
		append(&list, branch(START + u64(3 * i) + 2), n_op(.Or, reg(N)), do_ops(op(.Or, reg(J), reg(N), i == 0 ? k(0) : reg(J))))
	}
	index := do_ops(op(.And, tmp(0), reg(I), k(1)), op(.Or, tmp(1), tmp(0), reg(J)), op(.ZExt, tmp(2, 16), tmp(1)), op(.Add, tmp(3, 16), tmp(2, 16), k(TABLE, 16)),
		load(CODE, tmp(4), tmp(3, 16)), op(.ZExt, tmp(5, 16), tmp(4)), jump_to(tmp(5, 16)))
	append(&list, index)
	testing.expect_value(t, look(t, list[:]), tables.Refusal.None)
}

// A loop with a switch, as in a state machine. Every case calculates new values from all registers, so the index is a phi that
// is made from the whole function.
@(test)
tables_loop_over_a_large_switch :: proc(t: ^testing.T) {
	CASES :: 100
	registers := [?]arch.Reg_Id{I, J, K}
	list := make([dynamic][]ir.Op, context.temp_allocator)
	append(&list, below(I, CASES), branch(0x13), ret(), dispatch(I))
	table: [CASES]u8
	targets: [CASES]u64
	for i in 0 ..< CASES {
		targets[i] = START + u64(len(list))
		table[i] = u8(targets[i])
		body := make([dynamic]ir.Op, context.temp_allocator)
		for n in 0 ..< 900 {
			to, from := registers[(i + n) % 3], registers[(i + n + 1 + n / 3 % 2) % 3]
			append(&body, op(n % 2 == 0 ? .Add : .Xor, reg(to), reg(to), reg(from)))
		}
		append(&list, body[:], go(START))
	}
	c: Case
	case_init(&c, list[:], table[:])
	defer case_destroy(&c)
	start := time.tick_now()
	r := find(t, &c, 0x13) // also with the cases
	defer tables.result_destroy(&r)
	log.infof("a loop over a large switch: %v, %.2f s", r.refusal, time.duration_seconds(time.tick_since(start)))
	testing.expectf(t, slice.equal(r.targets, targets[:]), "%v, %d targets", r.refusal, len(r.targets))
}

@(test)
tables_take_little_time :: proc(t: ^testing.T) {
	// 16 bits, and nearly as many operations as are allowed, all of them needed for every combination.
	long :: proc(n: int) -> [][]ir.Op {
		list := make([dynamic]ir.Op, context.temp_allocator)
		for _ in 0 ..< n do append(&list, op(.Add, reg(W), reg(W), k(0, 16)))
		append(&list, load(CODE, tmp(0, 16), reg(W)), op(.ZExt, tmp(1, 32), tmp(0, 16)), op(.Extract, tmp(2, 16), tmp(1, 32), k(0)), jump_to(tmp(2, 16)))
		return code(list[:], ret(), ret())
	}
	guard := do_ops(op(.Sub, tmp(0, 16), reg(W), k(0x3000, 16)), op(.ULt, reg(C), tmp(0, 16), k(0x7FFF, 16)))
	body := long(24)[0]
	c: Case
	table := make([]u8, 0x8002, context.temp_allocator)
	for i in 0 ..< len(table) / 2 do table[2 * i + 1] = 0x20 // 0x2000, and 0x20 between two of them
	case_init(&c, code(guard, branch(0x13), ret(), body, ret(), ret()), table, base = 0x3000, filler = 0x2000)
	defer case_destroy(&c)
	start := time.tick_now()
	r := find_once(t, &c, 0x13)
	defer tables.result_destroy(&r)
	took := time.duration_seconds(time.tick_since(start))
	log.infof("a search over 2^16 combinations: %v, %.2f s", r.refusal, took)
	testing.expectf(t, slice.equal(r.targets, []u64{0x20, 0x2000}), "%v, %d", r.refusal, len(r.targets))
	testing.expectf(t, took < 5, "%.2f s", took) // much more than it takes, for a machine that is busy
	start = time.tick_now()
	expect_refusal(t, code(guard, branch(0x13), ret(), long(200)[0], ret(), ret()), {}, 0x13, .Too_Long, filler = 0x2000)
	log.infof("a search that is too long: %.2f s", time.duration_seconds(time.tick_since(start)))
}

// The largest table over one byte: less than half of its values, as a check of the sign leaves half. A real switch with more
// cases is refused, a known limit.
@(test)
tables_half_of_a_byte :: proc(t: ^testing.T) {
	for n in u64(126) ..= 129 {
		c: Case
		table: [256]u8
		for &v, i in table do v = 0x14 + u8(i % 3)
		// The table is as long as the condition says, and nothing after it could be a target.
		for &v in table[n:] do v = 0
		case_init(&c, code(below(I, n), branch(0x13), ret(), dispatch(I), nop(), nop(), ret()), table[:])
		defer case_destroy(&c)
		r := find(t, &c, 0x13)
		defer tables.result_destroy(&r)
		if n <= 127 do testing.expectf(t, slice.equal(r.targets, []u64{0x14, 0x15, 0x16}), "%d cases: %v", n, r)
		else do testing.expectf(t, r.refusal == .Unlimited, "%d cases: %v", n, r)
	}
}

// The conditions that are used, and those that are not, over the bits of q and of i.
@(test)
tables_conditions_on_bits :: proc(t: ^testing.T) {
	bit :: proc(index: u16, n: u64) -> ir.Op { return op(.Extract, tmp(index, 1), reg(Q), k(n)) }
	to := do_ops(op(.And, tmp(0), reg(QL), k(3)), op(.ZExt, tmp(1, 16), tmp(0)), op(.Add, tmp(2, 16), tmp(1, 16), k(0x16, 16)), jump_to(tmp(2, 16)))
	tail := [][]ir.Op{nop(), nop(), nop(), ret()}
	program :: proc(list, tail: [][]ir.Op) -> [][]ir.Op { return slice.concatenate([][][]ir.Op{list, tail}, context.temp_allocator) }
	// Bit 8 is that of bit 0, and then it is 1. The target depends on bit 0 only, but the second condition matters through the first one.
	same := do_ops(bit(0, 0), bit(1, 8), op(.Eq, reg(C), tmp(0, 1), tmp(1, 1)))
	set := do_ops(op(.Extract, reg(C), reg(Q), k(8)))
	expect_targets(t, program(code(same, branch(0x13), ret(), set, branch(0x16), ret()), program(code(to), tail)), {}, 0x16, {0x17, 0x19})
	// About other bits of q, and something else: it is left out.
	other := do_ops(bit(0, 12), op(.Extract, tmp(1, 1), reg(J), k(0)), op(.Eq, reg(C), tmp(0, 1), tmp(1, 1)))
	expect_targets(t, program(code(nop(), nop(), nop(), other, branch(0x16), ret()), program(code(to), tail)), {}, 0x16, {0x16, 0x17, 0x18, 0x19})
	// (q & 16 & 15) != 0 never holds.
	never := do_ops(op(.And, tmp(0), reg(QL), k(16)), op(.And, tmp(1), tmp(0), k(15)), op(.Ne, reg(C), tmp(1), k(0)))
	expect_refusal(t, program(code(nop(), nop(), nop(), never, branch(0x16), ret()), program(code(to), tail)), {}, 0x16, .No_Values)
}

// if (i < 4) goto *table[f(i)], where f gives nearly what a table needs
@(test)
tables_uneven_indices :: proc(t: ^testing.T) {
	SAME := []u8{0..<600 = 0x16}
	wide, half := op(.ZExt, tmp(0, 16), reg(I)), op(.LShr, tmp(1, 16), tmp(0, 16), k(1))
	// 2 * i + (bit 0 ^ bit 1)
	uneven := indexed(tmp(5, 16), wide, half, op(.Xor, tmp(2, 16), tmp(0, 16), tmp(1, 16)), op(.And, tmp(3, 16), tmp(2, 16), k(1, 16)), op(.Shl, tmp(4, 16), tmp(0, 16), k(1)), op(.Add, tmp(5, 16), tmp(4, 16), tmp(3, 16)))
	expect_refusal(t, code(below(I, 4), branch(0x13), ret(), uneven, nop(), nop(), ret()), SAME, 0x13, .Unlimited)
	// The one that is left cannot be too far from another, but the others are.
	expect_refusal(t, code(below(I, 1), branch(0x13), ret(), uneven, nop(), nop(), ret()), SAME, 0x13, .Unlimited)
	// i | bit 1 of i, which gives 3 for 2 and for 3
	twice := indexed(tmp(4, 16), wide, half, op(.And, tmp(3, 16), tmp(1, 16), k(1, 16)), op(.Or, tmp(4, 16), tmp(0, 16), tmp(3, 16)))
	expect_refusal(t, code(below(I, 4), branch(0x13), ret(), twice, nop(), nop(), ret()), SAME, 0x13, .Unlimited)
	// -4 <= i < 4, but 252 to 255 are at the end of the table.
	signed := do_ops(op(.Add, tmp(0), reg(I), k(4)), op(.ULt, reg(C), tmp(0), k(8)))
	expect_refusal(t, code(signed, branch(0x13), ret(), dispatch(I), nop(), nop(), ret()), SAME, 0x13, .Unlimited)
}

// An index that goes around the whole space: less than half of it, from any address on, is still a table.
@(test)
tables_half_of_the_space :: proc(t: ^testing.T) {
	table := make([]u8, 0x10000, context.temp_allocator)
	slice.fill(table, 0x14)
	for from in ([]u64{0x100, 0x4000, 0x7F00}) do for n in ([]u64{0x7FFF, 0x8000}) {
		c: Case
		in_range := do_ops(op(.Sub, tmp(0, 16), reg(W), k(from, 16)), op(.ULt, reg(C), tmp(0, 16), k(n, 16)))
		case_init(&c, code(in_range, branch(0x13), ret(), do_ops(load(CODE, tmp(0), reg(W)), op(.ZExt, tmp(1, 16), tmp(0)), jump_to(tmp(1, 16))), ret()), table, base = 0)
		defer case_destroy(&c)
		r := find(t, &c, 0x13)
		defer tables.result_destroy(&r)
		testing.expectf(t, r.refusal == (n == 0x7FFF ? .None : .Unlimited), "from %x, %x: %v", from, n, r)
	}
}

// goto *table[index], with the index made by `ops` in a value of 16 bits
@(private = "file")
indexed :: proc(index: ir.Operand, ops: ..ir.Op) -> []ir.Op {
	tail := []ir.Op{op(.Add, tmp(20, 16), index, k(TABLE, 16)), load(CODE, tmp(21), tmp(20, 16)), op(.ZExt, tmp(22, 16), tmp(21)), jump_to(tmp(22, 16))}
	return slice.concatenate([][]ir.Op{ops, tail}, context.temp_allocator)
}

@(test)
tables_masks_that_limit_nothing :: proc(t: ^testing.T) {
	refused :: proc(t: ^testing.T, d: []ir.Op, loc := #caller_location) {
		expect_refusal(t, code(nop(), d, ret()), slice.clone([]u8{0..<4096 = 0x12}, context.temp_allocator), 0x11, .Unlimited, loc = loc)
	}
	accepted :: proc(t: ^testing.T, d: []ir.Op, loc := #caller_location) {
		expect_targets(t, code(nop(), d, ret()), slice.clone([]u8{0..<4096 = 0x12}, context.temp_allocator), 0x11, {0x12}, loc = loc)
	}
	wide := op(.ZExt, tmp(10, 16), tmp(9))
	// (i << 1) ^ (i & 1): i also gets there without the mask.
	refused(t, indexed(tmp(10, 16), op(.Shl, tmp(0), reg(I), k(1)), op(.And, tmp(1), reg(I), k(1)), op(.Xor, tmp(9), tmp(0), tmp(1)), wide))
	// (i & 15) | (i >> 4 & 15) << 4: two masks that let everything through together, and with one bit less
	halves :: proc(m: u64) -> []ir.Op {
		return do_ops(op(.And, tmp(0), reg(I), k(15)), op(.Concat, tmp(1), tmp(4, 4), tmp(5, 4)), op(.And, tmp(2), tmp(1), k(m)), op(.Shl, tmp(3), tmp(2), k(4)), op(.Or, tmp(9), tmp(0), tmp(3)))
	}
	swapped := []ir.Op{op(.Extract, tmp(4, 4), reg(I), k(4)), op(.Extract, tmp(5, 4), reg(I), k(0))}
	refused(t, indexed(tmp(10, 16), ..slice.concatenate([][]ir.Op{swapped, halves(15), {wide}}, context.temp_allocator)))
	accepted(t, indexed(tmp(10, 16), ..slice.concatenate([][]ir.Op{swapped, halves(7), {wide}}, context.temp_allocator)))
	// (i & 127) ^ (i with its halves swapped & 127): each clears a bit, but the other lets it through.
	crossed := []ir.Op{op(.Concat, tmp(1), tmp(4, 4), tmp(5, 4)), op(.And, tmp(2), tmp(1), k(127)), op(.And, tmp(3), reg(I), k(127)), op(.Xor, tmp(9), tmp(2), tmp(3)), wide}
	refused(t, indexed(tmp(10, 16), ..slice.concatenate([][]ir.Op{swapped, crossed}, context.temp_allocator)))
	// The low byte of w twice, and only the upper one of them has a mask.
	refused(t, indexed(tmp(10, 16), op(.Extract, tmp(0), reg(W), k(0)), op(.Concat, tmp(1, 16), tmp(0), tmp(0)), op(.And, tmp(2, 16), tmp(1, 16), k(0x7FFF, 16)), op(.Extract, tmp(9), tmp(2, 16), k(0)), wide))
	// (i & 0x77) | (bit 7 of i), with a mask for each, is i & 0xF7. The same with + and ^.
	for join in ([]ir.Op_Code{.Or, .Add, .Xor}) {
		highest := []ir.Op{op(.LShr, tmp(0), reg(I), k(1)), op(.Concat, tmp(1), tmp(4, 4), tmp(5, 4)), op(.And, tmp(2), tmp(1), k(8)), op(.Shl, tmp(3), tmp(2), k(4)), op(.And, tmp(6), reg(I), k(0x77)), op(join, tmp(9), tmp(6), tmp(3)), wide}
		refused(t, indexed(tmp(10, 16), ..slice.concatenate([][]ir.Op{swapped, highest}, context.temp_allocator)))
	}
	// i & 0x70 with a mask, and i >> 4 below it without.
	refused(t, indexed(tmp(10, 16), op(.And, tmp(0), reg(I), k(0x70)), op(.LShr, tmp(1), reg(I), k(4)), op(.Or, tmp(9), tmp(0), tmp(1)), wide))
	// i & 0x7F and 7 bits of i with its halves swapped, all of i in another order. A mask after that is one of a calculation.
	refused(t, indexed(tmp(10, 16), ..slice.concatenate([][]ir.Op{swapped, crossed[:3], {op(.Xor, tmp(6), tmp(2), tmp(3)), op(.And, tmp(9), tmp(6), k(0xFE)), wide}}, context.temp_allocator)))
	// The same after a mask of its own that only clears the lowest bit.
	cleared := []ir.Op{op(.And, tmp(8), reg(I), k(0xFE)), op(.Extract, tmp(4, 4), tmp(8), k(4)), op(.Extract, tmp(5, 4), tmp(8), k(0)), crossed[0], crossed[1], op(.And, tmp(3), tmp(8), k(127)), crossed[3], wide}
	refused(t, indexed(tmp(10, 16), ..cleared))
	// (i >> 4) * 256 + (i & 7): the shift has no mask.
	for shift in ([]ir.Op{op(.Extract, tmp(1), tmp(0, 16), k(4)), op(.LShr, tmp(1), reg(I), k(4))}) {
		refused(t, indexed(tmp(10, 16), op(.ZExt, tmp(0, 16), reg(I)), shift, op(.And, tmp(2), reg(I), k(7)), op(.Concat, tmp(10, 16), tmp(2), tmp(1))))
	}
	// One mask for two unknowns.
	accepted(t, indexed(tmp(10, 16), op(.Concat, tmp(0, 16), reg(I), reg(J)), op(.And, tmp(10, 16), tmp(0, 16), k(0x707, 16))))
	// Masks over what cannot be 1 anyway. The first one clears the lowest bit, too.
	refused(t, indexed(tmp(1, 16), op(.ZExt, tmp(0, 16), reg(I)), op(.And, tmp(1, 16), tmp(0, 16), k(0xFE, 16))))
	refused(t, indexed(tmp(1, 16), op(.ZExt, tmp(0, 16), reg(I)), op(.And, tmp(1, 16), tmp(0, 16), k(0xFF, 16))))
	refused(t, indexed(tmp(2, 16), op(.ZExt, tmp(0, 16), reg(I)), op(.Shl, tmp(1, 16), tmp(0, 16), k(1, 16)), op(.And, tmp(2, 16), tmp(1, 16), k(0x1FF, 16))))
	accepted(t, indexed(tmp(2, 16), op(.ZExt, tmp(0, 16), reg(I)), op(.Shl, tmp(1, 16), tmp(0, 16), k(1, 16)), op(.And, tmp(2, 16), tmp(1, 16), k(0xFF, 16))))
	refused(t, indexed(tmp(3, 16), op(.LShr, tmp(0), reg(I), k(1)), op(.And, tmp(1), tmp(0), k(0x7F)), op(.ZExt, tmp(3, 16), tmp(1))))
	// This one clears the highest bit, but the next operation would lose it, too.
	refused(t, indexed(tmp(3, 16), op(.And, tmp(0), reg(I), k(0x7F)), op(.Extract, tmp(1, 4), tmp(0), k(0)), op(.ZExt, tmp(3, 16), tmp(1, 4))))
	// Bits that overlap have not only been moved, also if they are of another unknown that has a mask of its own.
	shifted := op(.LShr, tmp(0), reg(I), k(1))
	refused(t, indexed(tmp(10, 16), shifted, op(.Or, tmp(1), reg(I), tmp(0)), op(.And, tmp(9), tmp(1), k(0x3F)), wide))
	low := op(.And, tmp(0), reg(J), k(3))
	refused(t, indexed(tmp(10, 16), low, op(.Or, tmp(1), reg(I), tmp(0)), op(.And, tmp(9), tmp(1), k(7)), wide))
	refused(t, indexed(tmp(10, 16), low, op(.Or, tmp(1), tmp(0), reg(I)), op(.And, tmp(9), tmp(1), k(7)), wide))
	// i & j is no mask.
	refused(t, indexed(tmp(10, 16), op(.And, tmp(0), reg(I), reg(J)), op(.Extract, tmp(1, 4), tmp(0), k(0)), op(.ZExt, tmp(10, 16), tmp(1, 4))))
	// Where the bits are after a move: 0:i & 0x7FFE keeps the highest one of i, and what is left of i >> 4 has only 4.
	refused(t, indexed(tmp(1, 16), op(.Concat, tmp(0, 16), reg(I), k(0)), op(.And, tmp(1, 16), tmp(0, 16), k(0x7FFE, 16))))
	refused(t, indexed(tmp(10, 16), op(.ZExt, tmp(0, 16), reg(I)), op(.Extract, tmp(1), tmp(0, 16), k(4)), op(.And, tmp(9), tmp(1), k(15)), wide))
	// A way on which everything gets lost needs no mask.
	accepted(t, indexed(tmp(10, 16), op(.And, tmp(0), reg(I), k(7)), op(.LShr, tmp(1), reg(I), k(4)), op(.Shl, tmp(2), tmp(1), k(8)), op(.Or, tmp(9), tmp(0), tmp(2)), wide))
	// One masked, one not, in both orders. Two masked.
	for first in ([]arch.Reg_Id{I, J}) {
		second := first == I ? J : I
		refused(t, indexed(tmp(10, 16), op(.And, tmp(0), reg(first), k(7)), op(.Add, tmp(9), tmp(0), reg(second)), wide))
		refused(t, indexed(tmp(10, 16), op(.And, tmp(0), reg(first), k(7)), op(.Add, tmp(9), reg(second), tmp(0)), wide))
		refused(t, indexed(tmp(10, 16), op(.And, tmp(0), reg(first), k(7)), op(.Concat, tmp(10, 16), tmp(0), reg(second))))
	}
	accepted(t, indexed(tmp(10, 16), op(.And, tmp(0), reg(I), k(7)), op(.And, tmp(1), reg(J), k(7)), op(.Add, tmp(9), tmp(0), tmp(1)), wide))
}

// Two unknowns: what a condition says about the one must not count for the other.
@(test)
tables_unknowns_do_not_pay_for_each_other :: proc(t: ^testing.T) {
	// All of the code space, so that no refusal is only for a load that leaves it.
	table := make([]u8, 0x10000, context.temp_allocator)
	slice.fill(table, 0x17)
	refused :: proc(t: ^testing.T, program: [][]ir.Op, table: []u8, jump: u64, loc := #caller_location) {
		c: Case
		case_init(&c, program, table, base = 0)
		defer case_destroy(&c)
		r := find(t, &c, jump, loc = loc)
		defer tables.result_destroy(&r)
		testing.expectf(t, r.refusal == .Unlimited, "%v", r, loc = loc)
	}
	SAME := table[:0xF000]
	Index :: enum {
		Sum,       // i + j
		Sum_16,    // 16 * i + j
		Low_I,     // j:i
		Low_J,     // i:j
	}
	index_of :: proc(i: Index) -> []ir.Op {
		switch i {
		case .Sum:    return indexed(tmp(3, 16), op(.Add, tmp(0), reg(I), reg(J)), op(.ZExt, tmp(3, 16), tmp(0)))
		case .Sum_16: return indexed(tmp(3, 16), op(.ZExt, tmp(0, 16), reg(I)), op(.Shl, tmp(1, 16), tmp(0, 16), k(4, 16)), op(.ZExt, tmp(2, 16), reg(J)), op(.Add, tmp(3, 16), tmp(1, 16), tmp(2, 16)))
		case .Low_I:  return indexed(tmp(3, 16), op(.Concat, tmp(3, 16), reg(I), reg(J)))
		case .Low_J:  return indexed(tmp(3, 16), op(.Concat, tmp(3, 16), reg(J), reg(I)))
		}
		return nil
	}
	Condition :: enum {
		Differ,  // i != j
		Sum,     // i + j < 4
		Xor,     // (i ^ j) < 4
		Less,    // i < j
		Both,    // i < 4 && i != j, as one value
	}
	condition :: proc(c: Condition) -> []ir.Op {
		switch c {
		case .Differ: return do_ops(op(.Ne, reg(C), reg(I), reg(J)))
		case .Sum:    return do_ops(op(.Add, tmp(0), reg(I), reg(J)), op(.ULt, reg(C), tmp(0), k(4)))
		case .Xor:    return do_ops(op(.Xor, tmp(0), reg(I), reg(J)), op(.ULt, reg(C), tmp(0), k(4)))
		case .Less:   return do_ops(op(.ULt, reg(C), reg(I), reg(J)))
		case .Both:   return do_ops(op(.ULt, tmp(0, 1), reg(I), k(4)), op(.Ne, tmp(1, 1), reg(I), reg(J)), op(.And, reg(C), tmp(0, 1), tmp(1, 1)))
		}
		return nil
	}
	for c in Condition do for i in Index {
		// i < 4 && i != j as one value looks at all of i:j, and says that it is below 1024.
		if c == .Both && i == .Low_J do continue
		refused(t, code(condition(c), branch(0x13), ret(), index_of(i), nop(), nop(), nop(), ret()), table, 0x13)
		// The same after i < 4. Two of them can say that j is small, too, but each is about another part of it.
		refused(t, code(below(I, 4), branch(0x13), ret(), condition(c), branch(0x16), ret(), index_of(i), ret()), table, 0x16)
	}
	// i:j is one number, and i < 4 says that it is below 1024, but it could as well be table[i][j] without a check of j.
	refused(t, code(below(I, 4), branch(0x13), ret(), index_of(.Low_J), nop(), nop(), nop(), ret()), table, 0x13)
	number := do_ops(op(.Concat, tmp(0, 16), reg(J), reg(I)), op(.ULt, reg(C), tmp(0, 16), k(1024, 16)))
	expect_targets(t, code(number, branch(0x13), ret(), index_of(.Low_J), nop(), nop(), nop(), ret()), SAME, 0x13, {0x17})
	refused(t, code(below(I, 4), branch(0x13), ret(), index_of(.Low_I), nop(), nop(), nop(), ret()), table, 0x13)
	// A row of 8, with a mask for the one part and a check for the other: too much to argue about. With two masks it is fine.
	row := indexed(tmp(4, 16), op(.And, tmp(0), reg(J), k(7)), op(.Shl, tmp(1), reg(I), k(3)), op(.Or, tmp(2), tmp(0), tmp(1)), op(.ZExt, tmp(4, 16), tmp(2)))
	expect_refusal(t, code(below(I, 4), branch(0x13), ret(), row, nop(), nop(), nop(), ret()), SAME, 0x13, .Unlimited)
	expect_targets(t, code(do_ops(op(.And, reg(I), reg(I), k(3))), nop(), nop(), row, nop(), nop(), nop(), ret()), SAME, 0x13, {0x17})
	expect_refusal(t, code(below(J, 4), branch(0x13), ret(), row, nop(), nop(), nop(), ret()), SAME, 0x13, .Unlimited)
	// A check of the whole index limits both, whatever the mask is for.
	whole := do_ops(op(.And, tmp(0), reg(J), k(7)), op(.Shl, tmp(1), reg(I), k(3)), op(.Or, tmp(2), tmp(0), tmp(1)), op(.ULt, reg(C), tmp(2), k(32)))
	expect_targets(t, code(whole, branch(0x13), ret(), row, nop(), nop(), nop(), ret()), SAME, 0x13, {0x17})
	// (i < 4 && j < 4) as one value is not about i alone, and i < 8 not about i >> 1 alone.
	sum := do_ops(op(.ZExt, tmp(0, 16), reg(I)), op(.Add, tmp(1, 16), tmp(0, 16), k(TABLE, 16)), load(CODE, tmp(2), tmp(1, 16)), op(.ZExt, tmp(3, 16), reg(J)), op(.Add, tmp(4, 16), tmp(3, 16), k(TABLE, 16)),
		load(CODE, tmp(5), tmp(4, 16)), op(.And, tmp(6), tmp(2), tmp(5)), op(.ZExt, tmp(7, 16), tmp(6)), jump_to(tmp(7, 16)))
	as_one := do_ops(op(.ULt, tmp(0, 1), reg(I), k(4)), op(.ULt, tmp(1, 1), reg(J), k(4)), op(.And, reg(C), tmp(0, 1), tmp(1, 1)))
	expect_refusal(t, code(as_one, branch(0x13), ret(), sum, nop(), nop(), nop(), ret()), SAME, 0x13, .Unlimited)
	expect_targets(t, code(below(I, 4), branch(0x13), ret(), below(J, 4), branch(0x16), ret(), sum, ret()), SAME, 0x16, {0x17})
	expect_refusal(t, code(below(I, 8), branch(0x13), ret(), do_ops(op(.LShr, reg(J), reg(I), k(1))), dispatch(J), nop(), nop(), ret()), SAME, 0x14, .Unlimited)
	// x >= 100 && x <= 200, a range from two conditions
	expect_targets(t, code(do_ops(op(.ULe, reg(C), k(100), reg(I))), branch(0x13), ret(), do_ops(op(.ULe, reg(C), reg(I), k(200))), branch(0x16), ret(), dispatch(I), ret()), SAME, 0x16, {0x17})
	// Few values, but over the whole range.
	expect_refusal(t, code(do_ops(op(.And, tmp(0), reg(I), k(0x81)), op(.Eq, reg(C), tmp(0), k(0x80))), branch(0x13), ret(), do_ops(op(.Xor, reg(I), reg(I), k(0x40)), op(.Mul, reg(I), reg(I), k(3))), dispatch(I), nop(), nop(), ret()), SAME, 0x14, .Unlimited)
	// The index is also added to what the table gave.
	twice := do_ops(op(.And, tmp(0), reg(I), k(3)), op(.ZExt, tmp(1, 16), tmp(0)), op(.Add, tmp(2, 16), tmp(1, 16), k(TABLE, 16)), load(CODE, tmp(3), tmp(2, 16)), op(.Add, tmp(4), tmp(3), reg(J)), op(.ZExt, tmp(5, 16), tmp(4)), jump_to(tmp(5, 16)))
	expect_refusal(t, code(twice), SAME, 0x10, .Unlimited, filler = 300)
	expect_refusal(t, code(below(J, 4), branch(0x13), ret(), twice), SAME, 0x13, .Unlimited, filler = 300)
	// -3 <= i < 4 around address 0: the range goes over the end of the code space.
	around: Case
	signed := do_ops(op(.SExt, tmp(0, 16), reg(I)), load(CODE, tmp(1), tmp(0, 16)), op(.ZExt, tmp(2, 16), tmp(1)), jump_to(tmp(2, 16)))
	case_init(&around, code(do_ops(op(.Add, tmp(0), reg(I), k(3)), op(.ULt, reg(C), tmp(0), k(7))), branch(0x13), ret(), signed, nop(), nop(), nop(), ret()), table, base = 0)
	defer case_destroy(&around)
	circular := find(t, &around, 0x13)
	defer tables.result_destroy(&circular)
	testing.expectf(t, slice.equal(circular.targets, []u64{0x17}), "%v", circular)
	// A table of offsets into a second one.
	c: Case
	chain := indexed(tmp(4, 16), op(.And, tmp(0), reg(I), k(3)), op(.ZExt, tmp(1, 16), tmp(0)), op(.Add, tmp(2, 16), tmp(1, 16), k(TABLE + 8, 16)), load(CODE, tmp(3), tmp(2, 16)), op(.ZExt, tmp(4, 16), tmp(3)))
	case_init(&c, code(chain, ret(), ret()), {0x11, 0, 0, 0, 0, 0x12, 0, 0, 0, 5, 5, 0})
	defer case_destroy(&c)
	r := find(t, &c, 0x10)
	defer tables.result_destroy(&r)
	testing.expectf(t, slice.equal(r.targets, []u64{0x11, 0x12}), "%v", r)
}

@(test)
tables_bytes_that_were_read :: proc(t: ^testing.T) {
	// The value that is loaded is also looked at by a condition.
	for shared in ([]bool{false, true}) {
		c: Case
		looks := do_ops(op(.ZExt, tmp(0, 16), reg(I)), op(.Add, tmp(1, 16), tmp(0, 16), k(0x17, 16)), load(CODE, reg(J), tmp(1, 16)), op(.Ne, reg(C), shared ? reg(J) : reg(I), k(0xEE)))
		case_init(&c, code(below(I, 4), branch(0x13), ret(), looks, branch(0x16), ret(), do_ops(op(.ZExt, tmp(3, 16), reg(J)), jump_to(tmp(3, 16))), nop(), nop(), nop(), nop(), ret()), {0x18, 0x18, 0x18, 0x18}, base = 0x17)
		defer case_destroy(&c)
		r := find(t, &c, 0x16)
		defer tables.result_destroy(&r)
		testing.expectf(t, r.refusal == .Reads_Code, "shared %v: %v", shared, r)
	}
	// What only a refused combination reads does not count: the one with 0x14 at 0x14.
	c: Case
	looks := do_ops(op(.ZExt, tmp(0, 16), reg(I)), op(.Add, tmp(1, 16), tmp(0, 16), k(0x14, 16)), load(CODE, reg(J), tmp(1, 16)), op(.Ne, reg(C), reg(J), k(0x14)))
	case_init(&c, code(below(I, 4), branch(0x13), ret(), looks, branch(0x1A), ret(), nop(), nop(), nop(), nop(), do_ops(op(.ZExt, tmp(3, 16), reg(J)), jump_to(tmp(3, 16))), ret()), {0x14, 0x14, 0x14, 0x1B}, base = 0x14)
	defer case_destroy(&c)
	r := find(t, &c, 0x1A)
	defer tables.result_destroy(&r)
	testing.expectf(t, slice.equal(r.targets, []u64{0x1B}), "%v", r)

	// Only the second byte of the instruction at the target.
	for wide in ([]u64{0, 0x14}) {
		second: Case
		case_init(&second, code(below(I, 1), branch(0x13), ret(), dispatch(I, 0x15), nop(), nop(), ret()), {0x14}, base = 0x15)
		second.wide = wide
		defer case_destroy(&second)
		got := find(t, &second, 0x13)
		defer tables.result_destroy(&got)
		testing.expect_value(t, got.refusal, wide == 0 ? tables.Refusal.None : .Reads_Code)
	}
}

@(test)
tables_other_unknown_ways :: proc(t: ^testing.T) {
	note :: proc(r: ^tables.Result, c: ^Case) -> string {
		sb := strings.builder_make(context.temp_allocator)
		tables.write_note(&sb, r, &c.arch)
		return strings.to_string(sb)
	}
	bit := do_ops(op(.Extract, reg(C), reg(Q), k(0)))
	// Before the check it can go to an unknown address, or to one without code.
	for way in ([]([]ir.Op){do_ops(jump_to(reg(W))), nil}) {
		c: Case
		case_init(&c, code(bit, branch(0x18), below(I, 4), branch(0x15), ret(), dispatch(I), ret(), ret(), way), {0x16, 0x16, 0x17, 0x17})
		defer case_destroy(&c)
		r := find(t, &c, 0x15)
		defer tables.result_destroy(&r)
		testing.expectf(t, slice.equal(r.targets, []u64{0x16, 0x17}) && r.unknown_ways && r.source == .Calling_Convention, "%v", r)
		testing.expect_value(t, note(&r, &c), "jump table, assumes its index is limited to its length, no way back from unknown code")
	}
	// Behind a case, which is no exit of the switch even if it is its only one.
	for cases in ([][]u8{{0x14, 0x15}, {0x14, 0x14}}) {
		both := []u64{u64(cases[0]), u64(cases[1])}
		c: Case
		case_init(&c, code(below(I, 2), branch(0x13), ret(), dispatch(I), do_ops(jump_to(reg(W))), ret()), cases)
		defer case_destroy(&c)
		_, err := facts.add(&c.fs, facts.make_key(.Jump_Targets, facts.code(0x13)), facts.Targets{addrs = both[:cases[0] == cases[1] ? 1 : 2], complete = true}, .Proven)
		testing.expect_value(t, err, facts.Error.None)
		r := find_once(t, &c, 0x13)
		defer tables.result_destroy(&r)
		testing.expectf(t, r.refusal == .None && r.unknown_ways && r.source == .Calling_Convention, "%v", r)
	}
	// After the registers. A weaker source stays.
	c: Case
	case_init(&c, code(bit, branch(0x18), below(I, 4), branch(0x15), ret(), assuming()[3], nop(), ret(), do_ops(jump_to(reg(W)))), {0x16, 0x16, 0x17, 0x17})
	defer case_destroy(&c)
	facts.add(&c.fs, facts.make_key(.Location_Value, facts.global(facts.register_loc(E))), facts.Const_Value{0}, .Heuristic)
	r := find(t, &c, 0x15)
	defer tables.result_destroy(&r)
	testing.expectf(t, r.unknown_ways && r.source == .Heuristic, "%v", r)
	testing.expect_value(t, note(&r, &c), "jump table, assumes its index is limited to its length, n = 0, e = 0, no way back from unknown code")

	// The jump itself, with a list that is not complete, is no other way.
	own: Case
	case_init(&own, simple(), FOUR)
	defer case_destroy(&own)
	facts.add(&own.fs, facts.make_key(.Jump_Targets, facts.code(0x13)), facts.Targets{addrs = {0x14}, complete = false}, .User)
	open := find_once(t, &own, 0x13)
	defer tables.result_destroy(&open)
	testing.expectf(t, slice.equal(open.targets, []u64{0x14, 0x15, 0x16}) && !open.unknown_ways && open.source == .Calling_Convention, "%v", open)
}

// A condition that makes the search too large, by its bits or by its length, is not left out: there is no answer.
@(test)
tables_large_conditions :: proc(t: ^testing.T) {
	to := do_ops(op(.Extract, tmp(0, 3), reg(Q), k(0)), op(.Extract, tmp(1), reg(Q), k(0)), op(.And, tmp(2), tmp(1), k(7)), op(.ZExt, tmp(3, 16), tmp(2)), op(.Add, tmp(4, 16), tmp(3, 16), k(0x20, 16)), jump_to(tmp(4, 16)))
	// Not 3 in the low bits, about n bits, with `more` operations that change nothing.
	not_3 :: proc(n: u8, more: int) -> []ir.Op {
		list := make([dynamic]ir.Op, context.temp_allocator)
		append(&list, op(.Extract, tmp(0, n), reg(Q), k(0)), op(.Eq, tmp(1, 1), tmp(0, n), k(3, n)), op(.Extract, tmp(2, 3), tmp(0, n), k(0)), op(.Ne, tmp(3, 1), tmp(2, 3), k(3, 3)))
		append(&list, op(.Not, tmp(4, 1), tmp(1, 1)), op(.And, reg(C), tmp(3, 1), tmp(4, 1)))
		for _ in 0 ..< more do append(&list, op(.Xor, reg(C), reg(C), k(1, 1)))
		return list[:]
	}
	program :: proc(condition, to: []ir.Op) -> [][]ir.Op {
		list := slice.clone(code(condition, branch(0x13), ret(), to), context.temp_allocator)
		return list
	}
	without_3 := []u64{0x20, 0x21, 0x22, 0x24, 0x25, 0x26, 0x27}
	expect_targets(t, program(not_3(16, 0), to), {}, 0x13, without_3, filler = 40)
	expect_refusal(t, program(not_3(17, 0), to), {}, 0x13, .Too_Many_Unknowns, filler = 40)
	expect_targets(t, program(not_3(16, 10), to), {}, 0x13, without_3, filler = 40)
	expect_refusal(t, program(not_3(16, 70), to), {}, 0x13, .Too_Long, filler = 40)
	// Unless another one refuses most combinations. That nearest to the jump is asked first.
	first := do_ops(op(.Extract, tmp(0, 16), reg(Q), k(0)), op(.ULt, reg(C), tmp(0, 16), k(20, 16)))
	expect_targets(t, code(not_3(16, 70), branch(0x13), ret(), first, branch(0x16), ret(), to), {}, 0x16, without_3, filler = 40)
}

// k = i, then `checks` times `i -= 1; if (i < 0) return`, which never is, and then a switch over k & 3 or, if `other`, j & 3. Every
// condition is computed from all sums before it. `n`: n is added to that. Before all that there is room for `slots` checks of j, and `idle` of
// them are there.
@(private = "file")
many_checks :: proc(checks: int, other: bool, n := false, idle := 0, slots := 0) -> (program: [][]ir.Op, jump: u64) {
	list := make([dynamic][]ir.Op, context.temp_allocator)
	jump = START + u64(2 * (slots + checks) + 1)
	for i in 0 ..< slots {
		if i < idle do append(&list, do_ops(op(.Sub, reg(J), reg(J), k(1)), op(.ULt, reg(C), reg(J), k(0))), branch(jump + 1))
		else do append(&list, empty(), empty())
	}
	append(&list, do_ops(op(.Copy, reg(K), reg(I))))
	check := do_ops(op(.Sub, reg(I), reg(I), k(1)), op(.ULt, reg(C), reg(I), k(0)))
	out := branch(jump + 1)
	for _ in 0 ..< checks do append(&list, check, out)
	append(&list, do_ops(op(.And, tmp(0), reg(other ? J : K), k(3)), op(.Add, tmp(3), tmp(0), n ? reg(N) : k(0)), op(.ZExt, tmp(1, 16), tmp(3)), op(.Add, tmp(2, 16), tmp(1, 16), k(jump + 1, 16)), jump_to(tmp(2, 16))))
	return list[:], jump
}

@(test)
tables_walk_has_an_end :: proc(t: ^testing.T) {
	refusal_of :: proc(t: ^testing.T, checks: int, other: bool) -> tables.Refusal {
		c: Case
		program, jump := many_checks(checks, other)
		case_init(&c, program, {}, filler = 5)
		defer case_destroy(&c)
		r := find_once(t, &c, jump)
		defer tables.result_destroy(&r)
		return r.refusal
	}
	// The conditions have to be walked again and again. Nothing is answered without them.
	testing.expect_value(t, refusal_of(t, WALK_CHECKS, false), tables.Refusal.None)
	testing.expect_value(t, refusal_of(t, WALK_CHECKS + 1, false), tables.Refusal.Too_Long)
	// What has nothing to do with the target is walked only once.
	testing.expect_value(t, refusal_of(t, 5000, true), tables.Refusal.None)
}
@(private = "file")
WALK_CHECKS :: 711

// Random calculations over two registers of 5 bits, in one instruction. The flat IR runs them from every state, and
// the list must be exactly that, so no bit that matters may be left out. What limits the table is not asked.
@(test)
tables_random_calculations :: proc(t: ^testing.T) {
	found := 0
	for seed in u64(1) ..= 3000 {
		free_all(context.temp_allocator)
		gen := rand.create(seed)
		context.random_generator = rand.default_random_generator(&gen)
		ops := make([dynamic]ir.Op, context.temp_allocator)
		pool := make([dynamic]ir.Operand, context.temp_allocator)
		sums := make([dynamic]ir.Operand, context.temp_allocator)
		append(&pool, reg(U), reg(V), reg(U), reg(V))
		// One of the pool with as many bits, or a constant.
		same :: proc(pool: []ir.Operand, bits: u8) -> ir.Operand {
			if rand.int_max(3) > 0 do for _ in 0 ..< 20 {
				if o := rand.choice(pool); o.bits == bits do return o
			}
			return k(rand.uint64(), bits)
		}
		next := u16(0)
		for len(ops) < 9 {
			a := rand.choice(pool[:])
			d := tmp(next, a.bits)
			o: ir.Op
			switch rand.int_max(16) {
			case 0 ..= 2:
				b := rand.int_max(4) == 0 ? a : same(pool[:], a.bits)
				o = op(rand.int_max(2) == 0 ? .Add : .Sub, d, a, b, rand.int_max(2) == 0 ? ir.Operand{} : same(pool[:], 1))
			case 3: o = op(rand.choice([]ir.Op_Code{.Or, .Xor, .Mul}), d, a, same(pool[:], a.bits))
			case 4: o = op(.And, d, a, k(rand.uint64(), a.bits))
			case 5: o = op(rand.choice([]ir.Op_Code{.Not, .Neg}), d, a)
			case 6, 7:
				by := rand.int_max(8) == 0 ? rand.choice(pool[:]) : k(u64(rand.int_max(int(a.bits) + 1)))
				o = op(rand.choice([]ir.Op_Code{.Shl, .LShr, .AShr}), d, a, by)
			case 8:
				if a.bits >= 64 do continue
				d.bits += 1 + u8(rand.int_max(int(min(64 - a.bits, 16))))
				o = op(rand.int_max(2) == 0 ? .SExt : .ZExt, d, a)
			case 9, 10:
				d.bits = 1 + u8(rand.int_max(int(a.bits)))
				o = op(.Extract, d, a, k(u64(rand.int_max(int(a.bits - d.bits) + 1))))
			case 11, 12:
				b := rand.choice(pool[:])
				if a.bits + b.bits > 64 do continue
				d.bits += b.bits
				o = op(.Concat, d, a, b)
			case 13:
				d.bits = 1
				o = op(rand.choice([]ir.Op_Code{.Eq, .Ne, .ULt, .ULe, .SLt, .SLe}), d, a, same(pool[:], a.bits))
			case 14, 15:
				if len(sums) == 0 do continue
				sum := rand.choice(sums[:])
				d.bits = 1
				if rand.int_max(3) == 0 && sum.bits >= 2 do o = op(.Overflow, d, sum)
				else do o = op(.Carry, d, sum, k(u64(1 + rand.int_max(int(sum.bits)))))
			}
			append(&ops, o)
			append(&pool, d, d)
			if o.code == .Add || o.code == .Sub do append(&sums, d)
			next += 1
		}
		last := ops[len(ops) - 1].dst
		low := tmp(next, min(last.bits, 7))
		append(&ops, op(.Extract, low, last, k(u64(rand.int_max(int(last.bits - low.bits) + 1)))), op(.ZExt, tmp(next + 1, 16), low),
			op(.Add, tmp(next + 2, 16), tmp(next + 1, 16), k(START + 1, 16)), jump_to(tmp(next + 2, 16)))

		c: Case
		case_init(&c, code(ops[:]), {}, filler = 200)
		defer case_destroy(&c)
		at, lifted := blocks.get(&c.s, START)
		if !testing.expectf(t, lifted, "seed %d: %s", seed, blocks.instr(&c.s, at).text) do return
		r := find_once(t, &c, START, any_size = true)
		defer tables.result_destroy(&r)
		if r.refusal != .None {
			testing.expectf(t, r.refusal == .Not_A_Table, "seed %d: %v", seed, r.refusal)
			continue
		}
		found += 1
		m: ir.Machine
		ir.machine_init(&m, &c.arch)
		defer ir.machine_destroy(&m)
		seen: [0x100]bool
		for v in u64(0) ..< 1 << 10 {
			ir.write_reg(&m, U, v & 31)
			ir.write_reg(&m, V, v >> 5)
			to, _ := ir.execute(&m, blocks.instr_ops(&c.s, at), START + 1)
			seen[to] = true
		}
		real := make([dynamic]u64, context.temp_allocator)
		for s, to in seen do if s do append(&real, u64(to))
		testing.expectf(t, slice.equal(real[:], r.targets), "seed %d: goes to %x, found %x", seed, real, r.targets)
	}
	log.infof("%d of 3000 random calculations have a list", found)
	testing.expect(t, found > 1500)
}

// A condition on what a table holds does not say where it ends: the bytes behind it can pass or fail it as well.
@(test)
tables_checks_of_what_was_loaded :: proc(t: ^testing.T) {
	loaded := do_ops(op(.ZExt, tmp(0, 16), reg(I)), op(.Add, tmp(1, 16), tmp(0, 16), k(TABLE, 16)), load(CODE, reg(J), tmp(1, 16)))
	to := do_ops(op(.ZExt, tmp(3, 16), reg(J)), jump_to(tmp(3, 16)))
	not_0 := do_ops(op(.Ne, reg(C), reg(J), k(0)))
	small := do_ops(op(.ULt, reg(C), reg(J), k(0x20)))
	tail := [][]ir.Op{nop(), nop(), nop(), nop(), nop(), nop(), ret()}
	program :: proc(list: ..[][]ir.Op) -> [][]ir.Op { return slice.concatenate(list, context.temp_allocator) }
	table: [256]u8
	for &v, i in table[:100] do v = i < 4 ? 0x1A : 0x1B + u8(i % 3)
	expect_refusal(t, program(code(loaded, not_0, branch(0x14), ret(), to), tail), table[:], 0x14, .Unlimited, filler = 0x20)
	// The same after a check of i that does not limit it, and with a real one, on either side.
	expect_refusal(t, program(code(do_ops(op(.Ne, reg(C), reg(I), k(0))), branch(0x13), ret(), loaded, not_0, branch(0x17), ret(), to), tail), table[:], 0x17, .Unlimited, filler = 0x20)
	expect_targets(t, program(code(below(I, 6), branch(0x13), ret(), loaded, not_0, branch(0x17), ret(), to), tail), table[:], 0x17, {0x1A, 0x1C, 0x1D}, filler = 0x20)
	expect_targets(t, program(code(loaded, not_0, branch(0x14), ret(), below(I, 6), branch(0x17), ret(), to), tail), table[:], 0x17, {0x1A, 0x1C, 0x1D}, filler = 0x20)
	slice.fill(table[100:], 0xFF)
	expect_refusal(t, program(code(loaded, small, branch(0x14), ret(), to), tail), table[:], 0x14, .Unlimited, filler = 0x20)
	// It still takes targets away.
	table[2] = 0xFF
	table[3] = 0x1C
	expect_targets(t, program(code(below(I, 4), branch(0x13), ret(), loaded, small, branch(0x17), ret(), to), tail), table[:], 0x17, {0x1A, 0x1C}, filler = 0x20)
	// Two of them look at the same load, and the first one must see that of its own combination.
	table[1] = 0
	table[2] = 0x1B
	expect_targets(t, program(code(below(I, 4), branch(0x13), ret(), loaded, not_0, branch(0x17), ret(), small, branch(0x1A), ret(), to), tail), table[:], 0x1A, {0x1A, 0x1B, 0x1C}, filler = 0x20)
	// A limit that is loaded from a constant address is one.
	table[200] = 4
	bound := do_ops(load(CODE, tmp(0), k(TABLE + 200, 16)), op(.ULt, reg(C), reg(I), tmp(0)))
	expect_targets(t, program(code(bound, branch(0x13), ret(), loaded, not_0, branch(0x17), ret(), to), tail), table[:], 0x17, {0x1A, 0x1B, 0x1C}, filler = 0x20)
}

// if (j < 4) goto *table[j << shift | i], without a check of i
@(test)
tables_rows_with_gaps :: proc(t: ^testing.T) {
	for shift in u64(8) ..= 10 {
		table := make([]u8, 0x2000, context.temp_allocator)
		slice.fill(table, 0x17)
		for row in 0 ..< u64(4) do slice.fill(table[row << shift:][:4], 0x14)
		index := indexed(tmp(3, 16), op(.ZExt, tmp(0, 16), reg(J)), op(.Shl, tmp(1, 16), tmp(0, 16), k(shift, 16)), op(.ZExt, tmp(2, 16), reg(I)), op(.Add, tmp(3, 16), tmp(1, 16), tmp(2, 16)))
		program := code(below(J, 4), branch(0x13), ret(), index, nop(), nop(), nop(), ret())
		expect_refusal(t, program, table, 0x13, .Unlimited)
	}
}

@(test)
tables_masked_and_doubled :: proc(t: ^testing.T) {
	table := make([]u8, 0x400, context.temp_allocator)
	slice.fill(table, 0x11)
	accepted := []u8{0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12, 0x12}
	// andi r24, 0x7F; lsl r24; rol r25: only the carry asks for the bit that the mask clears.
	word := indexed(tmp(4, 16), op(.And, tmp(0), reg(I), k(0x7F)), op(.Add, tmp(1), tmp(0), tmp(0)), op(.Carry, tmp(2, 1), tmp(1), k(8)), op(.ZExt, tmp(3), tmp(2, 1)), op(.Concat, tmp(4, 16), tmp(1), tmp(3)))
	expect_targets(t, code(word, ret()), table, 0x10, {0x11})
	// (i & 3) + (the carry of i + i out of bit 0) * 4: the carry takes bit 0 around the mask.
	around := indexed(tmp(5, 16), op(.And, tmp(0), reg(I), k(3)), op(.Add, tmp(1), reg(I), reg(I)), op(.Carry, tmp(2, 1), tmp(1), k(1)), op(.ZExt, tmp(3), tmp(2, 1)), op(.Shl, tmp(4), tmp(3), k(2)), op(.Or, tmp(6), tmp(4), tmp(0)), op(.ZExt, tmp(5, 16), tmp(6)))
	expect_refusal(t, code(around, nop(), ret()), accepted, 0x10, .Unlimited)
}

@(test)
tables_limits_of_the_work :: proc(t: ^testing.T) {
	// The jump itself is one of MAX_SINKS, the others are tables that are added up.
	for n in ([]int{tables.MAX_SINKS - 1, tables.MAX_SINKS}) {
		ops := make([dynamic]ir.Op, context.temp_allocator)
		append(&ops, op(.And, tmp(0), reg(I), k(3)), op(.ZExt, tmp(1, 16), tmp(0)), op(.Copy, reg(J), k(0x11)))
		for x in 0 ..< u16(n) do append(&ops, op(.Add, tmp(2 * x + 4, 16), tmp(1, 16), k(TABLE + u64(4 * x), 16)), load(CODE, tmp(2 * x + 5), tmp(2 * x + 4, 16)), op(.Add, reg(J), reg(J), tmp(2 * x + 5)))
		append(&ops, op(.ZExt, tmp(2, 16), reg(J)), jump_to(tmp(2, 16)))
		table: [64]u8
		if n < tables.MAX_SINKS do expect_targets(t, code(ops[:], ret()), table[:], 0x10, {0x11})
		else do expect_refusal(t, code(ops[:], ret()), table[:], 0x10, .Too_Long)
	}

	// Both attempts share the budgets. The first one fails for n, at the end. Alone, each would be short enough.
	for checks in ([]int{WALK_CHECKS * 6 / 10, WALK_CHECKS * 8 / 10}) {
		program, jump := many_checks(checks, false, n = true)
		c: Case
		case_init(&c, program, {}, filler = 5)
		defer case_destroy(&c)
		r := find_once(t, &c, jump)
		defer tables.result_destroy(&r)
		testing.expectf(t, r.refusal == (checks < WALK_CHECKS * 7 / 10 ? .None : .Too_Long), "%d checks: %v", checks, r.refusal)
	}
	// 2^16 combinations, 2^15 with n = 0. MAX_WORK is 64 operations for each of the first.
	for more in ([]int{14, 44}) {
		ops := make([dynamic]ir.Op, context.temp_allocator)
		append(&ops, op(.And, reg(W), reg(W), k(0x7FFF, 16)))
		for _ in 0 ..< more do append(&ops, op(.Add, reg(W), reg(W), k(0, 16)))
		append(&ops, op(.LShr, tmp(7, 16), reg(W), k(8)), op(.And, tmp(8, 16), reg(W), k(0xFF, 16)), op(.Xor, tmp(1, 16), tmp(7, 16), tmp(8, 16)), op(.And, tmp(2), reg(N), k(1)), op(.ZExt, tmp(3, 16), tmp(2)), op(.Mul, tmp(4, 16), tmp(3, 16), k(0x8001, 16)))
		append(&ops, op(.Add, tmp(5, 16), tmp(1, 16), tmp(4, 16)), op(.Add, tmp(6, 16), tmp(5, 16), k(0x11, 16)), jump_to(tmp(6, 16)))
		c: Case
		case_init(&c, code(ops[:]), {}, filler = 0x100)
		defer case_destroy(&c)
		r := find_once(t, &c, 0x10)
		defer tables.result_destroy(&r)
		testing.expectf(t, r.refusal == (more == 14 ? .None : .Too_Long), "%d more operations: %v", more, r.refusal)
	}

	// 2^15 combinations: 128 operations for each. Without noting what its 7 loads read, it would be 124 with 96 more.
	for more in ([]int{80, 96}) {
		ops := make([dynamic]ir.Op, context.temp_allocator)
		append(&ops, op(.And, reg(W), reg(W), k(0x7FFF, 16)), op(.Copy, reg(J), k(0)))
		for _ in 0 ..< more do append(&ops, op(.Add, reg(W), reg(W), k(0, 16)))
		append(&ops, op(.LShr, tmp(0, 16), reg(W), k(8)), op(.And, tmp(1, 16), reg(W), k(0xFF, 16)), op(.Xor, tmp(2, 16), tmp(0, 16), tmp(1, 16)))
		for x in 0 ..< u16(7) do append(&ops, op(.Add, tmp(2 * x + 5, 16), tmp(2, 16), k(TABLE + u64(x), 16)), load(CODE, tmp(2 * x + 6), tmp(2 * x + 5, 16)), op(.Or, reg(J), reg(J), tmp(2 * x + 6)))
		append(&ops, op(.ZExt, tmp(3, 16), reg(J)), op(.Add, tmp(4, 16), tmp(3, 16), k(0x11, 16)), jump_to(tmp(4, 16)))
		table := make([]u8, 0x200, context.temp_allocator)
		if more == 80 do expect_targets(t, code(ops[:], ret()), table, 0x10, {0x11})
		else do expect_refusal(t, code(ops[:], ret()), table, 0x10, .Too_Long)
	}

	// Loads from constant addresses are done and noted once. Otherwise these take 7 s.
	many := make([dynamic]ir.Op, context.temp_allocator)
	append(&many, op(.Copy, reg(J), k(0)))
	for x in 0 ..< 4000 do append(&many, load(CODE, reg(K), k(TABLE + u64(x), 16)), op(.Or, reg(J), reg(J), reg(K)))
	append(&many, op(.And, tmp(0, 16), reg(W), k(0x7FFF, 16)), op(.LShr, tmp(5, 16), tmp(0, 16), k(8)), op(.And, tmp(6, 16), tmp(0, 16), k(0xFF, 16)), op(.Xor, tmp(1, 16), tmp(5, 16), tmp(6, 16)), op(.ZExt, tmp(2, 16), reg(J)), op(.Add, tmp(3, 16), tmp(1, 16), tmp(2, 16)), op(.Add, tmp(4, 16), tmp(3, 16), k(0x11, 16)), jump_to(tmp(4, 16)))
	c: Case
	case_init(&c, code(many[:]), make([]u8, 4000, context.temp_allocator), filler = 0x100)
	defer case_destroy(&c)
	start := time.tick_now()
	r := find_once(t, &c, 0x10)
	defer tables.result_destroy(&r)
	took := time.duration_seconds(time.tick_since(start))
	log.infof("4000 constant loads and 2^15 combinations: %v, %.2f s", r.refusal, took)
	testing.expectf(t, r.refusal == .None && took < 3, "%v, %.2f s", r.refusal, took)
	// One of them is noted at all: it reads the byte that is the target.
	expect_refusal(t, code(do_ops(load(CODE, tmp(0), k(TABLE, 16)), op(.And, tmp(1), reg(I), k(3)), op(.ZExt, tmp(2, 16), tmp(1)), op(.ZExt, tmp(3, 16), tmp(0)), op(.Add, tmp(4, 16), tmp(2, 16), tmp(3, 16)), op(.Add, tmp(5, 16), tmp(4, 16), k(TABLE - 2, 16)), jump_to(tmp(5, 16)))), {0}, 0x10, .Reads_Code, filler = TABLE)
}

// --- calculations that are remembered -------------------------------------------------------------

@(private = "file")
Piece_Kind :: enum {
	Nothing,
	Add, // i += n, and so on
	Sub,
	And,
	Xor,
	LShr,
	Mul,
	Add_Zero, // the register that is 0 by convention
	Or_Zero,
	Minus_Itself, // i = i - i + n
	Lower, // i = the 8 bits of (i << 4) from bit n % 8 on
	Loaded, // i = first[i]
	Data, // i is loaded from data memory
	Narrow, // i = another register, of 5 bits
	Other, // i = another one of 8 bits
	// Checks: if they do not hold, the function returns.
	Below,
	At_Least,
	Not,
	Signed_Below,
	With_Zero, // i:0 < n, in two halves with the register that is 0
	Zero_Is, // that register is n % 2
	Rest, // i % 3 < n, of which nobody knows what bits it is about
	Loaded_Below, // first[i] < n
	Below_Other, // i < j, which can only be left out
	Carry, // i - n has a carry from the lower n % 8 + 1 bits
	Case, // case n % 4 of a switch over i & 3
}

@(private = "file")
Piece :: struct {
	kind:   Piece_Kind,
	n:      u64,
	invert: bool,
}

@(private = "file")
Remember_Program :: struct {
	pieces: [4]Piece,
	base:   u64, // of the table
	signed: bool, // the index is made an int with its sign
	zero:   u64, // what a fact says about the register that is 0, if it is not 0
	any_size: bool,
}

@(private = "file")
SLOTS_OF_A_PIECE :: 6

@(private = "file")
remember_piece :: proc() -> (p: Piece) {
	p.kind = rand.int_max(3) == 0 ? .Below : rand.choice_enum(Piece_Kind)
	p.n = rand.choice([]u64{0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 31, 100})
	p.invert = rand.int_max(6) == 0
	return
}

// Each piece takes the same number of instructions, so all programs have the jump and everything behind it at the same address.
@(private = "file")
remember_code :: proc(p: ^Remember_Program) -> (list: [dynamic][]ir.Op, switches: [dynamic]u64) {
	list = make([dynamic][]ir.Op, context.temp_allocator)
	switches = make([dynamic]u64, context.temp_allocator)
	first := [2]ir.Op{op(.ZExt, tmp(0, 16), reg(I)), op(.Add, tmp(1, 16), tmp(0, 16), k(TABLE + 0x200, 16))}
	for piece in p.pieces {
		begin := START + u64(len(list))
		n, c := k(piece.n), reg(C)
		ops: []ir.Op
		switch piece.kind {
		case .Nothing:      ops = empty()
		case .Add:          ops = do_ops(op(.Add, reg(I), reg(I), n))
		case .Sub:          ops = do_ops(op(.Sub, reg(I), reg(I), n))
		case .And:          ops = do_ops(op(.And, reg(I), reg(I), n))
		case .Xor:          ops = do_ops(op(.Xor, reg(I), reg(I), n))
		case .LShr:         ops = do_ops(op(.LShr, reg(I), reg(I), n))
		case .Mul:          ops = do_ops(op(.Mul, reg(I), reg(I), n))
		case .Add_Zero:     ops = do_ops(op(.Add, reg(I), reg(I), reg(N)))
		case .Or_Zero:      ops = do_ops(op(.Or, reg(I), reg(I), reg(N)))
		case .Minus_Itself: ops = do_ops(op(.Sub, tmp(2), reg(I), reg(I)), op(.Add, reg(I), tmp(2), n))
		case .Lower:        ops = do_ops(op(.ZExt, tmp(2, 16), reg(I)), op(.Shl, tmp(3, 16), tmp(2, 16), k(4)), op(.Extract, reg(I), tmp(3, 16), k(piece.n % 8)))
		case .Loaded:       ops = do_ops(first[0], first[1], load(CODE, reg(I), tmp(1, 16)))
		case .Data:         ops = do_ops(first[0], first[1], load(DATA, reg(I), tmp(1, 16)))
		case .Narrow:       ops = do_ops(op(.ZExt, reg(I), reg(U)))
		case .Other:        ops = do_ops(op(.Copy, reg(I), reg(J)))
		case .Below:        ops = below(I, piece.n)
		case .At_Least:     ops = do_ops(op(.ULe, c, n, reg(I)))
		case .Not:          ops = do_ops(op(.Ne, c, reg(I), n))
		case .Signed_Below: ops = do_ops(op(.SLt, c, reg(I), n))
		case .With_Zero:    ops = do_ops(op(.Sub, tmp(2), reg(I), n), op(.Carry, tmp(3, 1), tmp(2), k(8)), op(.Sub, tmp(4), reg(N), k(0), tmp(3, 1)), op(.Carry, c, tmp(4), k(8)))
		case .Zero_Is:      ops = do_ops(op(.Eq, c, reg(N), k(piece.n % 2)))
		case .Rest:         ops = do_ops(op(.URem, tmp(2), reg(I), k(3)), op(.ULt, c, tmp(2), n))
		case .Loaded_Below: ops = do_ops(first[0], first[1], load(CODE, tmp(2), tmp(1, 16)), op(.ULt, c, tmp(2), n))
		case .Below_Other:  ops = do_ops(op(.ULt, c, reg(I), reg(J)))
		case .Carry:        ops = do_ops(op(.Sub, tmp(2), reg(I), n), op(.Carry, c, tmp(2), k(piece.n % 8 + 1)))
		case .Case:         ops = do_ops(op(.And, tmp(2), reg(I), k(3)), op(.ZExt, tmp(3, 16), tmp(2)), op(.Add, tmp(4, 16), tmp(3, 16), k(begin + 1, 16)), jump_to(tmp(4, 16)))
		}
		append(&list, ops)
		if piece.kind == .Case {
			append(&switches, begin)
			for i in 0 ..< u64(4) do append(&list, i == piece.n % 4 ? go(begin + SLOTS_OF_A_PIECE) : ret())
		} else if piece.kind >= .Below {
			if piece.invert do append(&list, branch(begin + 3), go(begin + SLOTS_OF_A_PIECE), ret())
			else do append(&list, branch(begin + SLOTS_OF_A_PIECE), ret())
		}
		for START + u64(len(list)) < begin + SLOTS_OF_A_PIECE do append(&list, empty())
	}
	append(&list, do_ops(
		op(p.signed ? .SExt : .ZExt, tmp(0, 16), reg(I)), op(.Add, tmp(1, 16), tmp(0, 16), k(p.base, 16)),
		load(CODE, tmp(2), tmp(1, 16)), op(.ZExt, tmp(3, 16), tmp(2)), jump_to(tmp(3, 16)),
	))
	return
}

// Whatever a search takes from others must be what it would have found itself. Many programs over the same tables ask with the same
// tables.Done, each a few times with one thing changed. If the text of a calculation did not say one of these things, a program would get
// the list of another one.
@(test)
tables_calculations_are_remembered :: proc(t: ^testing.T) {
	SEEDS :: u64(#config(TABLES_DONE_SEEDS, 300))
	FROM :: u64(#config(TABLES_DONE_FROM, 1))
	VARIANTS :: 12
	keep: virtual.Arena
	defer virtual.arena_destroy(&keep)
	done: tables.Done
	tables.done_init(&done, virtual.arena_allocator(&keep))
	// Every byte is a target behind all code.
	image: [0x400]u8
	for &b, i in image do b = u8(0x80 + (i * 37 + i / 256 * 11) % 0x70)
	for &b in image[0x200:] do b = b % 16 // first
	lists, taken, assumed, left_out, guesses: int
	for seed in FROM ..< FROM + SEEDS {
		gen := rand.create(seed)
		context.random_generator = rand.default_random_generator(&gen)
		base := Remember_Program{base = TABLE + 0x40}
		for &piece in base.pieces do piece = remember_piece()
		base.signed = rand.int_max(3) == 0
		variants: for variant in 0 ..< VARIANTS {
			free_all(context.temp_allocator)
			p := base
			if variant > 0 do switch rand.int_max(8) {
			case 0:
				p.base += u64(1 + rand.int_max(3))
			case 1:
				p.signed = !p.signed
			case 2:
				p.zero = 1
			case 3:
				p.any_size = true
			case 4:
				a, b := rand.int_max(len(p.pieces)), rand.int_max(len(p.pieces))
				p.pieces[a], p.pieces[b] = p.pieces[b], p.pieces[a]
			case 5:
				piece := &p.pieces[rand.int_max(len(p.pieces))]
				piece.invert = !piece.invert
			case 6:
				p.pieces[rand.int_max(len(p.pieces))].n = remember_piece().n
			case 7:
				p.pieces[rand.int_max(len(p.pieces))].kind = remember_piece().kind
			}
			program, switches := remember_code(&p)
			c: Case
			case_init(&c, program[:], image[:], filler = 0x100)
			defer case_destroy(&c)
			for at in switches {
				_, err := facts.add(&c.fs, facts.make_key(.Jump_Targets, facts.code(at)), facts.Targets{addrs = {at + 1, at + 2, at + 3, at + 4}, complete = true}, .Proven)
				testing.expect_value(t, err, facts.Error.None)
			}
			if p.zero != 0 {
				_, err := facts.add(&c.fs, facts.make_key(.Location_Value, facts.global(facts.register_loc(N))), facts.Const_Value{p.zero}, .User)
				testing.expect_value(t, err, facts.Error.None)
			}
			jump := START + u64(len(program)) - 1
			alone := find_once(t, &c, jump, p.any_size)
			defer tables.result_destroy(&alone)
			known := len(done.results)
			r := find_once(t, &c, jump, p.any_size, &done)
			defer tables.result_destroy(&r)
			same := r.refusal == alone.refusal && r.source == alone.source && r.only_type == alone.only_type && r.unknown_ways == alone.unknown_ways
			same &&= slice.equal(r.targets, alone.targets) && slice.equal(r.assumed, alone.assumed) && slice.equal(r.left_out, alone.left_out)
			testing.expectf(t, same, "seed %d, %d: %v, and without the calculations of others %v: %v", seed, variant, r, alone, p)
			if r.refusal != .None {
				if variant == 0 do break variants // most are as useless with one thing changed
				continue
			}
			lists += 1
			if len(done.results) == known do taken += 1
			if len(r.assumed) > 0 do assumed += 1
			if len(r.left_out) > 0 do left_out += 1
			if r.only_type do guesses += 1
		}
	}
	log.infof("%d lists, %d of them all from others, %d with a zero, %d with a check left out, %d guesses", lists, taken, assumed, left_out, guesses)
	testing.expect(t, SEEDS != 300 || (lists > 700 && taken > 300 && assumed > 100 && left_out > 50 && guesses > 5))
}

// What is remembered must not bring an answer for which a search has no budget left, and its failure for that reason must not be remembered for
// one that has.
@(test)
tables_calculations_and_the_budgets :: proc(t: ^testing.T) {
	keep: virtual.Arena
	defer virtual.arena_destroy(&keep)
	// Looks at the jumps of the two programs one after the other.
	both :: proc(t: ^testing.T, keep: ^virtual.Arena, programs: [2][][]ir.Op, jumps: [2]u64, want: [2]tables.Refusal, loc := #caller_location) {
		done: tables.Done
		tables.done_init(&done, virtual.arena_allocator(keep))
		for program, i in programs {
			c: Case
			case_init(&c, program, {}, filler = 0x100)
			defer case_destroy(&c)
			r := find_once(t, &c, jumps[i], done = &done, loc = loc)
			defer tables.result_destroy(&r)
			testing.expect_value(t, r.refusal, want[i], loc = loc)
		}
	}

	// As in `tables_limits_of_the_work`: 2^16 combinations, 2^15 with n = 0, and both together are too much. In the other program, a condition
	// that has nothing to do with the target if n is 0 ends the first attempt before it does anything.
	program :: proc(short: bool) -> [][]ir.Op {
		ops := make([dynamic]ir.Op, context.temp_allocator)
		append(&ops, op(.And, reg(W), reg(W), k(0x7FFF, 16)))
		for _ in 0 ..< 44 do append(&ops, op(.Add, reg(W), reg(W), k(0, 16)))
		append(&ops, op(.LShr, tmp(7, 16), reg(W), k(8)), op(.And, tmp(8, 16), reg(W), k(0xFF, 16)), op(.Xor, tmp(1, 16), tmp(7, 16), tmp(8, 16)), op(.And, tmp(2), reg(N), k(1)), op(.ZExt, tmp(3, 16), tmp(2)), op(.Mul, tmp(4, 16), tmp(3, 16), k(0x8001, 16)))
		append(&ops, op(.Add, tmp(5, 16), tmp(1, 16), tmp(4, 16)), op(.Add, tmp(6, 16), tmp(5, 16), k(0x11, 16)), jump_to(tmp(6, 16)))
		check := do_ops(op(.ZExt, tmp(0, 16), reg(N)), op(.And, tmp(1, 16), reg(W), tmp(0, 16)), op(.Extract, tmp(2), tmp(1, 16), k(0)), op(.Add, tmp(3), tmp(2), reg(J)), op(.ULt, reg(C), tmp(3), k(3)))
		return code(short ? check : empty(), short ? branch(START + 3) : empty(), short ? ret() : empty(), ops[:])
	}
	jumps := [2]u64{START + 3, START + 3}
	both(t, &keep, {program(true), program(false)}, jumps, {.None, .Too_Long})
	both(t, &keep, {program(false), program(true)}, jumps, {.Too_Long, .None})

	// What another search has used counts for this one, too: the first attempt is remembered, but the second one still is too much.
	both(t, &keep, {program(false), program(false)}, jumps, {.Too_Long, .Too_Long})

	// The same with the values that are looked at. Checks of something else cost a little, until there is not enough left for the calculation itself.
	SLOTS :: 500
	for n in ([]bool{false, true}) {
		low, high := 400 * SLOTS, (WALK_CHECKS + 1) * SLOTS // checks times SLOTS, and those of something else
		for low + 1 < high {
			c: Case
			at := (low + high) / 2
			checks, jump := many_checks(at / SLOTS, false, n, at % SLOTS, SLOTS)
			case_init(&c, checks, {}, filler = 5)
			defer case_destroy(&c)
			r := find_once(t, &c, jump)
			defer tables.result_destroy(&r)
			if r.refusal == .None do low = at
			else do high = at
		}
		testing.expect(t, high % SLOTS > 0, "one check more is too much, so nothing is said about the calculation")
		enough, jump := many_checks(high / SLOTS, false, n, 0, SLOTS)
		too_much, _ := many_checks(high / SLOTS, false, n, high % SLOTS, SLOTS)
		if !n {
			both(t, &keep, {enough, too_much}, {jump, jump}, {.None, .Too_Long})
			both(t, &keep, {too_much, enough}, {jump, jump}, {.Too_Long, .None})
		} else do both(t, &keep, {too_much, too_much}, {jump, jump}, {.Too_Long, .Too_Long})
	}
}

// Pairs of programs that differ in only one thing which a calculation starts from, and have different answers. Neither may get that of the other.
@(test)
tables_calculations_that_are_nearly_the_same :: proc(t: ^testing.T) {
	keep: virtual.Arena
	defer virtual.arena_destroy(&keep)
	image: [0x400]u8
	for &b, i in image do b = u8(0x40 + i % 0x60)
	different :: proc(t: ^testing.T, keep: ^virtual.Arena, image: []u8, one, other: [][]ir.Op, switches: []u64 = {}, loc := #caller_location) {
		alone: [2]tables.Result
		defer for &r in alone do tables.result_destroy(&r)
		for round in 0 ..< 3 {
			done: tables.Done
			tables.done_init(&done, virtual.arena_allocator(keep))
			for n in 0 ..< 2 {
				which := round == 2 ? 1 - n : n
				program := which == 0 ? one : other
				c: Case
				case_init(&c, program, image, filler = 0x100)
				defer case_destroy(&c)
				for at in switches {
					_, err := facts.add(&c.fs, facts.make_key(.Jump_Targets, facts.code(at)), facts.Targets{addrs = {at + 1, at + 2, at + 3, at + 4}, complete = true}, .Proven)
					testing.expect_value(t, err, facts.Error.None, loc = loc)
				}
				r := find_once(t, &c, START + u64(len(program)) - 1, done = round == 0 ? nil : &done, loc = loc)
				if round == 0 {
					alone[n] = r
					continue
				}
				defer tables.result_destroy(&r)
				testing.expectf(t, r.refusal == alone[which].refusal && slice.equal(r.targets, alone[which].targets), "%v, and alone %v", r, alone[which], loc = loc)
			}
		}
		testing.expectf(t, alone[0].refusal != alone[1].refusal || !slice.equal(alone[0].targets, alone[1].targets), "both have the same: %v", alone[0], loc = loc)
		testing.expect(t, alone[0].refusal == .None, "no list", loc = loc)
	}
	// A number, or something unknown.
	sum :: proc(b: ir.Operand) -> []ir.Op { return do_ops(op(.Add, reg(I), reg(I), b)) }
	different(t, &keep, image[:], code(below(I, 4), branch(0x13), ret(), sum(k(0)), dispatch(I)), code(below(I, 4), branch(0x13), ret(), sum(reg(J)), dispatch(I)))
	// How many bits are unknown.
	narrow :: proc(from: ir.Operand) -> []ir.Op { return do_ops(op(.ZExt, reg(I), from)) }
	different(t, &keep, image[:], code(narrow(reg(U)), below(I, 8), branch(0x14), ret(), dispatch(I)), code(narrow(reg(C)), below(I, 8), branch(0x14), ret(), dispatch(I)))
	// Which of the values is the target: w = i + 0x50 or 2 * w. The check is about 2 * w.
	target :: proc(to: ir.Operand) -> [][]ir.Op {
		values := do_ops(op(.And, tmp(0), reg(I), k(7)), op(.ZExt, tmp(1, 16), tmp(0)), op(.Add, reg(W), tmp(1, 16), k(0x50, 16)), op(.Add, reg(SP), reg(W), reg(W)), op(.ULt, reg(C), reg(SP), k(0xA8, 16)))
		return code(values, branch(0x13), ret(), do_ops(jump_to(to)))
	}
	different(t, &keep, image[:], target(reg(W)), target(reg(SP)))
	// Which of the values a condition is about: i < 4 or i < 6. The index is computed from both.
	about :: proc(which: u16) -> [][]ir.Op {
		values := do_ops(op(.And, reg(I), reg(I), k(7)), op(.ULt, tmp(0, 1), reg(I), k(4)), op(.ULt, tmp(1, 1), reg(I), k(6)), op(.ZExt, tmp(2), tmp(0, 1)), op(.ZExt, tmp(3), tmp(1, 1)), op(.Add, tmp(4), reg(I), tmp(2)), op(.Add, reg(J), tmp(4), tmp(3)), op(.Copy, reg(C), tmp(which, 1)))
		return code(values, branch(0x13), ret(), dispatch(J))
	}
	different(t, &keep, image[:], about(0), about(1))
	// The order of the arguments: i - j or j - i. The one is computed from the other, so both come in the same order in the text.
	order :: proc(swap: bool) -> [][]ir.Op {
		x, y := tmp(0), tmp(1)
		values := do_ops(op(.And, x, reg(I), k(3)), op(.Mul, y, x, k(3)), swap ? op(.Sub, tmp(3), x, y) : op(.Sub, tmp(3), y, x), op(.Copy, reg(K), tmp(3)))
		return code(values, do_ops(op(.Add, reg(K), reg(K), k(16))), dispatch(K))
	}
	different(t, &keep, image[:], order(false), order(true))
	// Which bit a carry comes from.
	carry :: proc(bit: u64) -> [][]ir.Op {
		return code(do_ops(op(.And, reg(I), reg(I), k(15)), op(.Sub, tmp(0), reg(I), k(4)), op(.Carry, reg(C), tmp(0), k(bit))), branch(0x13), ret(), dispatch(I))
	}
	different(t, &keep, image[:], carry(8), carry(3))
	// Which case of another switch leads there.
	after_case :: proc(n: int) -> [][]ir.Op {
		list := slice.clone(code(do_ops(op(.And, reg(I), reg(I), k(15)), op(.And, tmp(2), reg(I), k(3)), op(.ZExt, tmp(3, 16), tmp(2)), op(.Add, tmp(4, 16), tmp(3, 16), k(START + 1, 16)), jump_to(tmp(4, 16))), ret(), ret(), ret(), ret(), dispatch(I)), context.temp_allocator)
		list[1 + n] = go(START + 5)
		return list
	}
	different(t, &keep, image[:], after_case(1), after_case(2), {START})
	// A check that was left out. What is left ends where the type of the index does, and then there is no list.
	positive := do_ops(op(.SLt, reg(C), k(0), reg(I)))
	different(t, &keep, image[:], code(empty(), empty(), empty(), positive, branch(0x16), ret(), dispatch(I)), code(do_ops(op(.ULt, reg(C), reg(I), reg(J))), branch(0x13), ret(), positive, branch(0x16), ret(), dispatch(I)))
}

// --- tables of a known length ---------------------------------------------------------------------

// What a check looks at.
@(private = "file")
On :: enum {
	Raw, // the register of a part
	Part,
	Index,
	Loaded,
	Other, // a register that has nothing to do with it
}
@(private = "file")
Check :: struct {
	on:      On,
	part:    int,
	code:    ir.Op_Code, // .ULt, .ULe (n <= x), .Ne or .SLe (0 <= x)
	n:       u64,
	invert:  bool, // the branch goes away from the jump
	skipped: bool, // both ways go on
}
// One digit of an index: ((x - minus) & mask) >> shift, of 5 or 8 bits
@(private = "file")
Digit :: struct {
	reg:   arch.Reg_Id,
	bits:  u8,
	minus: u64,
	mask:  u64,
	shift: u64,
}
// goto *table[digit 0 + stride * digit 1], after the checks. It is run here in plain Odin, so what it does is known without the IR.
@(private = "file")
Table_Program :: struct {
	digits: []Digit,
	stride: u64,
	size:   u64, // of an entry
	checks: []Check,
}

@(private = "file")
digit_of :: proc(d: Digit, x: u64) -> u64 { return ((x - d.minus) & d.mask & ir.mask(d.bits)) >> d.shift }
@(private = "file")
highest :: proc(d: Digit) -> (r: u64) {
	for x in u64(0) ..= ir.mask(d.bits) do r = max(r, digit_of(d, x))
	return
}
@(private = "file")
index_from :: proc(p: ^Table_Program, x: [2]u64) -> (index: u64) {
	for d, i in p.digits do index += digit_of(d, x[i]) * (i == 0 ? 1 : p.stride)
	return
}
@(private = "file")
passes :: proc(p: ^Table_Program, c: Check, x: [2]u64, loaded: u64) -> bool {
	v, sign: u64
	switch c.on {
	case .Raw:    v, sign = x[c.part], 1 << (p.digits[c.part].bits - 1)
	case .Part:   v, sign = digit_of(p.digits[c.part], x[c.part]), 1 << (p.digits[c.part].bits - 1)
	case .Index:  v = index_from(p, x)
	case .Loaded: v = loaded
	case .Other:  return true
	}
	if c.skipped do return true
	#partial switch c.code {
	case .ULt: return v < c.n
	case .ULe: return c.n <= v
	case .SLe: return v < sign
	}
	return v != c.n
}

// Whether something in the program says where the table ends.
@(private = "file")
has_a_limit :: proc(p: ^Table_Program) -> bool {
	limited: [2]bool
	all := u64(0)
	for d, i in p.digits {
		all += highest(d) * (i == 0 ? 1 : p.stride)
		top := u64(1) << (d.bits - 1)
		if d.mask & top == 0 do limited[i] = true
	}
	for c in p.checks {
		if c.skipped || (c.code != .ULt && c.code != .SLe) do continue
		#partial switch c.on {
		case .Raw:   limited[c.part] = true
		case .Part:  if c.code == .SLe ? highest(p.digits[c.part]) >> (p.digits[c.part].bits - 1) != 0 : c.n <= highest(p.digits[c.part]) do limited[c.part] = true
		case .Index: if c.n <= all do return true
		}
	}
	if len(p.digits) == 1 do return limited[0]
	return limited[0] && limited[1]
}

@(private = "file")
random_table_program :: proc() -> (p: Table_Program) {
	one_in :: proc(n: int) -> bool { return rand.int_max(n) == 0 }
	two := !one_in(3)
	p.digits = make([]Digit, two ? 2 : 1, context.temp_allocator)
	checks := make([dynamic]Check, context.temp_allocator)
	p.size = one_in(3) ? 2 : 1
	for &d, i in p.digits {
		d = {reg = i == 0 ? U : V, bits = 5, mask = 31}
		if !two && one_in(2) do d = {reg = I, bits = 8, mask = 255}
		half := u64(1) << (d.bits - 1)
		if one_in(4) do d.minus = 1 + u64(rand.int_max(5))
		if one_in(5) do d.shift = 1
		if one_in(3) do d.mask = rand.choice([]u64{half - 1, half / 2 - 1, half / 4 - 1})
		else if one_in(6) do d.mask &~= 1 << d.shift
		if one_in(2) {
			c := Check{on = one_in(2) ? .Raw : .Part, part = i, code = one_in(6) ? .SLe : .ULt, n = 1 + u64(rand.int_max(int(half)))}
			if one_in(8) do c.n += half - 1
			append(&checks, c)
		}
		if one_in(4) do append(&checks, Check{on = one_in(2) ? .Raw : .Part, part = i, code = one_in(2) ? .Ne : .ULe, n = u64(rand.int_max(4))})
	}
	p.stride = 32
	if two {
		p.stride = rand.choice([]u64{1, 4, 8, 16, 32, 32, 33, 40, 64})
		if one_in(2) do p.stride = highest(p.digits[0]) + 1
	}
	if one_in(two ? 2 : 5) do append(&checks, Check{on = .Index, code = .ULt, n = 1 + u64(rand.int_max(two ? 600 : 20))})
	if one_in(3) do append(&checks, Check{on = .Loaded, code = .Ne, n = 0})
	if one_in(4) do append(&checks, Check{on = .Loaded, code = .ULt, n = 0x100})
	if one_in(5) do append(&checks, Check{on = .Other, code = .ULt, n = 4})
	for &c in checks {
		c.invert = one_in(2)
		c.skipped = one_in(10)
	}
	rand.shuffle(checks[:])
	p.checks = checks[:]
	return
}

// The registers: the index goes into Q, the entry into W, and then come the checks, three instructions each.
@(private = "file")
code_of :: proc(p: ^Table_Program) -> [][]ir.Op {
	digit_ops :: proc(ops: ^[dynamic]ir.Op, d: Digit, first: u16) -> ir.Operand {
		append(ops, op(.Sub, tmp(first, d.bits), reg(d.reg), k(d.minus, d.bits)), op(.And, tmp(first + 1, d.bits), tmp(first, d.bits), k(d.mask, d.bits)), op(.LShr, tmp(first + 2, d.bits), tmp(first + 1, d.bits), k(d.shift)))
		return tmp(first + 2, d.bits)
	}
	list := make([dynamic][]ir.Op, context.temp_allocator)
	ops := make([dynamic]ir.Op, context.temp_allocator)
	index := tmp(10, 16)
	append(&ops, op(.ZExt, index, digit_ops(&ops, p.digits[0], 0)))
	if len(p.digits) == 2 {
		append(&ops, op(.ZExt, tmp(11, 16), digit_ops(&ops, p.digits[1], 3)), op(.Mul, tmp(12, 16), tmp(11, 16), k(p.stride, 16)), op(.Add, tmp(16, 16), tmp(12, 16), index))
		index = tmp(16, 16)
	}
	append(&ops, op(.ZExt, reg(Q), index), op(.Mul, tmp(13, 16), index, k(p.size, 16)), op(.Add, tmp(14, 16), tmp(13, 16), k(TABLE, 16)))
	if p.size == 2 do append(&ops, load(CODE, reg(W), tmp(14, 16)))
	else do append(&ops, load(CODE, tmp(15), tmp(14, 16)), op(.ZExt, reg(W), tmp(15)))
	append(&list, ops[:])
	for c in p.checks {
		check := make([dynamic]ir.Op, context.temp_allocator)
		v: ir.Operand
		switch c.on {
		case .Raw:    v = reg(p.digits[c.part].reg)
		case .Part:   v = digit_ops(&check, p.digits[c.part], 0)
		case .Index:  v = reg(Q)
		case .Loaded: v = reg(W)
		case .Other:  v = reg(K)
		}
		n := k(c.n, v.bits)
		#partial switch c.code {
		case .ULt: append(&check, op(.ULt, tmp(10, 1), v, n))
		case .ULe: append(&check, op(.ULe, tmp(10, 1), n, v))
		case .SLe: append(&check, op(.SLe, tmp(10, 1), k(0, v.bits), v))
		case .Ne:  append(&check, op(.Ne, tmp(10, 1), v, n))
		}
		append(&check, op(.Xor, reg(C), tmp(10, 1), k(c.invert ? 1 : 0, 1)))
		here := START + u64(len(list))
		append(&list, check[:])
		if c.skipped do append(&list, branch(here + 3), nop())
		else if c.invert do append(&list, branch(OUT), nop())
		else do append(&list, branch(here + 3), go(OUT))
	}
	append(&list, do_ops(jump_to(reg(W))))
	for START + u64(len(list)) < OUT do append(&list, ret())
	return list[:]
}
@(private = "file")
OUT :: START + 0x40

// Programs whose table has a known end, and behind it entries that look as good. A list has to have exactly the real ones, and
// without anything that limits the index there must be none. A refusal is always allowed.
@(test)
tables_with_a_known_end :: proc(t: ^testing.T) {
	SEEDS :: u64(#config(TABLES_KNOWN_END_SEEDS, 2500))
	REAL :: OUT + 0x10 // 8 targets
	BEHIND :: OUT + 0x18
	with_limit, without, lists, lists_of_two, lists_with_loaded: int
	for seed in 1 ..= SEEDS {
		free_all(context.temp_allocator)
		gen := rand.create(seed)
		context.random_generator = rand.default_random_generator(&gen)
		p := random_table_program()
		limited := has_a_limit(&p)
		if limited do with_limit += 1
		else do without += 1

		// Entries behind the end that a check of the loaded value refuses, from somewhere on.
		image: [0x1200]u8
		loaded_check := ir.Op_Code.Copy
		for c in p.checks do if c.on == .Loaded && !c.skipped do loaded_check = c.code
		stop := u64(rand.int_max(200))
		if len(p.digits) == 2 do stop *= 8
		set :: proc(image: []u8, size, slot, v: u64) {
			image[slot * size] = u8(v)
			if size == 2 do image[slot * size + 1] = u8(v >> 8)
		}
		for slot in 0 ..< u64(len(image)) / p.size {
			v := BEHIND + u64(rand.int_max(16))
			if slot >= stop && loaded_check != .Copy do v = loaded_check == .Ne || p.size == 1 ? 0 : 0xFFFF
			set(image[:], p.size, slot, v)
		}
		// Every index that the checks on the index let through has a real entry. Without a limit, a few of the first ones.
		all_x := make([dynamic][2]u64, context.temp_allocator)
		for a in u64(0) ..= ir.mask(p.digits[0].bits) do for b in u64(0) ..= (len(p.digits) == 2 ? 31 : 0) do append(&all_x, [2]u64{a, b})
		combinations: for x in all_x {
			for c in p.checks do if c.on != .Loaded && !passes(&p, c, x, 0) do continue combinations
			index := index_from(&p, x)
			if limited || index < 4 do set(image[:], p.size, index, loaded_check != .Copy && rand.int_max(6) == 0 ? 0 : REAL + u64(rand.int_max(8)))
		}
		expected: [0x100]bool
		others: for x in all_x {
			at := index_from(&p, x) * p.size
			v := u64(image[at])
			if p.size == 2 do v |= u64(image[at + 1]) << 8
			for c in p.checks do if !passes(&p, c, x, v) do continue others
			expected[v & 0xFF] = true
		}
		want := make([dynamic]u64, context.temp_allocator)
		for e, to in expected do if e do append(&want, u64(to))

		c: Case
		case_init(&c, code_of(&p), image[:], filler = 0x40)
		defer case_destroy(&c)
		r := find_once(t, &c, START + 1 + 3 * u64(len(p.checks)))
		defer tables.result_destroy(&r)
		testing.expectf(t, r.refusal != .No_Jump, "seed %d: no jump", seed)
		if r.refusal != .None do continue
		lists += 1
		if len(p.digits) == 2 do lists_of_two += 1
		if loaded_check != .Copy do lists_with_loaded += 1
		testing.expectf(t, limited, "seed %d: %x without a limit: %v", seed, r.targets, p)
		testing.expectf(t, slice.equal(r.targets, want[:]), "seed %d: %x, but goes to %x: %v", seed, r.targets, want, p)
	}
	log.infof("%d tables with an end, %d without, %d lists, %d of two registers, %d with a check of the entry", with_limit, without, lists, lists_of_two, lists_with_loaded)
	testing.expect(t, without > 500 && lists > 200 && lists_of_two > 60 && lists_with_loaded > 80)
}

// --- an index that is computed first ---------------------------------------------------------------

// h:l = i + j, both of 8 bits, so h:l is at most 510: l in tmp(0), h in tmp(3), and both together in w.
@(private = "file")
sum_of_two :: proc() -> []ir.Op {
	return do_ops(op(.Add, tmp(0), reg(I), reg(J)), op(.Carry, tmp(1, 1), tmp(0), k(8)), op(.ZExt, tmp(3), tmp(1, 1)), op(.Concat, reg(W), tmp(0), tmp(3)))
}
// c = w < n
@(private = "file")
below_16 :: proc(n: u64) -> []ir.Op { return do_ops(op(.ULt, reg(C), reg(W), k(n, 16))) }

@(test)
tables_check_of_a_computed_index :: proc(t: ^testing.T) {
	// The first `n` entries, and then what looks as good.
	table_of :: proc(n: int) -> []u8 {
		table := make([]u8, 0x2000, context.temp_allocator)
		for &v, i in table do v = i < n ? 0x40 + u8(i % 8) : 0x50 + u8(i % 8)
		return table
	}
	FULL := []u64{0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47}
	accepted :: proc(t: ^testing.T, n: int, want: []u64, jump: u64, program: ..[]ir.Op, loc := #caller_location) {
		expect_targets(t, code(..program), table_of(n), jump, want, filler = 0x60, loc = loc)
	}
	refused :: proc(t: ^testing.T, jump: u64, program: ..[]ir.Op, loc := #caller_location) {
		expect_refusal(t, code(..program), table_of(0x2000), jump, .Unlimited, filler = 0x60, loc = loc)
	}
	at_w := indexed(reg(W))
	accepted(t, 12, FULL, 0x14, sum_of_two(), below_16(12), branch(0x14), ret(), at_w)
	accepted(t, 3, FULL[:3], 0x14, sum_of_two(), below_16(3), branch(0x14), ret(), at_w)
	// It can have 511 values. 0x200 says nothing, though it is little for 16 bits.
	accepted(t, 255, FULL, 0x14, sum_of_two(), below_16(255), branch(0x14), ret(), at_w)
	refused(t, 0x14, sum_of_two(), below_16(256), branch(0x14), ret(), at_w)
	refused(t, 0x14, sum_of_two(), below_16(0x200), branch(0x14), ret(), at_w)
	// From two checks, one of them on the index minus 3. The table begins there.
	minus_3 := do_ops(op(.Sub, tmp(0, 16), reg(W), k(3, 16)), op(.ULt, reg(C), tmp(0, 16), k(200, 16)))
	at_least_198 := do_ops(op(.ULe, reg(C), k(198, 16), reg(W)))
	accepted(t, 203, {0x40, 0x41, 0x42, 0x46, 0x47}, 0x17, sum_of_two(), at_least_198, branch(0x14), ret(), minus_3, branch(0x17), ret(), at_w)
	refused(t, 0x17, sum_of_two(), at_least_198, branch(0x14), ret(), nop(), nop(), nop(), at_w)
	// One byte of it, or i or j.
	low, high := do_ops(op(.Extract, tmp(0), reg(W), k(0)), op(.ULt, reg(C), tmp(0), k(12))), do_ops(op(.Extract, tmp(0), reg(W), k(8)), op(.ULt, reg(C), tmp(0), k(1)))
	for check in ([][]ir.Op{low, high, below(I, 3), below(J, 3)}) do refused(t, 0x15, sum_of_two(), check, nop(), branch(0x15), ret(), at_w)
	// The index is no more what was checked.
	plus_j := do_ops(op(.ZExt, tmp(0, 16), reg(J)), op(.Add, reg(W), reg(W), tmp(0, 16)))
	refused(t, 0x15, sum_of_two(), below_16(12), branch(0x14), ret(), plus_j, at_w)
	// In a loop that counts i, with the check in each round, and before it.
	next := do_ops(op(.Add, reg(I), reg(I), k(1)), op(.Extract, reg(C), reg(K), k(0)))
	accepted(t, 12, FULL, 0x16, next, sum_of_two(), branch(0x10), below_16(12), branch(0x16), ret(), at_w)
	expect_refusal(t, code(sum_of_two(), below_16(12), branch(0x14), ret(), next, sum_of_two(), branch(0x14), at_w), table_of(0x2000), 0x17, .Unknown_Condition, filler = 0x60)
	// The other way to the jump goes around the check.
	refused(t, 0x16, sum_of_two(), below_16(12), branch(0x16), do_ops(op(.ULt, reg(C), reg(J), k(7))), branch(0x16), ret(), at_w)

	// (i & 1) * 512 + (i >> 1): less than 100 is hardly more than a check of one bit.
	bit := do_ops(op(.And, tmp(0), reg(I), k(1)), op(.Shl, tmp(1), tmp(0), k(1)), op(.LShr, tmp(2), reg(I), k(1)), op(.Concat, reg(W), tmp(2), tmp(1)))
	refused(t, 0x14, bit, below_16(200), branch(0x14), ret(), at_w)
	accepted(t, 100, FULL, 0x14, bit, below_16(100), branch(0x14), ret(), at_w)

	// i with its sign in 16 bits: below 128 it only is not negative.
	signed := do_ops(op(.SExt, tmp(0, 16), reg(I)), op(.Extract, tmp(1), tmp(0, 16), k(8)), op(.Copy, reg(J), tmp(1)), op(.Concat, reg(W), reg(I), tmp(1)))
	refused(t, 0x14, signed, below_16(128), branch(0x14), ret(), at_w)
	accepted(t, 127, FULL, 0x14, signed, below_16(127), branch(0x14), ret(), at_w)

	// The jump uses the carry of the sum, but the check only knows its lower byte.
	sum := do_ops(op(.Add, tmp(0), reg(I), reg(J)), op(.Copy, reg(K), tmp(0)), op(.ULt, reg(C), tmp(0), k(12)), op(.Carry, tmp(1, 1), tmp(0), k(8)), op(.ZExt, tmp(2), tmp(1, 1)), op(.Concat, reg(W), tmp(0), tmp(2)))
	refused(t, 0x13, sum, branch(0x13), ret(), at_w)

	// What a table gave plus j. The first table needs a limit of its own.
	fetch := do_ops(op(.ZExt, tmp(0, 16), reg(I)), op(.Add, tmp(1, 16), tmp(0, 16), k(TABLE, 16)), load(CODE, tmp(2), tmp(1, 16)), op(.ZExt, tmp(3, 16), tmp(2)), op(.ZExt, tmp(4, 16), reg(J)), op(.Add, reg(W), tmp(3, 16), tmp(4, 16)))
	accepted(t, 70, FULL[:6], 0x17, below(I, 4), branch(0x13), ret(), fetch, below_16(70), branch(0x17), ret(), at_w)
	refused(t, 0x17, nop(), nop(), nop(), fetch, below_16(70), branch(0x17), ret(), at_w)
	refused(t, 0x17, below(I, 4), branch(0x13), ret(), fetch, below_16(0x200), branch(0x17), ret(), at_w)
	refused(t, 0x17, below(I, 4), branch(0x13), ret(), fetch, below(J, 4), branch(0x17), ret(), at_w)
	// A check of what a table has at the index.
	looked := do_ops(op(.Add, tmp(0, 16), reg(W), k(TABLE, 16)), load(CODE, tmp(1), tmp(0, 16)), op(.ULt, reg(C), tmp(1), k(0x48)))
	refused(t, 0x14, sum_of_two(), looked, branch(0x14), ret(), at_w)
	// What a table gave plus j & 3 has a mask for j, but none for the other part.
	masked := indexed(tmp(6, 16), op(.And, tmp(0), reg(I), k(3)), op(.ZExt, tmp(1, 16), tmp(0)), op(.Add, tmp(2, 16), tmp(1, 16), k(TABLE, 16)), load(CODE, tmp(3), tmp(2, 16)), op(.And, tmp(4), reg(J), k(3)), op(.Add, tmp(5), tmp(3), tmp(4)), op(.ZExt, tmp(6, 16), tmp(5)))
	refused(t, 0x10, masked)

	// Below 0x200 it always is, and (l ^ h) < 7 leaves few, but some at both ends of what it can be.
	mixed :: proc(code: ir.Op_Code, n: u64) -> []ir.Op {
		return do_ops(op(.Extract, tmp(0), reg(W), k(0)), op(.Extract, tmp(1), reg(W), k(8)), op(.Xor, tmp(2), tmp(0), tmp(1)), op(code, reg(C), tmp(2), k(n)))
	}
	refused(t, 0x17, sum_of_two(), below_16(0x200), branch(0x14), ret(), mixed(.ULt, 7), branch(0x17), ret(), at_w)
	// Without 64, less than half of them is not negative, but the range is what it was.
	refused(t, 0x17, signed, below_16(128), branch(0x14), ret(), mixed(.Ne, 64), branch(0x17), ret(), at_w)
	// w - 3, of which only the bits from 4 on are checked. That w is not 5 is no limit.
	w_minus_3 := do_ops(op(.Sub, tmp(0, 16), reg(W), k(3, 16)), op(.Copy, reg(W), tmp(0, 16)), op(.Extract, tmp(1, 12), tmp(0, 16), k(4)), op(.ULt, reg(C), tmp(1, 12), k(1, 12)))
	not_5 := do_ops(op(.Ne, reg(C), reg(W), k(5, 16)))
	refused(t, 0x17, sum_of_two(), not_5, branch(0x14), ret(), w_minus_3, branch(0x17), ret(), at_w)
	// The other way round: the limit is a check of w, and the last check before the jump is about w - 3 and says little.
	to_minus_3 := do_ops(op(.Sub, tmp(0, 16), reg(W), k(3, 16)), op(.Copy, reg(W), tmp(0, 16)), op(.Ne, reg(C), tmp(0, 16), k(100, 16)))
	at_least_3 := do_ops(op(.ULe, reg(C), k(3, 16), reg(W)))
	accepted(t, 9, FULL, 0x1A, sum_of_two(), at_least_3, branch(0x14), ret(), below_16(12), branch(0x17), ret(), to_minus_3, branch(0x1A), ret(), at_w)
}

// A check of the sign and of a few low bits, like c % 2 == 1, leaves less than half of i, but says nothing about its end. It must not
// count as one of the whole index, whatever it is computed with.
@(test)
tables_check_of_some_bits :: proc(t: ^testing.T) {
	MASK_AT :: 0x1F00
	table := make([]u8, 0x2000, context.temp_allocator)
	for &v, i in table do v = 0x40 + u8(i % 8)
	table[MASK_AT] = 0x81
	look :: proc(t: ^testing.T, table: []u8, want: []u64, ops: ..ir.Op, loc := #caller_location) {
		program := code(do_ops(..ops), branch(0x13), ret(), dispatch(J))
		if want == nil do expect_refusal(t, program, table, 0x13, .Unlimited, filler = 0x60, loc = loc)
		else do expect_targets(t, program, table, 0x13, want, filler = 0x60, loc = loc)
	}
	copy_i := op(.Copy, reg(J), reg(I))
	// The bits `mask` of tmp(9) are `n`.
	are :: proc(mask, n: u64) -> (ir.Op, ir.Op) { return op(.And, tmp(10), tmp(9), k(mask)), op(.Eq, reg(C), tmp(10), k(n)) }
	and_81, is_1 := are(0x81, 1)
	and_1, is_low_1 := are(1, 1)

	// lsl; sbc makes a byte of the sign. With each mask for that byte and the lower bits of i.
	for m in ([][3]u64{{0x80, 1, 1}, {0x80, 7, 3}, {0x80, 3, 0}, {0xFF, 0x81, 1}, {0x40, 1, 1}, {1, 0x0F, 5}}) {
		look(t, table, nil, copy_i, op(.Add, tmp(0), reg(I), reg(I)), op(.Carry, tmp(1, 1), tmp(0), k(8)), op(.Sub, tmp(2), tmp(0), tmp(0), tmp(1, 1)), op(.And, tmp(3), tmp(2), k(m[0])), op(.And, tmp(4), reg(I), k(m[1])),
			op(.Concat, tmp(5, 16), tmp(4), tmp(3)), op(.Eq, reg(C), tmp(5, 16), k(m[2], 16)))
	}
	// i + i overflows if bit 7 is not bit 6: this leaves the odd ones from -63 to 63.
	look(t, table, nil, op(.Add, reg(J), reg(I), k(64)), op(.Add, tmp(0), reg(I), reg(I)), op(.Overflow, tmp(1, 1), tmp(0)), op(.ZExt, tmp(2), tmp(1, 1)), op(.Shl, tmp(3), tmp(2), k(1)), op(.And, tmp(4), reg(I), k(1)), op(.Or, tmp(9), tmp(3), tmp(4)), op(.Eq, reg(C), tmp(9), k(1)))
	// (i | 0x7E) == 0x7F, also with a mask that is no constant, but always the same
	look(t, table, nil, copy_i, op(.Or, tmp(0), reg(I), k(0x7E)), op(.Eq, reg(C), tmp(0), k(0x7F)))
	always := op(.Xor, tmp(0), reg(K), reg(K))
	look(t, table, nil, copy_i, always, op(.Or, tmp(1), tmp(0), k(0x7E)), op(.Or, tmp(2), reg(I), tmp(1)), op(.Eq, reg(C), tmp(2), k(0x7F)))
	look(t, table, nil, copy_i, always, op(.Or, tmp(1), tmp(0), k(0x81)), op(.And, tmp(2), reg(I), tmp(1)), op(.Eq, reg(C), tmp(2), k(1)))
	// or one that is loaded
	look(t, table, nil, copy_i, load(CODE, tmp(0), k(TABLE + MASK_AT, 16)), op(.And, tmp(1), reg(I), tmp(0)), op(.Eq, reg(C), tmp(1), k(1)))
	// The sign by an arithmetic shift, and bit 0 by a product that loses the others.
	look(t, table, nil, copy_i, op(.AShr, tmp(0), reg(I), k(7)), op(.And, tmp(1), tmp(0), k(0x80)), op(.And, tmp(2), reg(I), k(1)), op(.Or, tmp(9), tmp(1), tmp(2)), and_81, is_1)
	look(t, table, nil, copy_i, op(.Mul, tmp(0), reg(I), k(0x80)), op(.LShr, tmp(1), tmp(0), k(7)), op(.And, tmp(2), reg(I), k(0x80)), op(.Or, tmp(9), tmp(1), tmp(2)), and_81, is_1)
	// A remainder is a mask, and i >> (i & 0) is i.
	look(t, table, nil, copy_i, op(.SRem, tmp(9), reg(I), k(2)), and_81, is_1)
	look(t, table, nil, copy_i, op(.And, tmp(0), reg(I), k(0)), op(.LShr, tmp(9), reg(I), tmp(0)), and_81, is_1)
	look(t, table, nil, copy_i, op(.Copy, tmp(9), reg(I)), and_1, is_low_1)

	// These look at all of it: i | 0 with a 0 that is no constant, and i >> 1, which is the index then.
	FIVE := []u64{0x40, 0x41, 0x42, 0x43, 0x44}
	look(t, table, FIVE, copy_i, always, op(.Or, tmp(1), reg(I), tmp(0)), op(.ULt, reg(C), tmp(1), k(5)))
	look(t, table, FIVE, op(.AShr, reg(J), reg(I), k(1)), op(.ULt, reg(C), reg(J), k(5)))
}

// After a sum, a mask looks at all bits of the index through the carry, but what it lets through has gaps all the same.
@(test)
tables_check_with_gaps :: proc(t: ^testing.T) {
	table := make([]u8, 0x2000, context.temp_allocator)
	for &v, i in table do v = 0x40 + u8(i % 16)
	from :: proc(first, n, step: u64) -> []u64 {
		list := make([]u64, n, context.temp_allocator)
		for &v, i in list do v = 0x40 + first + step * u64(i)
		return list
	}
	look :: proc(t: ^testing.T, table: []u8, jump: u64, want: []u64, program: ..[]ir.Op, loc := #caller_location) {
		if want == nil do expect_refusal(t, code(..program), table, jump, .Unlimited, filler = 0x60, loc = loc)
		else do expect_targets(t, code(..program), table, jump, want, filler = 0x60, loc = loc)
	}
	// c = (tmp(9) & mask) == n
	masked :: proc(first: []ir.Op, mask, n: u64) -> []ir.Op {
		return slice.concatenate([][]ir.Op{first, {op(.And, tmp(10), tmp(9), k(mask)), op(.Eq, reg(C), tmp(10), k(n))}}, context.temp_allocator)
	}
	plus_1 := do_ops(op(.Add, tmp(9), reg(J), k(1)))
	// The index is j, or a sum that nothing else is known of.
	for index in ([][]ir.Op{nop(), do_ops(op(.Add, reg(J), reg(I), reg(QL)))}) {
		// j + 1, j - 2, -j, 5 - j, 3 * j and 2 * j + 1, with the sign and some low bits
		for x in ([]struct {code: []ir.Op, mask, n: u64}{
			{plus_1, 0x81, 1}, {plus_1, 0xC1, 1}, {do_ops(op(.Sub, tmp(9), reg(J), k(2))), 0x83, 0}, {do_ops(op(.Neg, tmp(9), reg(J))), 0x81, 0x81}, {do_ops(op(.Sub, tmp(9), k(5), reg(J))), 0x81, 0x81},
			{do_ops(op(.Mul, tmp(9), reg(J), k(3))), 0x81, 1}, {do_ops(op(.Add, tmp(0), reg(J), reg(J)), op(.Add, tmp(1), reg(J), tmp(0)), op(.Add, tmp(9), tmp(1), k(1))), 0x83, 3},
		}) {
			look(t, table, 0x14, nil, index, masked(x.code, x.mask, x.n), branch(0x14), ret(), dispatch(J))
		}
		// A mask of the upper bits leaves one piece, here from 15 to 30.
		look(t, table, 0x14, from(0, 16, 1), index, masked(plus_1, 0xF0, 0x10), branch(0x14), ret(), dispatch(J))
		// Two pieces, from 15 to 30 and from 47 to 62
		look(t, table, 0x14, nil, index, masked(plus_1, 0xD0, 0x10), branch(0x14), ret(), dispatch(J))
		// What such a check refuses is not in the list, if another one is a limit. That can be the one that is asked first or last.
		look(t, table, 0x17, from(0, 5, 2), index, masked(plus_1, 0x81, 1), branch(0x14), ret(), below(J, 10), branch(0x17), ret(), dispatch(J))
		look(t, table, 0x17, from(0, 5, 2), index, below(J, 10), branch(0x14), ret(), masked(plus_1, 0x81, 1), branch(0x17), ret(), dispatch(J))
		// Two of these are no limit together, though they leave less than half.
		look(t, table, 0x17, nil, index, masked(plus_1, 0x81, 1), branch(0x14), ret(), masked(plus_1, 0xC3, 1), branch(0x17), ret(), dispatch(J))
		// j != 0 goes around, as 255 is followed by 0. It and j < 128, both no limit alone, leave 127. That is only a guess.
		expect_end(t, code(index, do_ops(op(.Ne, reg(C), reg(J), k(0))), branch(0x14), ret(), below(J, 128), branch(0x17), ret(), dispatch(J)), table, 0x17, from(0, 16, 1), true, filler = 0x60)
		look(t, table, 0x17, nil, index, do_ops(op(.Ne, reg(C), reg(J), k(9))), branch(0x14), ret(), below(J, 128), branch(0x17), ret(), dispatch(J))
		// j / 128 == 0 is the same as j < 128, but nobody works out which bits a division looks at.
		look(t, table, 0x17, nil, index, do_ops(op(.UDiv, tmp(9), reg(J), k(128)), op(.Eq, reg(C), tmp(9), k(0))), branch(0x14), ret(), do_ops(op(.Ne, reg(C), reg(J), k(0))), branch(0x17), ret(), dispatch(J))
	}

	// The index is j with its halves swapped: a check of that is a limit, one of j is none.
	swapped :: proc(id: arch.Reg_Id, rest: ..ir.Op) -> []ir.Op {
		return slice.concatenate([][]ir.Op{{op(.LShr, tmp(1), reg(J), k(4)), op(.Shl, tmp(2), reg(J), k(4)), op(.Or, tmp(3), tmp(1), tmp(2)), op(.Copy, reg(id), tmp(3))}, rest}, context.temp_allocator)
	}
	at_swapped := indexed(tmp(4, 16), ..swapped(K, op(.ZExt, tmp(4, 16), tmp(3))))
	look(t, table, 0x13, from(0, 5, 1), swapped(K, op(.ULt, reg(C), tmp(3), k(5))), branch(0x13), ret(), at_swapped)
	look(t, table, 0x13, nil, below(J, 5), branch(0x13), ret(), at_swapped)
	// Every bit but the lowest one changes two bits of j ~ (j >> 1), so bits 0 and 1 of j would have the same place: there is no order.
	look(t, table, 0x13, nil, below(J, 3), branch(0x13), ret(), indexed(tmp(3, 16), op(.LShr, tmp(1), reg(J), k(1)), op(.Xor, tmp(2), reg(J), tmp(1)), op(.ZExt, tmp(3, 16), tmp(2))))

	// Bit 15 of w gets lost in the address. The last check does not look at it, and the other one leaves 32768 to 32779. The third one lets
	// the even ones below 12 through if bit 15 is 0, and all below 12 if it is 1. For the address that is one piece.
	doubled := indexed(tmp(0, 16), op(.Add, tmp(0, 16), reg(W), reg(W)))
	from_8000 := do_ops(op(.Sub, tmp(0, 16), reg(W), k(0x8000, 16)), op(.ULt, reg(C), tmp(0, 16), k(12, 16)))
	not_8 := do_ops(op(.Add, tmp(0, 16), reg(W), reg(W)), op(.Ne, reg(C), tmp(0, 16), k(8, 16)))
	both_ways := do_ops(op(.And, tmp(0, 16), reg(W), k(0x7FFF, 16)), op(.ULt, tmp(1, 1), tmp(0, 16), k(12, 16)), op(.And, tmp(2, 16), reg(W), k(0x8001, 16)), op(.Ne, tmp(3, 1), tmp(2, 16), k(1, 16)), op(.And, reg(C), tmp(1, 1), tmp(3, 1)))
	twice := make([]u8, 0x2000, context.temp_allocator)
	for &v, i in twice do v = 0x40 + u8(i / 2 % 16)
	look(t, twice, 0x16, {0x40, 0x41, 0x42, 0x43, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B}, from_8000, branch(0x13), ret(), not_8, branch(0x16), ret(), doubled)
	look(t, twice, 0x16, from(0, 12, 1), nop(), nop(), nop(), both_ways, branch(0x16), ret(), doubled)

	// The index is h:l without the highest bit of each, 8 bits. Each check looks at one of these two bits, and lets everything through if it is 1:
	// index != 200 or that of h, and index < 10 or that of l. For the second one, the bit of h is what makes no difference.
	halves := []ir.Op{op(.Extract, tmp(1, 4), reg(L), k(0)), op(.Extract, tmp(2, 4), reg(H), k(0)), op(.Concat, tmp(3), tmp(1, 4), tmp(2, 4))}
	or_top :: proc(halves: []ir.Op, c: ir.Op_Code, n: u64, top: arch.Reg_Id) -> []ir.Op {
		return slice.concatenate([][]ir.Op{halves, {op(c, tmp(4, 1), tmp(3), k(n)), op(.Extract, tmp(5, 1), reg(top), k(4)), op(.Or, reg(C), tmp(4, 1), tmp(5, 1))}}, context.temp_allocator)
	}
	of_halves := indexed(tmp(6, 16), halves[0], halves[1], halves[2], op(.ZExt, tmp(6, 16), tmp(3)))
	look(t, table, 0x16, nil, or_top(halves, .Ne, 200, H), branch(0x13), ret(), or_top(halves, .ULt, 10, L), branch(0x16), ret(), of_halves)

	// Two tables with one index. In the second one, j < 10 leaves every third entry, and j < 2 two that are far apart. With -4 <= j < 4 and
	// j as an unsigned number, 252 to 255 are at the end of the table.
	two :: proc(a, b: []ir.Op) -> []ir.Op {
		tail := []ir.Op{op(.Add, tmp(3, 16), tmp(1, 16), k(TABLE + 0x400, 16)), load(CODE, tmp(4), tmp(3, 16)), op(.Add, tmp(5, 16), tmp(2, 16), k(TABLE + 0x800, 16)), load(CODE, tmp(6), tmp(5, 16)),
			op(.And, tmp(7), tmp(4), tmp(6)), op(.ZExt, tmp(8, 16), tmp(7)), jump_to(tmp(8, 16))}
		return slice.concatenate([][]ir.Op{a, b, tail}, context.temp_allocator)
	}
	unsigned, signed :: proc(n: u16) -> []ir.Op { return do_ops(op(.ZExt, tmp(n, 16), reg(J))) }, proc(n: u16) -> []ir.Op { return do_ops(op(.SExt, tmp(n, 16), reg(J))) }
	times :: proc(n: u64) -> []ir.Op { return do_ops(op(.Mul, tmp(0), reg(J), k(n)), op(.ZExt, tmp(2, 16), tmp(0))) }
	around_0 := do_ops(op(.Add, tmp(0), reg(J), k(4)), op(.ULt, reg(C), tmp(0), k(8)))
	look(t, table, 0x13, from(0, 10, 1), below(J, 10), branch(0x13), ret(), two(unsigned(1), unsigned(2)))
	look(t, table, 0x13, {0x40, 0x41, 0x42, 0x44, 0x45, 0x48, 0x49}, below(J, 10), branch(0x13), ret(), two(unsigned(1), times(3)))
	look(t, table, 0x13, {0x40, 0x41}, below(J, 2), branch(0x13), ret(), two(unsigned(1), times(65)))
	// h:l is the index of the first table and l:h that of the second one: no order of the two is right for both. With one table, each is.
	lh :: proc(n: u16, low, high: arch.Reg_Id) -> []ir.Op { return do_ops(op(.Concat, tmp(n + 10, 10), reg(low), reg(high)), op(.ZExt, tmp(n, 16), tmp(n + 10, 10))) }
	number :: proc(low, high: arch.Reg_Id) -> []ir.Op { return do_ops(op(.Concat, tmp(0, 10), reg(low), reg(high)), op(.ULt, reg(C), tmp(0, 10), k(5, 10))) }
	look(t, table, 0x13, nil, number(L, H), branch(0x13), ret(), two(lh(1, L, H), lh(2, H, L)))
	look(t, table, 0x13, nil, number(H, L), branch(0x13), ret(), two(lh(1, L, H), lh(2, H, L)))
	look(t, table, 0x13, from(0, 5, 1), number(L, H), branch(0x13), ret(), two(lh(1, L, H), lh(2, L, H)))
	look(t, table, 0x13, from(0, 5, 1), number(H, L), branch(0x13), ret(), two(lh(1, H, L), lh(2, H, L)))
	// The same with l computed before h for both.
	l_up := do_ops(op(.ZExt, tmp(12, 16), reg(L)), op(.Shl, tmp(13, 16), tmp(12, 16), k(5)), op(.ZExt, tmp(14, 16), reg(H)), op(.Add, tmp(2, 16), tmp(13, 16), tmp(14, 16)))
	look(t, table, 0x13, nil, number(L, H), branch(0x13), ret(), two(lh(1, L, H), l_up))
	look(t, table, 0x13, nil, number(H, L), branch(0x13), ret(), two(lh(1, L, H), l_up))
	// Bits 0 and 1 of l are the lowest ones of the index and the others the highest ones, with h between them: h:l is not the index.
	around_h := indexed(tmp(8, 16), op(.ZExt, tmp(1, 16), reg(L)), op(.And, tmp(2, 16), tmp(1, 16), k(3, 16)), op(.And, tmp(3, 16), tmp(1, 16), k(0x1C, 16)), op(.Shl, tmp(4, 16), tmp(3, 16), k(5)), op(.ZExt, tmp(5, 16), reg(H)), op(.Shl, tmp(6, 16), tmp(5, 16), k(2)),
		op(.Or, tmp(7, 16), tmp(2, 16), tmp(4, 16)), op(.Or, tmp(8, 16), tmp(7, 16), tmp(6, 16)))
	look(t, table, 0x13, nil, number(L, H), branch(0x13), ret(), around_h)
	look(t, table, 0x13, {0x40, 0x41, 0x42, 0x43, 0x4C, 0x4D, 0x4E, 0x4F}, around_0, branch(0x13), ret(), two(signed(1), signed(2)))
	look(t, table, 0x13, nil, around_0, branch(0x13), ret(), two(signed(1), unsigned(2)))
	look(t, table, 0x13, nil, around_0, branch(0x13), ret(), two(unsigned(1), signed(2)))

	// The sum of two bytes always is below 0x200, which is little for 16 bits. The other check is the limit.
	look(t, table, 0x17, from(0, 12, 1), sum_of_two(), below_16(12), branch(0x14), ret(), below_16(0x200), branch(0x17), ret(), indexed(reg(W)))

	// 2^16 combinations with checks of 35 and 42 operations, of 64 that there can be: the last check alone is enough, and it is not
	// computed again for the list.
	slow :: proc(n: int, limit: u64) -> []ir.Op {
		ops := make([dynamic]ir.Op, context.temp_allocator)
		append(&ops, op(.Copy, tmp(0, 16), reg(W)))
		for i in 0 ..< u16(n) do append(&ops, op(.Add, tmp(i + 1, 16), tmp(i, 16), k(0, 16)))
		append(&ops, op(.ULt, reg(C), tmp(u16(n), 16), k(limit, 16)))
		return ops[:]
	}
	look(t, table, 0x16, from(0, 12, 1), slow(33, 20000), branch(0x13), ret(), slow(40, 12), branch(0x16), ret(), indexed(reg(W)))
	// 63 operations that do not look at bit 15: they are done for one value of it.
	without_15 := make([dynamic]ir.Op, context.temp_allocator)
	append(&without_15, op(.Add, tmp(0, 16), reg(W), reg(W)))
	for i in 0 ..< u16(61) do append(&without_15, op(.Add, tmp(i + 1, 16), tmp(i, 16), k(0, 16)))
	append(&without_15, op(.Ne, reg(C), tmp(61, 16), k(8, 16)))
	look(t, twice, 0x16, {0x40, 0x41, 0x42, 0x43, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B}, from_8000, branch(0x13), ret(), without_15[:], branch(0x16), ret(), doubled)
	// A check with gaps costs little: it is not computed for all values.
	gaps := make([dynamic]ir.Op, context.temp_allocator)
	append(&gaps, op(.Add, tmp(0, 16), reg(W), k(1, 16)))
	for i in 0 ..< u16(70) do append(&gaps, op(.Add, tmp(i + 1, 16), tmp(i, 16), k(0, 16)))
	append(&gaps, op(.And, tmp(71, 16), tmp(70, 16), k(0x8001, 16)), op(.Eq, reg(C), tmp(71, 16), k(1, 16)))
	look(t, table, 0x16, from(0, 6, 2), below_16(12), branch(0x13), ret(), gaps[:], branch(0x16), ret(), indexed(reg(W)))
	// 3 * w in 16 bits can be every address, but w is the index. Its upper byte can count less than the lower one: 257 * 256 is 256.
	low, high := op(.ZExt, tmp(1, 16), reg(I)), op(.ZExt, tmp(2, 16), reg(J))
	number_ji := do_ops(low, high, op(.Shl, tmp(3, 16), tmp(2, 16), k(8)), op(.Add, tmp(0, 16), tmp(1, 16), tmp(3, 16)), op(.ULt, reg(C), tmp(0, 16), k(5, 16)))
	times_ji :: proc(n: u64) -> []ir.Op {
		return indexed(tmp(5, 16), op(.Concat, tmp(4, 16), reg(I), reg(J)), op(.Mul, tmp(5, 16), tmp(4, 16), k(n, 16)))
	}
	look(t, table, 0x13, {0x40, 0x43, 0x46, 0x49, 0x4C}, below_16(5), branch(0x13), ret(), indexed(tmp(0, 16), op(.Mul, tmp(0, 16), reg(W), k(3, 16))))
	look(t, table, 0x13, {0x40, 0x43, 0x46, 0x49, 0x4C}, number_ji, branch(0x13), ret(), times_ji(3))
	look(t, table, 0x13, from(0, 5, 1), number_ji, branch(0x13), ret(), times_ji(257))
	// An address of 74 operations, for the sum of two bytes: that i and j are no index shows soon, and the sum has only 2^8 values.
	far := make([dynamic]ir.Op, context.temp_allocator)
	append(&far, op(.ZExt, tmp(30, 16), reg(J)))
	for i in 30 ..< u16(100) do append(&far, op(.Add, tmp(i + 1, 16), tmp(i, 16), k(0, 16)))
	look(t, table, 0x14, from(0, 12, 1), do_ops(op(.Add, reg(J), reg(I), reg(QL))), below(J, 12), branch(0x14), ret(), indexed(tmp(100, 16), ..far[:]))
	// The same for the two bytes of w mixed into one: w is one part, but many w have the same address.
	hash := do_ops(op(.LShr, tmp(0, 16), reg(W), k(8)), op(.Xor, tmp(1, 16), tmp(0, 16), reg(W)), op(.Extract, reg(J), tmp(1, 16), k(0)))
	look(t, table, 0x14, from(0, 12, 1), hash, below(J, 12), branch(0x14), ret(), indexed(tmp(100, 16), ..far[:]))
}

// Random indices of two digits, h * 32 + l or l * 32 + h, and random checks. Here the number that the programmer means is known, and only
// checks that leave one piece of it may be a limit. What `find` thinks the order of the bits is must not let another one through.
@(test)
tables_random_checks_with_gaps :: proc(t: ^testing.T) {
	SEEDS :: u64(#config(TABLES_GAPS_SEEDS, 2000))
	FROM :: u64(#config(TABLES_GAPS_FROM, 1))
	On :: enum {
		Number, // number - c < n
		Differs, // number != n
		Mask, // ((number + c) & mask) == n
		Turned, // the number with its digits swapped < n
		Digits, // l + h < n, as numbers of 5 bits
		Mix, // (l ^ h) < n
		Low_And_Bit, // l < n and a bit of h is 0
		Entry, // what the address is made of < n
	}
	Check :: struct {
		on:         On,
		c, n, mask: u64,
	}
	Program :: struct {
		turned: bool, // l is the upper digit
		high_first: bool, // the upper digit is the first one that is computed
		rotated: bool, // l >> 2 | l << 3 is the digit, not l
		factor: u64, // of the address
		flip:   u64, // number ~ flip is the index of the table
		narrow: bool, // the product has 10 bits, not 16
		sums:   bool, // l and h are computed first
		checks: []Check,
	}
	entry_of :: proc(p: Program, number: u64) -> u64 { return (number ~ p.flip) * p.factor & (p.narrow ? 0x3FF : 0xFFFF) }
	passes :: proc(p: Program, c: Check, number: u64) -> bool {
		low, high := number & 31, number >> 5
		l, h := p.turned ? high : low, p.turned ? low : high
		if p.rotated do l = (l << 2 | l >> 3) & 31
		switch c.on {
		case .Number:      return (number - c.c) & 0x3FF < c.n
		case .Differs:     return number != c.n
		case .Mask:        return (number + c.c) & c.mask == c.n
		case .Turned:      return low << 5 | high < c.n
		case .Digits:      return (l + h) & 31 < c.n
		case .Mix:         return l ~ h < c.n
		case .Low_And_Bit: return l < c.n && h & c.mask == 0
		case .Entry:       return entry_of(p, number) < c.n
		}
		return false
	}
	number_ops :: proc(p: Program) -> []ir.Op {
		l := p.rotated ? tmp(33, 5) : reg(L)
		low, high := p.turned ? reg(H) : l, p.turned ? l : reg(H)
		rotate := do_ops(op(.LShr, tmp(34, 5), reg(L), k(2)), op(.Shl, tmp(35, 5), reg(L), k(3)), op(.Or, tmp(33, 5), tmp(34, 5), tmp(35, 5)))
		number := do_ops(op(.Concat, tmp(0, 10), low, high))
		if p.high_first do number = do_ops(op(.ZExt, tmp(30, 10), high), op(.Shl, tmp(31, 10), tmp(30, 10), k(5)), op(.ZExt, tmp(32, 10), low), op(.Add, tmp(0, 10), tmp(31, 10), tmp(32, 10)))
		return slice.concatenate([][]ir.Op{p.rotated ? rotate : {}, number, {op(.Xor, tmp(1, 10), tmp(0, 10), k(p.flip, 10)), op(.ZExt, tmp(2, 16), tmp(1, 10)), op(.Mul, tmp(3, 16), tmp(2, 16), k(p.factor, 16)),
			op(.And, tmp(4, 16), tmp(3, 16), k(p.narrow ? 0x3FF : 0xFFFF, 16))}}, context.temp_allocator)
	}
	check_ops :: proc(p: Program, c: Check) -> []ir.Op {
		ops := make([dynamic]ir.Op, context.temp_allocator)
		append(&ops, ..number_ops(p))
		switch c.on {
		case .Number:      append(&ops, op(.Sub, tmp(5, 10), tmp(0, 10), k(c.c, 10)), op(.ULt, reg(C), tmp(5, 10), k(c.n, 10)))
		case .Differs:     append(&ops, op(.Ne, reg(C), tmp(0, 10), k(c.n, 10)))
		case .Mask:        append(&ops, op(.Add, tmp(5, 10), tmp(0, 10), k(c.c, 10)), op(.And, tmp(6, 10), tmp(5, 10), k(c.mask, 10)), op(.Eq, reg(C), tmp(6, 10), k(c.n, 10)))
		case .Turned:
			l := p.rotated ? tmp(33, 5) : reg(L)
			append(&ops, op(.Concat, tmp(5, 10), p.turned ? l : reg(H), p.turned ? reg(H) : l), op(.ULt, reg(C), tmp(5, 10), k(c.n, 10)))
		case .Digits, .Mix: append(&ops, op(c.on == .Mix ? .Xor : .Add, tmp(5, 5), reg(L), reg(H)), op(.ULt, reg(C), tmp(5, 5), k(c.n, 5)))
		case .Low_And_Bit: append(&ops, op(.ULt, tmp(5, 1), reg(L), k(c.n, 5)), op(.And, tmp(6, 5), reg(H), k(c.mask, 5)), op(.Eq, tmp(7, 1), tmp(6, 5), k(0, 5)), op(.And, reg(C), tmp(5, 1), tmp(7, 1)))
		case .Entry:       append(&ops, op(.ULt, reg(C), tmp(4, 16), k(c.n, 16)))
		}
		return ops[:]
	}
	lists, missed, with_gaps: int
	table := make([]u8, 0x7000)
	defer delete(table)
	for seed in FROM ..< FROM + SEEDS {
		free_all(context.temp_allocator)
		gen := rand.create(seed)
		context.random_generator = rand.default_random_generator(&gen)
		p := Program {
			turned = rand.int_max(2) == 0, high_first = rand.int_max(2) == 0, rotated = rand.int_max(3) == 0, factor = rand.int_max(2) == 0 ? 1 : 1 + 2 * u64(rand.int_max(13)), flip = rand.int_max(3) == 0 ? u64(rand.int_max(0x400)) : 0,
			narrow = rand.int_max(3) == 0, sums = rand.int_max(3) == 0,
		}
		checks: [2]Check
		for &c in checks {
			c = {on = rand.int_max(2) == 0 ? .Number : rand.choice_enum(On), c = u64(rand.int_max(rand.int_max(2) == 0 ? 8 : 0x400)), n = 1 + u64(rand.int_max(rand.int_max(3) == 0 ? 0x3FF : 40))}
			#partial switch c.on {
			case .Number: if rand.int_max(2) == 0 do c.c = 0
			case .Mask:
				c.mask = 0x200 | 1 << u64(rand.int_max(9)) | 1 << u64(rand.int_max(9))
				if rand.int_max(4) == 0 do c.mask = 0x3FF &~ (u64(1) << u64(1 + rand.int_max(8)) - 1)
				c.n = u64(rand.int_max(0x400)) & c.mask
			case .Digits, .Mix: c.n = 1 + c.n % 31
			case .Low_And_Bit:
				c.n = 1 + c.n % 31
				c.mask = 1 << u64(rand.int_max(5))
			}
		}
		p.checks = checks[:1 + rand.int_max(2)]

		some: [0x400]bool // what the checks without gaps leave
		slice.fill(some[:], true)
		has_gaps := false
		for c in p.checks {
			changes := 0
			for number in u64(0) ..< 0x400 do if passes(p, c, number) != passes(p, c, (number + 1) & 0x3FF) do changes += 1
			if changes > 2 do has_gaps = true
			else do for &yes, number in some do yes &= passes(p, c, u64(number))
		}
		for &b in table do b = 0x40 + u8(rand.int_max(16))
		expected: [16]bool
		reached := false
		numbers: for number in u64(0) ..< 0x400 {
			for c in p.checks do if !passes(p, c, number) do continue numbers
			expected[table[entry_of(p, number)] - 0x40] = true
			reached = true
		}
		if !reached do continue
		want := make([dynamic]u64, context.temp_allocator)
		for yes, i in expected do if yes do append(&want, 0x40 + u64(i))

		// u and v only have a bit that matters, so that l and h can still be anything and all is tried in 2^12 steps.
		sums := do_ops(op(.And, tmp(0, 5), reg(U), k(1, 5)), op(.Add, reg(L), reg(L), tmp(0, 5)), op(.And, tmp(1, 5), reg(V), k(1, 5)), op(.Add, reg(H), reg(H), tmp(1, 5)))
		program := make([dynamic][]ir.Op, context.temp_allocator)
		append(&program, p.sums ? sums : nop())
		for c in p.checks do append(&program, check_ops(p, c), branch(START + u64(len(program)) + 3), ret())
		append(&program, indexed(tmp(4, 16), ..number_ops(p)))
		c: Case
		case_init(&c, program[:], table, filler = 0x60)
		defer case_destroy(&c)
		r := find_once(t, &c, START + u64(len(program)) - 1)
		defer tables.result_destroy(&r)
		n := slice.count(some[:], true)
		if r.refusal != .None {
			if n < 100 do missed += 1
			if has_gaps do with_gaps += 1
			continue
		}
		lists += 1
		testing.expectf(t, 2 * n < 0x400, "seed %d: %x, but the checks without gaps leave %d: %v", seed, r.targets, n, p)
		testing.expectf(t, slice.equal(r.targets, want[:]), "seed %d: %x, but goes to %x: %v", seed, r.targets, want, p)
	}
	log.infof("%d lists, %d missed, %d refused with gaps", lists, missed, with_gaps)
	testing.expect(t, lists > 700 && with_gaps > 300)
}

// An address that is computed in 10 bits and used in 16, as avr-gcc does it for a switch over a char: what is below 0 is at the
// upper end of the 10 bits, and so in another row of addresses.
@(test)
tables_address_of_fewer_bits :: proc(t: ^testing.T) {
	// goto *image[(u with its sign + from) & 1023]
	to :: proc(from: u64, ops: ..ir.Op) -> []ir.Op {
		tail := []ir.Op{op(.Add, tmp(1, 10), tmp(0, 10), k(from, 10)), op(.ZExt, tmp(2, 16), tmp(1, 10)), load(CODE, tmp(3), tmp(2, 16)), op(.ZExt, tmp(4, 16), tmp(3)), jump_to(tmp(4, 16))}
		return slice.concatenate([][]ir.Op{ops, tail}, context.temp_allocator)
	}
	extended := op(.SExt, tmp(0, 10), reg(U))
	below_u :: proc(n: u64, minus := u64(0)) -> []ir.Op { return do_ops(op(.Sub, tmp(0, 5), reg(U), k(minus & 31, 5)), op(.ULt, reg(C), tmp(0, 5), k(n, 5))) }
	look :: proc(t: ^testing.T, check, jump: []ir.Op, first, n: int, loc := #caller_location) {
		image := make([]u8, 0x1000, context.temp_allocator)
		slice.fill(image, 0x40)
		for i in 0 ..< n do image[first + i] = 0x20 + u8(i)
		c: Case
		case_init(&c, code(check, branch(0x13), ret(), jump), image, base = 0, filler = 0x40)
		defer case_destroy(&c)
		r := find(t, &c, 0x13, loc = loc)
		defer tables.result_destroy(&r)
		good := n == 0 ? r.refusal == .Unlimited : r.refusal == .None && len(r.targets) == n
		for a, i in r.targets do if a != 0x20 + u64(i) do good = false
		testing.expectf(t, good, "%v, want %d", r, n, loc = loc)
	}
	// Some of -16 to 15 are below address 0.
	for from in ([]u64{0, 5, 15}) {
		look(t, below_u(10), to(from, extended), int(from), 10)
		look(t, below_u(15), to(from, extended), int(from), 15)
		look(t, below_u(16), to(from, extended), 0, 0) // only not negative
	}
	// From -3 to 3, all above 0, and in two pieces.
	look(t, below_u(7, minus = 29), to(8, extended), 5, 7)
	look(t, below_u(7, minus = 29), to(3, extended), 0, 7)
	look(t, below_u(7, minus = 29), to(2, extended), 0, 0)
	look(t, below_u(7, minus = 29), to(0, extended), 0, 0)
	look(t, below_u(3, minus = 29), to(0, extended), 0x3FD, 3) // all of it at the upper end
	// Without a sign there is one row, and the same check leaves both ends of it. That is one range only if the row goes around.
	unsigned := op(.ZExt, tmp(0, 10), reg(U))
	look(t, below_u(7), to(0x100, unsigned), 0x100, 7)
	look(t, below_u(7, minus = 29), to(0x100, unsigned), 0, 0)
	look(t, below_u(7, minus = 29), to(0x3F0, unsigned), 0, 0)
	// u + 64 for odd ones: the lower bits are in a row, but a check gives every other one from another place.
	odd := []ir.Op{op(.ZExt, tmp(5, 10), reg(U)), op(.And, tmp(6, 10), tmp(5, 10), k(1, 10)), op(.Shl, tmp(7, 10), tmp(6, 10), k(6)), op(.Or, tmp(0, 10), tmp(5, 10), tmp(7, 10))}
	look(t, below_u(5), to(0x100, ..odd), 0, 0)
	look(t, below_u(1), to(0x100, ..odd), 0x100, 1)
	// Rows of 8 with gaps are no address of fewer bits, though the check leaves a part of one.
	rows := []ir.Op{op(.ZExt, tmp(5, 10), reg(U)), op(.And, tmp(6, 10), tmp(5, 10), k(7, 10)), op(.And, tmp(7, 10), tmp(5, 10), k(24, 10)), op(.Shl, tmp(8, 10), tmp(7, 10), k(3)), op(.Or, tmp(0, 10), tmp(6, 10), tmp(8, 10))}
	look(t, below_u(5), to(0x100, ..rows), 0, 0)
}

// The same at random: with or without a sign, a step of 1 to 3, any place in the 10 bits, and any range that passes. There must
// be a list, the right one, exactly if less than half passes and is in one piece in the 16 bits.
@(test)
tables_random_addresses_of_fewer_bits :: proc(t: ^testing.T) {
	SEEDS :: u64(#config(TABLES_BITS_SEEDS, 1000))
	FROM :: u64(#config(TABLES_BITS_FROM, 1))
	lists, two_pieces, too_many := 0, 0, 0
	for seed in FROM ..< FROM + SEEDS {
		free_all(context.temp_allocator)
		gen := rand.create(seed)
		context.random_generator = rand.default_random_generator(&gen)
		signed, inverted := rand.int_max(3) > 0, rand.int_max(2) == 0
		step, lowest, n := u64(1 + rand.int_max(3)), u64(rand.int_max(32)), u64(1 + rand.int_max(18))
		from := rand.int_max(2) == 0 ? u64(rand.int_max(1024)) : u64(rand.int_max(120) - 60) & 1023 // often close to 0
		image := make([]u8, 0x1000, context.temp_allocator)
		for &b in image do b = 0x40 + u8(rand.int_max(16))
		start, one_piece, in_code := u64(0), true, false
		listed: [0x100]bool
		for i in 0 ..< n {
			u := (lowest + i) & 31
			if signed && u >= 16 do u -= 32
			address := (u * step + from) & 1023
			if i == 0 do start = address
			else if address != start + i * step do one_piece = false
			if address >= START && address < 0x28 do in_code = true // the code, or one of the targets
			image[address] = 0x20 + u8(rand.int_max(8))
			listed[image[address]] = true
		}
		want := make([dynamic]u64, context.temp_allocator)
		for yes, to in listed do if yes do append(&want, u64(to))

		// The range that passes, or the one that does not
		first, length := inverted ? (lowest + n) & 31 : lowest, inverted ? 32 - n : n
		check := do_ops(op(.Sub, tmp(0, 5), reg(U), k(first, 5)), op(.ULt, tmp(1, 1), tmp(0, 5), k(length, 5)), op(.Xor, reg(C), tmp(1, 1), k(inverted ? 1 : 0, 1)))
		jump := do_ops(op(signed ? .SExt : .ZExt, tmp(0, 10), reg(U)), op(.Mul, tmp(1, 10), tmp(0, 10), k(step, 10)), op(.Add, tmp(2, 10), tmp(1, 10), k(from, 10)), op(.ZExt, tmp(3, 16), tmp(2, 10)), load(CODE, tmp(4), tmp(3, 16)), op(.ZExt, tmp(5, 16), tmp(4)), jump_to(tmp(5, 16)))
		c: Case
		case_init(&c, code(check, branch(0x13), ret(), jump), image, base = 0, filler = 0x60)
		defer case_destroy(&c)
		r := find_once(t, &c, 0x13)
		defer tables.result_destroy(&r)
		good := r.refusal == .Unlimited
		if one_piece && n < 16 {
			lists += 1
			good = r.refusal == .None && slice.equal(r.targets, want[:]) || r.refusal == .Reads_Code && in_code
		} else if n < 16 do two_pieces += 1
		else do too_many += 1
		testing.expectf(t, good, "seed %d: signed %v, %d * u + %d, u from %d, %d of them: %v, goes to %x", seed, signed, step, from, lowest, n, r, want)
	}
	log.infof("%d lists, %d in two pieces, %d too many", lists, two_pieces, too_many)
	testing.expect(t, lists > 300 && two_pieces > 150 && too_many > 100)
}

// What the measuring of a cut needs, and what it must not mix up.
@(test)
tables_cuts :: proc(t: ^testing.T) {
	SAME := slice.clone([]u8{0..<0x2000 = 0x40}, context.temp_allocator)
	at_w := indexed(reg(W))
	check :: proc(t: ^testing.T, want: tables.Refusal, table: []u8, jump: u64, program: ..[]ir.Op, loc := #caller_location) {
		if want == .None do expect_targets(t, code(..program), table, jump, {0x40}, filler = 0x60, loc = loc)
		else do expect_refusal(t, code(..program), table, jump, want, filler = 0x60, loc = loc)
	}
	// Two tables, and only the index of the first one has a check. The other index is v & 3, or w + (v & 3).
	for more in ([]ir.Op{op(.Copy, tmp(4, 16), tmp(3, 16)), op(.Add, tmp(4, 16), tmp(3, 16), reg(W))}) {
		two := do_ops(op(.Add, tmp(0, 16), reg(W), k(TABLE, 16)), load(CODE, tmp(1), tmp(0, 16)), op(.Extract, tmp(2, 2), reg(V), k(0)), op(.ZExt, tmp(3, 16), tmp(2, 2)), more, op(.Add, tmp(5, 16), tmp(4, 16), k(TABLE + 0x800, 16)),
			load(CODE, tmp(6), tmp(5, 16)), op(.And, tmp(7), tmp(1), tmp(6)), op(.ZExt, tmp(8, 16), tmp(7)), jump_to(tmp(8, 16)))
		narrow := do_ops(op(.ZExt, tmp(0, 16), reg(U)), op(.ZExt, tmp(1, 16), reg(QL)), op(.Add, reg(W), tmp(0, 16), tmp(1, 16)))
		check(t, .Unlimited, SAME, 0x14, narrow, below_16(12), branch(0x14), ret(), two)
	}
	// j is 0, 1 or 2, plus 0, 6 or 12, and both tables have it as index, the second one 41 * j. There, the values below 3 are nearly as far apart as all
	// that there are, from 12 * 41 = -20 to 82.
	small := do_ops(op(.And, tmp(0), reg(I), k(1)), op(.Extract, tmp(1, 1), reg(I), k(1)), op(.ZExt, tmp(2), tmp(1, 1)), op(.Add, tmp(3), tmp(0), tmp(2)), op(.Extract, tmp(4, 1), reg(I), k(2)), op(.ZExt, tmp(5), tmp(4, 1)),
		op(.Extract, tmp(6, 1), reg(I), k(3)), op(.ZExt, tmp(7), tmp(6, 1)), op(.Add, tmp(8), tmp(5), tmp(7)), op(.Mul, tmp(9), tmp(8), k(6)), op(.Add, reg(J), tmp(3), tmp(9)))
	for factor in ([]u64{1, 41}) {
		tables_of_j := do_ops(op(.ZExt, tmp(0, 16), reg(J)), op(.Add, tmp(1, 16), tmp(0, 16), k(TABLE, 16)), load(CODE, tmp(2), tmp(1, 16)), op(.Mul, tmp(3), reg(J), k(factor)), op(.ZExt, tmp(4, 16), tmp(3)), op(.Add, tmp(5, 16), tmp(4, 16), k(TABLE + 0x800, 16)),
			load(CODE, tmp(6), tmp(5, 16)), op(.And, tmp(7), tmp(2), tmp(6)), op(.ZExt, tmp(8, 16), tmp(7)), jump_to(tmp(8, 16)))
		check(t, factor == 1 ? .None : .Unlimited, SAME, 0x14, small, below(J, 3), branch(0x14), ret(), tables_of_j)
	}
	// Both bytes of an entry, and both limited.
	word := do_ops(op(.Add, tmp(0, 16), reg(W), reg(W)), op(.Add, tmp(1, 16), tmp(0, 16), k(TABLE, 16)), load(CODE, tmp(2), tmp(1, 16)), op(.Add, tmp(3, 16), tmp(1, 16), k(1, 16)), load(CODE, tmp(4), tmp(3, 16)), op(.And, tmp(5), tmp(2), tmp(4)), op(.ZExt, tmp(6, 16), tmp(5)), jump_to(tmp(6, 16)))
	check(t, .None, SAME, 0x14, sum_of_two(), below_16(12), branch(0x14), ret(), word)

	// Bit 15 of w gets lost in the address. It is 1 for even ones, and what this check leaves are the even ones below 200, of 256.
	high := do_ops(op(.And, tmp(2), reg(I), k(1)), op(.Xor, tmp(0), tmp(2), k(1)), op(.Shl, tmp(1), tmp(0), k(7)), op(.Concat, reg(W), reg(I), tmp(1)))
	from_8000 :: proc(n: u64) -> []ir.Op { return do_ops(op(.Sub, tmp(0, 16), reg(W), k(0x8000, 16)), op(.ULt, reg(C), tmp(0, 16), k(n, 16))) }
	doubled := do_ops(op(.Add, tmp(0, 16), reg(W), reg(W)), op(.Add, tmp(1, 16), tmp(0, 16), k(TABLE, 16)), load(CODE, tmp(2), tmp(1, 16)), op(.ZExt, tmp(6, 16), tmp(2)), jump_to(tmp(6, 16)))
	check(t, .Unlimited, SAME, 0x14, high, from_8000(200), branch(0x14), ret(), doubled)
	check(t, .None, SAME, 0x14, high, from_8000(100), branch(0x14), ret(), doubled)

	// 5000 / w cannot be computed for every w, but for those that there are: w is 2 * x + 1. The check of x is enough.
	odd := do_ops(op(.Add, tmp(0, 16), reg(W), reg(W)), op(.Or, tmp(1, 16), tmp(0, 16), k(1, 16)), op(.Copy, reg(W), tmp(1, 16)), op(.UDiv, tmp(2, 16), k(5000, 16), tmp(1, 16)), op(.Ne, reg(C), tmp(2, 16), k(7, 16)))
	check(t, .None, SAME, 0x17, sum_of_two(), below_16(12), branch(0x14), ret(), odd, branch(0x17), ret(), at_w)

	// 17 bits of the index matter for the check, and 24 of what it really is made of: i, and what two tables gave.
	long := do_ops(op(.ZExt, tmp(0, 64), reg(I)), op(.ZExt, tmp(1, 64), reg(J)), op(.Add, reg(Q), tmp(0, 64), tmp(1, 64)), op(.Extract, reg(W), reg(Q), k(0)))
	in_17 := do_ops(op(.Extract, tmp(0, 17), reg(Q), k(0)), op(.ULt, reg(C), tmp(0, 17), k(12, 17)))
	from_q := do_ops(op(.Extract, tmp(23, 16), reg(Q), k(0)), op(.Add, tmp(20, 16), tmp(23, 16), k(TABLE, 16)), load(CODE, tmp(21), tmp(20, 16)), op(.ZExt, tmp(22, 16), tmp(21)), jump_to(tmp(22, 16)))
	check(t, .Unlimited, SAME, 0x14, long, in_17, branch(0x14), ret(), from_q)
	entry :: proc(id: arch.Reg_Id, n: u16) -> []ir.Op { return do_ops(op(.ZExt, tmp(n, 16), reg(id)), op(.Add, tmp(n + 1, 16), tmp(n, 16), k(TABLE, 16)), load(CODE, tmp(n + 2), tmp(n + 1, 16)), op(.ZExt, tmp(n + 3, 16), tmp(n + 2)), op(.Add, tmp(n + 4, 16), tmp(n + 3, 16), tmp(n, 16))) }
	three := slice.concatenate([][]ir.Op{entry(I, 0), entry(J, 5), {op(.Add, reg(W), tmp(4, 16), tmp(8, 16))}}, context.temp_allocator)
	check(t, .Unlimited, SAME, 0x1A, below(I, 4), branch(0x13), ret(), below(J, 4), branch(0x16), ret(), three, below_16(200), branch(0x1A), ret(), at_w)

	// Many checks have one cut, which is measured once.
	list := make([dynamic][]ir.Op, context.temp_allocator)
	append(&list, sum_of_two())
	for n in u64(0) ..< 12 do append(&list, do_ops(op(.Ne, reg(C), reg(W), k(n, 16))), branch(START + u64(len(list)) + 3), ret())
	append(&list, at_w)
	check(t, .Unlimited, SAME, START + u64(len(list)) - 1, ..list[:])

	// A cut has budgets of its own, in each attempt, and so has the list behind it. In the second program, the first attempt does
	// not know n, and only sees that after most of the work.
	for with_n in ([]bool{false, true}) {
		ops := make([dynamic]ir.Op, context.temp_allocator)
		append(&ops, ..sum_of_two())
		jump := make([dynamic]ir.Op, context.temp_allocator)
		if with_n {
			clear(&ops)
			append(&ops, op(.ZExt, tmp(0, 16), reg(U)), op(.ZExt, tmp(1, 16), reg(I)), op(.Add, reg(W), tmp(0, 16), tmp(1, 16)))
			append(&jump, op(.Copy, tmp(9, 16), reg(W)))
			for n in u16(9) ..< 41 do append(&jump, op(.Add, tmp(n + 1, 16), tmp(n, 16), k(0, 16)))
			append(&jump, op(.Add, tmp(0, 16), tmp(41, 16), k(TABLE, 16)), load(CODE, tmp(1), tmp(0, 16)), op(.Extract, tmp(4, 1), reg(N), k(0)), op(.ZExt, tmp(5, 16), tmp(4, 1)),
				op(.Add, tmp(6, 16), tmp(5, 16), k(TABLE + 0x100, 16)), load(CODE, tmp(7), tmp(6, 16)), op(.And, tmp(2), tmp(1), tmp(7)))
		} else {
			for _ in 0 ..< 25 do append(&ops, op(.Add, reg(W), reg(W), k(0, 16)))
			append(&jump, op(.Add, tmp(0, 16), reg(W), k(TABLE, 16)), load(CODE, tmp(1), tmp(0, 16)), op(.Copy, tmp(2), tmp(1)))
		}
		append(&jump, op(.ZExt, tmp(3, 16), tmp(2)), jump_to(tmp(3, 16)))
		c: Case
		case_init(&c, code(ops[:], below_16(12), branch(0x14), ret(), jump[:]), SAME, filler = 0x60)
		defer case_destroy(&c)
		r := find_once(t, &c, 0x14)
		defer tables.result_destroy(&r)
		testing.expectf(t, slice.equal(r.targets, []u64{0x40}) && len(r.assumed) == (with_n ? 1 : 0), "%v", r)
	}
}

// The sign of a byte is computed after the byte, and only the upper half of w = (int)byte + n needs it. Whoever computes what one half needs, and then the rest
// for the other half, gets a w with the sign of the byte before.
@(test)
tables_values_in_order :: proc(t: ^testing.T) {
	table := make([]u8, 0x4000, context.temp_allocator)
	for &v, i in table do v = 0x60 + u8(i % 16)
	FULL := []u64{0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F}
	// tmp(4) = the byte in `id` with its sign, plus n
	extended :: proc(id: arch.Reg_Id, n: u64, rest: ..ir.Op) -> []ir.Op {
		return slice.concatenate([][]ir.Op{{op(.AShr, tmp(2), reg(id), k(7)), op(.Concat, tmp(3, 16), reg(id), tmp(2)), op(.Add, tmp(4, 16), tmp(3, 16), k(n, 16))}, rest}, context.temp_allocator)
	}
	halves := []ir.Op{op(.Extract, reg(K), tmp(4, 16), k(0)), op(.Extract, reg(J), tmp(4, 16), k(8))}
	at_jk := indexed(tmp(5, 16), op(.Concat, tmp(5, 16), reg(K), reg(J)))

	// Which numbers there are: j:k is between -127 and 128, and j:k < 128 without a sign leaves just the half that is not negative.
	below_n :: proc(n: u64) -> []ir.Op { return do_ops(op(.Concat, tmp(5, 16), reg(K), reg(J)), op(.ULt, reg(C), tmp(5, 16), k(n, 16))) }
	sum := do_ops(op(.Add, reg(E), reg(I), reg(QL)))
	split := extended(E, 1, halves[0], halves[1])
	expect_refusal(t, code(sum, split, below_n(128), branch(0x15), ret(), at_jk), table, 0x15, .Unlimited, filler = 0x80)
	expect_targets(t, code(sum, split, below_n(100), branch(0x15), ret(), at_jk), table, 0x15, FULL, filler = 0x80)

	// The addresses of two tables: the first one only needs the lower byte of i + 1. The second index goes from 128 to -127 in the middle of what is left.
	around_128 := do_ops(op(.Sub, tmp(0), reg(I), k(120)), op(.ULt, reg(C), tmp(0), k(9)))
	around_114 := do_ops(op(.Sub, tmp(0), reg(I), k(110)), op(.ULt, reg(C), tmp(0), k(9)))
	both := extended(I, 1, op(.Extract, tmp(5), tmp(4, 16), k(0)), op(.ZExt, tmp(6, 16), tmp(5)), op(.Add, tmp(7, 16), tmp(6, 16), k(TABLE, 16)), load(CODE, tmp(8), tmp(7, 16)),
		op(.Add, tmp(9, 16), tmp(4, 16), k(TABLE + 0x1000, 16)), load(CODE, tmp(10), tmp(9, 16)), op(.And, tmp(11), tmp(8), tmp(10)), op(.ZExt, tmp(12, 16), tmp(11)), jump_to(tmp(12, 16)))
	expect_refusal(t, code(around_128, branch(0x13), ret(), both), table, 0x13, .Unlimited, filler = 0x80)
	expect_targets(t, code(around_114, branch(0x13), ret(), both), table, 0x13, {0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x6F}, filler = 0x80)

	// Where the numbers end: 2 <= (k & 0xFE) with a sign, and j:k < 9.
	low := do_ops(op(.And, tmp(0), reg(K), k(0xFE)), op(.SLt, reg(C), k(0), tmp(0)))
	below_9 := do_ops(op(.Concat, tmp(5, 16), reg(K), reg(J)), op(.SLt, reg(C), tmp(5, 16), k(9, 16)))
	expect_end(t, code(extended(I, 5, halves[0], halves[1]), low, branch(0x14), ret(), below_9, branch(0x17), ret(), at_jk), table, 0x17, FULL[2:9], false, filler = 0x80)
}

// A check of k, or of some bits of it, for the test below.
@(private = "file")
End_Check :: struct {
	mask: u64,
	code: ir.Op_Code,
	n:    u64,
	swap: bool, // n is on the left
	y:    bool, // it compares with an unknown instead of n
}

// goto *table[k] for a k that is computed from a byte in some way, behind checks of k and of some bits of k. What the checks leave is the list, whatever
// k is made of. The answer is only better than a guess if some of the checks leave a range of k that ends at a number that one of them names:
// not at the end of the type, not because of a check that leaves half or only takes single numbers away. And without the checks, k must really go on: the
// next number that it can be is there, and a check refuses it. If the range begins where the type of a signed byte does, that check must say more than x < -100.
// What k can be, and where its type begins, is seen by running the program for all bytes. With 2 * x + 3 in the calculation, that is not the lowest number of
// the type.
@(test)
tables_random_ends :: proc(t: ^testing.T) {
	SEEDS :: u64(#config(TABLES_END_SEEDS, 1100))
	FROM :: u64(#config(TABLES_END_FROM, 1))
	SLOTS :: u64(0x100)
	Kind :: enum {Byte, Plus, Xor, Sum, Negative, Zero_Extended, Doubled, Sign_Extended, In_Halves, Long, Long_Negative} // the last two are compared as 4 bytes
	table := make([]u8, 0x1000, context.temp_allocator)
	for &v, i in table do v = u8(i)
	table = slice.clone(table)
	defer delete(table)
	lists, strong, guesses, weaker, some_bits: [Kind]int
	of_holes: [2]int // guesses and strong ones where k has only every second number
	for seed in FROM ..< FROM + SEEDS {
		free_all(context.temp_allocator)
		gen := rand.create(seed)
		context.random_generator = rand.default_random_generator(&gen)
		kind := rand.choice_enum(Kind)
		wide := kind >= .Zero_Extended
		long := kind >= .Long
		width := u8(wide ? 16 : 8)
		plus := u64(rand.int_max(60))
		if wide && rand.int_max(2) == 0 do plus = (0 - plus) & 0xFFFF
		factor, before := 1, u64(0) // the byte is `factor` times another one, and `before`
		if rand.int_max(2) == 0 do factor, before = rand.choice([]int{2, 3, 5, -2}), u64(rand.int_max(256))
		checks := make([]End_Check, 1 + rand.int_max(3), context.temp_allocator)
		for &c in checks {
			c.mask = ir.mask(width)
			if rand.int_max(3) == 0 do c.mask = rand.choice([]u64{0xF8, 0xFE, 0xFC, 0x7F, 0xFFF8, 0xFFFE, 0x7FFF, 0x80FE}) & ir.mask(width)
			c.code = rand.choice([]ir.Op_Code{.ULt, .ULe, .SLt, .SLt, .SLe, .Ne})
			c.n = u64(rand.choice([]int{0, 1, 5, 9, 32, 64, 100, 126, 127, 128, 129, 200, 255, rand.int_max(256), rand.int_max(40)}))
			if wide && rand.int_max(4) == 0 do c.n = (0 - c.n) & 0xFFFF
			c.swap = rand.int_max(2) == 0
			c.y = rand.int_max(10) == 0
		}
		passes :: proc(c: End_Check, v: u64, width: u8) -> bool {
			signed :: proc(v: u64, width: u8) -> i64 { return i64(v << (64 - width)) >> (64 - width) }
			a, b := v & c.mask, c.n
			if c.swap do a, b = b, a
			#partial switch c.code {
			case .ULt: return a < b
			case .ULe: return a <= b
			case .SLt: return signed(a, width) < signed(b, width)
			case .SLe: return signed(a, width) <= signed(b, width)
			}
			return a != b
		}
		// No two numbers that it refuses follow each other.
		takes_single :: proc(c: End_Check) -> bool { return c.code == .Ne && c.mask & 1 != 0 }
		program := make([dynamic][]ir.Op, context.temp_allocator)
		x, index := reg(I), reg(wide ? W : K)
		n := k(plus, width)
		byte_is := make([dynamic]ir.Op, context.temp_allocator)
		if kind == .Sum do append(&byte_is, op(.Add, tmp(10), x, reg(QL)))
		else do append(&byte_is, op(.Copy, tmp(10), x))
		if factor != 1 {
			append(&byte_is, op(.Mul, tmp(11), tmp(10), k(u64(factor) & 255)), op(.Add, tmp(12), tmp(11), k(before)))
			x = tmp(12)
		} else if kind == .Sum do x = tmp(10)
		switch kind {
		case .Byte:          append(&program, do_ops(op(.Copy, index, x)))
		case .Plus:          append(&program, do_ops(op(.Add, index, x, n)))
		case .Xor:           append(&program, do_ops(op(.Xor, index, x, n)))
		case .Sum:           append(&program, do_ops(op(.Copy, index, x)))
		case .Negative:      append(&program, do_ops(op(.Sub, index, n, x)))
		case .Zero_Extended: append(&program, do_ops(op(.ZExt, tmp(0, 16), x), op(.Add, index, tmp(0, 16), n)))
		case .Doubled:       append(&program, do_ops(op(.ZExt, tmp(0, 16), x), op(.Add, tmp(1, 16), tmp(0, 16), tmp(0, 16)), op(.Add, index, tmp(1, 16), n)))
		case .Sign_Extended: append(&program, do_ops(op(.SExt, tmp(0, 16), x), op(.Add, index, tmp(0, 16), n)))
		case .In_Halves:     append(&program, do_ops(op(.AShr, tmp(1), x, k(7)), op(.Add, tmp(2), x, k(plus & 255)), op(.Carry, tmp(3, 1), tmp(2), k(8)), op(.Add, tmp(4), tmp(1), k(plus >> 8), tmp(3, 1)), op(.Concat, index, tmp(2), tmp(4))))
		case .Long, .Long_Negative: // y = x + m or m - x, and k = y + plus. The upper two bytes of k are the same, both in reg(K)
			m := k(u64(rand.int_max(256)))
			append(&program, do_ops(kind == .Long ? op(.Add, tmp(0), x, m) : op(.Sub, tmp(0), m, x), op(.SExt, tmp(1, 16), tmp(0)), op(.Add, tmp(2, 16), tmp(1, 16), n), op(.Carry, tmp(3, 1), tmp(2, 16), k(16)), op(.AShr, tmp(4, 16), tmp(1, 16), k(15)),
				op(.Add, tmp(5, 16), tmp(4, 16), k(plus >> 15 == 0 ? 0 : 0xFFFF, 16), tmp(3, 1)), op(.Copy, index, tmp(2, 16)), op(.Extract, reg(K), tmp(5, 16), k(0))))
		}
		program[0] = slice.concatenate([][]ir.Op{byte_is[:], program[0]}, context.temp_allocator)
		left_out := 0
		for c in checks {
			a, b := tmp(0, width), k(c.n, width)
			ops := do_ops(op(.And, a, index, k(c.mask, width)), op(.Copy, tmp(1, width), b), op(.ZExt, tmp(2, 16), reg(J)))
			if c.y {
				left_out += 1
				b = wide ? tmp(2, 16) : reg(J)
			}
			if long {
				extended :: proc(v: u64) -> ir.Operand { return k(v & 0x8000 == 0 ? v : v | 0xFFFF0000, 32) }
				a = tmp(5, 32)
				b = c.y ? tmp(6, 32) : extended(c.n)
				ops = do_ops(op(.Concat, tmp(3, 16), reg(K), reg(K)), op(.Concat, tmp(4, 32), index, tmp(3, 16)), op(.And, a, tmp(4, 32), extended(c.mask)), op(.ZExt, tmp(6, 32), reg(J)))
			}
			if c.swap do a, b = b, a
			append(&program, slice.concatenate([][]ir.Op{ops, {op(c.code, reg(C), a, b)}}, context.temp_allocator), branch(START + u64(len(program)) + 3), ret())
		}
		// The table is around the first byte of a page, so an entry is the lowest byte of its number.
		address := op(.ZExt, tmp(20, 16), index)
		if wide do address = op(.Copy, tmp(20, 16), index)
		append(&program, do_ops(address, op(.Add, tmp(21, 16), tmp(20, 16), k(TABLE + 0x200, 16)), load(CODE, tmp(22), tmp(21, 16)), op(.ZExt, tmp(23, 16), tmp(22)), op(.Add, tmp(24, 16), tmp(23, 16), k(SLOTS, 16)), jump_to(tmp(24, 16))))

		c: Case
		case_init(&c, program[:], table, filler = 2 * SLOTS)
		defer case_destroy(&c)
		r := find_once(t, &c, START + u64(len(program)) - 1)
		defer tables.result_destroy(&r)
		if r.refusal != .None do continue
		lists[kind] += 1

		// All that k can be, seen by running the program without its checks, one after the other: as numbers with a sign for an int, and for a byte
		// as those without one. A byte has no first one.
		signed_k :: proc(v: u64, width: u8) -> int { return int(i64(v << (64 - width)) >> (64 - width)) }
		by_run: [256]u64
		m: ir.Machine
		ir.machine_init(&m, &c.arch)
		defer ir.machine_destroy(&m)
		for &v, i in by_run {
			ir.write_reg(&m, Q, 0)
			ir.write_reg(&m, I, u64(i))
			_, err := ir.execute(&m, program[0], START + 1)
			testing.expect_value(t, err, ir.Exec_Error.None)
			v = ir.read_reg(&m, wide ? W : K)
		}
		sorted := by_run
		if wide do slice.sort_by(sorted[:], proc(a, b: u64) -> bool { return signed_k(a, 16) < signed_k(b, 16) })
		else do slice.sort(sorted[:])
		numbers := slice.unique(sorted[:])
		count := len(numbers)
		testing.expect_value(t, count, factor % 2 == 0 ? 128 : 256)
		lowest, highest := numbers[0], numbers[0] // with a sign
		for v in numbers {
			if signed_k(v, width) < signed_k(lowest, width) do lowest = v
			if signed_k(v, width) > signed_k(highest, width) do highest = v
		}
		// The lowest number comes from a type with a sign if k jumps from one end to the other for two bytes that follow each other. Without a sign, a byte
		// begins at 0, which is a begin like any other. A known limit: if k is an int that was made from a signed byte y, and y was made from x, nobody sees the
		// type of y. So that is only asked if y is k or x.
		goes_around := false
		all_signed := signed_k(highest, width) - signed_k(lowest, width) + 1
		if !wide || (factor == 1 && (kind == .Sign_Extended || kind == .In_Halves)) do for i in 0 ..< 255 {
			if 2 * abs(signed_k(by_run[i + 1], width) - signed_k(by_run[i], width)) > all_signed do goes_around = true
		}

		ends_at_a_number := false
		for some in 1 ..< 1 << uint(len(checks)) {
			left := make([]bool, count, context.temp_allocator)
			from_type := goes_around
			for check, n in checks do if some & (1 << uint(n)) != 0 && !check.y && !takes_single(check) {
				// k >= -200 says where the table begins, also if k never is less than -145.
				bottom := u64(1) << (width - 1)
				if lowest != bottom && passes(check, lowest, width) && !passes(check, bottom, width) do from_type = false
			}
			for v, i in numbers {
				left[i] = true
				for check, n in checks do if some & (1 << uint(n)) != 0 && (check.y || (!takes_single(check) && !passes(check, v, width))) do left[i] = false
			}
			// The longest gap is what the range leaves out. If k is an int, that is before or after all of it.
			begin, end, longest := -1, -1, -1
			for i in 0 ..< count do if left[i] && !left[(i + count - 1) % count] {
				gap := 0
				for !left[(i + count - 1 - gap) % count] && gap < count do gap += 1
				if gap > longest do begin, end, longest = i, (i + count - 1 - gap) % count, gap
			}
			if wide {
				begin, _ = slice.linear_search(left, true)
				end, _ = slice.linear_search_reverse(left, true)
			}
			if begin < 0 || end < 0 do continue
			last, next := numbers[end], numbers[(end + 1) % count]
			length, all := int((last - numbers[begin]) & ir.mask(width)) + 1, wide ? all_signed : count == 256 ? 256 : 255
			if 2 * length >= all do continue // at least half of all, with those between two numbers
			if wide && end == count - 1 do continue // nothing comes after it
			if !wide && (next < last || (last < 0x80 && next >= 0x80)) do continue
			if last == ir.mask(width) || last == ir.mask(width - 1) do continue
			for check, n in checks do if some & (1 << uint(n)) != 0 && !takes_single(check) && !passes(check, next, width) {
				if from_type && numbers[begin] == lowest && !passes(check, highest, width) do continue // like x < -100
				passed := 0
				for v in u64(0) ..< 256 do if passes(check, v, width) do passed += 1
				if wide || passed != 128 do ends_at_a_number = true
			}
		}

		want := make([dynamic]u64, context.temp_allocator)
		all: for v in numbers {
			for check in checks do if !check.y && !passes(check, v, width) do continue all
			append(&want, SLOTS + v & 255)
		}
		slice.sort(want[:])
		testing.expectf(t, slice.equal(r.targets, want[:]) && len(r.left_out) == left_out, "seed %d: %v, want %x: %v %v + %d of %d * x + %d", seed, r, want, checks, kind, plus, factor, before)
		if left_out > 0 {
			weaker[kind] += 1
			testing.expectf(t, ends_at_a_number, "seed %d: a check is left out, and the others name no end: %v %v + %d of %d * x + %d", seed, checks, kind, plus, factor, before)
		} else if r.source == .Heuristic {
			guesses[kind] += 1
			if factor % 2 == 0 do of_holes[0] += 1
		} else {
			if factor % 2 == 0 do of_holes[1] += 1
			strong[kind] += 1
			for check in checks do if check.mask != ir.mask(width) {
				some_bits[kind] += 1
				break
			}
			testing.expectf(t, ends_at_a_number, "seed %d: nobody has chosen the end: %v %v + %d of %d * x + %d", seed, checks, kind, plus, factor, before)
		}
	}
	log.infof("lists %v, with an end %v (with a check of some bits %v), guesses %v, with a check left out %v, with holes %v", lists, strong, some_bits, guesses, weaker, of_holes)
	if SEEDS == 1100 do for kind in Kind do testing.expectf(t, strong[kind] > 3 && guesses[kind] > 3, "%v: too few", kind)
}

// How the index h:l of 10 bits is made from u and v.
@(private = "file")
Form :: enum {
	Sum,       // u + v
	Rows,      // u * 4 + v
	Digits,    // (u & 3) * 8 + (u >> 2), of u alone
	Signed,    // u with its sign
	Offset,    // first[u & 7] + v
	Unlimited, // first[u] + v, where nothing but a check of u says how long that table is
	Bits,      // u ^ v, zero above it
}
// What is done to it later.
@(private = "file")
Change :: enum {
	None,
	Minus, // a constant
	Plus_V,
	Doubled, // the highest bit gets lost
	Low_Doubled, // the highest bit of l gets lost
}
@(private = "file")
Look_At :: enum {
	Whole,
	Whole_Minus, // the index minus a constant
	Low, // l
	High, // h
	U,
	V,
	Mix, // u + 2 * v
	Low_Xor_High,
	Entry, // what another table has at the index
	Or, // a check of the whole index, or v == 7
}
@(private = "file")
Index_Check :: struct {
	on:      Look_At,
	code:    ir.Op_Code, // .ULt, .ULe (n <= x) or .Ne
	n, c:    u64,
	late:    bool, // after the change
	as_one:  bool, // h:l is put together first
	skipped: bool, // both ways go on
	invert:  bool, // the branch goes away from the jump
}
@(private = "file")
Index_Program :: struct {
	form:   Form,
	change: Change,
	c:      u64,
	checks: []Index_Check,
	second: bool, // goto *table[second[index]]
	first:  []u8, // tables with small numbers, for any index
}

@(private = "file")
index_made :: proc(p: ^Index_Program, u, v: u64) -> u64 {
	switch p.form {
	case .Sum:       return u + v
	case .Rows:      return u * 4 + v
	case .Digits:    return (u & 3) * 8 + u >> 2
	case .Signed:    return u < 16 ? u : u | 0x3E0
	case .Offset:    return u64(p.first[u & 7]) + v
	case .Unlimited: return u64(p.first[u]) + v
	case .Bits:      return u ~ v
	}
	return 0
}
@(private = "file")
index_changed :: proc(p: ^Index_Program, x, v: u64) -> u64 {
	switch p.change {
	case .None:
	case .Minus:       return (x - p.c) & 1023
	case .Plus_V:      return (x + v) & 1023
	case .Doubled:     return x << 1 & 1023
	case .Low_Doubled: return x & 0x3E0 | x << 1 & 31
	}
	return x
}
@(private = "file")
looked_at :: proc(p: ^Index_Program, c: Index_Check, x, u, v: u64) -> u64 {
	switch c.on {
	case .Whole, .Or:   return x
	case .Whole_Minus:  return (x - c.c) & 1023
	case .Low:          return x & 31
	case .High:         return x >> 5
	case .U:            return u
	case .V:            return v
	case .Mix:          return u + 2 * v
	case .Low_Xor_High: return x & 31 ~ x >> 5
	case .Entry:        return u64(p.first[x])
	}
	return 0
}
@(private = "file")
index_passes :: proc(c: Index_Check, x: u64) -> bool {
	#partial switch c.code {
	case .ULt: return x < c.n
	case .ULe: return c.n <= x
	}
	return x != c.n
}

// Whether something says where the table ends: checks that know the whole index and together leave it a range of less than half, or
// one of each part that it is made of. A check of anything else only takes entries out. A check knows the index if what
// it looks at is never the same for two of them: the low half does if the upper one always is 0. l ^ h can be the same for two, but
// it is made of the whole index and of nothing else, so it can take the upper end of a range away. So is the upper half of u - c
// and of 2 * u, if nothing else than u is unknown, and that of u with its sign: x >= 0 and x >= 10 together are like x > 9.
@(private = "file")
index_limit :: proc(p: ^Index_Program) -> (whole, parts: bool) {
	// The length of the shortest range that has all of these, which can go over the end.
	range_of :: proc(values: []bool) -> int {
		first, found := slice.linear_search(values, true)
		if !found do return 0
		gap, longest := 0, 0
		for i in 1 ..= len(values) {
			gap += 1
			if values[(first + i) % len(values)] do gap, longest = 0, max(longest, gap)
		}
		return len(values) - longest + 1
	}
	uses_v := p.change == .Plus_V || (p.form != .Digits && p.form != .Signed)
	free := p^ // what the first table has can be anything
	if p.form == .Offset || p.form == .Unlimited do free.form = .Sum
	u_limited, v_limited, low, high: bool
	seen, left: [1024]bool
	counts := make([]bool, len(p.checks), context.temp_allocator)
	for c, i in p.checks {
		if c.skipped do continue
		small := (c.code == .ULt && c.n < 16) || (c.code == .ULe && c.n > 16)
		if c.on == .U && small do u_limited = true
		if c.on == .V && small do v_limited = true
		if c.on == .Low && small && (c.late || p.change == .None) do low = true
		if c.on == .High && small && (c.late || p.change == .None) do high = true
		if c.on == .Or || c.on == .Entry do continue
		index_at, by_index: [1024]int // the index by what the check looks at, and the other way round, 1 more than it is
		knows, only_index := true, true
		for u in u64(0) ..< 32 do for v in u64(0) ..< 32 {
			before := index_made(&free, u, v)
			after := index_changed(&free, before, v)
			x := looked_at(&free, c, c.late ? after : before, u, v)
			if index_at[x] != 0 && index_at[x] != int(after) + 1 do knows = false
			index := !c.late && p.change != .Plus_V ? before : after // that one may have more bits
			if by_index[index] != 0 && by_index[index] != int(x) + 1 do only_index = false
			index_at[x], by_index[index] = int(after) + 1, int(x) + 1
		}
		made_of_all := c.on == .Low_Xor_High || (c.on == .High && p.form == .Signed && !uses_v) || (c.on == .High && c.late && (p.change == .Minus || p.change == .Doubled) && !uses_v)
		counts[i] = knows || (only_index && made_of_all)
	}
	for u in u64(0) ..< 32 do for v in u64(0) ..< 32 {
		before := index_made(&free, u, v)
		after := index_changed(&free, before, v)
		good := true
		for c, i in p.checks do if counts[i] && !index_passes(c, looked_at(&free, c, c.late ? after : before, u, v)) do good = false
		seen[after] = true
		if good do left[after] = true
	}
	whole = 2 * range_of(left[:]) < range_of(seen[:]) && 2 * slice.count(left[:], true) < slice.count(seen[:], true)
	parts = (u_limited || p.form == .Offset) && (v_limited || !uses_v) || low && high
	if p.form == .Unlimited && !u_limited do return false, false
	return
}

@(private = "file")
random_index_program :: proc() -> (p: Index_Program) {
	one_in :: proc(n: int) -> bool { return rand.int_max(n) == 0 }
	p.form = rand.choice_enum(Form)
	if !one_in(2) do p.change = rand.choice_enum(Change)
	p.c = 1 + u64(rand.int_max(20))
	p.second = one_in(6)
	p.checks = make([]Index_Check, 1 + rand.int_max(3), context.temp_allocator)
	for &c in p.checks {
		c = {on = one_in(2) ? .Whole : rand.choice_enum(Look_At), code = one_in(4) ? rand.choice([]ir.Op_Code{.ULe, .Ne}) : .ULt, late = one_in(2), as_one = one_in(3), skipped = one_in(12), invert = one_in(2)}
		c.n = 1 + u64(rand.int_max(one_in(3) ? 200 : 14))
		if one_in(8) do c.n = rand.choice([]u64{15, 16, 17, 31, 32, 0x200, 0x3F0})
		c.c = u64(rand.int_max(12))
		if c.on != .Whole && c.on != .Whole_Minus && c.on != .Or do c.n = min(c.n, c.on == .Mix ? 60 : 31)
	}
	slice.stable_sort_by(p.checks, proc(a, b: Index_Check) -> bool { return !a.late && b.late })
	p.first = make([]u8, 1024, context.temp_allocator)
	for &b in p.first do b = u8(rand.int_max(32))
	return
}

@(private = "file")
FIRST :: TABLE + 0x800

// It is computed in halves, as on a machine whose registers are too small.
@(private = "file")
index_code :: proc(p: ^Index_Program) -> (list: [dynamic][]ir.Op) {
	Ops :: [dynamic]ir.Op
	list = make([dynamic][]ir.Op, context.temp_allocator)
	zero := k(0, 5)
	// h:l = a + b, with a in tmp(1):tmp(0)
	add_5 :: proc(ops: ^Ops, a_low, a_high, b_low, b_high: ir.Operand, code := ir.Op_Code.Add) {
		append(ops, op(code, tmp(2, 5), a_low, b_low), op(.Carry, tmp(3, 1), tmp(2, 5), k(5)), op(code, tmp(4, 5), a_high, b_high, tmp(3, 1)), op(.Copy, reg(L), tmp(2, 5)), op(.Copy, reg(H), tmp(4, 5)))
	}
	read :: proc(ops: ^Ops, table: u64, low, high: ir.Operand, n := u16(10)) {
		append(ops, op(.Concat, tmp(n, 10), low, high), op(.ZExt, tmp(n + 1, 16), tmp(n, 10)), op(.Add, tmp(n + 2, 16), tmp(n + 1, 16), k(table, 16)), load(CODE, tmp(n + 3), tmp(n + 2, 16)))
	}
	ops := make(Ops, context.temp_allocator)
	switch p.form {
	case .Sum: add_5(&ops, reg(U), zero, reg(V), zero)
	case .Rows:
		append(&ops, op(.Shl, tmp(0, 5), reg(U), k(2)), op(.LShr, tmp(1, 5), reg(U), k(3)))
		add_5(&ops, tmp(0, 5), tmp(1, 5), reg(V), zero)
	case .Digits:
		append(&ops, op(.And, tmp(5, 5), reg(U), k(3, 5)), op(.Shl, tmp(0, 5), tmp(5, 5), k(3)), op(.LShr, tmp(1, 5), reg(U), k(2)))
		add_5(&ops, tmp(0, 5), zero, tmp(1, 5), zero)
	case .Signed: append(&ops, op(.Copy, reg(L), reg(U)), op(.AShr, reg(H), reg(U), k(4)))
	case .Offset, .Unlimited:
		append(&ops, op(.And, tmp(5, 5), reg(U), k(p.form == .Offset ? 7 : 31, 5)))
		read(&ops, FIRST, p.form == .Offset ? tmp(5, 5) : reg(U), zero)
		append(&ops, op(.Extract, tmp(0, 5), tmp(13), k(0)))
		add_5(&ops, tmp(0, 5), zero, reg(V), zero)
	case .Bits: append(&ops, op(.Xor, reg(L), reg(U), reg(V)), op(.Copy, reg(H), zero))
	}
	append(&list, ops[:])
	changed := false
	for i in 0 ..= len(p.checks) {
		if !changed && (i == len(p.checks) || p.checks[i].late) {
			changed = true
			ops = make(Ops, context.temp_allocator)
			switch p.change {
			case .None:        append(&ops, op(.Copy, reg(K), k(0)))
			case .Minus:       add_5(&ops, reg(L), reg(H), k(p.c, 5), zero, .Sub)
			case .Plus_V:      add_5(&ops, reg(L), reg(H), reg(V), zero)
			case .Doubled:     add_5(&ops, reg(L), reg(H), reg(L), reg(H))
			case .Low_Doubled: append(&ops, op(.Add, tmp(0, 5), reg(L), reg(L)), op(.Copy, reg(L), tmp(0, 5)))
			}
			append(&list, ops[:])
		}
		if i == len(p.checks) do break
		c := p.checks[i]
		ops = make(Ops, context.temp_allocator)
		low, high := reg(L), reg(H)
		switch c.on {
		case .Whole, .Or:
		case .Whole_Minus:
			append(&ops, op(.Sub, tmp(2, 5), low, k(c.c, 5)), op(.Carry, tmp(3, 1), tmp(2, 5), k(5)), op(.Sub, tmp(4, 5), high, zero, tmp(3, 1)))
			low, high = tmp(2, 5), tmp(4, 5)
		case .Low:  high = zero
		case .High: low, high = high, zero
		case .U:    low, high = reg(U), zero
		case .V:    low, high = reg(V), zero
		case .Mix:
			append(&ops, op(.ZExt, tmp(5, 10), reg(U)), op(.ZExt, tmp(6, 10), reg(V)), op(.Add, tmp(7, 10), tmp(6, 10), tmp(6, 10)), op(.Add, tmp(8, 10), tmp(7, 10), tmp(5, 10)))
			append(&ops, op(.Extract, tmp(2, 5), tmp(8, 10), k(0)), op(.Extract, tmp(4, 5), tmp(8, 10), k(5)))
			low, high = tmp(2, 5), tmp(4, 5)
		case .Low_Xor_High:
			append(&ops, op(.Xor, tmp(2, 5), low, high))
			low, high = tmp(2, 5), zero
		case .Entry:
			read(&ops, FIRST, low, high)
			append(&ops, op(.Extract, tmp(2, 5), tmp(13), k(0)))
			low, high = tmp(2, 5), zero
		}
		good := tmp(20, 1)
		if c.as_one || c.code == .Ne {
			append(&ops, op(.Concat, tmp(15, 10), low, high))
			if c.code == .ULe do append(&ops, op(.ULe, good, k(c.n, 10), tmp(15, 10)))
			else do append(&ops, op(c.code, good, tmp(15, 10), k(c.n, 10)))
		} else {
			append(&ops, op(.Sub, tmp(16, 5), low, k(c.n & 31, 5)), op(.Carry, tmp(17, 1), tmp(16, 5), k(5)), op(.Sub, tmp(18, 5), high, k(c.n >> 5, 5), tmp(17, 1)), op(.Carry, tmp(19, 1), tmp(18, 5), k(5)))
			append(&ops, op(.Xor, good, tmp(19, 1), k(c.code == .ULe ? 1 : 0, 1)))
		}
		append(&ops, op(.Xor, reg(C), good, k(c.invert && c.on != .Or ? 1 : 0, 1)))
		append(&list, ops[:])
		here := START + u64(len(list))
		if c.skipped do append(&list, branch(here + 2), nop())
		else if c.on == .Or do append(&list, branch(here + 3), do_ops(op(.Eq, reg(C), reg(V), k(7, 5)), ir.Op{code = .Branch, a = reg(C), b = k(here + 3, 16)}), go(OUT))
		else if c.invert do append(&list, branch(OUT))
		else do append(&list, branch(here + 2), go(OUT))
	}
	ops = make(Ops, context.temp_allocator)
	low, high := reg(L), reg(H)
	if p.second {
		read(&ops, FIRST, low, high, 30)
		append(&ops, op(.Extract, tmp(2, 5), tmp(33), k(0)))
		low, high = tmp(2, 5), zero
	}
	read(&ops, TABLE, low, high)
	append(&ops, op(.ZExt, tmp(21, 16), tmp(13)), jump_to(tmp(21, 16)))
	append(&list, ops[:])
	return
}

// Programs that make an index from parts, check it or something close to it, and jump through a table with a known end. What
// every index is, is computed here again. Behind the end there are entries that look as good, so a list has to have exactly
// the real ones, and there must be none if only something else than the index was checked. A refusal is always allowed.
@(test)
tables_checks_close_to_the_index :: proc(t: ^testing.T) {
	SEEDS :: u64(#config(TABLES_INDEX_SEEDS, 1500))
	FROM :: u64(#config(TABLES_INDEX_FROM, 1))
	REAL :: OUT + 0x10 // 8 targets
	BEHIND :: OUT + 0x18
	with_limit, without, lists, lists_by_whole, weaker: int
	forms: [Form]int
	changes: [Change]int
	for seed in FROM ..< FROM + SEEDS {
		free_all(context.temp_allocator)
		gen := rand.create(seed)
		context.random_generator = rand.default_random_generator(&gen)
		p := random_index_program()
		whole, parts := index_limit(&p)

		image: [0xC00]u8
		for &b in image[:0x800] do b = u8(BEHIND) + u8(rand.int_max(16))
		copy(image[0x800:], p.first)
		used: [1024]bool
		reached := false
		inputs: for u in u64(0) ..< 32 do for v in u64(0) ..< 32 {
			before := index_made(&p, u, v)
			after := index_changed(&p, before, v)
			good := true
			// The ways of an `or` meet before the jump, so that nobody can know that it holds.
			for c in p.checks do if !c.skipped && c.on != .Or && !index_passes(c, looked_at(&p, c, c.late ? after : before, u, v)) do good = false
			if !good do continue
			reached = true
			used[p.second ? u64(p.first[after]) : after] = true
		}
		if !reached do continue
		expected: [0x100]bool
		for yes, i in used do if yes {
			image[i] = u8(REAL) + u8(rand.int_max(8))
			expected[image[i]] = true
		}
		want := make([dynamic]u64, context.temp_allocator)
		for e, to in expected do if e do append(&want, u64(to))
		if whole || parts do with_limit += 1
		else do without += 1

		c: Case
		program := index_code(&p)
		jump := START + u64(len(program)) - 1
		for START + u64(len(program)) < OUT do append(&program, ret())
		case_init(&c, program[:], image[:], filler = 0x40)
		defer case_destroy(&c)
		r := find_once(t, &c, jump)
		defer tables.result_destroy(&r)
		testing.expectf(t, r.refusal != .No_Jump, "seed %d: no jump: %v %v %v %v %v", seed, p.form, p.change, p.c, p.checks, p.second)
		if r.refusal != .None do continue
		lists += 1
		if whole && !parts {
			lists_by_whole += 1
			forms[p.form] += 1
			changes[p.change] += 1
		}
		p.first = nil // too long to print
		// u + 2 * v if the index is made of u alone. What the others leave is not known here, but it is all of that.
		if len(r.left_out) > 0 {
			weaker += 1
			for to in want do testing.expectf(t, slice.contains(r.targets, to), "seed %d: %x, but goes to %x: %v", seed, r.targets, want, p)
			continue
		}
		testing.expectf(t, whole || parts, "seed %d: %x without a limit: %v", seed, r.targets, p)
		testing.expectf(t, slice.equal(r.targets, want[:]), "seed %d: %x, but goes to %x: %v", seed, r.targets, want, p)
	}
	log.infof("%d with a limit, %d without, %d lists, %d by a check of the whole index alone, %d without a check, %v, %v", with_limit, without, lists, lists_by_whole, weaker, forms, changes)
	testing.expect(t, without > 500 && lists > 300 && lists_by_whole > 300)
}

// Random programs with unknown registers and one that is 0 by convention, run in the flat IR from many states: every target that
// a run gets to must be in the list, if there is one. A call leaves anything in the registers, and 0 in n.
@(test)
tables_random_programs :: proc(t: ^testing.T) {
	found, runs, with_n, after_calls := 0, 0, 0, 0
	SEEDS :: 1500
	for seed in u64(1) ..= SEEDS {
		free_all(context.temp_allocator)
		gen := rand.create(seed)
		context.random_generator = rand.default_random_generator(&gen)
		LENGTH :: 14 // then the jump, and cases
		STEPS :: 60 // of one run, which can be in an endless loop
		list := make([][]ir.Op, LENGTH + 1, context.temp_allocator)
		some :: proc() -> ir.Operand {
			return rand.int_max(3) == 0 ? k(u64(rand.int_max(256))) : reg(rand.choice([]arch.Reg_Id{I, J, K, I, J, K, N}))
		}
		for &ops, i in list[:LENGTH] {
			dst := reg(rand.choice([]arch.Reg_Id{I, J, K, I, J, K, I, J, K, N}))
			a, b := some(), some()
			if a.kind == .Const do a = reg(I)
			codes := []ir.Op_Code{.Add, .Sub, .And, .Or, .Xor, .Shl, .LShr, .Mul, .AShr}
			forward := START + u64(i + 1 + rand.int_max(LENGTH - i))
			if rand.int_max(5) == 0 do forward = START + u64(rand.int_max(i + 1)) // a loop
			switch rand.int_max(16) {
			case 13, 14:  ops = do_ops(ir.Op{code = .Jump, a = k(START + LENGTH + 301, 16), hint = .Call})
			case 15:      ops = rand.int_max(3) > 0 ? do_ops(op(.Xor, reg(N), a, a)) : do_ops(op(.Or, reg(N), reg(N), reg(N)))
			case 12:      ops = do_ops(load(DATA, dst, reg(W)), op(.Add, reg(W), reg(W), k(1, 16))) // a new value each time
			case 0 ..= 2: ops = do_ops(op(rand.choice(codes), dst, a, b))
			case 3:       ops = do_ops(op(.And, dst, a, k(u64(rand.int_max(16)))))
			case 4:       ops = do_ops(op(.Sub, tmp(0), a, a, reg(C)), op(rand.int_max(2) == 0 ? .Carry : .Overflow, reg(C), tmp(0), k(8)), op(.Copy, dst, tmp(0)))
			case 5:       ops = do_ops(op(.Add, tmp(0), a, b, reg(C)), op(.Carry, reg(C), tmp(0), k(u64(1 + rand.int_max(8)))), op(.Copy, dst, tmp(0)))
			case 6:       ops = do_ops(op(.Concat, tmp(0, 16), a, reg(J)), op(.Extract, dst, tmp(0, 16), k(u64(rand.int_max(9)))))
			case 7:       ops = do_ops(op(.SExt, tmp(0, 16), a), op(.Extract, dst, tmp(0, 16), k(u64(rand.int_max(9)))))
			case 8:       ops = do_ops(op(.ZExt, tmp(0, 16), a), op(.Add, tmp(1, 16), tmp(0, 16), k(TABLE, 16)), load(CODE, dst, tmp(1, 16)))
			case 9, 10:   ops = do_ops(op(.ULt, reg(C), a, k(u64(rand.int_max(40)))), ir.Op{code = .Branch, a = reg(C), b = k(forward, 16)})
			case 11:      ops = do_ops(op(.Sub, tmp(0), a, b), op(.Overflow, reg(C), tmp(0)), ir.Op{code = .Branch, a = reg(C), b = k(forward, 16)})
			}
		}
		masked := op(.And, tmp(3), reg(I), k(rand.int_max(2) == 0 ? 0x3F : 0xFF))
		list[LENGTH] = do_ops(masked, op(.Or, tmp(0), tmp(3), rand.int_max(3) > 0 ? reg(N) : k(0)), op(.ZExt, tmp(1, 16), tmp(0)), op(.Add, tmp(2, 16), tmp(1, 16), k(START + LENGTH + 1, 16)), jump_to(tmp(2, 16)))
		table: [256]u8
		for &v in table do v = u8(rand.int_max(256))

		c: Case
		case_init(&c, list, table[:], filler = 300)
		defer case_destroy(&c)
		jump := START + LENGTH
		result := find_once(t, &c, jump)
		defer tables.result_destroy(&result)
		if result.refusal != .None do continue
		found += 1
		if len(result.assumed) > 0 do with_n += 1
		for a in result.assumed do if .After_Calls in a.places do after_calls += 1
		m: ir.Machine
		ir.machine_init(&m, &c.arch)
		defer ir.machine_destroy(&m)
		m.backing, m.backing_user = loader.memory_reader, &c.mem
		for i in u64(0) ..< 512 {
			ir.write_reg(&m, I, i)
			ir.write_reg(&m, J, u64(rand.int_max(i < 256 ? 256 : 8)))
			ir.write_reg(&m, K, u64(rand.int_max(256)))
			ir.write_reg(&m, C, u64(rand.int_max(2)))
			ir.write_reg(&m, W, 0)
			ir.write_reg(&m, N, 0)
			for at in u64(0) ..< STEPS do ir.write_byte(&m, DATA, at, u8(rand.int_max(at % 2 == 0 ? 256 : 8)))
			pc := START
			for _ in 0 ..< STEPS {
				if ops := list[pc - START]; ops[0].hint == .Call {
					for id in ([]arch.Reg_Id{I, J, K, C}) do ir.write_reg(&m, id, u64(rand.int_max(256)) & ir.mask(fake_registers[id].bits))
					ir.write_reg(&m, N, 0)
					pc += 1
					continue
				}
				at, _ := blocks.get(&c.s, pc)
				next, err := ir.execute(&m, blocks.instr_ops(&c.s, at), pc + 1)
				if !testing.expect_value(t, err, ir.Exec_Error.None) do return
				if pc == jump {
					_, listed := slice.binary_search(result.targets, next)
					testing.expectf(t, listed, "seed %d: 0x%x is not in %x", seed, next, result.targets)
					runs += 1
					break
				}
				pc = next
			}
		}
	}
	log.infof("%d of %d random programs have a list, %d with n = 0, %d of them after calls, %d runs", found, SEEDS, with_n, after_calls, runs)
	testing.expect(t, found > 100 && with_n > 50 && after_calls > 50 && runs > 10000)
}

// An edge dominates a block if the block cannot be reached without it.
@(test)
tables_dominating_edges :: proc(t: ^testing.T) {
	arena: virtual.Arena
	defer virtual.arena_destroy(&arena)
	context.allocator = virtual.arena_allocator(&arena)
	total := 0
	for seed in u64(1) ..= 400 {
		defer virtual.arena_free_all(&arena)
		gen := rand.create(seed)
		context.random_generator = rand.default_random_generator(&gen)
		f: ssa.Function
		n := 2 + rand.int_max(9)
		f.blocks = make([dynamic]ssa.Block, n)
		for from in 0 ..< n {
			for slot in 0 ..< rand.int_max(3) {
				to := 1 + rand.int_max(n - 1) // never the first block. Both edges can go to the same one.
				append(&f.blocks[from].term.succs, ssa.Block_Id(to))
				append(&f.blocks[to].preds, ssa.Pred{ssa.Block_Id(from), u32(slot)})
			}
		}
		reaches :: proc(f: ^ssa.Function, to: int, without: ssa.Pred) -> bool {
			seen := make([]bool, len(f.blocks))
			work := make([dynamic]int)
			append(&work, 0)
			for len(work) > 0 {
				at := pop(&work)
				if at == to do return true
				if seen[at] do continue
				seen[at] = true
				for next, slot in f.blocks[at].term.succs do if (ssa.Pred{ssa.Block_Id(at), u32(slot)}) != without do append(&work, int(next))
			}
			return false
		}
		doms := ssa.find_dominators(&f)
		for to in 0 ..< n {
			NOTHING := ssa.Pred{block = ssa.NO_BLOCK}
			testing.expect_value(t, ssa.is_reachable(&doms, ssa.Block_Id(to)), reaches(&f, to, NOTHING))
			if !ssa.is_reachable(&doms, ssa.Block_Id(to)) do continue
			got := ssa.dominating_edges(&f, &doms, ssa.Block_Id(to))
			want := 0
			for from in 0 ..< n do for _, slot in f.blocks[from].term.succs {
				e := ssa.Pred{ssa.Block_Id(from), u32(slot)}
				dominates := !reaches(&f, to, e)
				if dominates do want += 1
				testing.expectf(t, slice.contains(got, e) == dominates, "seed %d, block %d: %v in %v", seed, to, e, got)
			}
			testing.expect_value(t, len(got), want)
			// The last one first: without an edge, those before it in the list cannot be reached.
			for e, i in got do for other in got[:i] do testing.expect(t, !reaches(&f, int(other.block), e))
			total += want
		}
	}
	testing.expect(t, total > 500)
}

// The switch over 300 cases that avr-gcc makes of an int, with __tablejump2__ in place: the corpus has only
// indices of one byte.
@(test)
tables_avr_switch_over_16_bits :: proc(t: ^testing.T) {
	head := []u16{
		enc_ri(CPI, 24, 300 & 0xFF), enc_ri(LDI, 18, 300 >> 8), enc_rr(CPC, 25, 18), 0xF008, 0x9508, // brcs .+2; ret
		enc_ri(SUBI, 24, 0x70), enc_ri(0x4000, 25, 0xFF), 0x01FC, // sbci; movw r30, r24: the word address 0x90 of the table is added
		enc_rr(ADD, 30, 30), enc_rr(ADC, 31, 31), 0x9005, 0x91F4, 0x2DE0, 0x9409, // lpm r0, Z+; lpm r31, Z; mov r30, r0; ijmp
		0x9508, 0x9508,
	}
	words := make([]u16, len(head) + 310, context.temp_allocator)
	copy(words, head)
	for &w, i in words[len(head):] do w = i < 299 ? 0x8E : i == 299 ? 0x8F : 0xFFFF
	x: Fixture
	fixture_init(&x, words)
	defer fixture_destroy(&x)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	entries := make(map[u64]bool, context.temp_allocator)
	entries[BASE] = true
	rs, reads: facts.Read_Set
	facts.read_set_init(&rs)
	facts.read_set_init(&reads)
	defer facts.read_set_destroy(&reads)
	fn := functions.build(&x.store, &fs, BASE, entries, &rs)
	fn.reads = rs
	defer functions.function_destroy(&fn)
	f, err := ssa.build(&x.store, &fn)
	if !testing.expectf(t, err.kind == .None, "%v", err) do return
	defer ssa.destroy(f)
	r := tables.find(f, &x.store, &fs, &reads, BASE + 26)
	defer tables.result_destroy(&r)
	testing.expectf(t, slice.equal(r.targets, []u64{0x11C, 0x11E}) && r.source == .Calling_Convention, "%v", r)
}

// --- the corpus ---------------------------------------------------------------------------------

// The 20 cases of `dense` in switch_dense, as the listing has them: the table follows right after the last
// instruction before it, a jump. With `jmp` to __tablejump2__ (or that code in place) it has word addresses, on the
// attiny85 it is a table of rjmp, which are the targets themselves.
@(private = "file")
listed_targets :: proc(t: ^testing.T, path: string, small: bool) -> (targets: [dynamic]u64, ok: bool) {
	CASES :: 20
	targets = make([dynamic]u64, context.temp_allocator)
	text := corpus_read(t, path) or_return
	defer delete(text)
	inside, table := false, false
	carry: Maybe(u8)
	rest := text
	line_no := 0
	for raw in strings.split_lines_iterator(&rest) {
		line_no += 1
		l, kind := objdump_parse_line(raw, line_no)
		if kind == .Label {
			if strings.contains(raw, "<dense>") do inside = true
			else if inside do break
			continue
		}
		if kind != .Line || !inside do continue
		if table {
			if small do append(&targets, l.addr)
			else do for b in l.bytes[:l.n] {
				if low, half := carry.?; half {
					append(&targets, 2 * (u64(low) | u64(b) << 8))
					carry = nil
				} else do carry = b
			}
			if len(targets) >= CASES do break
			continue
		}
		mnemonic := strings.fields(l.code, context.temp_allocator)[0]
		table = mnemonic == "ijmp" || mnemonic == "eijmp" || strings.contains(l.comment, "<__tablejump2__>")
	}
	testing.expectf(t, len(targets) >= CASES, "%s: no table", path) or_return
	resize(&targets, CASES)
	slice.sort(targets[:])
	resize(&targets, len(slice.unique(targets[:])))
	return targets, true
}

@(test)
tables_of_the_corpus :: proc(t: ^testing.T) {
	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	found, refused := 0, 0
	for mcu, dev in corpus_device_names do for program in ([]string{"switch_dense", "fnptr"}) do for level in corpus_levels {
		path := fmt.tprintf("%s/%s/%s-%s.elf", CORPUS_OUT, mcu, program, level)
		data, readable := corpus_read(t, path)
		if !readable do continue
		defer delete(data)
		cfg, known := oracle_device_config(mcu)
		if !testing.expect(t, known) do return
		x: Fixture
		if !testing.expect(t, fixture_init_elf(&x, transmute([]u8)data, cfg), path) do return
		defer fixture_destroy(&x)
		fs: facts.Store
		facts.store_init(&fs)
		defer facts.store_destroy(&fs)
		testing.expect_value(t, session.add_seeds(&fs, &x.bin, &x.cfg), facts.Error.None)
		a: functions.Analysis
		functions.analysis_init(&a, &fs)
		defer functions.analysis_destroy(&a)

		first: tables.Result
		defer tables.result_destroy(&first)
		// First with the jump as it is, then with what was found as a fact.
		for round in 0 ..< 2 {
			err := functions.update(&a, &x.store, &fs)
			testing.expectf(t, err.kind == .None, "%s: %v", path, err)
			for &fn in a.fns.list {
				f, build_err := ssa.build(&x.store, &fn)
				if !testing.expectf(t, build_err.kind == .None, "%s: %v", path, build_err) do continue
				defer ssa.destroy(f)
				for b in f.blocks {
					if b.kind == .Exit || !(b.term.kind == .Switch || b.term.exit == .Unknown_Jump) do continue
					rs: facts.Read_Set
					facts.read_set_init(&rs)
					defer facts.read_set_destroy(&rs)
					r := tables.find(f, &x.store, &fs, &rs, b.term.addr)
					if program != "switch_dense" {
						defer tables.result_destroy(&r)
						testing.expectf(t, r.refusal != .None, "%s, 0x%x: %v", path, b.term.addr, r)
						if round == 0 do refused += 1
						continue
					}
					if round == 1 {
						defer tables.result_destroy(&r)
						testing.expectf(t, slice.equal(r.targets, first.targets) && slice.equal(r.assumed, first.assumed), "%s: %v, then %v", path, first, r)
						continue
					}
					testing.expectf(t, first.refusal == .None && first.targets == nil, "%s: two jumps", path)
					first = r
					want, ok := listed_targets(t, fmt.tprintf("%s/%s/%s-%s.lst", CORPUS_OUT, mcu, program, level), dev == .Attiny85)
					if !ok do continue
					testing.expectf(t, r.refusal == .None && slice.equal(r.targets, want[:]), "%s: %v, listed: %x", path, r, want)
					sb := strings.builder_make(context.temp_allocator)
					tables.write_note(&sb, &r, f.arch)
					// EIND is part of every target on the atmega2560, and at -O0 the check of the index has r1.
					note := "jump table, assumes its index is limited to its length"
					if level == "O0" do note = dev == .Atmega2560 ? "jump table, assumes its index is limited to its length, r1 = 0, eind = 0" : "jump table, assumes its index is limited to its length, r1 = 0"
					else if dev == .Atmega2560 do note = "jump table, assumes its index is limited to its length, eind = 0"
					testing.expect_value(t, strings.to_string(sb), note)
					testing.expect_value(t, r.source, facts.Source.Calling_Convention)
					log.infof("%s: 0x%x has %d targets, %v (%s)", path, b.term.addr, len(r.targets), r.source, note)
					facts.add(&fs, facts.make_key(.Jump_Targets, facts.code(b.term.addr)), facts.Targets{addrs = r.targets, complete = true}, r.source)
					found += 1
				}
			}
			if program != "switch_dense" do break
		}
	}
	log.infof("%d tables, %d other jumps refused", found, refused)
	testing.expect_value(t, found, 14)
	testing.expect(t, refused > 0)
	testing.expect_value(t, avr.architecture().zero_at_entry[0], arch.Reg_Id(1))
}

// The same in a session, where the loop of tables.update makes the facts: the cases are part of `dense`, no way leads
// to somewhere unknown, and the user can say otherwise.
@(test)
tables_of_the_corpus_in_a_session :: proc(t: ^testing.T) {
	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	defer free_all(context.temp_allocator)
	listing :: proc(s: ^session.Session) -> string {
		sb := strings.builder_make(context.temp_allocator)
		session.write_listing(&sb, s, false)
		functions.write_functions(&sb, &s.analysis, &s.code, &s.fs, s.names)
		return strings.to_string(sb)
	}
	is_unknown :: proc(s: ^session.Session) -> bool {
		text := listing(s)
		return strings.contains(text, "(indirect target unresolved)") && strings.contains(text, "may continue in unknown code")
	}
	builds := 0
	for mcu, dev in corpus_device_names do for level in corpus_levels {
		path := fmt.tprintf("%s/%s/switch_dense-%s", CORPUS_OUT, mcu, level)
		data, readable := corpus_read(t, fmt.tprintf("%s.elf", path))
		if !readable do continue
		defer delete(data)
		s, open_err := session.open({binary = transmute([]u8)data, device = mcu})
		defer session.error_destroy(&open_err)
		if !testing.expect(t, s != nil, open_err.text) do continue
		defer session.close(s)
		testing.expect_value(t, session.update(s), functions.Update_Error{})
		jumps := make([dynamic]u64, context.temp_allocator)
		for i in s.code.instrs do if i.text == "ijmp" || i.text == "eijmp" do append(&jumps, i.addr)
		if dev == .Attiny85 && level == "O0" {
			testing.expect(t, len(jumps) == 0 && s.tables.forms == 0, "there is a jump now")
			continue
		}
		builds += 1
		if !testing.expectf(t, len(jumps) == 1, "%s: jumps at %x", path, jumps) do continue
		want, ok := listed_targets(t, fmt.tprintf("%s.lst", path), dev == .Attiny85)
		if !ok do continue
		// avr-gcc jumps into __tablejump2__, which only `dense` uses here. The list is at that jump, and that code is in
		// no function.
		jump := jumps[0]
		for _, idx in s.code.instrs {
			way := blocks.way_of(&s.code, u32(idx))
			if len(way) > 0 && blocks.instr(&s.code, way[len(way) - 1]).addr == jumps[0] do jump = s.code.instrs[idx].addr
		}
		key := facts.make_key(.Jump_Targets, facts.code(jump))
		has_table :: proc(s: ^session.Session, key: facts.Key, want: []u64) -> bool {
			f, found := facts.peek(&s.fs, key)
			value, is_list := f.value.(facts.Targets)
			return found && is_list && value.complete && slice.equal(value.addrs, want) && f.source == .Calling_Convention && strings.has_prefix(f.note, "jump table, assumes its index is limited to its length")
		}
		testing.expectf(t, has_table(s, key, want[:]), "%s: not the listed targets", path)

		// All the cases and the jump are in `dense`, and in nothing else.
		dense, any_name := u64(0), false
		for addr, name in s.names do if name == "dense" do dense, any_name = addr, true
		if !testing.expect(t, any_name) do continue
		for addr in want {
			owners := functions.owners(&s.analysis.fns, addr)
			testing.expectf(t, len(owners) == 1 && s.analysis.fns.list[owners[0].fn].entry == dense, "%s: 0x%x is in %v", path, addr, owners)
		}
		testing.expectf(t, len(functions.owners(&s.analysis.fns, jumps[0])) == int(jump == jumps[0]), "%s: the shared code is in a function", path)
		owners := functions.owners(&s.analysis.fns, jump)
		testing.expectf(t, len(owners) == 1 && s.analysis.fns.list[owners[0].fn].entry == dense, "%s: the jump is in %v", path, owners)
		for f in s.analysis.fns.list do testing.expectf(t, !f.unknown_exit, "%s: 0x%x has an unknown exit", path, f.entry)
		known := listing(s)
		testing.expect(t, !strings.contains(known, "unresolved"), path)
		forms := strings.builder_make(context.temp_allocator)
		ssa_err := session.write_ssa(&forms, s)
		testing.expect_value(t, ssa_err.kind, session.Error_Kind.None)
		testing.expect(t, !strings.contains(strings.to_string(forms), "unknown jump"), path)

		// Off and on again.
		f, _ := facts.peek(&s.fs, key)
		testing.expect_value(t, session.set_fact_enabled(s, key, f.source, false), facts.Error.None)
		testing.expect_value(t, session.update(s), functions.Update_Error{})
		testing.expectf(t, is_unknown(s), "%s: not unknown without the fact", path)
		testing.expect_value(t, session.set_fact_enabled(s, key, f.source, true), facts.Error.None)
		testing.expect_value(t, session.update(s), functions.Update_Error{})
		testing.expectf(t, listing(s) == known, "%s: another listing after that", path)

		// A register that was assumed to be 0 is not.
		for reg in s.fe.arch.zero_at_entry {
			name := fmt.tprintf("%s = 0", s.fe.arch.registers[reg].name)
			fact_key := facts.make_key(.Location_Value, facts.global(facts.register_loc(reg)))
			testing.expect_value(t, session.set_fact(s, fact_key, facts.Const_Value{1}), facts.Error.None)
			testing.expect_value(t, session.update(s), functions.Update_Error{})
			testing.expectf(t, has_table(s, key, want[:]) != strings.contains(f.note, name), "%s: %s, and the user says 1", path, f.note)
			testing.expect_value(t, session.remove_fact(s, fact_key), facts.Error.None)
		}
		testing.expect_value(t, session.update(s), functions.Update_Error{})
		testing.expect(t, has_table(s, key, want[:]))
		// No table is proven, so all of them stay without what is. Without conventions there is none.
		session.set_source_enabled(s, .Proven, false)
		testing.expect_value(t, session.update(s), functions.Update_Error{})
		testing.expectf(t, !is_unknown(s) && has_table(s, key, want[:]), "%s: unknown with -no-proven", path)
		session.set_source_enabled(s, .Proven, true)
		session.set_source_enabled(s, .Calling_Convention, false)
		testing.expect_value(t, session.update(s), functions.Update_Error{})
		testing.expectf(t, is_unknown(s), "%s: not unknown without conventions", path)
	}
	testing.expect_value(t, builds, 14)
}

// Jumps that are no jump tables, in files of other origin: they must stay unknown.
@(test)
tables_other_files :: proc(t: ^testing.T) {
	files := []struct {
		name: string,
		data: []u8,
		elf:  bool,
	}{
		{"fibrec.elf", #load("../workingdir/fibrec.elf"), true}, // __prologue_saves__ and __epilogue_restores__
		{"media_unit_fw.hex", #load("../workingdir/media_unit_fw.hex"), false},
		{"inetsec-challenge.ino.hex", #load("../workingdir/inetsec-challenge.ino.hex"), false},
	}
	for file in files {
		x: Fixture
		defer fixture_destroy(&x)
		if file.elf do testing.expect(t, fixture_init_elf(&x, file.data), file.name)
		else do testing.expect(t, fixture_init_hex(&x, string(file.data)), file.name)
		fs: facts.Store
		facts.store_init(&fs)
		defer facts.store_destroy(&fs)
		testing.expect_value(t, session.add_seeds(&fs, &x.bin, &x.cfg), facts.Error.None)
		a: functions.Analysis
		functions.analysis_init(&a, &fs)
		defer functions.analysis_destroy(&a)
		err := functions.update(&a, &x.store, &fs)
		testing.expectf(t, err.kind == .None, "%s: %v", file.name, err)
		jumps: [tables.Refusal]int
		for &fn in a.fns.list {
			if !fn.unknown_exit do continue
			f, build_err := ssa.build(&x.store, &fn)
			if !testing.expectf(t, build_err.kind == .None, "%s: %v", file.name, build_err) do continue
			defer ssa.destroy(f)
			for b in f.blocks {
				if b.kind == .Exit || b.term.exit != .Unknown_Jump do continue
				rs: facts.Read_Set
				facts.read_set_init(&rs)
				defer facts.read_set_destroy(&rs)
				r := tables.find(f, &x.store, &fs, &rs, b.term.addr)
				defer tables.result_destroy(&r)
				testing.expectf(t, r.refusal != .None, "%s, 0x%x in 0x%x: %v", file.name, b.term.addr, fn.entry, r)
				jumps[r.refusal] += 1
			}
		}
		if file.elf do testing.expect(t, jumps[.Not_A_Table] > 0, "the jump behind __prologue_saves__ was not looked at")
	}
}
