package tests

import "core:log"
import "core:math/rand"
import "core:mem"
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
import "../src/simplify"
import "../src/ssa"
import "../src/tables"

// The SSA interpreter against the flat IR: from the same state both must end at the same address with the
// same registers and memory, after the same loads and stores in the same order.

// --- for every architecture ---------------------------------------------------------------------

// The SSA forms of an analysed program, each built when the interpreter first asks for it.
Ssa_Functions :: struct {
	s:      ^blocks.Store,
	fns:    ^functions.Program,
	built:  map[u64]^ssa.Function,
	failed: int, // functions that could not be built, which then run from the flat IR
	version: Ssa_Version, // of those that are built from now on
	stats:   simplify.Stats, // of all that were simplified
}

ssa_functions_lookup :: proc(user: rawptr, entry: u64) -> ^ssa.Function {
	x := (^Ssa_Functions)(user)
	if f, ok := x.built[entry]; ok do return f
	if x.fns == nil do return nil
	at, ok := x.fns.index[entry]
	if !ok do return nil
	f, err := ssa.build(x.s, &x.fns.list[at])
	if err.kind != .None do x.failed += 1
	else if x.version == .Simplified {
		stats, no_memory := simplify.simplify(f)
		if no_memory != .None || stats.stopped do x.failed += 1
		for n, rule in stats.applied do x.stats.applied[rule] += n
		for n, why in stats.not_joined do x.stats.not_joined[why] += n
		x.stats.unused += stats.unused
	}
	x.built[entry] = f
	return f
}

// Simplifies all forms that there are, and those that are built later.
@(private = "file")
simplify_functions :: proc(t: ^testing.T, x: ^Ssa_Functions, loc := #caller_location) -> bool {
	x.version = .Simplified
	for _, f in x.built do if f != nil do simplify_form(t, f, loc = loc) or_return
	return true
}

ssa_functions_destroy :: proc(x: ^Ssa_Functions) {
	for _, f in x.built do ssa.destroy(f)
	delete(x.built)
}

@(private = "file")
record_access :: proc(user: rawptr, access: ir.Access) {
	append((^[dynamic]ir.Access)(user), access)
}

// A copy of a machine that records its accesses. Both live in the temporary allocator.
@(private = "file")
Copy :: struct {
	m:        ir.Machine,
	accesses: [dynamic]ir.Access,
}

@(private = "file")
copy_machine :: proc(of: ^ir.Machine) -> ^Copy {
	c := new(Copy, context.temp_allocator)
	c.accesses = make([dynamic]ir.Access, context.temp_allocator)
	c.m = of^
	c.m.regs = slice.clone(of.regs, context.temp_allocator)
	c.m.written = make(map[ir.Mem_Key]u8, context.temp_allocator)
	for key, v in of.written do c.m.written[key] = v
	c.m.observer, c.m.observer_user = record_access, &c.accesses
	return c
}

// Whether one of the forms has a value of the instruction at `addr`.
@(private = "file")
in_a_form :: proc(lookup: ssa.Lookup, user: rawptr, addr: u64) -> bool {
	if lookup == nil do return false
	for _, f in (^Ssa_Functions)(user).built do if f != nil {
		for v in f.values do if v.kind == .Op && v.addr == addr do return true
	}
	return false
}

// Runs the code at `entry` in both forms and compares them. `m` is not changed; the result and the machine
// afterwards are those of the SSA run.
@(private = "file")
run_both :: proc(t: ^testing.T, s: ^blocks.Store, lookup: ssa.Lookup, user: rawptr, m: ^ir.Machine, entry: u64, stop: ssa.Stop, max_steps: int, loc := #caller_location) -> (r: ssa.Run_Result, x: ^Copy, same: bool) {
	x = copy_machine(m)
	r = ssa.run(s, &x.m, lookup, user, entry, stop, max_steps)
	y := copy_machine(m)

	// Where the flat run is when the SSA run has ended. It has another count of steps, so without an end
	// that both have it stops once it has done as many accesses.
	pc, from := entry, u64(0)
	error := ir.Exec_Error.None
	reached := ssa.Run_End.None
	// The jump of an Unlisted_Target can be a constant one that runs through shared code to the computed one.
	site, left := entry, 0 // whether the flat run is on its way from r.pc through that, and how far it is to the end
	through := 0
	if idx, ok := blocks.get(s, r.pc); ok && r.end == .Unlisted_Target do through = len(blocks.way_of(s, idx))
	for _ in 0 ..< r.steps * 20 + 100 {
		stop_sp, any_sp := stop.sp.?
		if pc == stop.addr && (!any_sp || stop_sp == ir.read_reg(&y.m, m.arch.stack_pointer)) {
			reached = .Reached_Stop
			break
		}
		// The same jump may have gone there before in the flat IR, which does not know the facts.
		if from == r.pc do site, left = from, through
		else do left -= 1
		if r.end == .Unlisted_Target && site == r.pc && left == 0 && pc == r.target && len(y.accesses) == len(x.accesses) && x.m.intrinsics == y.m.intrinsics {
			pc = r.pc
			reached = .Unlisted_Target
			break
		}
		if r.end == .Step_Limit && len(y.accesses) >= len(x.accesses) {
			reached = .Step_Limit
			break
		}
		idx, ok := blocks.get(s, pc)
		if !ok {
			reached = .Lift_Failed
			break
		}
		next: u64
		next, error = ir.execute(&y.m, blocks.instr_ops(s, idx), pc + u64(blocks.instr(s, idx).size))
		if error != .None {
			reached = .Exec_Error
			break
		}
		from, pc = pc, next
	}
	same = testing.expectf(t, reached == r.end, "0x%x: the flat run ended with %v at 0x%x, %v", entry, reached, pc, r, loc = loc)
	if !same do return

	n := r.end == .Step_Limit ? min(len(x.accesses), len(y.accesses)) : max(len(x.accesses), len(y.accesses))
	same &= testing.expectf(t, n <= len(x.accesses) && n <= len(y.accesses), "0x%x: %d accesses, the flat run %d, %v", entry, len(x.accesses), len(y.accesses), r, loc = loc)
	if same do for i in 0 ..< n {
		if !testing.expectf(t, x.accesses[i] == y.accesses[i], "0x%x: access %d is %v, in the flat run %v", entry, i, x.accesses[i], y.accesses[i], loc = loc) do return r, x, false
	}
	if r.end == .Step_Limit || !same do return

	same &= testing.expectf(t, pc == r.pc && error == r.error, "0x%x: ended at 0x%x with %v, the flat run at 0x%x with %v", entry, r.pc, r.error, pc, error, loc = loc)
	same &= testing.expectf(t, x.m.intrinsics == y.m.intrinsics, "0x%x: %d intrinsics, the flat run %d", entry, x.m.intrinsics, y.m.intrinsics, loc = loc)
	same &= testing.expectf(t, len(x.m.written) == len(y.m.written), "0x%x: %d bytes written, by the flat run %d", entry, len(x.m.written), len(y.m.written), loc = loc)
	for key, v in y.m.written do if x.m.written[key] != v {
		return r, x, testing.expectf(t, false, "0x%x: %v is %x, in the flat run %x", entry, key, x.m.written[key], v, loc = loc)
	}
	// The other ends are inside of a function, except for an error in the flat IR.
	if r.end == .Reached_Stop || r.end == .Lift_Failed || (r.end == .Exec_Error && !in_a_form(lookup, user, pc)) do for v, i in y.m.regs {
		same &= testing.expectf(t, x.m.regs[i] == v, "0x%x, %v at 0x%x: %s is %x, in the flat run %x", entry, r.end, pc, m.arch.registers[i].name, x.m.regs[i], v, loc = loc)
	}
	return
}

// --- a made-up architecture ---------------------------------------------------------------------

@(private = "file")
A :: arch.Reg_Id(0) // 32 bits
@(private = "file")
AL :: arch.Reg_Id(2) // a[0:8]
@(private = "file")
AH :: arch.Reg_Id(3) // a[8:8]
@(private = "file")
Q :: arch.Reg_Id(4) // 64 bits
@(private = "file")
QD :: arch.Reg_Id(5) // q[0:32], a write clears the rest
@(private = "file")
B :: arch.Reg_Id(7)
@(private = "file")
C :: arch.Reg_Id(8)
@(private = "file")
Z :: arch.Reg_Id(9) // a flag
@(private = "file")
LR :: arch.Reg_Id(11) // 16 bits
@(private = "file")
SP :: arch.Reg_Id(12) // 32 bits, so that 100000 calls fit

@(private = "file")
DATA :: arch.Space_Id(1)
@(private = "file")
STACK :: arch.Space_Id(2)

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
	{"y", 1, arch.REG_NONE, 0, false, false},
	{"lr", 16, arch.REG_NONE, 0, false, false},
	{"sp", 32, arch.REG_NONE, 0, false, false},
}

@(private = "file")
fake_spaces := [?]arch.Memory_Space{
	{name = "code", addr_bits = 16},
	{name = "data", addr_bits = 16, big_endian = true},
	{name = "stack", addr_bits = 32},
}

@(private = "file")
fake_intrinsics := [?]string{"halt"}

@(private = "file")
fake_arch := arch.Architecture{
	name          = "fake",
	registers     = fake_registers[:],
	spaces        = fake_spaces[:],
	code_bits     = 16,
	stack_pointer = SP,
	intrinsics    = fake_intrinsics[:],
}

// Without operations and with size 0 it cannot be lifted.
@(private = "file")
Instr :: struct {
	ops:  []ir.Op,
	size: u32, // 0 is 1
}

@(private = "file")
NOP :: Instr{size = 1}
@(private = "file")
BAD :: Instr{}
// Where the instructions are, one per address.
@(private = "file")
START :: u64(0x10)
// The return address of the first function. There is no code.
@(private = "file")
DONE :: u64(0xFF0)
@(private = "file")
STACK_TOP :: u64(0x100000)

@(private = "file")
World :: struct {
	code: []Instr,
	arch: arch.Architecture,
	fe:   blocks.Frontend,
	s:    blocks.Store,
	fs:   facts.Store,
	m:    ir.Machine, // the state at the start
	fns:  Ssa_Functions,
}

@(private = "file")
fake_lift :: proc(fe: ^blocks.Frontend, addr: u64, b: ^ir.Builder, text: ^strings.Builder) -> (size: u32, ok: bool) {
	code := (^World)(fe.user).code
	if addr < START || addr >= START + u64(len(code)) do return 1, false
	i := code[addr - START]
	if i.size == 0 && len(i.ops) == 0 do return 1, false
	for op in i.ops do ir.emit(b, op)
	return max(i.size, 1), true
}

// Two addresses in every space cannot be read.
@(private = "file")
fake_memory :: proc(user: rawptr, space: arch.Space_Id, addr: u64) -> (u8, bool) {
	return u8(addr * 7 + u64(space)), addr & 0xFFFE != 0x7770
}

// `w` must not move afterwards, and `code` must live as long. The first function is called with DONE as its
// return address, on the stack and in lr.
@(private = "file")
world_init :: proc(w: ^World, code: []Instr) {
	w.code = code
	w.arch = fake_arch
	w.fe = {arch = &w.arch, lift = fake_lift, user = w}
	blocks.store_init(&w.s, &w.fe)
	facts.store_init(&w.fs)
	ir.machine_init(&w.m, &w.arch)
	w.m.backing = fake_memory
	w.fns.s = &w.s
	ir.write_reg(&w.m, SP, STACK_TOP - 2)
	ir.write_reg(&w.m, LR, DONE)
	ir.store_value(&w.m, STACK, STACK_TOP - 2, 2, DONE)
}

@(private = "file")
world_destroy :: proc(w: ^World) {
	ssa_functions_destroy(&w.fns)
	ir.machine_destroy(&w.m)
	blocks.store_destroy(&w.s)
	facts.store_destroy(&w.fs)
}

// Makes the functions at `entries`. Those in `flat` are functions, too, but have no SSA form to run.
@(private = "file")
add_functions :: proc(t: ^testing.T, w: ^World, entries: []u64, flat: []u64 = nil, version := Ssa_Version.Plain, loc := #caller_location) -> bool {
	known := make(map[u64]bool, context.temp_allocator)
	for e in entries do known[e] = true
	for e in flat do known[e] = true
	for e in entries {
		if e in w.fns.built do continue
		rs: facts.Read_Set
		facts.read_set_init(&rs)
		fn := functions.build(&w.s, &w.fs, e, known, &rs)
		fn.reads = rs
		defer functions.function_destroy(&fn)
		f, err := ssa.build(&w.s, &fn)
		if !testing.expectf(t, err.kind == .None, "0x%x: %v", e, err, loc = loc) do return false
		w.fns.built[e] = f
		invalid := ssa.validate(f)
		if invalid.kind == .None do invalid = ssa.validate_places(f, &w.s, &fn)
		if invalid.kind == .None do invalid = ssa.validate_built(f)
		if !testing.expectf(t, invalid.kind == .None, "0x%x: %v", e, invalid, loc = loc) do return false
		if version == .Plain do continue
		simplify_form(t, f, loc = loc) or_return
		invalid = ssa.validate_places(f, &w.s, &fn)
		if !testing.expectf(t, invalid.kind == .None, "0x%x, simplified: %v", e, invalid, loc = loc) do return false
	}
	return true
}

// Runs the first of `entries` until it returns, and compares it with the flat IR.
@(private = "file")
run_world :: proc(t: ^testing.T, w: ^World, entries: []u64, flat: []u64 = nil, max_steps := 10000, loc := #caller_location) -> (r: ssa.Run_Result, x: ^Copy) {
	if !add_functions(t, w, entries, flat, loc = loc) do return {}, copy_machine(&w.m)
	r, x, _ = run_versions(t, w, entries[0], {DONE, STACK_TOP}, max_steps, loc)
	return
}

// `run_both` for the forms as they are and once more after they are simplified, which they stay. Nothing but the
// steps may differ. The result is that of the first.
@(private = "file")
run_versions :: proc(t: ^testing.T, w: ^World, entry: u64, stop: ssa.Stop, max_steps: int, loc := #caller_location) -> (r: ssa.Run_Result, x: ^Copy, same: bool) {
	r, x, same = run_both(t, &w.s, ssa_functions_lookup, &w.fns, &w.m, entry, stop, max_steps, loc)
	if !same || !simplify_functions(t, &w.fns, loc) do return r, x, false
	s, y, ok := run_both(t, &w.s, ssa_functions_lookup, &w.fns, &w.m, entry, stop, max_steps, loc)
	if !ok do return r, x, false
	if r.end == .Step_Limit do return // the simplified forms are further then
	same = r.end == s.end && r.pc == s.pc && r.flat_steps == s.flat_steps && slice.equal(x.m.regs, y.m.regs)
	testing.expectf(t, same, "0x%x: %v, simplified %v, or other registers", entry, r, s, loc = loc)
	return
}

// The same for code that needs nothing else, with b, c and a given.
@(private = "file")
run_code :: proc(t: ^testing.T, code: []Instr, entries: []u64, flat: []u64 = nil, a := u64(0), b := u64(0), c := u64(0), max_steps := 10000, loc := #caller_location) -> (r: ssa.Run_Result, x: ^Copy) {
	w: World
	world_init(&w, code)
	defer world_destroy(&w)
	ir.write_reg(&w.m, A, a)
	ir.write_reg(&w.m, B, b)
	ir.write_reg(&w.m, C, c)
	return run_world(t, &w, entries, flat, max_steps, loc)
}

// flat: how many instructions must have run from the flat IR.
@(private = "file")
expect_end :: proc(t: ^testing.T, r: ssa.Run_Result, end: ssa.Run_End, pc: u64, flat: int, loc := #caller_location) {
	testing.expectf(t, r.end == end && r.pc == pc && r.flat_steps == flat, "want %v at 0x%x with %d flat instructions, got %v", end, pc, flat, r, loc = loc)
}

@(private = "file")
expect_reg :: proc(t: ^testing.T, x: ^Copy, id: arch.Reg_Id, want: u64, loc := #caller_location) {
	got := ir.read_reg(&x.m, id)
	testing.expectf(t, got == want, "%s is %d, want %d", fake_registers[id].name, got, want, loc = loc)
}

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
set :: proc(id: arch.Reg_Id, v: ir.Operand) -> ir.Op { return op(.Copy, reg(id), v) }
@(private = "file")
branch :: proc(to: u64) -> ir.Op { return {code = .Branch, a = reg(Z), b = k(to, 16)} }
@(private = "file")
jump :: proc(to: u64) -> ir.Op { return {code = .Jump, a = k(to, 16)} }
@(private = "file")
load :: proc(dst: ir.Operand, space: arch.Space_Id, addr: ir.Operand) -> ir.Op { return {code = .Load, space = space, dst = dst, a = addr} }
@(private = "file")
store :: proc(space: arch.Space_Id, addr, v: ir.Operand) -> ir.Op { return {code = .Store, space = space, a = addr, b = v} }

// Instructions with more than one operation live in the temporary allocator.
@(private = "file")
ins :: proc(ops: ..ir.Op) -> Instr { return {ops = slice.clone(ops, context.temp_allocator)} }

// A call from the instruction at `at`, which is one long.
@(private = "file")
call :: proc(at: u64, to: ir.Operand) -> Instr {
	return ins(op(.Sub, reg(SP), reg(SP), k(2, 32)), store(STACK, reg(SP), k(at + 1, 16)), {code = .Jump, a = to, hint = .Call})
}
// Returns, and takes `more` bytes of arguments off the stack.
@(private = "file")
ret :: proc(more: u64 = 0) -> Instr {
	return ins(load(tmp(0, 16), STACK, reg(SP)), op(.Add, reg(SP), reg(SP), k(2 + more, 32)), {code = .Jump, a = tmp(0, 16), hint = .Return})
}
// The same with the return address in lr.
@(private = "file")
link :: proc(at: u64, to: ir.Operand) -> Instr { return ins(set(LR, k(at + 1, 16)), {code = .Jump, a = to, hint = .Call}) }
@(private = "file")
back :: proc() -> Instr { return ins({code = .Jump, a = reg(LR), hint = .Return}) }
@(private = "file")
inc :: proc(id: arch.Reg_Id, by: u64 = 1) -> Instr { return ins(op(.Add, reg(id), reg(id), k(by, fake_registers[id].bits))) }

// Counts a down and goes to `to` when it was 0.
@(private = "file")
count_down :: proc(to: u64) -> Instr {
	return ins(op(.Eq, reg(Z), reg(A), k(0, 32)), op(.Sub, reg(A), reg(A), k(1, 32)), branch(to))
}

// --- tests --------------------------------------------------------------------------------------

@(test)
ssa_run_straight_line :: proc(t: ^testing.T) {
	// The carry is asked for after both inputs have changed.
	r, x := run_code(t, {
		ins(op(.Add, tmp(0), reg(B), reg(C)), set(B, k(0)), set(C, tmp(0)), op(.Carry, reg(Z), tmp(0), k(8))),
		ins(op(.Sub, tmp(0), reg(B), reg(C), reg(Z)), op(.Overflow, reg(Z), tmp(0)), set(B, tmp(0))),
		ret(),
	}, {0x10}, b = 200, c = 184)
	expect_end(t, r, .Reached_Stop, DONE, 0)
	expect_reg(t, x, C, 128)
	expect_reg(t, x, B, 127) // 0 - (-128) - 1 does not overflow
	expect_reg(t, x, Z, 0)
	expect_reg(t, x, SP, STACK_TOP)
}

@(test)
ssa_run_phis_that_swap :: proc(t: ^testing.T) {
	// b and c change places at every round: each phi is the argument of the other.
	code := []Instr{
		NOP,
		ins(op(.Copy, tmp(0), reg(B)), set(B, reg(C)), set(C, tmp(0))),
		ins(op(.Sub, reg(A), reg(A), k(1, 32)), op(.Ne, reg(Z), reg(A), k(0, 32)), branch(0x11)),
		ret(),
	}
	for rounds in 1 ..= 4 {
		r, x := run_code(t, code, {0x10}, a = u64(rounds), b = 1, c = 2)
		expect_end(t, r, .Reached_Stop, DONE, 0)
		expect_reg(t, x, B, rounds % 2 == 0 ? 1 : 2)
		expect_reg(t, x, C, rounds % 2 == 0 ? 2 : 1)
	}
	free_all(context.temp_allocator)
}

@(test)
ssa_run_sub_registers :: proc(t: ^testing.T) {
	r, x := run_code(t, {
		ins(op(.Add, reg(AH), reg(AL), reg(B))),
		ins(op(.Not, reg(Q), reg(Q))),
		ins(op(.Add, reg(QD), reg(A), k(1, 32))), // clears the upper half
		ins(op(.Not, reg(AL), reg(AH)), set(B, reg(AL))),
		ret(),
	}, {0x10}, a = 0xAABBCC10, b = 0x23)
	expect_end(t, r, .Reached_Stop, DONE, 0)
	expect_reg(t, x, A, 0xAABB33CC)
	expect_reg(t, x, Q, 0xAABB3311)
	expect_reg(t, x, B, 0xCC)
}

// The registers, but writes to ah and z order memory accesses.
@(private = "file")
ordered_registers :: proc() -> []arch.Register {
	registers := slice.clone(fake_registers[:], context.temp_allocator)
	registers[AH].write_orders_memory = true
	registers[Z].write_orders_memory = true
	return registers
}

@(test)
ssa_run_ordered_writes :: proc(t: ^testing.T) {
	w: World
	world_init(&w, {
		ins(set(Z, k(1, 1)), store(DATA, k(0x100, 16), reg(B)), set(AH, reg(B)), op(.ZExt, tmp(0), reg(Z)), set(C, tmp(0))),
		ins(set(Z, k(0, 1)), branch(0x40)),      // the new value decides
		call(0x12, k(0x15, 16)),                 // the callee gets the flag as it is
		ins(set(Z, k(1, 1)), set(Z, k(0, 1)), set(Z, k(1, 1))), // the last one counts
		ret(),
		ins(op(.ZExt, reg(Q), reg(Z)), set(AH, k(0x77)), load(reg(B), DATA, k(0x100, 16))),
		ret(),
	})
	defer world_destroy(&w)
	w.arch.registers = ordered_registers()
	ir.write_reg(&w.m, A, 0xAABBCCDD)
	ir.write_reg(&w.m, B, 0x12)
	ir.write_reg(&w.m, Q, 9)
	r, x := run_world(t, &w, {0x10, 0x15})
	expect_end(t, r, .Reached_Stop, DONE, 0)
	expect_reg(t, x, A, 0xAABB77DD)
	expect_reg(t, x, C, 1)
	expect_reg(t, x, Q, 0)
	expect_reg(t, x, Z, 1)
	expect_reg(t, x, B, 0x12)
	steps := 0
	for _, f in w.fns.built do for v in f.values do if v.kind == .Ordered_Write do steps += 1
	testing.expect_value(t, steps, 7)
	testing.expect_value(t, x.m.intrinsics, 0)
	free_all(context.temp_allocator)
}

@(test)
ssa_run_accesses_in_order :: proc(t: ^testing.T) {
	r, x := run_code(t, {
		ins(load(tmp(0), DATA, k(0x100, 16)), store(DATA, k(0x100, 16), reg(B))), // the load is not used
		ins(load(tmp(0), DATA, k(0x100, 16)), load(tmp(1), DATA, k(0x100, 16)), set(C, tmp(1))),
		ins(store(DATA, k(0xFFFF, 16), k(0x1234, 16))), // goes on at 0
		ins({code = .Intrinsic, a = k(0, 16)}, op(.Undefined, reg(B), {})),
		{ops = {jump(0xFF0)}}, // leaves the return address on the stack, so this is not where the run ends
	}, {0x10}, b = 9)
	expect_end(t, r, .Lift_Failed, DONE, 0)
	want := []ir.Access{
		{false, DATA, 1, 0x100, 1}, {true, DATA, 1, 0x100, 9}, {false, DATA, 1, 0x100, 9}, {false, DATA, 1, 0x100, 9},
		{true, DATA, 2, 0xFFFF, 0x1234},
	}
	testing.expectf(t, slice.equal(x.accesses[:], want), "%v", x.accesses)
	testing.expect(t, x.m.written[{DATA, 0xFFFF}] == 0x12 && x.m.written[{DATA, 0}] == 0x34)
	testing.expect_value(t, x.m.intrinsics, 1)
	expect_reg(t, x, B, 0)
	expect_reg(t, x, C, 9)
}

@(test)
ssa_run_errors :: proc(t: ^testing.T) {
	r, x := run_code(t, {inc(B), ins(op(.UDiv, reg(C), reg(B), reg(C)))}, {0x10})
	expect_end(t, r, .Exec_Error, 0x11, 0)
	testing.expect_value(t, r.error, ir.Exec_Error.Division_By_Zero)
	// The access that fails is none.
	r, x = run_code(t, {ins(store(DATA, k(1, 16), reg(B))), ins(load(reg(B), DATA, k(0x7770, 16)))}, {0x10})
	expect_end(t, r, .Exec_Error, 0x11, 0)
	testing.expect_value(t, r.error, ir.Exec_Error.Unreadable_Memory)
	testing.expect_value(t, len(x.accesses), 1)
	// In a callee that runs from the flat IR. What the instruction has done before the error stays.
	r, x = run_code(t, {call(0x10, k(0x12, 16)), ret(), ins(set(B, k(7)), op(.UDiv, reg(C), reg(B), reg(C)))}, {0x10}, flat = {0x12})
	expect_end(t, r, .Exec_Error, 0x12, 0)
	expect_reg(t, x, B, 7)
}

@(test)
ssa_run_code_that_cannot_be_lifted :: proc(t: ^testing.T) {
	// The function at an entry without code only says so. It must not be asked again and again.
	r, _ := run_code(t, {BAD}, {0x10})
	expect_end(t, r, .Lift_Failed, 0x10, 0)
	r, _ = run_code(t, {ins(set(B, k(3)), branch(0x40)), ret()}, {0x10})
	expect_end(t, r, .Reached_Stop, DONE, 0)
	x: ^Copy
	r, x = run_code(t, {ins(set(Z, k(1, 1)), set(B, k(3)), branch(0x40)), ret()}, {0x10})
	expect_end(t, r, .Lift_Failed, 0x40, 0)
	expect_reg(t, x, B, 3)
	// A call to nowhere.
	r, x = run_code(t, {call(0x10, k(0x40, 16)), ret()}, {0x10, 0x40})
	expect_end(t, r, .Lift_Failed, 0x40, 0)
	expect_reg(t, x, SP, STACK_TOP - 4)
}

@(test)
ssa_run_calls :: proc(t: ^testing.T) {
	// Both functions change c, and the second is called again after its return.
	code := []Instr{
		call(0x10, k(0x14, 16)),
		ins(op(.Mul, reg(C), reg(C), k(3))),
		call(0x12, k(0x14, 16)),
		ret(),
		ins(op(.Add, reg(C), reg(C), reg(B)), op(.Add, reg(B), reg(B), k(1))),
		ret(),
	}
	r, x := run_code(t, code, {0x10, 0x14}, b = 5)
	expect_end(t, r, .Reached_Stop, DONE, 0)
	expect_reg(t, x, C, 21)
	// The same without an SSA form for the callee.
	r, x = run_code(t, code, {0x10}, flat = {0x14}, b = 5)
	expect_end(t, r, .Reached_Stop, DONE, 4)
	expect_reg(t, x, C, 21)

	w: World
	world_init(&w, code)
	defer world_destroy(&w)
	ir.write_reg(&w.m, B, 5)
	// Without any.
	r, _, _ = run_both(t, &w.s, nil, nil, &w.m, 0x10, {DONE, STACK_TOP}, 100)
	expect_end(t, r, .Reached_Stop, DONE, 8)
	testing.expect_value(t, r.steps, 8)
	// Only the caller has no form: the callee is found from the flat IR.
	testing.expect(t, add_functions(t, &w, {0x14}, {0x10}))
	r, _, _ = run_versions(t, &w, 0x10, {DONE, STACK_TOP}, 100)
	expect_end(t, r, .Reached_Stop, DONE, 4)
}

@(test)
ssa_run_recursion :: proc(t: ^testing.T) {
	code := []Instr{
		count_down(0x13),
		call(0x11, k(0x10, 16)),
		inc(Q),
		ret(),
	}
	r, x := run_code(t, code, {0x10}, a = 20)
	expect_end(t, r, .Reached_Stop, DONE, 0)
	expect_reg(t, x, Q, 20)

	// As deep as the program wants; without a comparison, for the time.
	w: World
	world_init(&w, code)
	defer world_destroy(&w)
	if !add_functions(t, &w, {0x10}) do return
	DEPTH :: 100_000
	deep := copy_machine(&w.m)
	deep.m.observer = nil
	ir.write_reg(&deep.m, A, DEPTH)
	r = ssa.run(&w.s, &deep.m, ssa_functions_lookup, &w.fns, 0x10, {DONE, STACK_TOP}, 100 * DEPTH)
	expect_end(t, r, .Reached_Stop, DONE, 0)
	expect_reg(t, deep, Q, DEPTH)

	// Until the values do not fit any more. Then it is as if the call was just made.
	short := copy_machine(&w.m)
	ir.write_reg(&short.m, A, DEPTH)
	r = ssa.run(&w.s, &short.m, ssa_functions_lookup, &w.fns, 0x10, {DONE, STACK_TOP}, 100 * DEPTH, max_values = 10 * len(w.fns.built[0x10].values))
	expect_end(t, r, .Too_Deep, 0x10, 0)
	expect_reg(t, short, A, DEPTH - 10)
	expect_reg(t, short, SP, STACK_TOP - 2 - 10 * 2)
}

// The same return address is reached deeper in the stack first.
@(test)
ssa_run_recursion_in_the_flat_ir :: proc(t: ^testing.T) {
	// The function at 0x11 has no form, and calls itself with the call that the one at 0x10 has, too.
	code := []Instr{
		NOP,
		count_down(0x14),
		call(0x12, k(0x11, 16)),
		inc(Q),
		ret(),
	}
	r, x := run_code(t, code, {0x10}, flat = {0x11}, a = 5)
	// The outermost call goes on in its frame. Four have the count, the call, and the two instructions
	// after it in the flat IR, the innermost only the count and the return.
	expect_end(t, r, .Reached_Stop, DONE, 4 * 4 + 2)
	expect_reg(t, x, Q, 5)
}

@(test)
ssa_run_until_an_address_in_the_program :: proc(t: ^testing.T) {
	// The run is one call that the function makes of itself, so the return address is inside of it.
	code := []Instr{
		count_down(0x13),
		call(0x11, k(0x10, 16)),
		inc(Q),
		ret(),
	}
	w: World
	world_init(&w, code)
	defer world_destroy(&w)
	ir.write_reg(&w.m, A, 3)
	ir.store_value(&w.m, STACK, STACK_TOP - 2, 2, 0x12)
	if !add_functions(t, &w, {0x10}) do return
	for lookup in ([]ssa.Lookup{ssa_functions_lookup, nil}) {
		r, x, _ := run_both(t, &w.s, lookup, &w.fns, &w.m, 0x10, {0x12, STACK_TOP}, 1000)
		testing.expect_value(t, r.end, ssa.Run_End.Reached_Stop)
		expect_reg(t, x, Q, 3)
		// Without the stack pointer it ends at the innermost return.
		r, x, _ = run_both(t, &w.s, lookup, &w.fns, &w.m, 0x10, {addr = 0x12}, 1000)
		testing.expect_value(t, r.end, ssa.Run_End.Reached_Stop)
		expect_reg(t, x, Q, 0)
	}
	// It has ended before it has begun.
	r, _, _ := run_versions(t, &w, 0x10, {addr = 0x10}, 1000)
	expect_end(t, r, .Reached_Stop, 0x10, 0)
	testing.expect_value(t, r.steps, 0)
	// In the flat IR also if it only runs into the address.
	r, _, _ = run_both(t, &w.s, nil, nil, &w.m, 0x12, {addr = 0x13}, 1000)
	expect_end(t, r, .Reached_Stop, 0x13, 1)
}

// Makes the form use what `id` had before each call after it, as contracts will do it for a register that
// the callee keeps. Only then a frame has values that are still needed when it goes on.
@(private = "file")
keep_over_calls :: proc(t: ^testing.T, f: ^ssa.Function, id: arch.Reg_Id, loc := #caller_location) {
	kept := 0
	phis := make([dynamic]ssa.Value_Id, context.temp_allocator)
	for i in 0 ..< len(f.values) {
		v := f.values[i]
		if v.kind != .Result || v.reg != id do continue
		before := ssa.args(f, v.args[0])[1 + v.imm]
		for use := v.users; use != 0; use = f.uses[use].next {
			if user, _, ok := ssa.user_value(f.uses[use].user); ok && f.values[user].kind == .Phi do append(&phis, user)
		}
		testing.expect_value(t, ssa.replace(f, ssa.Value_Id(i), before), ssa.Replace_Error.None, loc = loc)
		kept += 1
	}
	ssa.remove_trivial_phis(f, &phis) // so that it is a right form again
	testing.expect(t, kept > 0, "there is no call", loc = loc)
}

@(test)
ssa_run_values_kept_over_calls :: proc(t: ^testing.T) {
	// The function at 0x11 changes b, calls itself and uses b, and gives it back as it was. The other one
	// only runs into it, and so has the same call.
	code := []Instr{
		NOP,
		count_down(0x16),
		ins(op(.Sub, reg(SP), reg(SP), k(1, 32)), store(STACK, reg(SP), reg(B)), op(.Add, reg(B), reg(B), k(3))),
		call(0x13, k(0x11, 16)),
		ins(op(.Add, tmp(0), reg(C), reg(C)), op(.Add, reg(C), tmp(0), reg(B))),
		ins(load(reg(B), STACK, reg(SP)), op(.Add, reg(SP), reg(SP), k(1, 32))),
		ret(),
	}
	for with_form in ([]bool{true, false}) {
		w: World
		world_init(&w, code)
		defer world_destroy(&w)
		ir.write_reg(&w.m, A, 5)
		ir.write_reg(&w.m, B, 1)
		entries := []u64{0x10, 0x11}
		if !add_functions(t, &w, entries[:with_form ? 2 : 1], {0x11}) do return
		for _, f in w.fns.built do keep_over_calls(t, f, B)
		// If a deeper return went on in the frame of the outermost call, that would use the b it had.
		r, x, _ := run_versions(t, &w, 0x10, {DONE, STACK_TOP}, 10000)
		testing.expect_value(t, r.end, ssa.Run_End.Reached_Stop)
		testing.expect(t, (r.flat_steps == 0) == with_form)
		expect_reg(t, x, B, 1)
		expect_reg(t, x, C, ((((16 * 2 + 13) * 2 + 10) * 2 + 7) * 2 + 4) % 256)
	}

	// 0x12 takes its own return address off, so 0x10 is left when it calls, and returns for that.
	w: World
	world_init(&w, {
		call(0x10, k(0x12, 16)),
		ret(),
		ins(op(.Add, reg(SP), reg(SP), k(2, 32)), op(.Add, reg(B), reg(B), k(5))),
		call(0x13, k(0x16, 16)),
		ins(op(.Add, reg(C), reg(C), reg(B))),
		ret(),
		inc(Q),
		ret(),
	})
	defer world_destroy(&w)
	if !add_functions(t, &w, {0x10, 0x12, 0x16}) do return
	keep_over_calls(t, w.fns.built[0x12], B)
	r, x, _ := run_versions(t, &w, 0x10, {DONE, STACK_TOP}, 10000)
	expect_end(t, r, .Reached_Stop, DONE, 0)
	expect_reg(t, x, C, 5)
}

@(test)
ssa_run_tail_calls :: proc(t: ^testing.T) {
	r, x := run_code(t, {
		call(0x10, k(0x12, 16)),
		ret(),
		{ops = {jump(0x14)}},
		BAD,
		inc(C),
		ret(),
	}, {0x10, 0x12, 0x14})
	expect_end(t, r, .Reached_Stop, DONE, 0)
	expect_reg(t, x, C, 1)

	// Two functions that jump to each other need no more room with time.
	w: World
	world_init(&w, {{ops = {jump(0x11)}}, {ops = {jump(0x10)}}})
	defer world_destroy(&w)
	if !add_functions(t, &w, {0x10, 0x11}) do return
	end := ssa.run(&w.s, &w.m, ssa_functions_lookup, &w.fns, 0x10, {DONE, STACK_TOP}, 100000, max_values = 200)
	testing.expect_value(t, end.end, ssa.Run_End.Step_Limit)
	testing.expect_value(t, end.flat_steps, 0)
}

@(test)
ssa_run_calls_that_do_not_return :: proc(t: ^testing.T) {
	code := []Instr{
		call(0x10, k(0x13, 16)),
		inc(B),
		ret(),
		inc(C),
		ret(),
	}
	w: World
	world_init(&w, code)
	defer world_destroy(&w)
	_, err := facts.set_user(&w.fs, facts.make_key(.No_Return, facts.function(0x13)), facts.No_Return_Info{no_return = true})
	testing.expect_value(t, err, facts.Error.None)
	// The fact is wrong. The rest of the caller is not in its form, so it runs from the flat IR.
	r, x := run_world(t, &w, {0x10, 0x13})
	testing.expect_value(t, len(w.fns.built[0x10].blocks), 1)
	expect_end(t, r, .Reached_Stop, DONE, 2)
	expect_reg(t, x, B, 1)
	expect_reg(t, x, C, 1)

	// It is right.
	code[4] = {ops = {jump(0x14)}}
	v: World
	world_init(&v, code)
	defer world_destroy(&v)
	_, err = facts.set_user(&v.fs, facts.make_key(.No_Return, facts.function(0x13)), facts.No_Return_Info{no_return = true})
	testing.expect_value(t, err, facts.Error.None)
	r, x = run_world(t, &v, {0x10, 0x13}, max_steps = 200)
	testing.expect_value(t, r.end, ssa.Run_End.Step_Limit)
	testing.expect_value(t, r.flat_steps, 0)
}

@(test)
ssa_run_unknown_jumps :: proc(t: ^testing.T) {
	code := []Instr{
		call(0x10, k(0x12, 16)),
		ret(),
		ins(op(.Concat, tmp(0, 16), reg(B), k(0)), {code = .Jump, a = tmp(0, 16)}),
		NOP,
		inc(C),
		ret(),
		inc(Q),
		ret(),
	}
	// To code that is in no function, and back to the caller by its return.
	r, x := run_code(t, code, {0x10, 0x12}, b = 0x14)
	expect_end(t, r, .Reached_Stop, DONE, 2)
	expect_reg(t, x, C, 1)
	// To a function.
	r, x = run_code(t, code, {0x10, 0x12, 0x16}, b = 0x16)
	expect_end(t, r, .Reached_Stop, DONE, 0)
	expect_reg(t, x, Q, 1)
	// Into the caller, while that still waits. It could be a return that leaves something on the stack, so
	// the frame is dropped, and both activations run the return from the flat IR.
	r, x = run_code(t, code, {0x10, 0x12}, b = 0x11)
	expect_end(t, r, .Reached_Stop, DONE, 2)
}

@(test)
ssa_run_returns_to_elsewhere :: proc(t: ^testing.T) {
	// 0x10 calls 0x13, that calls 0x17, and that changes its return address to one instruction later.
	r, x := run_code(t, {
		call(0x10, k(0x13, 16)),
		inc(B),
		ret(),
		call(0x13, k(0x17, 16)),
		inc(C, 100),
		inc(C),
		ret(),
		ins(load(tmp(0, 16), STACK, reg(SP)), op(.Add, tmp(1, 16), tmp(0, 16), k(1, 16)), store(STACK, reg(SP), tmp(1, 16))),
		ret(),
	}, {0x10, 0x13, 0x17})
	// The rest of 0x13 has no frame that it could go on with; 0x10 has.
	expect_end(t, r, .Reached_Stop, DONE, 2)
	expect_reg(t, x, B, 1)
	expect_reg(t, x, C, 1)

	// Again and again: the frames that are dropped do not pile up.
	w: World
	world_init(&w, {
		call(0x10, k(0x14, 16)),
		inc(C),
		count_down(0x15), // 0x14 returns to here
		{ops = {jump(0x10)}},
		ins(load(tmp(0, 16), STACK, reg(SP)), op(.Add, reg(SP), reg(SP), k(2, 32)), op(.Add, tmp(1, 16), tmp(0, 16), k(1, 16)), {code = .Jump, a = tmp(1, 16), hint = .Return}),
		ret(),
	})
	defer world_destroy(&w)
	ir.write_reg(&w.m, A, 100)
	if !add_functions(t, &w, {0x10, 0x14}) do return
	room := 3 * max(len(w.fns.built[0x10].values), len(w.fns.built[0x14].values))
	r = ssa.run(&w.s, &w.m, ssa_functions_lookup, &w.fns, 0x10, {DONE, STACK_TOP}, 100000, room)
	expect_end(t, r, .Reached_Stop, DONE, 100 * 2 + 2)
}

@(test)
ssa_run_leaves_several_functions :: proc(t: ^testing.T) {
	// 0x10 keeps its stack pointer and calls 0x15, that calls itself three times and then jumps to where
	// the first call returns to, like longjmp. 0x10 does this c times.
	// If the target is constant, the code there is a part of 0x15, too. Then a call finds the frames that
	// were left below the running one.
	for computed in ([]bool{true, false}) {
		code := []Instr{
			ins(set(QD, reg(SP))),
			call(0x11, k(0x15, 16)),
			inc(B),
			ins(op(.Ne, reg(Z), reg(B), reg(C)), set(A, k(3, 32)), branch(0x11)),
			ret(),
			count_down(0x18),
			call(0x16, k(0x15, 16)),
			ret(),
			ins(set(SP, reg(QD)), op(.Copy, tmp(0, 16), k(0x12, 16)), {code = .Jump, a = computed ? tmp(0, 16) : k(0x12, 16)}),
		}
		w: World
		world_init(&w, code)
		defer world_destroy(&w)
		ir.write_reg(&w.m, A, 3)
		ir.write_reg(&w.m, C, 100)
		if !add_functions(t, &w, {0x10, 0x15}) do return
		keep_over_calls(t, w.fns.built[0x10], C) // which nothing changes
		if !computed do keep_over_calls(t, w.fns.built[0x15], C)
		r, x := run_world(t, &w, {0x10, 0x15}, max_steps = 100000)
		expect_end(t, r, .Reached_Stop, DONE, 0)
		expect_reg(t, x, B, 100)
		// What was left does not pile up.
		room := 6 * max(len(w.fns.built[0x10].values), len(w.fns.built[0x15].values))
		r = ssa.run(&w.s, &w.m, ssa_functions_lookup, &w.fns, 0x10, {DONE, STACK_TOP}, 100000, room)
		expect_end(t, r, .Reached_Stop, DONE, 0)
	}
}

@(test)
ssa_run_callee_takes_its_arguments_off :: proc(t: ^testing.T) {
	r, x := run_code(t, {
		ins(op(.Sub, reg(SP), reg(SP), k(4, 32))),
		call(0x11, k(0x13, 16)),
		ret(),
		inc(C),
		ret(4),
	}, {0x10, 0x13})
	expect_end(t, r, .Reached_Stop, DONE, 0)
	expect_reg(t, x, C, 1)
}

@(test)
ssa_run_calls_through_a_register :: proc(t: ^testing.T) {
	// The call leaves the return address in lr, and the function keeps it on the stack only if it calls.
	code := []Instr{
		ins(op(.Sub, reg(SP), reg(SP), k(2, 32)), store(STACK, reg(SP), reg(LR))),
		count_down(0x14),
		link(0x12, k(0x10, 16)),
		link(0x13, k(0x16, 16)),
		ins(load(reg(LR), STACK, reg(SP)), op(.Add, reg(SP), reg(SP), k(2, 32))),
		back(),
		inc(C),
		back(),
	}
	for entries, i in ([][]u64{{0x10, 0x16}, {0x10}}) {
		w: World
		world_init(&w, code)
		defer world_destroy(&w)
		ir.write_reg(&w.m, A, 4)
		if !add_functions(t, &w, entries, {0x16}) do return
		// It returns with the stack as it was at its entry.
		r, x, _ := run_versions(t, &w, 0x10, {DONE, STACK_TOP - 2}, 1000)
		expect_end(t, r, .Reached_Stop, DONE, i == 0 ? 0 : 8)
		expect_reg(t, x, C, 4)
	}
}

// Runs the first of `entries` from b = 1, with b kept over the calls of all forms. A frame that goes on for
// another one then has another b, which c shows.
@(private = "file")
run_kept :: proc(t: ^testing.T, code: []Instr, entries, flat: []u64, a, top: u64, flat_steps: int, q := u64(0), max_values := ssa.MAX_VALUES, loc := #caller_location) {
	w: World
	world_init(&w, code)
	defer world_destroy(&w)
	ir.write_reg(&w.m, A, a)
	ir.write_reg(&w.m, B, 1)
	ir.write_reg(&w.m, Q, q)
	if !add_functions(t, &w, entries, flat, loc = loc) do return
	for _, f in w.fns.built {
		for v in f.values do if v.kind == .Call {
			keep_over_calls(t, f, B, loc)
			break
		}
	}
	r, x, _ := run_versions(t, &w, entries[0], {DONE, top}, 100000, loc)
	if max_values != ssa.MAX_VALUES {
		want := x.m.regs
		x = copy_machine(&w.m)
		r = ssa.run(&w.s, &x.m, ssa_functions_lookup, &w.fns, entries[0], {DONE, top}, 100000, max_values)
		testing.expectf(t, slice.equal(x.m.regs, want), "%v, want %v", x.m.regs, want, loc = loc)
	}
	expect_end(t, r, .Reached_Stop, DONE, flat_steps, loc)
}

// c = 2c + b, b = b - 3
@(private = "file")
use_b :: proc() -> Instr {
	return ins(op(.Add, tmp(0), reg(C), reg(C)), op(.Add, reg(C), tmp(0), reg(B)), op(.Sub, reg(B), reg(B), k(3)))
}

@(test)
ssa_run_register_calls_with_arguments :: proc(t: ^testing.T) {
	// The only argument is the caller's lr, and the callee takes it off and puts it back. So it returns with
	// the stack pointer that its caller was called with, to the address that one returns to, too.
	run_kept(t, {
		count_down(0x14),
		ins(op(.Sub, reg(SP), reg(SP), k(2, 32)), store(STACK, reg(SP), reg(LR)), op(.Add, reg(B), reg(B), k(3))),
		link(0x12, k(0x10, 16)),
		use_b(),
		ins(op(.Copy, tmp(0, 16), reg(LR)), load(reg(LR), STACK, reg(SP)), op(.Add, reg(SP), reg(SP), k(2, 32)), {code = .Jump, a = tmp(0, 16), hint = .Return}),
	}, {0x10}, nil, a = 4, top = STACK_TOP, flat_steps = 0)
}

@(test)
ssa_run_register_calls_that_never_move_the_stack_pointer :: proc(t: ^testing.T) {
	// It keeps lr in the data memory at a. 0x10 only runs into it, and so has the same call.
	AW :: arch.Reg_Id(1)
	code := []Instr{
		NOP,
		ins(op(.Eq, reg(Z), reg(A), k(0, 32)), branch(0x16)),
		ins(store(DATA, reg(AW), reg(LR)), op(.Sub, reg(A), reg(A), k(2, 32)), op(.Add, reg(B), reg(B), k(3))),
		link(0x13, k(0x11, 16)),
		use_b(),
		ins(op(.Add, reg(A), reg(A), k(2, 32)), load(reg(LR), DATA, reg(AW))),
		back(),
	}
	run_kept(t, code, {0x10, 0x11}, nil, a = 6, top = STACK_TOP - 2, flat_steps = 0)
	// Without a form for the recursion: only the outermost return is that of the frame. Two activations run
	// all six instructions in the flat IR, and the innermost two. The same with a computed call.
	run_kept(t, code, {0x10}, {0x11}, a = 6, top = STACK_TOP - 2, flat_steps = 2 * 6 + 2)
	direct := code[3]
	code[3] = ins(op(.Copy, tmp(0, 16), k(0x11, 16)), set(LR, k(0x14, 16)), {code = .Jump, a = tmp(0, 16), hint = .Call})
	run_kept(t, code, {0x10}, {0x11}, a = 6, top = STACK_TOP - 2, flat_steps = 2 * 6 + 2)
	code[3] = direct
	// Room for the frame, but not for all the calls: then the outermost runs its last three from there, too.
	run_kept(t, code, {0x10}, {0x11}, a = 200, top = STACK_TOP - 2, flat_steps = 99 * 6 + 2 + 3, max_values = 400)
}

@(test)
ssa_run_calls_in_the_flat_ir_that_end_otherwise :: proc(t: ^testing.T) {
	// The callee has a conditional call, which it does not make. That must not wait for a return, or the
	// one of the callee, with the same stack pointer, would not be seen. Neither if its target is
	// computed or is where the branch goes.
	for target in ([]ir.Operand{k(0x10, 16), reg(LR), k(0x16, 16)}) {
		r, x := run_code(t, {
			ins(op(.ZExt, reg(A), reg(LR))),
			link(0x11, k(0x14, 16)),
			inc(C),
			ins({code = .Jump, a = reg(arch.Reg_Id(1)), hint = .Return}),
			ins(set(Z, k(1, 1)), branch(0x16), set(LR, k(0x15, 16)), {code = .Jump, a = target, hint = .Call}),
			NOP,
			back(),
		}, {0x10}, flat = {0x14})
		testing.expectf(t, r.pc == DONE && r.flat_steps == 2, "%v", r)
		expect_reg(t, x, C, 1)
	}

	// The callee calls 0x13 again and again, which takes its return address off and runs into the
	// callee. These calls do not pile up, or there would be no room for the frame of 0x10.
	run_kept(t, {
		call(0x10, k(0x12, 16)),
		ret(),
		{ops = {jump(0x14)}},
		ins(op(.Add, reg(SP), reg(SP), k(2, 32))),
		count_down(0x17),
		call(0x15, k(0x13, 16)),
		NOP,
		ret(),
	}, {0x10}, {0x12, 0x13}, a = 100, top = STACK_TOP, flat_steps = 1 + 100 * 3 + 2, max_values = 400)
}

@(test)
ssa_run_computed_call_to_the_next_instruction :: proc(t: ^testing.T) {
	// A call keeps b and the return address in the data memory at a, the return takes both back. The function
	// at 0x11 has no form. Its call, the second one, goes to the instruction after itself, where both calls
	// return to: the target is that, less bit 1 of a / 4. The first return is not for the frame of the first call.
	AW :: arch.Reg_Id(1)
	save := proc(lr: ir.Operand) -> [4]ir.Op {
		return {store(DATA, reg(AW), lr), op(.Add, tmp(3, 16), reg(AW), k(2, 16)), store(DATA, tmp(3, 16), reg(B)), op(.Sub, reg(A), reg(A), k(4, 32))}
	}
	start, again := save(reg(LR)), save(k(0x13, 16))
	run_kept(t, {
		ins(..start[:]),
		inc(B, 3),
		ins(
			op(.LShr, tmp(0, 16), reg(AW), k(2, 16)), op(.And, tmp(1, 16), tmp(0, 16), k(2, 16)), op(.Sub, tmp(2, 16), k(0x13, 16), tmp(1, 16)),
			again[0], again[1], again[2], again[3], {code = .Jump, a = tmp(2, 16), hint = .Call},
		),
		ins(op(.Add, tmp(0), reg(C), reg(C)), op(.Add, reg(C), tmp(0), reg(B))),
		ins(
			op(.Add, reg(A), reg(A), k(4, 32)), op(.Add, tmp(0, 16), reg(AW), k(2, 16)), load(reg(B), DATA, tmp(0, 16)),
			load(tmp(1, 16), DATA, reg(AW)), {code = .Jump, a = tmp(1, 16), hint = .Return},
		),
	}, {0x10}, {0x11}, a = 12, top = STACK_TOP - 2, flat_steps = 6)

	// A constant one only gives its own address, and nothing returns for it.
	run_kept(t, {
		link(0x10, k(0x14, 16)),
		use_b(),
		ins(set(LR, k(DONE, 16))),
		back(),
		link(0x14, k(0x15, 16)),
		ins(set(LR, k(0x11, 16))),
		back(),
	}, {0x10}, {0x14}, a = 0, top = STACK_TOP - 2, flat_steps = 3)
}

@(test)
ssa_run_calls_with_the_stack_pointer_of_a_frame :: proc(t: ^testing.T) {
	// The callee has its return address in lr, takes its argument off and then makes a call that pushes one. So
	// that waits with the stack pointer of the frame of 0x10. That is still needed: what is called takes its
	// own return address off and returns there.
	run_kept(t, {
		ins(op(.Sub, reg(SP), reg(SP), k(2, 32))),
		link(0x11, k(0x15, 16)),
		use_b(),
		ret(),
		BAD,
		ins(op(.Add, reg(SP), reg(SP), k(2, 32))),
		call(0x16, k(0x18, 16)),
		BAD,
		ins(op(.Add, reg(SP), reg(SP), k(2, 32))),
		back(),
	}, {0x10, 0x15, 0x18}, nil, a = 0, top = STACK_TOP, flat_steps = 0)
}

// Has memory for the first `left` allocations.
@(private = "file")
Ration :: struct {
	inner: mem.Allocator,
	left:  int,
}

@(private = "file")
ration_proc :: proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, mem.Allocator_Error) {
	r := (^Ration)(data)
	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
		if r.left == 0 do return nil, .Out_Of_Memory
		r.left -= 1
	}
	return r.inner.procedure(r.inner.data, mode, size, alignment, old, old_size, loc)
}

@(test)
ssa_run_without_memory :: proc(t: ^testing.T) {
	// A call, and then a loop with phis.
	w: World
	world_init(&w, {
		call(0x10, k(0x13, 16)),
		count_down(0x14),
		{ops = {jump(0x11)}},
		inc(B),
		ret(),
	})
	defer world_destroy(&w)
	ir.write_reg(&w.m, A, 3)
	if !add_functions(t, &w, {0x10, 0x13}) do return
	in_block := 0
	for left in 0 ..< 20 {
		c := copy_machine(&w.m)
		ration := Ration{context.allocator, left}
		r: ssa.Run_Result
		{
			context.allocator = {ration_proc, &ration}
			r = ssa.run(&w.s, &c.m, ssa_functions_lookup, &w.fns, 0x10, {DONE, STACK_TOP}, 1000)
		}
		if r.end == .Reached_Stop {
			testing.expect(t, left > 2)
			testing.expect_value(t, in_block, 1)
			expect_reg(t, c, B, 1)
			return
		}
		testing.expectf(t, r.end == .Too_Deep, "%d allocations: %v", left, r)
		if r.pc == 0x11 do in_block += 1
	}
	testing.expect(t, false, "it never ends")
}

@(test)
ssa_run_callee_leaves_something_on_the_stack :: proc(t: ^testing.T) {
	// The callee returns without taking its return address off. After that the caller jumps to the same place
	// with the stack pointer of a normal return and another b.
	run_kept(t, {
		call(0x10, k(0x16, 16)),
		ins(op(.Add, tmp(0), reg(C), reg(C)), op(.Add, reg(C), tmp(0), reg(B))),
		count_down(0x15),
		ins(op(.Add, reg(B), reg(B), k(5)), op(.Add, reg(SP), reg(SP), k(2, 32))),
		{ops = {jump(0x11)}},
		ret(),
		ins(load(tmp(0, 16), STACK, reg(SP)), {code = .Jump, a = tmp(0, 16), hint = .Return}),
	}, {0x10, 0x16}, nil, a = 1, top = STACK_TOP, flat_steps = 7)
}

@(test)
ssa_run_longjmp_to_the_outermost_call :: proc(t: ^testing.T) {
	// The innermost activation gives back the stack pointer, from q, and the b that the outermost had at its
	// call, and jumps to where all calls return to.
	leave := ins(set(SP, reg(QD)), set(B, k(4)), op(.Copy, tmp(0, 16), k(0x13, 16)), {code = .Jump, a = tmp(0, 16)})
	run_kept(t, {
		count_down(0x15),
		inc(B, 3),
		call(0x12, k(0x10, 16)),
		use_b(),
		ret(),
		leave,
	}, {0x10}, nil, a = 3, top = STACK_TOP, flat_steps = 0, q = STACK_TOP - 2)
	// With the return address in lr.
	run_kept(t, {
		ins(op(.Sub, reg(SP), reg(SP), k(2, 32)), store(STACK, reg(SP), reg(LR)), op(.Add, reg(B), reg(B), k(3))),
		count_down(0x16),
		link(0x12, k(0x10, 16)),
		use_b(),
		ins(load(reg(LR), STACK, reg(SP)), op(.Add, reg(SP), reg(SP), k(2, 32))),
		back(),
		leave,
	}, {0x10}, nil, a = 3, top = STACK_TOP - 2, flat_steps = 0, q = STACK_TOP - 4)
}

@(test)
ssa_run_register_calls_that_never_return :: proc(t: ^testing.T) {
	// They look like recursion that does not move the stack pointer, so the frames pile up.
	w: World
	world_init(&w, {link(0x10, k(0x12, 16)), ret(), {ops = {jump(0x10)}}})
	defer world_destroy(&w)
	if !add_functions(t, &w, {0x10, 0x12}) do return
	r := ssa.run(&w.s, &w.m, ssa_functions_lookup, &w.fns, 0x10, {DONE, STACK_TOP}, 100000, max_values = 1000)
	testing.expect_value(t, r.end, ssa.Run_End.Too_Deep)
	// The flat IR has no need of them.
	r = ssa.run(&w.s, &w.m, nil, nil, 0x10, {DONE, STACK_TOP}, 100000, max_values = 1000)
	testing.expect_value(t, r.end, ssa.Run_End.Step_Limit)
}

@(test)
ssa_run_jump_targets :: proc(t: ^testing.T) {
	code := []Instr{
		ins(op(.Concat, tmp(0, 16), reg(B), k(0)), {code = .Jump, a = tmp(0, 16)}),
		inc(C),
		inc(C),
		ret(),
		inc(Q),
		ret(),
	}
	run := proc(t: ^testing.T, code: []Instr, complete: bool, to: u64, loc := #caller_location) -> (r: ssa.Run_Result, c: u64) {
		w: World
		world_init(&w, code)
		defer world_destroy(&w)
		ir.write_reg(&w.m, B, to)
		_, err := facts.set_user(&w.fs, facts.make_key(.Jump_Targets, facts.code(0x10)), facts.Targets{addrs = {0x13, 0x12, 0x11}, complete = complete})
		testing.expect_value(t, err, facts.Error.None)
		x: ^Copy
		r, x = run_world(t, &w, {0x10}, loc = loc)
		return r, ir.read_reg(&x.m, C)
	}
	for complete in ([]bool{true, false}) {
		for to in u64(0x11) ..= 0x13 {
			r, c := run(t, code, complete, to)
			expect_end(t, r, .Reached_Stop, DONE, 0)
			testing.expect_value(t, c, 0x13 - to)
		}
	}
	r, _ := run(t, code, false, 0x14)
	expect_end(t, r, .Reached_Stop, DONE, 2)
	// The fact is wrong. The form does not have the registers there, so the run cannot go on.
	r, _ = run(t, code, true, 0x14)
	expect_end(t, r, .Unlisted_Target, 0x10, 0)
	testing.expect_value(t, r.target, 0x14)
}

// Two jumps run through the same code, with targets of their own. The registers that it changes are there
// afterwards, and are those of the jump that was taken.
@(test)
ssa_run_jumps_through_shared_code :: proc(t: ^testing.T) {
	code := []Instr{
		ins(op(.ULt, reg(Z), reg(B), k(4)), branch(0x12)),
		ins(op(.Sub, reg(B), reg(B), k(4)), jump(0x13)), // targets 0x16, 0x17
		ins(set(C, k(100)), jump(0x13)),                 // targets 0x15, 0x16
		ins(op(.Add, reg(C), reg(C), k(1)), op(.Add, tmp(0), reg(B), reg(B))),
		ins(op(.Concat, tmp(0, 16), reg(B), k(0)), op(.Add, tmp(1, 16), tmp(0, 16), k(0x15, 16)), {code = .Jump, a = tmp(1, 16)}),
		inc(C, 10),
		inc(C, 10),
		ret(),
	}
	for b in u64(0) ..< 8 {
		w: World
		world_init(&w, code)
		defer world_destroy(&w)
		ir.write_reg(&w.m, B, b)
		for site, i in ([]u64{0x11, 0x12}) {
			targets := []u64{0x16 - u64(i), 0x17 - u64(i)}
			_, err := facts.set_user(&w.fs, facts.make_key(.Jump_Targets, facts.code(site)), facts.Targets{addrs = targets, complete = true})
			testing.expect_value(t, err, facts.Error.None)
		}
		r, x := run_world(t, &w, {0x10})
		index := b % 4
		first := b < 4 ? u64(0) : 1
		if index < first || index > first + 1 {
			expect_end(t, r, .Unlisted_Target, b < 4 ? 0x12 : 0x11, 0)
			testing.expect_value(t, r.target, 0x15 + index)
			continue
		}
		expect_end(t, r, .Reached_Stop, DONE, 0)
		expect_reg(t, x, C, (b < 4 ? 101 : 1) + 10 * (2 - index))
	}
	free_all(context.temp_allocator)
}

@(test)
ssa_run_operations_after_a_branch :: proc(t: ^testing.T) {
	code := []Instr{
		ins(op(.Add, tmp(0), reg(B), reg(C)), branch(0x12), op(.Carry, reg(Z), tmp(0), k(8)), branch(0x11), set(C, tmp(0))),
		inc(B),
		ret(),
	}
	r, x := run_code(t, code, {0x10}, b = 200, c = 100)
	expect_end(t, r, .Reached_Stop, DONE, 0)
	expect_reg(t, x, B, 201)
	expect_reg(t, x, C, 100)
	r, x = run_code(t, code, {0x10}, b = 20, c = 100)
	expect_reg(t, x, C, 120)
}

@(test)
ssa_run_step_limit :: proc(t: ^testing.T) {
	// Loops without any value, in SSA form and in the flat IR.
	r, _ := run_code(t, {NOP, {ops = {jump(0x11)}}}, {0x10}, max_steps = 1000)
	testing.expect(t, r.end == .Step_Limit && r.steps == 1000 && r.flat_steps == 0)
	r, _ = run_code(t, {call(0x10, k(0x12, 16)), ret(), {ops = {jump(0x12)}}}, {0x10}, flat = {0x12}, max_steps = 1000)
	testing.expect(t, r.end == .Step_Limit && r.steps == 1000 && r.pc == 0x12)
	// A call that has just enough of them.
	code := []Instr{inc(B), ret()}
	r, _ = run_code(t, code, {0x10})
	enough := r.steps
	r, _ = run_code(t, code, {0x10}, max_steps = enough)
	expect_end(t, r, .Reached_Stop, DONE, 0)
	r, _ = run_code(t, code, {0x10}, max_steps = enough - 1)
	expect_end(t, r, .Step_Limit, 0x10, 0)
}

// --- random programs ----------------------------------------------------------------------------

@(private = "file")
Gen :: struct {
	ops:   [dynamic]ir.Op,
	temps: [dynamic]ir.Operand,
	sums:  [dynamic]ir.Operand, // those of them that an Add or Sub made
}

@(private = "file")
rnd :: proc(n: int) -> int { return rand.int_max(n) }
@(private = "file")
pick :: proc(list: []$T) -> T { return list[rnd(len(list))] }

// Something to read with this width.
@(private = "file")
gen_operand :: proc(g: ^Gen, bits: u8) -> ir.Operand {
	list := make([dynamic]ir.Operand, context.temp_allocator)
	for x, i in fake_registers do if x.bits == bits do append(&list, reg(arch.Reg_Id(i)))
	for x in g.temps do if x.bits == bits do append(&list, x)
	append(&list, k(u64(rnd(5)), bits))
	return pick(list[:])
}

@(private = "file")
gen_temp :: proc(g: ^Gen, bits: u8) -> ir.Operand { return tmp(u16(len(g.temps)), bits) }

@(private = "file")
gen_dst :: proc(g: ^Gen, bits: u8) -> ir.Operand {
	list := make([dynamic]ir.Operand, context.temp_allocator)
	for x, i in fake_registers do if x.bits == bits && arch.Reg_Id(i) != SP do append(&list, reg(arch.Reg_Id(i)))
	if len(list) > 0 && rnd(3) > 0 do return pick(list[:])
	return gen_temp(g, bits)
}

// Returns what the operation makes.
@(private = "file")
gen_put :: proc(g: ^Gen, o: ir.Op) -> ir.Operand {
	append(&g.ops, o)
	if o.dst.kind == .Temp {
		append(&g.temps, o.dst)
		if o.code == .Add || o.code == .Sub do append(&g.sums, o.dst)
	}
	return o.dst
}

@(private = "file")
gen_value :: proc(g: ^Gen) {
	w := pick([]u8{1, 8, 8, 8, 16, 32, 64})
	switch rnd(14) {
	case 0, 1:
		dst := rnd(2) == 0 ? gen_dst(g, w) : gen_temp(g, w)
		gen_put(g, op(rnd(2) == 0 ? .Add : .Sub, dst, gen_operand(g, w), gen_operand(g, w), rnd(3) == 0 ? gen_operand(g, 1) : {}))
	case 2, 3:
		if len(g.sums) == 0 do break
		sum := pick(g.sums[:])
		if rnd(2) == 0 do gen_put(g, op(.Carry, gen_dst(g, 1), sum, k(u64(1 + rnd(int(sum.bits))))))
		else if sum.bits > 1 do gen_put(g, op(.Overflow, gen_dst(g, 1), sum))
	case 4:
		part := pick([]u8{1, 8, 16, 32})
		if part < w do gen_put(g, op(.Extract, gen_dst(g, part), gen_operand(g, w), k(u64(rnd(int(w - part) + 1)))))
	case 5:
		if w < 64 do gen_put(g, op(rnd(2) == 0 ? .ZExt : .SExt, gen_dst(g, w == 1 ? 8 : w * 2), gen_operand(g, w)))
	case 6:
		if w >= 8 && w < 64 do gen_put(g, op(.Concat, gen_dst(g, w * 2), gen_operand(g, w), gen_operand(g, w)))
	case 7, 8:
		gen_put(g, op(.Copy, gen_dst(g, w), gen_operand(g, w)))
	case 9:
		gen_put(g, op(pick([]ir.Op_Code{.Eq, .Ne, .ULt, .ULe, .SLt, .SLe}), gen_dst(g, 1), gen_operand(g, w), gen_operand(g, w)))
	case 10:
		code := rnd(8) == 0 ? pick([]ir.Op_Code{.UDiv, .URem}) : pick([]ir.Op_Code{.Mul, .And, .Or, .Xor, .Shl, .LShr, .AShr})
		gen_put(g, op(code, gen_dst(g, w), gen_operand(g, w), gen_operand(g, w)))
	case 11:
		if rnd(8) == 0 do gen_put(g, op(.Undefined, gen_dst(g, w), {}))
		else do gen_put(g, op(rnd(2) == 0 ? .Not : .Neg, gen_dst(g, w), gen_operand(g, w)))
	case 12, 13:
		// Near the stack pointer, where the return addresses are, or anywhere.
		if w < 8 do break
		space, at := DATA, gen_operand(g, 16)
		if rnd(4) == 0 do space, at = STACK, gen_put(g, op(.Add, gen_temp(g, 32), reg(SP), k(u64(rnd(12)) - 6, 32)))
		if rnd(2) == 0 do gen_put(g, load(gen_dst(g, w), space, at))
		else do gen_put(g, store(space, at, gen_operand(g, w)))
	}
}

// An address in or just after the code, computed.
@(private = "file")
gen_target :: proc(g: ^Gen, first, mask: u64) -> ir.Operand {
	x := gen_put(g, op(.ZExt, gen_temp(g, 16), gen_operand(g, 8)))
	y := gen_put(g, op(.And, gen_temp(g, 16), x, k(mask, 16)))
	return gen_put(g, op(.Add, gen_temp(g, 16), y, k(first, 16)))
}

// Makes a program of `n` instructions in the temporary allocator, and facts for some of its jumps.
// Returns how many constant jumps have facts of their own.
@(private = "file")
gen_program :: proc(t: ^testing.T, w: ^World, code: []Instr) -> (own: int) {
	n := len(code)
	Range :: struct {
		first, mask: u64,
	}
	ranges := make(map[u64]Range, context.temp_allocator) // where the computed jumps can go
	// Mostly further on, or hardly any program would come to its end.
	somewhere :: proc(n, at: int) -> u64 {
		if rnd(3) > 0 && at + 1 < n do return START + u64(at + 1 + rnd(n - at - 1))
		return START + u64(rnd(n + (rnd(20) == 0 ? 1 : 0)))
	}
	for &i, at in code {
		here := START + u64(at)
		i.size = rnd(8) == 0 ? 2 : 1
		if rnd(80) == 0 {
			i = BAD
			continue
		}
		g := Gen{
			ops   = make([dynamic]ir.Op, context.temp_allocator),
			temps = make([dynamic]ir.Operand, context.temp_allocator),
			sums  = make([dynamic]ir.Operand, context.temp_allocator),
		}
		for _ in 0 ..< rnd(5) do gen_value(&g)
		if rnd(30) == 0 do gen_put(&g, {code = .Intrinsic, a = k(0, 16)})
		if rnd(40) == 0 do gen_put(&g, op(rnd(2) == 0 ? .Add : .Sub, reg(SP), reg(SP), k(u64(rnd(6)), 32)))
		if rnd(3) == 0 do for i in 0 ..< 2 {
			gen_put(&g, {code = .Branch, a = gen_operand(&g, 1), b = rnd(20) == 0 ? gen_target(&g, START, 15) : k(somewhere(n, at), 16)})
			if i == 1 || rnd(3) > 0 do break
			for _ in 0 ..< rnd(4) do gen_value(&g) // after the branch in the same instruction
			if rnd(2) == 0 do break
		}
		switch at == n - 1 ? 3 : rnd(12) {
		case 0:
			gen_put(&g, jump(somewhere(n, at)))
		case 1, 2:
			gen_put(&g, op(.Sub, reg(SP), reg(SP), k(2, 32)))
			gen_put(&g, store(STACK, reg(SP), k(here + u64(i.size), 16)))
			to := rnd(5) == 0 ? gen_target(&g, START, 7) : k(somewhere(n, at), 16)
			gen_put(&g, {code = .Jump, hint = .Call, a = to})
		case 3, 4:
			to := gen_put(&g, load(gen_temp(&g, 16), STACK, reg(SP)))
			gen_put(&g, op(.Add, reg(SP), reg(SP), k(2, 32)))
			gen_put(&g, {code = .Jump, hint = .Return, a = to})
		case 5:
			first, mask := START + u64(rnd(n)), pick([]u64{1, 3, 7})
			gen_put(&g, {code = .Jump, a = gen_target(&g, first, mask)})
			ranges[here] = {first, mask}
			// All targets, only some, or, most often, some that are said to be all.
			kind := rnd(12)
			if kind == 0 do break
			targets := make([dynamic]u64, context.temp_allocator)
			for to in first ..= first + mask do if kind <= 3 || rnd(3) > 0 do append(&targets, to)
			if len(targets) == 0 do break
			_, err := facts.set_user(&w.fs, facts.make_key(.Jump_Targets, facts.code(here)), facts.Targets{addrs = targets[:], complete = kind != 4})
			testing.expect_value(t, err, facts.Error.None)
		}
		i.ops = g.ops[:]
	}

	// More jumps to the computed ones or to just before them.
	if len(ranges) == 0 do return
	for &i, at in code[:n - 1] {
		if rnd(2) > 0 || START + u64(at) in ranges || len(i.ops) == 0 do continue
		#partial switch i.ops[len(i.ops) - 1].code {
		case .Jump, .Branch: continue
		}
		to := START + u64(rnd(n))
		for (to not_in ranges) || rnd(3) == 0 do to = START + u64(rnd(n))
		ops := make([dynamic]ir.Op, context.temp_allocator)
		append(&ops, ..i.ops)
		branches := false
		for o in ops do branches ||= o.code == .Branch
		if branches do continue
		append(&ops, jump(max(to - u64(rnd(2)), START)))
		i.ops = ops[:]
	}
	// Each such jump that runs straight into a computed one has targets of its own, or none.
	for at in 0 ..< n {
		here := START + u64(at)
		idx := blocks.get(&w.s, here) or_continue
		way := blocks.way_of(&w.s, idx)
		if len(way) == 0 do continue
		range := ranges[w.s.instrs[way[len(way) - 1]].addr] or_continue
		kind := rnd(8)
		if kind == 0 do continue
		targets := make([dynamic]u64, context.temp_allocator)
		for to in range.first ..= range.first + range.mask do if kind <= 5 || rnd(3) > 0 do append(&targets, to)
		if len(targets) == 0 do continue
		_, err := facts.set_user(&w.fs, facts.make_key(.Jump_Targets, facts.code(here)), facts.Targets{addrs = targets[:], complete = kind != 5})
		testing.expect_value(t, err, facts.Error.None)
		own += 1
	}
	return
}

@(test)
ssa_run_random_programs :: proc(t: ^testing.T) {
	SEEDS :: #config(HOLODEC_SSA_PROGRAMS, 600)
	FIRST :: #config(HOLODEC_SSA_FIRST_PROGRAM, 1)
	testing.set_fail_timeout(t, 600 * time.Second)
	ends: [ssa.Run_End]int
	all_ssa, mixed, called := 0, 0, 0
	own, unlisted_own := 0, 0 // jumps through shared code
	walk: Two_Forms_Walk
	returned := 0 // blocks that end with a call that does not return, where one has returned all the same
	for seed in FIRST ..< FIRST + SEEDS {
		defer free_all(context.temp_allocator)
		state := rand.create(u64(seed))
		context.random_generator = rand.default_random_generator(&state)
		w: World
		code := make([]Instr, 4 + rnd(13), context.temp_allocator)
		world_init(&w, code)
		defer world_destroy(&w)
		own += gen_program(t, &w, code)
		// Some registers are written in steps of their own, which must change nothing.
		if seed % 2 == 0 do w.arch.registers = ordered_registers()

		// Every target of a call is a function, some without an SSA form, and a few more are.
		entries := make([dynamic]u64, context.temp_allocator)
		flat := make([dynamic]u64, context.temp_allocator)
		append(&entries, START)
		for i, at in code {
			here := START + u64(at)
			for o in i.ops do if o.hint == .Call && ir.is_const(o.a) && o.a.value != here + u64(i.size) do append(rnd(2) == 0 ? &flat : &entries, o.a.value)
			if rnd(12) == 0 do append(&entries, here)
			if rnd(20) == 0 {
				_, err := facts.set_user(&w.fs, facts.make_key(.No_Return, facts.function(here)), facts.No_Return_Info{no_return = true})
				testing.expect_value(t, err, facts.Error.None)
			}
		}
		forms: [Ssa_Version]Ssa_Functions
		defer for &x in forms do ssa_functions_destroy(&x)
		for &x, version in forms {
			w.fns = {s = &w.s}
			ok := add_functions(t, &w, entries[:], flat[:], version)
			x, w.fns = w.fns, {}
			if !ok {
				log.errorf("seed %d", seed)
				return
			}
		}
		pair := Two_Forms{forms = &forms}
		defer two_forms_destroy(&pair)
		for _ in 0 ..< 4 {
			for x, i in fake_registers do if x.parent == arch.REG_NONE && arch.Reg_Id(i) != SP {
				w.m.regs[i] = (rnd(3) == 0 ? u64(rnd(4)) : rand.uint64()) & ir.mask(x.bits)
			}
			r, x, same := run_both(t, &w.s, ssa_functions_lookup, &forms[.Plain], &w.m, START, {DONE, STACK_TOP}, 400)
			if same do _, _, same = run_both(t, &w.s, ssa_functions_lookup, &forms[.Simplified], &w.m, START, {DONE, STACK_TOP}, 400)
			if same {
				_, difference := run_two_forms(&pair, &w.m, START, {DONE, STACK_TOP}, 400)
				same = testing.expect(t, difference == "", difference)
			}
			if !same {
				sb := strings.builder_make(context.temp_allocator)
				for i, at in code {
					strings.write_string(&sb, "\n")
					strings.write_u64(&sb, START + u64(at), 16)
					for o in i.ops {
						strings.write_string(&sb, "; ")
						strings.write_string(&sb, ir.op_to_string(&w.arch, o))
					}
				}
				log.errorf("seed %d, entries %x, without a form %x:%s", seed, entries, flat, strings.to_string(sb))
				return
			}
			ends[r.end] += 1
			if r.end == .Unlisted_Target {
				if idx, ok := blocks.get(&w.s, r.pc); ok && len(blocks.way_of(&w.s, idx)) > 0 do unlisted_own += 1
			}
			if r.end != .Reached_Stop do continue
			if r.flat_steps == 0 do all_ssa += 1
			else do mixed += 1
			for a in x.accesses do if a.write && a.space == STACK && a.bytes == 2 {
				called += 1
				break
			}
		}
		for visit in pair.reached do if forms[.Plain].built[visit.entry].blocks[visit.block].term.kind == .No_Return do returned += 1
		for entry in entries do if forms[.Plain].built[entry] != nil {
			difference := compare_origins(forms[.Plain].built[entry], forms[.Simplified].built[entry])
			if difference == "" do difference = walk_two_forms(&pair, &walk, entry, 10, 50)
			if !testing.expectf(t, difference == "", "seed %d: %s", seed, difference) do return
		}
	}
	log.infof("%v, %d returned without the flat IR and %d with it, %d after calls, %d jumps with targets of their own, %d of them went elsewhere", ends, all_ssa, mixed, called, own, unlisted_own)
	log.infof("random paths through both forms: %v", walk)
	testing.expect(t, 100 * walk.reached >= 95 * walk.reachable)
	when SEEDS >= 500 do testing.expect(t, returned > 0)
	// It is no use if the programs do not get far.
	when SEEDS >= 500 {
		testing.expect(t, own > SEEDS / 5 && unlisted_own > 5)
		testing.expect(t, ends[.Reached_Stop] > SEEDS && mixed > SEEDS / 5 && called > SEEDS / 3)
		for end in ([]ssa.Run_End{.Step_Limit, .Lift_Failed, .Exec_Error, .Unlisted_Target}) do testing.expectf(t, ends[end] > 5, "%v", end)
	}
	testing.expect_value(t, ends[.Bad_Form] + ends[.Too_Deep], 0)
}

// Random functions that call each other and give b back as it was, so that all forms can keep it over calls. A
// return that goes on in the frame of another call then has the wrong b. Each function has its own way to be
// called: the return address on the stack or in lr, a number of argument bytes that it takes off, and
// what it keeps on the stack or in the data memory below q, which leaves the stack pointer alone.
@(test)
ssa_run_random_calls_that_keep_a_register :: proc(t: ^testing.T) {
	SEEDS :: #config(HOLODEC_SSA_CALLS, 500)
	Style :: struct {
		entry:  u64,
		linked: bool,
		args:   u64,
		data:   bool,
		calls:  int,
		alias:  bool, // another function runs into this one
	}
	calls := 0
	for seed in 1 ..= SEEDS {
		defer free_all(context.temp_allocator)
		state := rand.create(u64(seed))
		context.random_generator = rand.default_random_generator(&state)

		styles: [3]Style
		at := START
		for &s in styles {
			s = {linked = rnd(2) == 0, args = u64(rnd(3)) * 2, data = rnd(2) == 0, calls = 1 + rnd(2), alias = rnd(2) == 0}
			if s.alias do at += 1
			s.entry = at
			at += u64(3 + 3 * s.calls)
		}
		code := make([dynamic]Instr, context.temp_allocator)
		entries := make([dynamic]u64, context.temp_allocator)
		flat := make([dynamic]u64, context.temp_allocator)
		for s, i in styles {
			first := s.alias ? s.entry - 1 : s.entry
			append(i == 0 || rnd(3) > 0 ? &entries : &flat, first)
			if s.alias {
				append(&code, NOP)
				append(rnd(3) > 0 ? &entries : &flat, s.entry)
			}
			k_b := u64(1 + rnd(50))
			done := s.entry + u64(1 + 3 * s.calls)
			where_b, where_lr := tmp(0, s.data ? 16 : 32), tmp(1, s.data ? 16 : 32)
			space := s.data ? DATA : STACK
			top := s.data ? QD : SP
			bits := s.data ? u8(16) : u8(32)
			// The addresses of b and lr, which are the lowest three bytes.
			places := s.data ? []ir.Op{op(.Extract, where_b, reg(QD), k(0)), op(.Add, where_lr, where_b, k(1, 16))} : []ir.Op{op(.Copy, where_b, reg(SP)), op(.Add, where_lr, where_b, k(1, bits))}
			append(&code, ins(op(.Sub, reg(top), reg(top), k(3, 32)), places[0], places[1], store(space, where_b, reg(B)), store(space, where_lr, reg(LR)), op(.Add, reg(B), reg(B), k(k_b))))
			for _ in 0 ..< s.calls {
				callee := pick(styles[:])
				to := callee.alias && rnd(2) == 0 ? callee.entry - 1 : callee.entry
				here := START + u64(len(code))
				append(&code, ins(op(.Eq, reg(Z), reg(A), k(0, 32)), branch(done), op(.Sub, reg(A), reg(A), k(1, 32)), op(.Sub, reg(SP), reg(SP), k(callee.args, 32))))
				// Computed calls, too.
				target := rnd(3) == 0 ? tmp(0, 16) : k(to, 16)
				i := callee.linked ? link(here + 1, target) : call(here + 1, target)
				if target.kind == .Temp do i = ins(..slice.concatenate([][]ir.Op{{op(.Copy, target, k(to, 16))}, i.ops}, context.temp_allocator))
				append(&code, i)
				append(&code, ins(op(.Add, tmp(0), reg(C), reg(C)), op(.Add, reg(C), tmp(0), reg(B))))
			}
			append(&code, ins(places[0], places[1], load(reg(B), space, where_b), load(reg(LR), space, where_lr), op(.Add, reg(top), reg(top), k(3, 32))))
			append(&code, s.linked ? ins(op(.Add, reg(SP), reg(SP), k(s.args, 32)), {code = .Jump, a = reg(LR), hint = .Return}) : ret(s.args))
		}

		w: World
		world_init(&w, code[:])
		defer world_destroy(&w)
		ir.write_reg(&w.m, A, u64(rnd(30)))
		ir.write_reg(&w.m, B, u64(rnd(256)))
		ir.write_reg(&w.m, Q, 0x7000)
		if !add_functions(t, &w, entries[:], flat[:]) do return
		for e in entries do for v in w.fns.built[e].values do if v.kind == .Call {
			keep_over_calls(t, w.fns.built[e], B)
			break
		}
		top := STACK_TOP - (styles[0].linked ? 2 : 0) + styles[0].args
		r, x, same := run_versions(t, &w, entries[0], {DONE, top}, 100000)
		// Every return finds its frame, so nothing is left to the flat IR if all have a form.
		if !same || r.end != .Reached_Stop || (len(flat) == 0 && r.flat_steps > 0) {
			log.errorf("seed %d: %v, %v, entries %x, without a form %x", seed, r, styles, entries, flat)
			return
		}
		if len(flat) > 0 && r.flat_steps > 0 && ir.read_reg(&x.m, C) != 0 do calls += 1
	}
	log.infof("%d programs with calls from both", calls)
	testing.expect(t, calls > SEEDS / 5)
}

// --- AVR ----------------------------------------------------------------------------------------

// Data memory that nothing was written to: any contents, but always the same, and with many zeros, which
// loops can end at.
Avr_Memory :: struct {
	program: ^loader.Memory_Map,
	seed:    u64,
}

avr_memory :: proc(user: rawptr, space: arch.Space_Id, addr: u64) -> (u8, bool) {
	x := (^Avr_Memory)(user)
	if space == avr.PMEM {
		v, ok := loader.read_u8(x.program, space, addr)
		return ok ? v : 0xFF, true
	}
	v := oracle_mix(x.seed ~ addr)
	return v >> 62 == 0 ? u8(v) : 0, true
}

// Makes the machine one that has just called a function, with random registers and memory, which `memory` is from then
// on. The function returns to `stop`.
random_avr_call :: proc(f: ^Fixture, memory: ^Avr_Memory) -> (stop: ssa.Stop) {
	clear(&f.m.written)
	f.m.backing, f.m.backing_user = avr_memory, memory
	memory.program, memory.seed = &f.bin.memory, rand.uint64()
	for x, i in f.m.arch.registers do if x.parent == arch.REG_NONE do ir.write_reg(&f.m, arch.Reg_Id(i), rnd(2) == 0 ? rand.uint64() : u64(rnd(3)))
	sp := u64(0x200 + rnd(0x400))
	set_sp(f, sp)
	set_r(f, 1, 0)
	for i in 0 ..< u64(f.cfg.profile.pc_bytes) do poke(f, sp - i, u8(RETURN_SENTINEL / 2 >> (8 * i)))
	set_sp(f, sp - u64(f.cfg.profile.pc_bytes))
	return {RETURN_SENTINEL, sp}
}

// Calls every function of a program from random machine states; from one only if it does not return, as
// that takes all the steps.
@(private = "file")
run_avr_program :: proc(t: ^testing.T, f: ^Fixture, name: string, states: int, ends: ^[ssa.Run_End]int, flat, steps: ^int) {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	testing.expect_value(t, session.add_seeds(&fs, &f.bin, &f.cfg), facts.Error.None)
	a: functions.Analysis
	functions.analysis_init(&a, &fs)
	defer functions.analysis_destroy(&a)
	jump_tables: tables.Updater
	tables.updater_init(&jump_tables, &fs)
	err := tables.update(&jump_tables, &a, &f.store, &fs)
	if !testing.expectf(t, err.kind == .None, "%s: %v", name, err) do return
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	defer facts.read_set_destroy(&rs)
	forms: [Ssa_Version]Ssa_Functions
	for &x, version in forms do x = {s = &f.store, fns = &a.fns, version = version}
	defer for &x in forms do ssa_functions_destroy(&x)

	memory: Avr_Memory
	defer f.m.backing_user = nil
	for &fn in a.fns.list {
		no_return := blocks.callee_no_return(&fs, &rs, fn.entry)
		if no_return && fn.entry != 0 && rnd(8) > 0 do continue
		for _ in 0 ..< (no_return ? 1 : states) {
			free_all(context.temp_allocator)
			stop := random_avr_call(f, &memory)
			for &x, version in forms {
				r, _, same := run_both(t, &f.store, ssa_functions_lookup, &x, &f.m, fn.entry, stop, 5000)
				if !same {
					log.errorf("%s, %v", name, version)
					return
				}
				ends[r.end] += 1
				flat^ += r.flat_steps
				steps^ += r.steps
			}
		}
	}
	for x in forms do testing.expect_value(t, x.failed, 0)
}

@(test)
ssa_run_avr_functions :: proc(t: ^testing.T) {
	state := rand.create(20261226)
	context.random_generator = rand.default_random_generator(&state)
	ends: [ssa.Run_End]int
	flat, steps := 0, 0
	{
		f: Fixture
		defer fixture_destroy(&f)
		if !testing.expect(t, fixture_init_hex(&f, MEDIA_UNIT_FW)) do return
		run_avr_program(t, &f, "media_unit_fw.hex", 6, &ends, &flat, &steps)
	}
	log.infof("media_unit_fw.hex: %v, %d steps, %d of them flat", ends, steps, flat)
	testing.expect(t, ends[.Reached_Stop] > 100)
	free_all(context.temp_allocator)

	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped the corpus: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	ends = {}
	flat, steps = 0, 0
	for dev in Corpus_Device {
		profile, known := avr.find_profile(corpus_device_names[dev])
		if !testing.expect(t, known) do return
		for program in ([]string{"loops", "arith16", "fnptr", "switch_dense"}) {
			path := corpus_output_path(dev, program, "Os", "elf")
			defer delete(path)
			data := corpus_read(t, path) or_continue
			defer delete(data)
			f: Fixture
			defer fixture_destroy(&f)
			if !testing.expectf(t, fixture_init_elf(&f, transmute([]u8)data, avr.config_for(profile)), "%s does not load", path) do continue
			run_avr_program(t, &f, path, 6, &ends, &flat, &steps)
		}
	}
	free_all(context.temp_allocator)
	log.infof("corpus: %v, %d steps, %d of them flat", ends, steps, flat)
	testing.expect(t, ends[.Reached_Stop] > 200)
}

// The corpus has only 0 in RAMPZ and EIND, and no intrinsics before main returns. Here calls and returns hand over
// other values, between forms and, with some of the functions left to it, the flat IR.
@(test)
ssa_run_avr_rampz_and_eind :: proc(t: ^testing.T) {
	MAIN :: BASE
	READ :: BASE + 0x20
	FAR  :: u64(0x20000)
	profile, known := avr.find_profile("atmega2560")
	if !testing.expect(t, known) do return
	f: Fixture
	defer fixture_destroy(&f)
	fixture_init(&f, {
		// MAIN:
		enc_ri(LDI, 16, 1), enc_ri(LDI, 17, 1),
		0xBE0B | 16 << 4, // out RAMPZ, r16
		0xBE0C | 17 << 4, // out EIND, r17
		enc_ri(LDI, 30, 0xFF), enc_ri(LDI, 31, 0xFF),
		0x940E, u16(READ / 2), // call READ
		enc_ri(LDI, 30, 0), enc_ri(LDI, 31, 0),
		0x9519, // eicall: to FAR
		0xB60C | 24 << 4, // in r24, EIND
		0xB60B | 25 << 4, // in r25, RAMPZ
		0x95A8, // wdr
		0x9508, // ret
		0x0000,
		// READ:
		0x9007 | 20 << 4, // elpm r20, Z+: the last byte before FAR, and RAMPZ is 2 then
		0x9006 | 21 << 4, // elpm r21, Z
		0x9508, // ret
	}, avr.config_for(profile))
	far := []u16{
		0xAA55, // data for READ
		// FAR:
		0xB60B | 22 << 4, // in r22, RAMPZ
		0xB60C | 23 << 4, // in r23, EIND
		enc_ri(LDI, 18, 3),
		0xBE0C | 18 << 4, // out EIND, r18
		0x9508, // ret
	}
	data := make([]u8, len(far) * 2)
	for w, i in far do data[2 * i], data[2 * i + 1] = u8(w), u8(w >> 8)
	loader.add_segment(&f.bin.memory, {space = avr.PMEM, base = FAR - 2, data = data, perms = {.Read, .Exec}})

	entries := [?]u64{MAIN, READ, FAR}
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	for entry in entries {
		_, err := facts.set_user(&fs, facts.make_key(.Function_Entry, facts.code(entry)), facts.Entry_Info{is_entry = true})
		testing.expect_value(t, err, facts.Error.None)
	}
	a: functions.Analysis
	functions.analysis_init(&a, &fs)
	defer functions.analysis_destroy(&a)
	err := functions.update(&a, &f.store, &fs)
	if !testing.expectf(t, err.kind == .None, "%v", err) do return

	SP_TOP :: u64(0x21FF)
	for i in 0 ..< u64(3) do poke(&f, SP_TOP - i, u8(RETURN_SENTINEL / 2 >> (8 * i)))
	set_sp(&f, SP_TOP - 3)
	for version in Ssa_Version do for from_flat in 0 ..< 1 << len(entries) {
		forms := Ssa_Functions{s = &f.store, fns = &a.fns, version = version}
		defer ssa_functions_destroy(&forms)
		for entry, i in entries do if from_flat >> uint(i) & 1 != 0 do forms.built[entry] = nil
		r, x, _ := run_both(t, &f.store, ssa_functions_lookup, &forms, &f.m, MAIN, {RETURN_SENTINEL, SP_TOP}, 1000)
		testing.expectf(t, r.end == .Reached_Stop && (r.flat_steps > 0) == (from_flat != 0), "%03b: %v", from_flat, r)
		testing.expect_value(t, forms.failed, 0)
		testing.expect_value(t, x.m.intrinsics, 1)
		// r20 to r25: the two bytes, RAMPZ and EIND in FAR, EIND and RAMPZ at the end
		for want, i in ([?]u64{0xAA, 0x6B, 2, 1, 3, 2}) {
			got := ir.read_reg(&x.m, arch.Reg_Id(20 + i))
			testing.expectf(t, got == want, "%03b: r%d is %x, want %x", from_flat, 20 + i, got, want)
		}
	}
}

// --- the Fibonacci programs ---------------------------------------------------------------------

// As the tests in fib_test.odin, but from the SSA forms, and with nothing left for the flat IR.
@(private = "file")
run_fib :: proc(t: ^testing.T, f: ^Fixture, bytes: u8, last: u32, loc := #caller_location) {
	known := make(map[u64]bool, context.temp_allocator)
	known[FIB_ENTRY] = true
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	fn := functions.build(&f.store, &fs, FIB_ENTRY, known, &rs)
	fn.reads = rs
	defer functions.function_destroy(&fn)
	form, err := ssa.build(&f.store, &fn)
	if !testing.expect_value(t, err.kind, ssa.Build_Error_Kind.None, loc = loc) do return
	forms := Ssa_Functions{s = &f.store}
	forms.built[FIB_ENTRY] = form
	defer ssa_functions_destroy(&forms)

	a, b: u32
	for version in Ssa_Version do for n in 0 ..= last {
		if n == 0 {
			a, b = 0, 1
			if version == .Simplified && !simplify_functions(t, &forms, loc) do return
		}
		SP_TOP :: 0x045F
		set_sp(f, SP_TOP - 2)
		set_r(f, 1, 0)
		word := RETURN_SENTINEL / 2
		poke(f, SP_TOP, u8(word))
		poke(f, SP_TOP - 1, u8(word >> 8))
		for i in 0 ..< bytes do set_r(f, 26 - bytes + i, u64(n >> (8 * i)) & 0xFF)
		r := ssa.run(&f.store, &f.m, ssa_functions_lookup, &forms, FIB_ENTRY, {RETURN_SENTINEL, SP_TOP}, 50_000_000)
		testing.expectf(t, r.end == .Reached_Stop && r.flat_steps == 0, "%v, fib(%d): %v", version, n, r, loc = loc)
		got: u32
		for i in 0 ..< bytes do got |= u32(get_r(f, 26 - bytes + i)) << (8 * i)
		testing.expectf(t, got == a, "%v, fib(%d): got %d, want %d", version, n, got, a, loc = loc)
		a, b = b, a + b
	}
}

@(test)
ssa_run_fibonacci_iterative :: proc(t: ^testing.T) {
	f: Fixture
	defer fixture_destroy(&f)
	if testing.expect(t, fixture_init_hex(&f, FIBSEQ_HEX)) do run_fib(t, &f, 4, 40)
}

@(test)
ssa_run_fibonacci_recursive :: proc(t: ^testing.T) {
	f: Fixture
	defer fixture_destroy(&f)
	if testing.expect(t, fixture_init_hex(&f, FIBREC_HEX)) do run_fib(t, &f, 4, 15)
}

@(test)
ssa_run_fibonacci_recursive_from_elf :: proc(t: ^testing.T) {
	f: Fixture
	defer fixture_destroy(&f)
	if testing.expect(t, fixture_init_elf(&f, FIBREC_ELF)) do run_fib(t, &f, 2, 15)
}
