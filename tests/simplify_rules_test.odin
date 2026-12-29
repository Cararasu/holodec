package tests

import "core:fmt"
import "core:log"
import "core:math/rand"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"
import "../src/arch"
import "../src/facts"
import "../src/ir"
import "../src/simplify"
import "../src/ssa"

// The rules of package simplify, on small functions of a made-up architecture. A case is a function for any width and any
// constants, with how often the rule applies to it. Then both forms are computed and compared: with all inputs if
// they have at most 17 bits together, else with random ones and with all combinations of values at the edges.

// --- making a function --------------------------------------------------------------------------

@(private = "file")
Graph :: struct {
	n:     u8,       // the width of the case
	k:     [3]u64,   // its constants
	op:    ir.Op_Code, // if it is there for several
	regs:  [dynamic]arch.Register, // [0] is sp
	now:   [dynamic]ir.Op, // the instruction that is being made
	code:  [dynamic][]ir.Op,
	temps: u16,      // of that
}

@(private = "file")
V :: ir.Operand

@(private = "file")
graph_init :: proc(g: ^Graph) {
	context.allocator = context.temp_allocator
	g.regs = make([dynamic]arch.Register)
	g.now = make([dynamic]ir.Op)
	g.code = make([dynamic][]ir.Op)
	g.temps = 0
	register(g, "sp", 16)
}

// The register with that name. If there is none yet, it gets this width.
@(private = "file")
register :: proc(g: ^Graph, name: string, bits: u8) -> V {
	for x, i in g.regs do if x.name == name do return ir.reg(arch.Reg_Id(i), x.bits)
	append(&g.regs, arch.Register{name, bits, arch.REG_NONE, 0, false, false})
	return ir.reg(arch.Reg_Id(len(g.regs) - 1), bits)
}

@(private = "file")
x_ :: proc(g: ^Graph) -> V { return register(g, "x", g.n) }
@(private = "file")
y_ :: proc(g: ^Graph) -> V { return register(g, "y", g.n) }
@(private = "file")
c_ :: proc(g: ^Graph) -> V { return register(g, "c", 1) }
@(private = "file")
k_ :: proc(g: ^Graph, nth := 0) -> V { return ir.imm(g.k[nth], g.n) }
@(private = "file")
num :: proc(v: u64, bits: u8 = 1) -> V { return ir.imm(v, bits) }

// The result of an operation. `bits` is needed only where the operands do not give it; `imm` is an offset or a carry position.
@(private = "file")
do_ :: proc(g: ^Graph, code: ir.Op_Code, a := V{}, b := V{}, c := V{}, bits := u8(0), imm := u64(0)) -> V {
	b, bits := b, bits
	#partial switch code {
	case .Extract:          b = ir.imm(imm, 8)
	case .Carry:            b, bits = ir.imm(imm, 8), 1
	case .Overflow:         bits = 1
	case .Concat:           bits = a.bits + b.bits
	case .ZExt, .SExt, .Undefined, .Load:
	case:                   bits = ir.is_compare(code) ? 1 : a.bits
	}
	to := V{kind = .Temp, bits = bits, index = g.temps}
	g.temps += 1
	append(&g.now, ir.Op{code = code, dst = to, a = a, b = b, c = c, space = code == .Load ? 1 : 0})
	return to
}

@(private = "file")
add :: proc(g: ^Graph, a, b: V, c := V{}) -> V { return do_(g, .Add, a, b, c) }
@(private = "file")
sub :: proc(g: ^Graph, a, b: V, c := V{}) -> V { return do_(g, .Sub, a, b, c) }
@(private = "file")
piece :: proc(g: ^Graph, a: V, offset: u64, bits: u8) -> V { return do_(g, .Extract, a, bits = bits, imm = offset) }

@(private = "file")
p_ :: proc(g: ^Graph) -> V { return register(g, "p", g.n) }
@(private = "file")
q_ :: proc(g: ^Graph) -> V { return register(g, "q", g.n) }

@(private = "file")
is_zero :: proc(g: ^Graph, v: V) -> V { return do_(g, .Eq, v, num(0, v.bits)) }

@(private = "file")
carry_of :: proc(g: ^Graph, sum: V) -> V { return do_(g, .Carry, sum, imm = u64(sum.bits)) }

// Whether `ask_all` asks for that carry of n bits: all of them, but for many bits only those around the ends and the middle.
@(private = "file")
is_asked :: proc(n: u8, i: u64) -> bool { return n <= 8 || i <= 2 || i + 1 >= u64(n) || i == u64(n) / 2 }

// The carries out of all bits of a sum and its overflow, which one of a single bit does not have.
@(private = "file")
ask_all :: proc(g: ^Graph, sum: V) {
	for i in 1 ..= u64(sum.bits) do if is_asked(sum.bits, i) do out(g, do_(g, .Carry, sum, imm = i))
	if sum.bits > 1 do out(g, do_(g, .Overflow, sum))
}

@(private = "file")
all_asked :: proc(g: ^Graph) -> (n: int) {
	n = g.n > 1 ? 1 : 0
	for i in 1 ..= u64(g.n) do if is_asked(g.n, i) do n += 1
	return
}

// Parts of a longer g.op with registers of their own as operands, each with the carry of the one before it. The first two are of x, y, p and q if
// they have the width of the case.
@(private = "file")
some_parts :: proc(g: ^Graph, widths: []u8, carry_in := V{}) -> []V {
	names := [?][2]string{{"x", "y"}, {"p", "q"}, {"r", "s"}, {"t", "u"}, {"v", "w"}, {"a", "b"}, {"d", "e"}, {"f", "g"}}
	list := make([]V, len(widths), context.temp_allocator)
	carry := carry_in
	for bits, i in widths {
		list[i] = do_(g, g.op, register(g, names[i][0], bits), register(g, names[i][1], bits), carry)
		if i + 1 < len(widths) do carry = carry_of(g, list[i])
	}
	return list
}

@(private = "file")
two_parts :: proc(g: ^Graph, carry_in := V{}) -> []V { return some_parts(g, {g.n, g.n}, carry_in) }

@(private = "file")
out_parts :: proc(g: ^Graph, parts: []V) { for v in parts do out(g, v) }

// Something that must keep its value: a new register gets it.
@(private = "file")
out :: proc(g: ^Graph, v: V) -> V {
	to := register(g, fmt.tprintf("o%d", len(g.regs)), v.bits)
	append(&g.now, ir.Op{code = .Copy, dst = to, a = v})
	return to
}

@(private = "file")
next_instruction :: proc(g: ^Graph) {
	append(&g.code, slice.clone(g.now[:], context.temp_allocator))
	clear(&g.now)
	g.temps = 0
}

@(private = "file")
jump_to :: proc(g: ^Graph, to: int) {
	append(&g.now, ir.Op{code = .Jump, a = num(MADE_UP_START + u64(to), 16)})
	next_instruction(g)
}

// The value itself, also after the register it is in has got another one.
@(private = "file")
kept :: proc(g: ^Graph, v: V) -> V {
	to := V{kind = .Temp, bits = v.bits, index = g.temps}
	g.temps += 1
	append(&g.now, ir.Op{code = .Copy, dst = to, a = v})
	return to
}

// A register with twice as many bits as x and y.
@(private = "file")
wide_ :: proc(g: ^Graph, name := "w") -> V { return register(g, name, 2 * g.n) }
@(private = "file")
x_y :: proc(g: ^Graph) -> V { return do_(g, .Concat, x_(g), y_(g)) }

// Puts the bits of a value into registers, from the low end on.
@(private = "file")
split :: proc(g: ^Graph, v: V, into: ..V) {
	all, at := kept(g, v), u64(0)
	for r in into {
		set(g, r, piece(g, all, at, r.bits))
		at += u64(r.bits)
	}
}

// Ends the instruction. If `c`, it goes on with instruction `to`, counted from 0, else with the next one.
@(private = "file")
branch :: proc(g: ^Graph, to: int, c: V) {
	append(&g.now, ir.Op{code = .Branch, a = c, b = ir.imm(MADE_UP_START + u64(to), 16)})
	next_instruction(g)
}

@(private = "file")
finish :: proc(g: ^Graph) {
	append(&g.now, ir.Op{code = .Jump, a = register(g, "sp", 16), hint = .Return})
	next_instruction(g)
}

// --- the cases ----------------------------------------------------------------------------------

@(private = "file")
Case :: struct {
	name:      string,
	make:      proc(g: ^Graph),
	fires:     proc(g: ^Graph) -> int, // how often the rule applies; nil: once
	codes:     []ir.Op_Code, // once for each, as g.op
	constants: int, // how many of g.k are any numbers of n bits
	choose:    proc(g: ^Graph) -> [][3]u64, // or all that g.k can be
	least:     u8, // the widths it is there for; 0: from 1 on, or up to 64
	most:      u8,
	want:      string, // what the registers get, for 8 bits and the constants 0x3 and 0x5
}

@(private = "file")
never :: proc(g: ^Graph) -> int { return 0 }
@(private = "file")
twice :: proc(g: ^Graph) -> int { return 2 }

@(private = "file")
TWO_OPERANDS := []ir.Op_Code{.Add, .Sub, .Mul, .UDiv, .URem, .SDiv, .SRem, .And, .Or, .Xor, .Shl, .LShr, .AShr, .Eq, .Ne, .ULt, .ULe, .SLt, .SLe}
@(private = "file")
SUMS := []ir.Op_Code{.Add, .Sub}
@(private = "file")
COMPARISONS := []ir.Op_Code{.Eq, .Ne, .ULt, .ULe, .SLt, .SLe}

@(private = "file")
can_swap :: proc(g: ^Graph) -> int {
	#partial switch g.op {
	case .Add, .Mul, .And, .Or, .Xor, .Eq, .Ne: return 1
	}
	return 0
}

@(private = "file")
other_sum :: proc(g: ^Graph) -> ir.Op_Code { return g.op == .Add ? .Sub : .Add }

// Every piece (offset, bits) of `total` bits, or those around the borders.
@(private = "file")
pieces :: proc(total: u8, borders: ..u8) -> [][3]u64 {
	at := make([dynamic]u64, context.temp_allocator) // where one can start or end
	for i in 0 ..= u64(total) {
		near := total <= 12 || i <= 1 || i + 1 >= u64(total)
		for b in borders do near ||= i + 1 >= u64(b) && i <= u64(b) + 1
		if near do append(&at, i)
	}
	list := make([dynamic][3]u64, context.temp_allocator)
	for from in at do for to in at do if from < to do append(&list, [3]u64{from, to - from, 0})
	return list[:]
}

// (offset, bits, more bits) of two neighbours in n bits.
@(private = "file")
neighbours :: proc(g: ^Graph) -> [][3]u64 {
	list := make([dynamic][3]u64, context.temp_allocator)
	for p in pieces(g.n, g.n / 2) do for q in pieces(g.n, g.n / 2) do if p[0] + p[1] == q[0] do append(&list, [3]u64{p[0], p[1], q[1]})
	return list[:]
}

@(private = "file")
cases := [simplify.Rule][]Case{
	.Fold = {
		{name = "K op L", codes = TWO_OPERANDS, constants = 2, make = proc(g: ^Graph) { out(g, do_(g, g.op, k_(g), k_(g, 1))) },
			fires = proc(g: ^Graph) -> int { return (g.op == .UDiv || g.op == .URem || g.op == .SDiv || g.op == .SRem) && g.k[1] == 0 ? 0 : 1 }},
		{name = "K - L", constants = 2, want = "0xfe", make = proc(g: ^Graph) { out(g, sub(g, k_(g), k_(g, 1))) }},
		{name = "K +- L with a carry in", codes = SUMS, constants = 2, make = proc(g: ^Graph) { for i in 0 ..< u64(2) do out(g, do_(g, g.op, k_(g), k_(g, 1), num(i))) }, fires = twice},
		{name = "an operation on K", codes = {.Not, .Neg}, constants = 1, make = proc(g: ^Graph) { out(g, do_(g, g.op, k_(g))) }},
		{name = "K with more bits", codes = {.ZExt, .SExt}, constants = 1, most = 63, make = proc(g: ^Graph) { out(g, do_(g, g.op, k_(g), bits = min(64, 2 * g.n))) }},
		{name = "a piece of K", least = 3, constants = 1, make = proc(g: ^Graph) { out(g, piece(g, k_(g), 1, g.n - 2)) }},
		{name = "concat K, L", constants = 2, most = 32, want = "0x503", make = proc(g: ^Graph) { out(g, do_(g, .Concat, k_(g), k_(g, 1))) }},
		{name = "a shift by more bits than K has", codes = {.Shl, .LShr, .AShr}, constants = 1, make = proc(g: ^Graph) { out(g, do_(g, g.op, k_(g), num(u64(g.n), 7))) }},
		{name = "one after the other", constants = 2, fires = twice, make = proc(g: ^Graph) { out(g, do_(g, .Xor, add(g, k_(g), k_(g, 1)), k_(g))) }},
		{name = "not x op K", codes = {.Add, .And, .Shl, .ULt, .UDiv}, constants = 1, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), k_(g))) }},
		{name = "not K op x", codes = {.Add, .And, .Shl, .ULt, .UDiv}, constants = 1, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, k_(g), x_(g))) }},
		{name = "not K + L + c", constants = 2, fires = never, make = proc(g: ^Graph) { out(g, add(g, k_(g), k_(g, 1), c_(g))) }},
		{name = "not an Undefined", fires = never, make = proc(g: ^Graph) { out(g, do_(g, .Undefined, bits = g.n)) }},
		{name = "not if a carry asks", codes = SUMS, constants = 2, least = 2, fires = never, make = proc(g: ^Graph) {
			sum := do_(g, g.op, k_(g), k_(g, 1))
			out(g, sum)
			out(g, do_(g, .Carry, sum, imm = u64(g.n)))
			out(g, do_(g, .Overflow, sum))
		}},
	},
	.Neutral = {
		{name = "x op K", codes = TWO_OPERANDS, constants = 1, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), k_(g))) },
			fires = proc(g: ^Graph) -> int {
				#partial switch g.op {
				case .Add, .Sub, .Xor, .Shl: return g.k[0] == 0 ? 1 : 0
				case .And, .Or:              return g.k[0] == 0 || g.k[0] == ir.mask(g.n) ? 1 : 0
				}
				return 0
			}},
		{name = "x + 0", want = "x", make = proc(g: ^Graph) { out(g, add(g, x_(g), num(0, g.n))) }},
		{name = "x & 0", want = "0x0", make = proc(g: ^Graph) { out(g, do_(g, .And, x_(g), num(0, g.n))) }},
		{name = "x & ~0", want = "x", make = proc(g: ^Graph) { out(g, do_(g, .And, x_(g), num(~u64(0), g.n))) }},
		{name = "x | 0", want = "x", make = proc(g: ^Graph) { out(g, do_(g, .Or, x_(g), num(0, g.n))) }},
		{name = "x | ~0", want = "0xff", make = proc(g: ^Graph) { out(g, do_(g, .Or, x_(g), num(~u64(0), g.n))) }},
		{name = "x << 0 of another width", make = proc(g: ^Graph) { out(g, do_(g, .Shl, x_(g), num(0, 9))) }},
		{name = "x op x", codes = TWO_OPERANDS, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), x_(g))) },
			fires = proc(g: ^Graph) -> int { return g.op == .Sub || g.op == .Xor || g.op == .And || g.op == .Or || ir.is_compare(g.op) ? 1 : 0 }},
		{name = "x compared with x", want = "0x1, 0x0, 0x0, 0x1, 0x0, 0x1", fires = proc(g: ^Graph) -> int { return 6 }, make = proc(g: ^Graph) {
			for code in COMPARISONS do out(g, do_(g, code, x_(g), x_(g)))
		}},
		{name = "x - x", want = "0x0", make = proc(g: ^Graph) { out(g, sub(g, x_(g), x_(g))) }},
		{name = "x | x", want = "x", make = proc(g: ^Graph) { out(g, do_(g, .Or, x_(g), x_(g))) }},
		{name = "x - x of an Undefined", make = proc(g: ^Graph) {
			u := do_(g, .Undefined, bits = g.n)
			out(g, sub(g, u, u))
		}},
		{name = "no carry in", codes = SUMS, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), y_(g), num(0))) }},
		{name = "no carry in, but it asks for one", codes = SUMS, least = 2, make = proc(g: ^Graph) {
			sum := do_(g, g.op, x_(g), y_(g), num(0))
			out(g, sum)
			out(g, do_(g, .Carry, sum, imm = u64(g.n)))
			out(g, do_(g, .Carry, sum, imm = 1))
			out(g, do_(g, .Overflow, sum))
		}},
		{name = "x +- K with a carry in", codes = SUMS, constants = 1, // with ~0 there is an x + 0 then
			fires = proc(g: ^Graph) -> int { return g.k[0] == ir.mask(g.n) ? 2 : 1 }, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), k_(g), num(1))) }},
		{name = "x + K + 1", constants = 1, want = "add(x, 0x4)", fires = proc(g: ^Graph) -> int { return g.k[0] == ir.mask(g.n) ? 2 : 1 }, make = proc(g: ^Graph) { out(g, add(g, x_(g), k_(g), num(1))) }},
		{name = "x - K - 1", constants = 1, want = "sub(x, 0x4)", fires = proc(g: ^Graph) -> int { return g.k[0] == ir.mask(g.n) ? 2 : 1 }, make = proc(g: ^Graph) { out(g, sub(g, x_(g), k_(g), num(1))) }},
		{name = "not not x", want = "x", make = proc(g: ^Graph) { out(g, do_(g, .Not, do_(g, .Not, x_(g)))) }},
		{name = "not not not x", want = "not(x)", make = proc(g: ^Graph) { out(g, do_(g, .Not, do_(g, .Not, do_(g, .Not, x_(g))))) }},
		{name = "not K op x", codes = TWO_OPERANDS, constants = 1, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, k_(g), x_(g))) }},
		{name = "not x op y", codes = TWO_OPERANDS, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), y_(g))) }},
		{name = "not x +- K with any carry in", codes = SUMS, constants = 1, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), k_(g), c_(g))) }},
		{name = "not x +- x with any carry in", codes = SUMS, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), x_(g), c_(g))) }},
		{name = "not x +- y with a carry in", codes = SUMS, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), y_(g), num(1))) }},
		{name = "not K +- x with a carry in", codes = SUMS, constants = 1, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, k_(g), x_(g), num(1))) }},
		{name = "not - not x and not - - x", codes = {.Not, .Neg}, fires = never, make = proc(g: ^Graph) { out(g, do_(g, .Neg, do_(g, g.op, x_(g)))) }},
		{name = "not of not - x", fires = never, make = proc(g: ^Graph) { out(g, do_(g, .Not, do_(g, .Neg, x_(g)))) }},
		{name = "not if a carry asks", codes = SUMS, constants = 1, fires = never, make = proc(g: ^Graph) {
			for sum in ([]V{do_(g, g.op, x_(g), k_(g)), do_(g, g.op, x_(g), k_(g), num(1)), do_(g, g.op, x_(g), x_(g))}) {
				out(g, sum)
				out(g, do_(g, .Carry, sum, imm = u64(g.n)))
			}
		}},
		{name = "not if an overflow asks", codes = SUMS, constants = 1, least = 2, fires = never, make = proc(g: ^Graph) {
			for sum in ([]V{do_(g, g.op, x_(g), k_(g)), do_(g, g.op, x_(g), k_(g), num(1))}) {
				out(g, sum)
				out(g, do_(g, .Overflow, sum))
			}
		}},
	},
	.Order = {
		{name = "K op x", codes = TWO_OPERANDS, constants = 1, fires = can_swap, make = proc(g: ^Graph) { out(g, do_(g, g.op, k_(g), x_(g))) }},
		{name = "K + x", constants = 1, want = "add(x, 0x3)", make = proc(g: ^Graph) { out(g, add(g, k_(g), x_(g))) }},
		{name = "K + x + c", constants = 1, want = "add(x, 0x3, c)", make = proc(g: ^Graph) { out(g, add(g, k_(g), x_(g), c_(g))) }},
		{name = "also if a carry asks", constants = 1, least = 2, make = proc(g: ^Graph) {
			sum := add(g, k_(g), x_(g))
			out(g, sum)
			for i in ([]u64{1, u64(g.n) - 1, u64(g.n)}) do out(g, do_(g, .Carry, sum, imm = i))
			out(g, do_(g, .Overflow, sum))
		}},
		{name = "also if a carry asks and there is one in", constants = 1, least = 2, make = proc(g: ^Graph) {
			sum := add(g, k_(g), x_(g), c_(g))
			out(g, do_(g, .Carry, sum, imm = u64(g.n)))
			out(g, do_(g, .Overflow, sum))
		}},
		{name = "not x op K", codes = TWO_OPERANDS, constants = 1, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), k_(g))) }},
		{name = "not K op L", codes = TWO_OPERANDS, constants = 2, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, k_(g), k_(g, 1))) }},
		{name = "not K + L + c", constants = 2, fires = never, make = proc(g: ^Graph) { out(g, add(g, k_(g), k_(g, 1), c_(g))) }},
		{name = "not x op y", codes = TWO_OPERANDS, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), y_(g))) }},
		{name = "not K - x - c", constants = 1, least = 2, fires = never, make = proc(g: ^Graph) {
			sum := sub(g, k_(g), x_(g), c_(g))
			out(g, sum)
			out(g, do_(g, .Carry, sum, imm = u64(g.n)))
		}},
		{name = "not concat K, x", constants = 1, most = 32, fires = never, make = proc(g: ^Graph) { out(g, do_(g, .Concat, k_(g), x_(g))) }},
	},
	.Sums = {
		{name = "(x + K) +- L", codes = SUMS, constants = 2, make = proc(g: ^Graph) { out(g, do_(g, g.op, add(g, x_(g), k_(g)), k_(g, 1))) }},
		{name = "(x - K) +- L", codes = SUMS, constants = 2, make = proc(g: ^Graph) { out(g, do_(g, g.op, sub(g, x_(g), k_(g)), k_(g, 1))) }},
		{name = "(x + K) + L", constants = 2, want = "add(x, 0x8)", make = proc(g: ^Graph) { out(g, add(g, add(g, x_(g), k_(g)), k_(g, 1))) }},
		{name = "(x + K) - L", constants = 2, want = "sub(x, 0x2)", make = proc(g: ^Graph) { out(g, sub(g, add(g, x_(g), k_(g)), k_(g, 1))) }},
		{name = "(x - K) + L", constants = 2, want = "add(x, 0x2)", make = proc(g: ^Graph) { out(g, add(g, sub(g, x_(g), k_(g)), k_(g, 1))) }},
		{name = "(x - K) - L", constants = 2, want = "sub(x, 0x8)", make = proc(g: ^Graph) { out(g, sub(g, sub(g, x_(g), k_(g)), k_(g, 1))) }},
		{name = "the middle is used, too", constants = 2, want = "sub(x, 0x3), sub(x, 0x8)", make = proc(g: ^Graph) {
			middle := sub(g, x_(g), k_(g))
			out(g, middle)
			out(g, sub(g, middle, k_(g, 1)))
		}},
		{name = "a carry asks about the middle", codes = SUMS, constants = 2, least = 2, make = proc(g: ^Graph) {
			middle := do_(g, g.op, x_(g), k_(g))
			out(g, do_(g, .Carry, middle, imm = u64(g.n)))
			out(g, do_(g, .Overflow, middle))
			out(g, sub(g, middle, k_(g, 1)))
		}},
		{name = "three of them", constants = 2, fires = twice, want = "sub(x, 0xb)", make = proc(g: ^Graph) { out(g, sub(g, sub(g, sub(g, x_(g), k_(g)), k_(g, 1)), k_(g))) }},
		// Already as Small_Addend wants it, with the half as the last operation has it.
		{name = "sums around the half", least = 8, most = 8, fires = proc(g: ^Graph) -> int { return 6 },
			want = "add(x, 0x7f), add(x, 0x80), sub(x, 0x7f), sub(x, 0x7f), sub(x, 0x80), add(x, 0x7f)", make = proc(g: ^Graph) {
			for code in SUMS do for k in ([]u64{0x3C, 0x3D, 0x3E}) do out(g, do_(g, code, do_(g, code, x_(g), num(0x43, 8)), num(k, 8)))
		}},
		{name = "not if a carry asks", codes = SUMS, constants = 2, fires = never, make = proc(g: ^Graph) {
			sum := do_(g, g.op, sub(g, x_(g), k_(g)), k_(g, 1))
			out(g, sum)
			out(g, do_(g, .Carry, sum, imm = u64(g.n)))
		}},
		{name = "not if an overflow asks", codes = SUMS, constants = 2, least = 2, fires = never, make = proc(g: ^Graph) { out(g, do_(g, .Overflow, do_(g, g.op, add(g, x_(g), k_(g)), k_(g, 1)))) }},
		{name = "not with a carry in", codes = SUMS, constants = 2, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, add(g, x_(g), k_(g)), k_(g, 1), c_(g))) }},
		{name = "not with a carry into the middle", codes = SUMS, constants = 2, fires = never, make = proc(g: ^Graph) { out(g, add(g, do_(g, g.op, x_(g), k_(g), c_(g)), k_(g, 1))) }},
		{name = "not (K +- x) +- L", codes = SUMS, constants = 2, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, do_(g, g.op, k_(g), x_(g)), k_(g, 1))) }},
		{name = "not L +- (x + K)", codes = SUMS, constants = 2, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, k_(g, 1), add(g, x_(g), k_(g)))) }},
		{name = "not (x +- y) +- L", codes = SUMS, constants = 2, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, do_(g, g.op, x_(g), y_(g)), k_(g, 1))) }},
		{name = "not (x +- K) +- y", codes = SUMS, constants = 1, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, do_(g, g.op, x_(g), k_(g)), y_(g))) }},
		{name = "not (x op K) + L", codes = {.Xor, .Or, .And, .Mul, .Shl}, constants = 2, fires = never, make = proc(g: ^Graph) { out(g, add(g, do_(g, g.op, x_(g), k_(g)), k_(g, 1))) }},
		{name = "not (x + K) op L", codes = {.Xor, .Or, .And, .Mul, .Shl}, constants = 2, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, add(g, x_(g), k_(g)), k_(g, 1))) }},
	},
	.Small_Addend = {
		{name = "x +- K", codes = SUMS, constants = 1, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), k_(g))) },
			fires = proc(g: ^Graph) -> int { return g.k[0] > ir.mask(g.n) / 2 + 1 ? 1 : 0 }},
		{name = "x - 0xff", least = 2, want = "add(x, 0x1)", make = proc(g: ^Graph) { out(g, sub(g, x_(g), num(~u64(0), g.n))) }},
		{name = "x + 0xfd", least = 3, want = "sub(x, 0x3)", make = proc(g: ^Graph) { out(g, add(g, x_(g), num(~u64(2), g.n))) }},
		{name = "not if a carry asks", codes = SUMS, constants = 1, fires = never, make = proc(g: ^Graph) {
			sum := do_(g, g.op, x_(g), k_(g))
			out(g, sum)
			out(g, do_(g, .Carry, sum, imm = u64(g.n)))
		}},
		{name = "not if an overflow asks", codes = SUMS, constants = 1, least = 2, fires = never, make = proc(g: ^Graph) { out(g, do_(g, .Overflow, do_(g, g.op, x_(g), k_(g)))) }},
		{name = "not with a carry in", codes = SUMS, constants = 1, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), k_(g), c_(g))) }},
		{name = "not K +- x", codes = SUMS, constants = 1, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, k_(g), x_(g))) }},
		{name = "not x +- y", codes = SUMS, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), y_(g))) }},
		// The offset, 55, is no constant that is added, though it looks like a large one.
		{name = "not x +- a piece", codes = SUMS, least = 3, most = 5, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), piece(g, register(g, "q", 64), 55, g.n))) }},
		{name = "not x op K", codes = {.Xor, .Or, .And, .Mul, .ULt}, constants = 1, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, x_(g), k_(g))) }},
	},
	.Piece = {
		{name = "of x", choose = proc(g: ^Graph) -> [][3]u64 { return pieces(g.n) }, make = proc(g: ^Graph) { out(g, piece(g, x_(g), g.k[0], u8(g.k[1]))) },
			fires = proc(g: ^Graph) -> int { return g.k[1] == u64(g.n) ? 1 : 0 }},
		{name = "of a sum", choose = proc(g: ^Graph) -> [][3]u64 { return pieces(g.n) }, make = proc(g: ^Graph) { out(g, piece(g, add(g, x_(g), y_(g)), g.k[0], u8(g.k[1]))) },
			fires = proc(g: ^Graph) -> int { return g.k[1] == u64(g.n) ? 1 : 0 }},
		{name = "of a constant", choose = proc(g: ^Graph) -> [][3]u64 { return pieces(g.n) }, make = proc(g: ^Graph) { out(g, piece(g, num(0xA5C3_1E87_9D24_F06B, g.n), g.k[0], u8(g.k[1]))) }},
		{name = "of a piece", least = 3, choose = proc(g: ^Graph) -> [][3]u64 { return pieces(g.n - 2) }, make = proc(g: ^Graph) { out(g, piece(g, piece(g, x_(g), 1, g.n - 2), g.k[0], u8(g.k[1]))) }},
		{name = "of a piece that is used", least = 8, want = "x[1:6], x[3:2]", make = proc(g: ^Graph) {
			p := piece(g, x_(g), 1, g.n - 2)
			out(g, p)
			out(g, piece(g, p, 2, 2))
		}},
		{name = "of a concat", most = 32, choose = proc(g: ^Graph) -> [][3]u64 { return pieces(2 * g.n, g.n) }, make = proc(g: ^Graph) { out(g, piece(g, do_(g, .Concat, x_(g), y_(g)), g.k[0], u8(g.k[1]))) },
			fires = proc(g: ^Graph) -> int { return g.k[0] + g.k[1] <= u64(g.n) || g.k[0] >= u64(g.n) || g.k[1] == 2 * u64(g.n) ? 1 : 0 }},
		{name = "of a concat of two widths", most = 61, choose = proc(g: ^Graph) -> [][3]u64 { return pieces(g.n + 3, 3) }, make = proc(g: ^Graph) { out(g, piece(g, do_(g, .Concat, register(g, "z", 3), x_(g)), g.k[0], u8(g.k[1]))) },
			fires = proc(g: ^Graph) -> int { return g.k[0] + g.k[1] <= 3 || g.k[0] >= 3 || g.k[1] == u64(g.n) + 3 ? 1 : 0 }},
		{name = "the parts of a concat", least = 8, most = 32, fires = twice, want = "x[2:6], y[1:7]", make = proc(g: ^Graph) {
			pair := do_(g, .Concat, x_(g), y_(g))
			out(g, piece(g, pair, 2, g.n - 2))
			out(g, piece(g, pair, u64(g.n) + 1, g.n - 1))
		}},
		{name = "of a zext", most = 61, choose = proc(g: ^Graph) -> [][3]u64 { return pieces(g.n + 3, g.n) }, make = proc(g: ^Graph) { out(g, piece(g, do_(g, .ZExt, x_(g), bits = g.n + 3), g.k[0], u8(g.k[1]))) },
			fires = proc(g: ^Graph) -> int { return g.k[0] + g.k[1] <= u64(g.n) || g.k[0] >= u64(g.n) || g.k[1] == u64(g.n) + 3 ? 1 : 0 }},
		{name = "of a sext", most = 61, choose = proc(g: ^Graph) -> [][3]u64 { return pieces(g.n + 3, g.n) }, make = proc(g: ^Graph) { out(g, piece(g, do_(g, .SExt, x_(g), bits = g.n + 3), g.k[0], u8(g.k[1]))) },
			fires = proc(g: ^Graph) -> int { return g.k[1] == u64(g.n) + 3 ? 1 : 0 }},
	},
	.Join_Pieces = {
		{name = "two neighbours", choose = neighbours, make = proc(g: ^Graph) { out(g, do_(g, .Concat, piece(g, x_(g), g.k[0], u8(g.k[1])), piece(g, x_(g), g.k[0] + g.k[1], u8(g.k[2])))) }},
		{name = "x again", least = 8, want = "x", make = proc(g: ^Graph) { out(g, do_(g, .Concat, piece(g, x_(g), 0, 3), piece(g, x_(g), 3, g.n - 3))) }},
		{name = "at the end of a longer one", choose = neighbours, most = 32, make = proc(g: ^Graph) {
			out(g, do_(g, .Concat, do_(g, .Concat, y_(g), piece(g, x_(g), g.k[0], u8(g.k[1]))), piece(g, x_(g), g.k[0] + g.k[1], u8(g.k[2]))))
		}},
		{name = "a part at the end", least = 8, most = 32, want = "concat(y, x[1:5])", make = proc(g: ^Graph) { out(g, do_(g, .Concat, do_(g, .Concat, y_(g), piece(g, x_(g), 1, 3)), piece(g, x_(g), 4, 2))) }},
		{name = "x at the end", least = 8, most = 32, want = "concat(y, x)", make = proc(g: ^Graph) { out(g, do_(g, .Concat, do_(g, .Concat, y_(g), piece(g, x_(g), 0, 3)), piece(g, x_(g), 3, g.n - 3))) }},
		{name = "x at the end, and what is before it is used", least = 8, most = 32, want = "concat(y, x[0:3]), concat(y, x)", make = proc(g: ^Graph) {
			first := do_(g, .Concat, y_(g), piece(g, x_(g), 0, 3))
			out(g, first)
			out(g, do_(g, .Concat, first, piece(g, x_(g), 3, g.n - 3)))
		}},
		{name = "all bits one by one", least = 2, make = proc(g: ^Graph) {
			v := piece(g, x_(g), 0, 1)
			for i in 1 ..< u64(g.n) do v = do_(g, .Concat, v, piece(g, x_(g), i, 1))
			out(g, v)
		}, fires = proc(g: ^Graph) -> int { return int(g.n) - 1 }},
		{name = "inside of another one", least = 8, most = 32, want = "concat(y, x[1:5])", make = proc(g: ^Graph) { out(g, do_(g, .Concat, y_(g), do_(g, .Concat, piece(g, x_(g), 1, 3), piece(g, x_(g), 4, 2)))) }},
		{name = "concat x, 0", most = 61, want = "zext11(x)", make = proc(g: ^Graph) { out(g, do_(g, .Concat, x_(g), num(0, 3))) }},
		{name = "not concat 0, x", most = 61, fires = never, make = proc(g: ^Graph) { out(g, do_(g, .Concat, num(0, 3), x_(g))) }},
		{name = "not concat x, a register that is the first one", most = 48, fires = never, make = proc(g: ^Graph) { out(g, do_(g, .Concat, x_(g), register(g, "sp", 16))) }},
		{name = "not concat x, 1", most = 61, fires = never, make = proc(g: ^Graph) { out(g, do_(g, .Concat, x_(g), num(1, 3))) }},
		{name = "not with other bits in between, or some twice", least = 8, fires = never, make = proc(g: ^Graph) {
			for i in 1 ..= u64(6) do if i != 4 do out(g, do_(g, .Concat, piece(g, x_(g), 1, 3), piece(g, x_(g), i, 2)))
			out(g, do_(g, .Concat, piece(g, x_(g), 0, 3), piece(g, x_(g), 0, 3)))
		}},
		{name = "not in a longer one, either", least = 8, most = 32, fires = never, make = proc(g: ^Graph) {
			for i in 1 ..= u64(6) do if i != 4 do out(g, do_(g, .Concat, do_(g, .Concat, y_(g), piece(g, x_(g), 1, 3)), piece(g, x_(g), i, 2)))
		}},
		{name = "not the other way round", least = 8, fires = never, make = proc(g: ^Graph) { out(g, do_(g, .Concat, piece(g, x_(g), 4, 2), piece(g, x_(g), 1, 3))) }},
		{name = "not of two values", least = 8, most = 32, fires = never, make = proc(g: ^Graph) {
			out(g, do_(g, .Concat, piece(g, x_(g), 1, 3), piece(g, y_(g), 4, 2)))
			out(g, do_(g, .Concat, do_(g, .Concat, y_(g), piece(g, x_(g), 1, 3)), piece(g, y_(g), 4, 2)))
		}},
		{name = "not with y in between", least = 8, most = 32, fires = never, make = proc(g: ^Graph) { out(g, do_(g, .Concat, do_(g, .Concat, piece(g, x_(g), 1, 3), y_(g)), piece(g, x_(g), 4, 2))) }},
		{name = "not a piece with what else is made from the value", least = 8, most = 32, fires = never, make = proc(g: ^Graph) {
			sum := add(g, x_(g), y_(g))
			out(g, do_(g, .Concat, piece(g, sum, 0, 3), do_(g, .Carry, sum, imm = 3)))
			out(g, do_(g, .Concat, do_(g, .Carry, sum, imm = 3), piece(g, sum, 4, 2)))
			out(g, do_(g, .Concat, do_(g, .ULt, x_(g), y_(g)), piece(g, x_(g), 1, 2)))
		}},
		{name = "not a piece with something else", least = 8, most = 32, fires = never, make = proc(g: ^Graph) {
			out(g, do_(g, .Concat, x_(g), piece(g, x_(g), 4, 2)))
			out(g, do_(g, .Concat, piece(g, x_(g), 0, 4), y_(g)))
			out(g, do_(g, .Concat, do_(g, .ZExt, piece(g, x_(g), 1, 2), bits = 3), piece(g, x_(g), 4, 2)))
			out(g, do_(g, .Concat, piece(g, x_(g), 1, 3), do_(g, .SExt, piece(g, x_(g), 4, 1), bits = 2)))
		}},
	},
	.Equal = {
		{name = "x op y twice", codes = TWO_OPERANDS, make = proc(g: ^Graph) { for _ in 0 ..< 2 do out(g, do_(g, g.op, x_(g), y_(g))) }},
		{name = "x op y and y op x", codes = TWO_OPERANDS, fires = can_swap, make = proc(g: ^Graph) {
			out(g, do_(g, g.op, x_(g), y_(g)))
			out(g, do_(g, g.op, y_(g), x_(g)))
		}},
		{name = "three times", fires = twice, want = "sub(x, y), sub(x, y), sub(x, y)", make = proc(g: ^Graph) { for _ in 0 ..< 3 do out(g, sub(g, x_(g), y_(g))) }},
		{name = "with one operand", codes = {.Not, .Neg}, make = proc(g: ^Graph) { for _ in 0 ..< 2 do out(g, do_(g, g.op, x_(g))) }},
		{name = "with more bits", codes = {.ZExt, .SExt}, most = 61, make = proc(g: ^Graph) { for _ in 0 ..< 2 do out(g, do_(g, g.op, x_(g), bits = g.n + 3)) }},
		{name = "pieces", least = 3, make = proc(g: ^Graph) { for _ in 0 ..< 2 do out(g, piece(g, x_(g), 1, g.n - 2)) }},
		{name = "concats", most = 32, make = proc(g: ^Graph) { for _ in 0 ..< 2 do out(g, do_(g, .Concat, x_(g), y_(g))) }},
		{name = "one after the other", fires = proc(g: ^Graph) -> int { return 3 }, make = proc(g: ^Graph) { for _ in 0 ..< 2 do out(g, do_(g, .Neg, do_(g, .Not, do_(g, .Mul, x_(g), y_(g))))) }},
		{name = "with a carry in, swapped", make = proc(g: ^Graph) {
			out(g, add(g, x_(g), y_(g), c_(g)))
			out(g, add(g, y_(g), x_(g), c_(g)))
		}},
		{name = "carries and overflows of equal sums", codes = SUMS, least = 2, fires = proc(g: ^Graph) -> int { return 3 }, make = proc(g: ^Graph) {
			for _ in 0 ..< 2 {
				sum := do_(g, g.op, x_(g), y_(g), c_(g))
				out(g, do_(g, .Carry, sum, imm = u64(g.n)))
				out(g, do_(g, .Overflow, sum))
			}
		}},
		{name = "a carry of x + y and one of y + x", fires = twice, want = "carry8(add(x, y)), carry8(add(x, y))", make = proc(g: ^Graph) {
			out(g, do_(g, .Carry, add(g, x_(g), y_(g)), imm = u64(g.n)))
			out(g, do_(g, .Carry, add(g, y_(g), x_(g)), imm = u64(g.n)))
		}},
		{name = "a division by 0", codes = {.UDiv, .URem, .SDiv, .SRem}, make = proc(g: ^Graph) { for _ in 0 ..< 2 do out(g, do_(g, g.op, x_(g), num(0, g.n))) }},
		{name = "in a later block", make = proc(g: ^Graph) {
			out(g, sub(g, x_(g), y_(g)))
			branch(g, 2, c_(g))
			out(g, sub(g, x_(g), y_(g))) // on one side of a branch
			next_instruction(g)
		}},
		{name = "behind both sides of a branch", codes = {.Xor, .UDiv}, make = proc(g: ^Graph) {
			out(g, do_(g, g.op, x_(g), y_(g)))
			branch(g, 2, c_(g))
			out(g, do_(g, .Not, x_(g)))
			next_instruction(g)
			out(g, do_(g, g.op, x_(g), y_(g)))
		}},
		{name = "not on the two sides of a branch, nor behind them", codes = {.Sub, .UDiv}, fires = never, make = proc(g: ^Graph) {
			branch(g, 2, c_(g))
			out(g, do_(g, g.op, x_(g), y_(g)))
			append(&g.now, ir.Op{code = .Jump, a = num(MADE_UP_START + 3, 16)})
			next_instruction(g)
			out(g, do_(g, g.op, x_(g), y_(g)))
			next_instruction(g)
			out(g, do_(g, g.op, x_(g), y_(g)))
		}},
		{name = "on one side of two branches, with others beside it", codes = {.Sub, .UDiv}, make = proc(g: ^Graph) {
			for i in 0 ..< 3 {
				branch(g, 2 * i + 2, c_(g))
				out(g, do_(g, g.op, x_(g), y_(g)))
				if i == 1 do out(g, do_(g, g.op, x_(g), y_(g)))
				next_instruction(g)
			}
		}},
		{name = "not x and y or c and another", least = 2, fires = never, make = proc(g: ^Graph) {
			z := register(g, "z", g.n)
			for v in ([]V{add(g, x_(g), y_(g)), add(g, x_(g), z), add(g, z, y_(g)), add(g, x_(g), y_(g), c_(g)), add(g, x_(g), y_(g), register(g, "d", 1)), add(g, x_(g), num(1, g.n)), add(g, x_(g), num(2, g.n))}) do out(g, v)
			out(g, sub(g, x_(g), y_(g)))
			out(g, do_(g, .ULt, x_(g), y_(g)))
			out(g, do_(g, .ULe, x_(g), y_(g)))
		}},
		{name = "not another offset or width", least = 5, most = 60, fires = never, make = proc(g: ^Graph) {
			for p in ([][2]u8{{0, 2}, {0, 3}, {1, 2}, {1, 3}}) do out(g, piece(g, x_(g), u64(p[0]), p[1]))
			for more in ([]u8{1, 2}) do for code in ([]ir.Op_Code{.ZExt, .SExt}) do out(g, do_(g, code, x_(g), bits = g.n + more))
		}},
		{name = "not a carry from another bit", codes = SUMS, least = 3, fires = never, make = proc(g: ^Graph) {
			sum := do_(g, g.op, x_(g), y_(g))
			for i in ([]u64{1, u64(g.n) - 1, u64(g.n)}) do out(g, do_(g, .Carry, sum, imm = i))
			out(g, do_(g, .Overflow, sum))
		}},
		{name = "not two Undefined", fires = never, make = proc(g: ^Graph) { for _ in 0 ..< 2 do out(g, do_(g, .Undefined, bits = g.n)) }},
		{name = "not two loads", least = 8, most = 8, fires = never, make = proc(g: ^Graph) { for _ in 0 ..< 2 do out(g, do_(g, .Load, register(g, "sp", 16), bits = g.n)) }},
	},
	.Zero_Chain = {
		{name = "two neighbours", choose = neighbours, make = proc(g: ^Graph) { out(g, do_(g, .And, is_zero(g, piece(g, x_(g), g.k[0], u8(g.k[1]))), is_zero(g, piece(g, x_(g), g.k[0] + g.k[1], u8(g.k[2]))))) }},
		{name = "the high one first", choose = neighbours, make = proc(g: ^Graph) { out(g, do_(g, .And, is_zero(g, piece(g, x_(g), g.k[0] + g.k[1], u8(g.k[2]))), is_zero(g, piece(g, x_(g), g.k[0], u8(g.k[1]))))) }},
		{name = "all of x", least = 8, want = "eq(x, 0x0)", make = proc(g: ^Graph) { out(g, do_(g, .And, is_zero(g, piece(g, x_(g), 0, 3)), is_zero(g, piece(g, x_(g), 3, g.n - 3)))) }},
		{name = "a part of x", least = 8, want = "eq(x[1:5], 0x0)", make = proc(g: ^Graph) { out(g, do_(g, .And, is_zero(g, piece(g, x_(g), 1, 3)), is_zero(g, piece(g, x_(g), 4, 2)))) }},
		{name = "bit after bit", least = 2, fires = proc(g: ^Graph) -> int { return int(g.n) - 1 }, make = proc(g: ^Graph) {
			v := is_zero(g, piece(g, x_(g), 0, 1))
			for i in 1 ..< u64(g.n) do v = do_(g, .And, is_zero(g, piece(g, x_(g), i, 1)), v)
			out(g, v)
		}},
		{name = "behind something else, in any order", least = 8, fires = proc(g: ^Graph) -> int { return 8 }, make = proc(g: ^Graph) {
			for i in 0 ..< 8 {
				low, high := is_zero(g, piece(g, x_(g), 1, 3)), is_zero(g, piece(g, x_(g), 4, 2))
				if i & 1 != 0 do low, high = high, low
				inner := i & 2 != 0 ? do_(g, .And, low, c_(g)) : do_(g, .And, c_(g), low)
				out(g, i & 4 != 0 ? do_(g, .And, inner, high) : do_(g, .And, high, inner))
			}
		}},
		{name = "behind something else", least = 8, want = "and(c, eq(x[1:5], 0x0))", make = proc(g: ^Graph) { out(g, do_(g, .And, is_zero(g, piece(g, x_(g), 4, 2)), do_(g, .And, is_zero(g, piece(g, x_(g), 1, 3)), c_(g)))) }},
		{name = "each result is used", least = 8, want = "eq(x[1:3], 0x0), eq(x[4:2], 0x0), eq(x[1:5], 0x0)", make = proc(g: ^Graph) {
			low, high := is_zero(g, piece(g, x_(g), 1, 3)), is_zero(g, piece(g, x_(g), 4, 2))
			out(g, low)
			out(g, high)
			out(g, do_(g, .And, low, high))
		}},
		{name = "not with other bits in between, or some twice", least = 8, fires = never, make = proc(g: ^Graph) {
			for i in 0 ..= u64(6) do if i != 4 do for swap in ([]bool{false, true}) {
				a, b := is_zero(g, piece(g, x_(g), 1, 3)), is_zero(g, piece(g, x_(g), i, i == 0 ? 2 : 1))
				if swap do a, b = b, a
				out(g, do_(g, .And, a, b))
				out(g, do_(g, .And, a, do_(g, .And, b, c_(g))))
			}
			out(g, do_(g, .And, is_zero(g, x_(g)), is_zero(g, piece(g, x_(g), 0, 3))))
		}},
		{name = "not of two values", least = 8, fires = never, make = proc(g: ^Graph) {
			out(g, do_(g, .And, is_zero(g, piece(g, x_(g), 1, 3)), is_zero(g, piece(g, y_(g), 4, 2))))
			out(g, do_(g, .And, is_zero(g, x_(g)), is_zero(g, y_(g))))
		}},
		{name = "not another operation", least = 8, codes = {.Or, .Xor, .Eq}, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, is_zero(g, piece(g, x_(g), 1, 3)), is_zero(g, piece(g, x_(g), 4, 2)))) }},
		{name = "not another operation before that", least = 8, codes = {.Or, .Xor, .Eq}, fires = never, make = proc(g: ^Graph) { out(g, do_(g, .And, is_zero(g, piece(g, x_(g), 1, 3)), do_(g, g.op, is_zero(g, piece(g, x_(g), 4, 2)), c_(g)))) }},
		{name = "not another question", least = 8, codes = {.Ne, .ULt, .ULe, .SLt, .SLe}, fires = never, make = proc(g: ^Graph) {
			out(g, do_(g, .And, is_zero(g, piece(g, x_(g), 1, 3)), do_(g, g.op, piece(g, x_(g), 4, 2), num(0, 2))))
			out(g, do_(g, .And, do_(g, g.op, piece(g, x_(g), 1, 3), num(0, 3)), is_zero(g, piece(g, x_(g), 4, 2))))
		}},
		{name = "not another number", least = 8, fires = never, make = proc(g: ^Graph) {
			out(g, do_(g, .And, is_zero(g, piece(g, x_(g), 1, 3)), do_(g, .Eq, piece(g, x_(g), 4, 2), num(1, 2))))
			out(g, do_(g, .And, do_(g, .Eq, piece(g, x_(g), 1, 3), piece(g, y_(g), 1, 3)), is_zero(g, piece(g, x_(g), 4, 2))))
		}},
		{name = "not other bits of x", least = 8, fires = never, make = proc(g: ^Graph) { out(g, do_(g, .And, is_zero(g, piece(g, x_(g), 1, 3)), piece(g, x_(g), 4, 1))) }},
	},
	.Carry_Of_Constants = {
		{name = "every carry of K +- L", codes = SUMS, constants = 2, fires = all_asked, make = proc(g: ^Graph) { ask_all(g, do_(g, g.op, k_(g), k_(g, 1))) }},
		{name = "every carry of K +- L with a carry in", codes = SUMS, constants = 2, fires = all_asked, make = proc(g: ^Graph) { ask_all(g, do_(g, g.op, k_(g), k_(g, 1), num(1))) }},
		{name = "the borrow of K - L", constants = 2, want = "0x1", make = proc(g: ^Graph) { out(g, do_(g, .Carry, sub(g, k_(g), k_(g, 1)), imm = u64(g.n))) }},
		{name = "not of x +- K or K +- x", codes = SUMS, constants = 1, fires = never, make = proc(g: ^Graph) {
			ask_all(g, do_(g, g.op, x_(g), k_(g)))
			ask_all(g, do_(g, g.op, k_(g), x_(g)))
		}},
		{name = "not with any carry in", codes = SUMS, constants = 2, fires = never, make = proc(g: ^Graph) { ask_all(g, do_(g, g.op, k_(g), k_(g, 1), c_(g))) }},
	},
	.Chain = {
		{name = "two parts", codes = SUMS, most = 32, make = proc(g: ^Graph) { out_parts(g, two_parts(g)) }},
		{name = "x:p + y:q", most = 32, want = "add(concat(x, p), concat(y, q))[0:8], add(concat(x, p), concat(y, q))[8:8]", make = proc(g: ^Graph) { g.op = .Add; out_parts(g, two_parts(g)) }},
		{name = "x:p - y:q", most = 32, want = "sub(concat(x, p), concat(y, q))[0:8], sub(concat(x, p), concat(y, q))[8:8]", make = proc(g: ^Graph) { g.op = .Sub; out_parts(g, two_parts(g)) }},
		{name = "a carry in", codes = SUMS, most = 32, make = proc(g: ^Graph) { out_parts(g, two_parts(g, c_(g))) }},
		{name = "x:p + y:q + c", most = 32, want = "add(concat(x, p), concat(y, q), c)[0:8], add(concat(x, p), concat(y, q), c)[8:8]", make = proc(g: ^Graph) { g.op = .Add; out_parts(g, two_parts(g, c_(g))) }},
		// Every carry out of both, and both overflows.
		{name = "all questions", codes = SUMS, most = 32, make = proc(g: ^Graph) { for v in two_parts(g) do ask_all(g, v) }},
		{name = "all questions with a carry in", codes = SUMS, most = 32, make = proc(g: ^Graph) { for v in two_parts(g, c_(g)) do ask_all(g, v) }},
		{name = "all questions, 3 low bits", codes = SUMS, most = 61, make = proc(g: ^Graph) { for v in some_parts(g, {3, g.n}) do ask_all(g, v) }},
		{name = "all questions, 3 high bits", codes = SUMS, most = 61, make = proc(g: ^Graph) { for v in some_parts(g, {g.n, 3}) do ask_all(g, v) }},
		{name = "all questions, 1 low bit", codes = SUMS, most = 63, make = proc(g: ^Graph) { for v in some_parts(g, {1, g.n}, c_(g)) do ask_all(g, v) }},
		{name = "all questions, 1 high bit", codes = SUMS, most = 63, make = proc(g: ^Graph) { for v in some_parts(g, {g.n, 1}) do ask_all(g, v) }},
		{name = "all questions, three parts", codes = SUMS, most = 16, fires = twice, make = proc(g: ^Graph) { for v in some_parts(g, {g.n, g.n, g.n}) do ask_all(g, v) }},
		{name = "all questions, three widths", codes = SUMS, most = 32, fires = twice, make = proc(g: ^Graph) { for v in some_parts(g, {2, g.n, 1}) do ask_all(g, v) }},
		{name = "the questions of two parts", most = 32, least = 8, want = "carry8(add(concat(x, p), concat(y, q))), " +
			"xor(carry8(add(concat(x, p), concat(y, q))), carry7(add(concat(x, p), concat(y, q)))), carry12(add(concat(x, p), concat(y, q))), " +
			"carry16(add(concat(x, p), concat(y, q))), overflow(add(concat(x, p), concat(y, q)))", make = proc(g: ^Graph) {
			g.op = .Add
			v := two_parts(g)
			out(g, do_(g, .Carry, v[0], imm = u64(g.n)))
			out(g, do_(g, .Overflow, v[0]))
			out(g, do_(g, .Carry, v[1], imm = 4))
			out(g, do_(g, .Carry, v[1], imm = u64(g.n)))
			out(g, do_(g, .Overflow, v[1]))
		}},
		{name = "the same question many times", codes = SUMS, least = 8, most = 8, make = proc(g: ^Graph) { for v in two_parts(g) do for _ in 0 ..< 10 {
			out(g, do_(g, .Carry, v, imm = 2))
			out(g, do_(g, .Overflow, v))
		}}},
		// Each overflow of the low part needs three values, and both operands a new constant: the most that is ever made for one answer.
		{name = "many overflows, and constants to put together", least = 8, most = 16, codes = SUMS, make = proc(g: ^Graph) {
			wide := do_(g, .ZExt, x_(g), bits = 2 * g.n)
			low := do_(g, g.op, wide, do_(g, .Concat, y_(g), num(3, g.n)))
			for _ in 0 ..< 20 do out(g, do_(g, .Overflow, low))
			out(g, do_(g, .Overflow, do_(g, g.op, num(1, g.n), num(2, g.n), carry_of(g, low))))
		}},
		{name = "four parts", codes = SUMS, most = 16, fires = proc(g: ^Graph) -> int { return 3 }, make = proc(g: ^Graph) { out_parts(g, some_parts(g, {g.n, g.n, g.n, g.n})) }},
		{name = "eight parts, of which only the last is used", codes = SUMS, most = 8, fires = proc(g: ^Graph) -> int { return 7 }, make = proc(g: ^Graph) { out(g, some_parts(g, {g.n, g.n, g.n, g.n, g.n, g.n, g.n, g.n}, c_(g))[7]) }},
		{name = "more than 64 bits", codes = SUMS, least = 16, most = 16, fires = proc(g: ^Graph) -> int { return 4 }, make = proc(g: ^Graph) {
			for v in some_parts(g, {16, 16, 16, 16, 16, 16}) do ask_all(g, v)
		}},
		{name = "64 bits and one more", codes = SUMS, most = 63, make = proc(g: ^Graph) { out_parts(g, some_parts(g, {g.n, 64 - g.n, 1})) }},
		{name = "x:p + K:L", most = 32, constants = 2, want = "add(concat(x, p), 0x503)[0:8], add(concat(x, p), 0x503)[8:8]", make = proc(g: ^Graph) {
			low := add(g, x_(g), k_(g))
			out(g, low)
			out(g, add(g, p_(g), k_(g, 1), carry_of(g, low)))
		}},
		{name = "x - K:0:L", most = 16, constants = 2, fires = twice, want = "sub(concat(x, 0x0), 0x50003)[16:8]", make = proc(g: ^Graph) {
			v := sub(g, x_(g), k_(g))
			v = sub(g, num(0, g.n), num(0, g.n), carry_of(g, v))
			out(g, sub(g, num(0, g.n), k_(g, 1), carry_of(g, v)))
		}},
		{name = "zext x + y:0", most = 16, constants = 1, want = "add(concat(zext16(x), p), concat(y, 0x300))[16:8]", make = proc(g: ^Graph) {
			v := add(g, do_(g, .ZExt, x_(g), bits = 2 * g.n), do_(g, .ZExt, y_(g), bits = 2 * g.n))
			out(g, add(g, p_(g), k_(g), carry_of(g, v)))
		}},
		{name = "x and y in both parts", codes = SUMS, most = 32, make = proc(g: ^Graph) {
			low := do_(g, g.op, x_(g), y_(g))
			out_parts(g, {low, do_(g, g.op, y_(g), x_(g), carry_of(g, low))})
		}},
		{name = "an operand of the low part is the carry in", most = 32, make = proc(g: ^Graph) {
			low := add(g, x_(g), do_(g, .ZExt, c_(g), bits = g.n), c_(g))
			out_parts(g, {low, add(g, p_(g), q_(g), carry_of(g, low))})
		}, least = 2},
		{name = "a load and a store in between", codes = SUMS, least = 8, most = 8, make = proc(g: ^Graph) {
			low := do_(g, g.op, x_(g), y_(g))
			append(&g.now, ir.Op{code = .Store, space = 1, a = register(g, "sp", 16), b = low})
			out(g, do_(g, .Load, register(g, "sp", 16), bits = 8))
			out_parts(g, {low, do_(g, g.op, p_(g), q_(g), carry_of(g, low))})
		}},
		{name = "one low part of two high ones", codes = SUMS, most = 32, make = proc(g: ^Graph) {
			v := two_parts(g)
			for w in v do ask_all(g, w)
			ask_all(g, do_(g, g.op, q_(g), p_(g), carry_of(g, v[0])))
		}},
		{name = "one low part of two longer chains", codes = SUMS, most = 16, fires = proc(g: ^Graph) -> int { return 3 }, make = proc(g: ^Graph) {
			low := do_(g, g.op, x_(g), y_(g))
			for i in 0 ..< 2 {
				v := do_(g, g.op, p_(g), i == 0 ? x_(g) : q_(g), carry_of(g, low))
				out_parts(g, {v, do_(g, g.op, q_(g), y_(g), carry_of(g, v))})
			}
		}},
		{name = "one chain after the other", codes = SUMS, most = 32, fires = twice, make = proc(g: ^Graph) {
			v := two_parts(g)
			low := do_(g, g.op, v[0], x_(g))
			out_parts(g, {low, do_(g, g.op, v[1], y_(g), carry_of(g, low))})
		}},
		{name = "a late operand ends the chain, and starts the next one", codes = SUMS, most = 16, make = proc(g: ^Graph) {
			low := do_(g, g.op, x_(g), y_(g))
			v := do_(g, g.op, do_(g, .Not, p_(g)), x_(g), carry_of(g, low))
			out_parts(g, {low, v, do_(g, g.op, p_(g), q_(g), carry_of(g, v))})
		}},
		{name = "not with a late operand", codes = SUMS, most = 32, fires = never, make = proc(g: ^Graph) {
			for second in ([]bool{false, true}) {
				low := do_(g, g.op, x_(g), y_(g))
				late := do_(g, .Not, p_(g))
				out(g, do_(g, g.op, second ? q_(g) : late, second ? late : q_(g), carry_of(g, low)))
			}
		}},
		{name = "not with an operand that is loaded in between", codes = SUMS, least = 8, most = 8, fires = never, make = proc(g: ^Graph) {
			low := do_(g, g.op, x_(g), y_(g))
			out(g, do_(g, g.op, do_(g, .Load, register(g, "sp", 16), bits = 8), q_(g), carry_of(g, low)))
		}},
		{name = "not with the low part or what is made from it", codes = SUMS, most = 32, fires = never, make = proc(g: ^Graph) {
			low := do_(g, g.op, x_(g), y_(g))
			out(g, do_(g, g.op, low, q_(g), carry_of(g, low)))
			out(g, do_(g, g.op, q_(g), do_(g, .ZExt, carry_of(g, low), bits = g.n), carry_of(g, low)))
		}, least = 2},
		{name = "not in another block", codes = SUMS, most = 32, fires = never, make = proc(g: ^Graph) {
			low := do_(g, g.op, x_(g), y_(g))
			out(g, low)
			carry := out(g, carry_of(g, low))
			branch(g, 2, c_(g))
			out(g, do_(g, g.op, p_(g), q_(g), carry)) // on one side
			next_instruction(g)
			out(g, do_(g, g.op, q_(g), p_(g), carry)) // behind both
		}},
		{name = "not another carry", codes = SUMS, least = 2, most = 32, fires = never, make = proc(g: ^Graph) {
			low := do_(g, g.op, x_(g), y_(g))
			for i in 1 ..< u64(min(g.n, 6)) do out(g, do_(g, g.op, p_(g), q_(g), do_(g, .Carry, low, imm = i)))
			out(g, do_(g, g.op, p_(g), q_(g), do_(g, .Overflow, low)))
			out(g, do_(g, g.op, p_(g), q_(g), piece(g, low, u64(g.n) - 1, 1)))
			out(g, do_(g, g.op, p_(g), q_(g), do_(g, .ULt, low, x_(g))))
			out(g, do_(g, g.op, p_(g), q_(g), c_(g)))
			out(g, do_(g, g.op, p_(g), q_(g), num(1)))
			out(g, do_(g, g.op, p_(g), q_(g)))
		}},
		{name = "not the carry of the other operation", codes = SUMS, most = 32, fires = never, make = proc(g: ^Graph) { out(g, do_(g, other_sum(g), p_(g), q_(g), carry_of(g, do_(g, g.op, x_(g), y_(g))))) }},
		{name = "not a carry that is an operand", codes = SUMS, least = 2, most = 32, fires = never, make = proc(g: ^Graph) {
			low := do_(g, g.op, x_(g), y_(g))
			out(g, do_(g, g.op, p_(g), do_(g, .ZExt, carry_of(g, low), bits = g.n)))
		}},
		{name = "not more than 64 bits", codes = SUMS, fires = never, make = proc(g: ^Graph) { for v in some_parts(g, {65 - g.n, g.n}) do ask_all(g, v) }},
	},
	.Join_Phis = {
		{name = "a sum in a loop", codes = SUMS, most = 32, make = proc(g: ^Graph) {
			split(g, do_(g, g.op, x_y(g), wide_(g)), x_(g), y_(g))
			branch(g, 0, c_(g))
		}},
		{name = "a narrow high part", most = 61, make = proc(g: ^Graph) {
			z := register(g, "z", 3)
			split(g, add(g, do_(g, .Concat, x_(g), z), register(g, "w", g.n + 3)), x_(g), z)
			branch(g, 0, c_(g))
		}},
		{name = "a narrow low part", most = 61, make = proc(g: ^Graph) {
			z := register(g, "z", 3)
			split(g, add(g, do_(g, .Concat, z, x_(g)), register(g, "w", g.n + 3)), z, x_(g))
			branch(g, 0, c_(g))
		}},
		{name = "behind two ways", most = 32, make = proc(g: ^Graph) {
			branch(g, 2, c_(g))
			split(g, wide_(g), x_(g), y_(g))
			next_instruction(g)
			out(g, x_y(g))
		}},
		{name = "behind three ways, two of them with constants", most = 32, constants = 2, make = proc(g: ^Graph) {
			set(g, x_(g), k_(g))
			set(g, y_(g), k_(g, 1))
			branch(g, 3, c_(g))
			set(g, x_(g), num(0, g.n))
			set(g, y_(g), num(1, g.n))
			branch(g, 3, register(g, "d", 1))
			split(g, wide_(g), x_(g), y_(g))
			next_instruction(g)
			out(g, x_y(g))
		}},
		// The most that is ever made for one answer: a constant for the high end on each of many ways but one.
		{name = "constants at the high end of both", least = 8, most = 16, make = proc(g: ^Graph) {
			WAYS :: 9
			low := register(g, "low", 2 * g.n)
			for i in 0 ..< u64(WAYS) {
				set(g, low, do_(g, .Concat, x_(g), num(3 + i, g.n)))
				set(g, y_(g), num(1 + i, g.n))
				branch(g, WAYS + 1, c_(g))
			}
			split(g, register(g, "w", 3 * g.n), low, y_(g))
			next_instruction(g)
			out(g, do_(g, .Concat, low, y_(g)))
		}},
		{name = "a branch whose both ways lead there", most = 32, make = proc(g: ^Graph) {
			branch(g, 2, c_(g))
			split(g, wide_(g), x_(g), y_(g))
			branch(g, 2, register(g, "d", 1))
			out(g, x_y(g))
		}},
		{name = "each way brings pieces, of the low, the middle or the high bits", most = 16, make = proc(g: ^Graph) {
			all := register(g, "all", 4 * g.n)
			branch(g, 2, c_(g))
			split(g, all, x_(g), y_(g))
			branch(g, 4, register(g, "d", 1))
			split(g, piece(g, all, 2 * u64(g.n), 2 * g.n), x_(g), y_(g))
			branch(g, 4, register(g, "d", 1))
			split(g, piece(g, all, u64(g.n), 2 * g.n), x_(g), y_(g))
			next_instruction(g)
			out(g, x_y(g))
		}},
		{name = "a loop where nothing changes on one way", most = 32, make = proc(g: ^Graph) {
			out(g, x_y(g))
			branch(g, 0, c_(g))
			split(g, add(g, x_y(g), wide_(g)), x_(g), y_(g))
			branch(g, 0, register(g, "d", 1))
		}},
		{name = "they change places in a loop", most = 32, make = proc(g: ^Graph) {
			split(g, wide_(g), x_(g), y_(g))
			next_instruction(g)
			out(g, x_y(g))
			x := kept(g, x_(g))
			set(g, x_(g), y_(g))
			set(g, y_(g), x)
			branch(g, 1, c_(g))
		}},
		{name = "loops inside of each other", most = 32, fires = twice, make = proc(g: ^Graph) {
			out(g, x_y(g))
			set(g, p_(g), x_(g))
			set(g, q_(g), y_(g))
			next_instruction(g)
			out(g, do_(g, .Concat, p_(g), q_(g)))
			set(g, x_(g), p_(g))
			set(g, y_(g), q_(g))
			set(g, p_(g), do_(g, .Not, p_(g)))
			set(g, q_(g), do_(g, .Neg, q_(g)))
			branch(g, 1, c_(g))
			branch(g, 0, register(g, "d", 1))
		}},
		{name = "one of two pairs with x", most = 32, make = proc(g: ^Graph) {
			branch(g, 2, c_(g))
			split(g, wide_(g), x_(g), y_(g))
			set(g, p_(g), y_(g))
			next_instruction(g)
			out(g, x_y(g))
			out(g, do_(g, .Concat, x_(g), p_(g)))
		}},
		{name = "one pair of three in a row", most = 21, make = proc(g: ^Graph) {
			branch(g, 2, c_(g))
			split(g, register(g, "w", 3 * g.n), x_(g), y_(g), p_(g))
			next_instruction(g)
			out(g, x_y(g))
			out(g, do_(g, .Concat, y_(g), p_(g)))
		}},
		{name = "three parts", most = 21, fires = twice, make = proc(g: ^Graph) {
			split(g, add(g, do_(g, .Concat, x_y(g), p_(g)), register(g, "w", 3 * g.n)), x_(g), y_(g), p_(g))
			branch(g, 0, c_(g))
		}},
		// The phi of both high parts and x are the next pair only once Join_Pieces has made one piece of what is put together for it.
		{name = "three parts from the high end", most = 21, make = proc(g: ^Graph) {
			split(g, add(g, do_(g, .Concat, x_(g), do_(g, .Concat, y_(g), p_(g))), register(g, "w", 3 * g.n)), x_(g), y_(g), p_(g))
			branch(g, 0, c_(g))
		}},
		{name = "put together at several places, and the parts are used", most = 32, make = proc(g: ^Graph) {
			split(g, wide_(g), x_(g), y_(g))
			branch(g, 2, c_(g))
			split(g, add(g, x_y(g), wide_(g)), x_(g), y_(g))
			next_instruction(g)
			out(g, x_y(g))
			out(g, x_(g))
			branch(g, 4, register(g, "d", 1))
			out(g, x_y(g))
			next_instruction(g)
			out(g, x_y(g))
			out(g, y_(g))
		}},
		{name = "not two values", most = 32, fires = never, make = proc(g: ^Graph) {
			branch(g, 2, c_(g))
			set(g, x_(g), piece(g, wide_(g), 0, g.n))
			set(g, y_(g), piece(g, wide_(g, "v"), u64(g.n), g.n))
			next_instruction(g)
			out(g, x_y(g))
		}},
		{name = "not the other way round, or the same bits twice", most = 32, fires = never, make = proc(g: ^Graph) {
			branch(g, 3, c_(g))
			split(g, wide_(g), y_(g), x_(g))
			branch(g, 3, register(g, "d", 1))
			set(g, x_(g), piece(g, wide_(g), 0, g.n))
			set(g, y_(g), piece(g, wide_(g), 0, g.n))
			next_instruction(g)
			out(g, x_y(g))
		}},
		{name = "not with bits in between", most = 21, fires = never, make = proc(g: ^Graph) {
			branch(g, 2, c_(g))
			split(g, register(g, "w", 3 * g.n), x_(g), p_(g), y_(g))
			next_instruction(g)
			out(g, x_y(g))
		}},
		{name = "not of constants, or what else the operations are made from", most = 32, constants = 2, fires = never, make = proc(g: ^Graph) {
			set(g, x_(g), k_(g))
			set(g, y_(g), k_(g, 1))
			branch(g, 3, c_(g))
			set(g, x_(g), do_(g, .Not, p_(g)))
			set(g, y_(g), do_(g, .Not, p_(g)))
			branch(g, 3, register(g, "d", 1))
			set(g, x_(g), num(0, g.n))
			set(g, y_(g), num(0, g.n))
			next_instruction(g)
			out(g, x_y(g))
		}},
		{name = "not x with itself", most = 32, fires = never, make = proc(g: ^Graph) {
			branch(g, 2, c_(g))
			split(g, wide_(g), x_(g), y_(g))
			next_instruction(g)
			out(g, do_(g, .Concat, x_(g), x_(g)))
		}},
		{name = "not x with itself in loops inside of each other", most = 32, fires = never, make = proc(g: ^Graph) {
			out(g, do_(g, .Concat, x_(g), x_(g)))
			set(g, p_(g), x_(g))
			next_instruction(g)
			out(g, do_(g, .Concat, p_(g), p_(g)))
			set(g, x_(g), p_(g))
			set(g, p_(g), do_(g, .Not, p_(g)))
			branch(g, 1, c_(g))
			branch(g, 0, register(g, "d", 1))
		}},
		{name = "not if both get the same number", most = 32, fires = never, make = proc(g: ^Graph) {
			out(g, x_y(g))
			next_instruction(g)
			out(g, do_(g, .Concat, p_(g), p_(g)))
			set(g, x_(g), p_(g))
			set(g, y_(g), p_(g))
			set(g, p_(g), do_(g, .Not, p_(g)))
			branch(g, 1, c_(g))
			branch(g, 0, register(g, "d", 1))
		}},
		// The arguments are two phis with a concat, but one of them is x or y.
		{name = "not if x stays and y becomes another number", most = 32, fires = never, make = proc(g: ^Graph) {
			out(g, x_y(g))
			out(g, do_(g, .Concat, x_(g), p_(g)))
			set(g, y_(g), p_(g))
			set(g, p_(g), do_(g, .Not, p_(g)))
			branch(g, 0, c_(g))
			set(g, x_(g), do_(g, .Not, x_(g))) // or it would be no phi
			branch(g, 0, register(g, "d", 1))
		}},
		{name = "not if y stays and x becomes another number", most = 32, fires = never, make = proc(g: ^Graph) {
			out(g, x_y(g))
			out(g, do_(g, .Concat, p_(g), y_(g)))
			set(g, x_(g), p_(g))
			set(g, p_(g), do_(g, .Not, p_(g)))
			branch(g, 0, c_(g))
			set(g, y_(g), do_(g, .Not, y_(g)))
			branch(g, 0, register(g, "d", 1))
		}},
		{name = "not if y gets x, and x another number", most = 32, fires = never, make = proc(g: ^Graph) {
			out(g, x_y(g))
			out(g, do_(g, .Concat, p_(g), x_(g)))
			set(g, y_(g), x_(g))
			set(g, x_(g), p_(g))
			set(g, p_(g), do_(g, .Not, p_(g)))
			branch(g, 0, c_(g))
		}},
		{name = "not phis of two blocks", most = 32, fires = never, make = proc(g: ^Graph) {
			branch(g, 2, c_(g))
			set(g, x_(g), piece(g, wide_(g), 0, g.n))
			branch(g, 4, register(g, "d", 1))
			set(g, y_(g), piece(g, wide_(g), u64(g.n), g.n))
			next_instruction(g)
			out(g, x_y(g))
		}},
		{name = "not a phi with something else", most = 32, fires = never, make = proc(g: ^Graph) {
			branch(g, 2, c_(g))
			split(g, wide_(g), x_(g), y_(g))
			next_instruction(g)
			for v in ([]V{p_(g), do_(g, .Not, y_(g)), num(1, g.n)}) {
				out(g, do_(g, .Concat, x_(g), v))
				out(g, do_(g, .Concat, v, y_(g)))
			}
		}},
		// As in "loops inside of each other", but the bytes of the inner one are never together, or not in this order.
		{name = "not if the inner loop has two numbers", most = 32, fires = never, make = proc(g: ^Graph) {
			out(g, x_y(g))
			set(g, p_(g), x_(g))
			set(g, q_(g), y_(g))
			next_instruction(g)
			out(g, do_(g, .Concat, q_(g), p_(g)))
			out(g, do_(g, .Xor, p_(g), q_(g)))
			set(g, x_(g), p_(g))
			set(g, y_(g), q_(g))
			set(g, p_(g), do_(g, .Not, p_(g)))
			set(g, q_(g), do_(g, .Neg, q_(g)))
			branch(g, 1, c_(g))
			branch(g, 0, register(g, "d", 1))
		}},
		{name = "not if they only change places, though both pairs are there", most = 32, fires = never, make = proc(g: ^Graph) {
			out(g, x_y(g))
			out(g, do_(g, .Concat, y_(g), x_(g)))
			x := kept(g, x_(g))
			set(g, x_(g), y_(g))
			set(g, y_(g), x)
			branch(g, 0, c_(g))
		}},
		{name = "not if each only gets the next one", most = 32, fires = never, make = proc(g: ^Graph) {
			out(g, x_y(g))
			out(g, do_(g, .Concat, y_(g), p_(g)))
			set(g, x_(g), y_(g))
			set(g, y_(g), p_(g))
			set(g, p_(g), do_(g, .Not, p_(g)))
			branch(g, 0, c_(g))
		}},
	},
	.Carry_Of_Zeros = {
		{name = "every carry of x +- K", codes = SUMS, constants = 1, make = proc(g: ^Graph) { ask_all(g, do_(g, g.op, x_(g), k_(g))) }, fires = proc(g: ^Graph) -> int {
			n := g.k[0] == 0 && g.n > 1 ? 1 : 0
			for i in 1 ..= u64(g.n) do if is_asked(g.n, i) && g.k[0] & ir.mask(u8(i)) == 0 do n += 1
			return n
		}},
		{name = "x + 0", want = "x, 0x0", make = proc(g: ^Graph) { out(g, x_(g)); out(g, do_(g, .Carry, add(g, x_(g), num(0, g.n)), imm = u64(g.n))) }},
		{name = "not with a carry in", codes = SUMS, fires = never, make = proc(g: ^Graph) { for c in ([]V{c_(g), num(1)}) do ask_all(g, do_(g, g.op, x_(g), num(0, g.n), c)) }},
		{name = "not of K +- x or x +- y", codes = SUMS, constants = 1, fires = never, make = proc(g: ^Graph) {
			ask_all(g, do_(g, g.op, k_(g), x_(g)))
			ask_all(g, do_(g, g.op, x_(g), y_(g)))
		}},
	},
	.Equal_Difference = {
		{name = "x - y op 0", codes = {.Eq, .Ne}, make = proc(g: ^Graph) { out(g, do_(g, g.op, sub(g, x_(g), y_(g)), num(0, g.n))) }},
		{name = "x - y == 0 and x - y != 0", want = "eq(x, y), ne(x, y)", fires = twice, make = proc(g: ^Graph) {
			for code in COMPARISONS[:2] do out(g, do_(g, code, sub(g, x_(g), y_(g)), num(0, g.n)))
		}},
		{name = "x - K op 0", codes = {.Eq, .Ne}, constants = 1, make = proc(g: ^Graph) { out(g, do_(g, g.op, sub(g, x_(g), k_(g)), num(0, g.n))) }},
		{name = "x + K op 0", codes = {.Eq, .Ne}, constants = 1, make = proc(g: ^Graph) { out(g, do_(g, g.op, add(g, x_(g), k_(g)), num(0, g.n))) }},
		{name = "K - y op 0", codes = {.Eq, .Ne}, constants = 1, make = proc(g: ^Graph) { out(g, do_(g, g.op, sub(g, k_(g), y_(g)), num(0, g.n))) }},
		{name = "with a constant", constants = 1, want = "eq(x, 0x3), eq(x, 0xfd), eq(0x3, x)",
			fires = proc(g: ^Graph) -> int { return 3 }, make = proc(g: ^Graph) {
			for v in ([]V{sub(g, x_(g), k_(g)), add(g, x_(g), k_(g)), sub(g, k_(g), x_(g))}) do out(g, is_zero(g, v))
		}},
		{name = "the difference is used, too", want = "eq(x, y), sub(x, y)", make = proc(g: ^Graph) {
			difference := sub(g, x_(g), y_(g))
			out(g, is_zero(g, difference))
			out(g, difference)
		}},
		{name = "all other questions stay", codes = {.Eq, .Ne}, make = proc(g: ^Graph) {
			difference := sub(g, x_(g), y_(g))
			ask_all(g, difference)
			out(g, do_(g, g.op, difference, num(0, g.n)))
			if g.n > 1 do out(g, piece(g, difference, u64(g.n) - 1, 1))
		}},
		{name = "of an Undefined", make = proc(g: ^Graph) {
			u := do_(g, .Undefined, bits = g.n)
			out(g, u)
			out(g, is_zero(g, sub(g, u, y_(g))))
		}},
		{name = "in a later block, where x and y are others", make = proc(g: ^Graph) {
			set(g, p_(g), sub(g, x_(g), y_(g)))
			set(g, x_(g), do_(g, .Not, x_(g)))
			set(g, y_(g), x_(g))
			branch(g, 2, c_(g))
			set(g, y_(g), num(1, g.n))
			next_instruction(g)
			out(g, is_zero(g, p_(g)))
		}},
		{name = "not with a borrow in", codes = {.Eq, .Ne}, constants = 1, fires = never, make = proc(g: ^Graph) {
			for c in ([]V{c_(g), num(0), num(1)}) {
				for sum in ([]V{sub(g, x_(g), y_(g), c), sub(g, x_(g), k_(g), c), add(g, x_(g), k_(g), c)}) do out(g, do_(g, g.op, sum, num(0, g.n)))
			}
		}},
		{name = "x - y == K only for 0", codes = {.Eq, .Ne}, constants = 1,
			fires = proc(g: ^Graph) -> int { return g.k[0] == 0 ? 2 : 0 }, make = proc(g: ^Graph) {
			out(g, do_(g, g.op, sub(g, x_(g), y_(g)), k_(g)))
			out(g, do_(g, g.op, add(g, x_(g), num(1, g.n)), k_(g)))
		}},
		{name = "not x + y == 0", codes = {.Eq, .Ne}, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, add(g, x_(g), y_(g)), num(0, g.n))) }},
		{name = "not K + x == 0", codes = {.Eq, .Ne}, constants = 1, fires = never, make = proc(g: ^Graph) { // before Order
			out(g, do_(g, g.op, add(g, k_(g), x_(g)), num(0, g.n)))
		}},
		{name = "not x - y == z", codes = {.Eq, .Ne}, fires = never, make = proc(g: ^Graph) { out(g, do_(g, g.op, sub(g, x_(g), y_(g)), p_(g))) }},
		{name = "not less than 0", codes = {.ULt, .ULe, .SLt, .SLe, .Xor, .Or}, fires = never, make = proc(g: ^Graph) {
			out(g, do_(g, g.op, sub(g, x_(g), y_(g)), num(0, g.n)))
		}},
		{name = "not x op y == 0", codes = {.Xor, .And, .Or, .Mul}, constants = 1, fires = never, make = proc(g: ^Graph) {
			for y in ([]V{y_(g), k_(g)}) do out(g, is_zero(g, do_(g, g.op, x_(g), y)))
		}},
		{name = "not a piece of the difference", least = 2, fires = never, make = proc(g: ^Graph) {
			difference := sub(g, x_(g), y_(g))
			out(g, is_zero(g, piece(g, difference, 0, g.n - 1)))
			out(g, is_zero(g, piece(g, difference, 1, g.n - 1)))
		}},
	},
	.Unsigned_Less = {
		{name = "the borrow of x - y", want = "ult(x, y)", make = proc(g: ^Graph) { out(g, carry_of(g, sub(g, x_(g), y_(g)))) }},
		{name = "with a constant", constants = 1, want = "ult(x, 0x3), ult(0x3, x)", fires = twice, make = proc(g: ^Graph) {
			out(g, carry_of(g, sub(g, x_(g), k_(g))))
			out(g, carry_of(g, sub(g, k_(g), x_(g))))
		}},
		{name = "all that asks", make = proc(g: ^Graph) { // but only one is out of all bits
			difference := sub(g, x_(g), y_(g))
			out(g, difference)
			ask_all(g, difference)
			out(g, is_zero(g, difference))
		}},
		{name = "x - x", make = proc(g: ^Graph) { out(g, carry_of(g, sub(g, x_(g), x_(g)))) }},
		{name = "of an Undefined", make = proc(g: ^Graph) {
			u := do_(g, .Undefined, bits = g.n)
			out(g, u)
			out(g, carry_of(g, sub(g, u, y_(g))))
		}},
		{name = "not a borrow from inside", least = 2, fires = never, make = proc(g: ^Graph) {
			difference := sub(g, x_(g), y_(g))
			for i in 1 ..< u64(g.n) do if is_asked(g.n, i) do out(g, do_(g, .Carry, difference, imm = i))
			out(g, do_(g, .Overflow, difference))
		}},
		{name = "not with a borrow in", constants = 1, fires = never, make = proc(g: ^Graph) {
			for c in ([]V{c_(g), num(0), num(1)}) do for y in ([]V{y_(g), k_(g)}) do out(g, carry_of(g, sub(g, x_(g), y, c)))
		}},
		{name = "not the carry of a sum", constants = 1, fires = never, make = proc(g: ^Graph) {
			for y in ([]V{y_(g), k_(g)}) do out(g, carry_of(g, add(g, x_(g), y)))
		}},
	},
	.Signed_Less = {
		{name = "the sign of x - y ^ its overflow", least = 2, want = "slt(x, y), slt(x, y)", fires = twice, make = proc(g: ^Graph) {
			difference := sub(g, x_(g), y_(g))
			sign, overflow := piece(g, difference, u64(g.n) - 1, 1), do_(g, .Overflow, difference)
			out(g, do_(g, .Xor, sign, overflow))
			out(g, do_(g, .Xor, overflow, sign))
		}},
		{name = "with a constant", least = 2, constants = 1, want = "slt(x, 0x3), slt(0x3, x)", fires = twice, make = proc(g: ^Graph) {
			for v in ([]V{sub(g, x_(g), k_(g)), sub(g, k_(g), x_(g))}) do out(g, do_(g, .Xor, piece(g, v, u64(g.n) - 1, 1), do_(g, .Overflow, v)))
		}},
		{name = "all that asks", least = 2, make = proc(g: ^Graph) {
			difference := sub(g, x_(g), y_(g))
			sign, overflow := piece(g, difference, u64(g.n) - 1, 1), do_(g, .Overflow, difference)
			for v in ([]V{difference, sign, overflow, do_(g, .Xor, sign, overflow), is_zero(g, difference)}) do out(g, v)
			ask_all(g, difference)
		}},
		{name = "not of a sum", least = 2, constants = 1, fires = never, make = proc(g: ^Graph) {
			for y in ([]V{y_(g), k_(g)}) {
				sum := add(g, x_(g), y)
				out(g, do_(g, .Xor, piece(g, sum, u64(g.n) - 1, 1), do_(g, .Overflow, sum)))
			}
		}},
		{name = "not with a borrow in", least = 2, constants = 1, fires = never, make = proc(g: ^Graph) {
			for c in ([]V{c_(g), num(0), num(1)}) do for y in ([]V{y_(g), k_(g)}) {
				difference := sub(g, x_(g), y, c)
				out(g, do_(g, .Xor, piece(g, difference, u64(g.n) - 1, 1), do_(g, .Overflow, difference)))
			}
		}},
		{name = "not with another bit", least = 2, fires = never, make = proc(g: ^Graph) {
			difference := sub(g, x_(g), y_(g))
			for i in 0 ..< u64(g.n) - 1 do if i < 2 || i + 3 > u64(g.n) do out(g, do_(g, .Xor, piece(g, difference, i, 1), do_(g, .Overflow, difference)))
		}},
		{name = "not of two differences", least = 2, fires = never, make = proc(g: ^Graph) {
			a, b := sub(g, x_(g), y_(g)), sub(g, y_(g), x_(g))
			out(g, do_(g, .Xor, piece(g, a, u64(g.n) - 1, 1), do_(g, .Overflow, b)))
			out(g, do_(g, .Xor, do_(g, .Overflow, a), piece(g, b, u64(g.n) - 1, 1)))
			out(g, do_(g, .Xor, piece(g, x_(g), u64(g.n) - 1, 1), do_(g, .Overflow, a)))
		}},
		{name = "not something else for one of them", least = 2, fires = never, make = proc(g: ^Graph) {
			difference := sub(g, x_(g), y_(g))
			sign, overflow := piece(g, difference, u64(g.n) - 1, 1), do_(g, .Overflow, difference)
			for v in ([]V{c_(g), carry_of(g, difference), is_zero(g, difference), sign}) do out(g, do_(g, .Xor, v, sign))
			for v in ([]V{c_(g), carry_of(g, difference), is_zero(g, difference), overflow}) do out(g, do_(g, .Xor, overflow, v))
		}},
		{name = "not another operation on them", least = 2, codes = {.And, .Or, .Eq, .Ne, .Add}, fires = never, make = proc(g: ^Graph) {
			difference := sub(g, x_(g), y_(g))
			out(g, do_(g, g.op, piece(g, difference, u64(g.n) - 1, 1), do_(g, .Overflow, difference)))
		}},
	},
	.Not_Compare = {
		{name = "not(x op y)", codes = COMPARISONS, make = proc(g: ^Graph) { out(g, do_(g, .Not, do_(g, g.op, x_(g), y_(g)))) }},
		{name = "not(x op K) and not(K op x)", codes = COMPARISONS, constants = 1, fires = twice, make = proc(g: ^Graph) {
			out(g, do_(g, .Not, do_(g, g.op, x_(g), k_(g))))
			out(g, do_(g, .Not, do_(g, g.op, k_(g), x_(g))))
		}},
		{name = "each of them", want = "ne(x, y), eq(x, y), ule(y, x), ult(y, x), sle(y, x), slt(y, x)",
			fires = proc(g: ^Graph) -> int { return 6 }, make = proc(g: ^Graph) {
			for code in COMPARISONS do out(g, do_(g, .Not, do_(g, code, x_(g), y_(g))))
		}},
		{name = "the comparison is used, too", want = "ult(x, y), ule(y, x)", make = proc(g: ^Graph) {
			less := do_(g, .ULt, x_(g), y_(g))
			out(g, less)
			out(g, do_(g, .Not, less))
		}},
		{name = "not not (x op y)", codes = COMPARISONS, fires = twice, make = proc(g: ^Graph) {
			out(g, do_(g, .Not, do_(g, .Not, do_(g, g.op, x_(g), y_(g)))))
		}},
		{name = "not of something else", codes = {.And, .Or, .Xor, .Add, .Sub}, fires = never, make = proc(g: ^Graph) {
			out(g, do_(g, .Not, do_(g, g.op, x_(g), y_(g))))
			out(g, do_(g, .Not, c_(g)))
			out(g, do_(g, .Not, piece(g, x_(g), 0, 1)))
			out(g, do_(g, .Not, do_(g, .Carry, do_(g, .Sub, x_(g), y_(g)), imm = 1)))
			out(g, do_(g, .Not, do_(g, g.op, c_(g), do_(g, .ULt, x_(g), y_(g)))))
		}},
		{name = "not another operation on it", codes = COMPARISONS, fires = never, make = proc(g: ^Graph) {
			out(g, do_(g, .Neg, do_(g, g.op, x_(g), y_(g))))
		}},
	},
	.Less_Or_Equal = {
		{name = "in any order", codes = {.ULt, .SLt}, fires = proc(g: ^Graph) -> int { return 4 }, make = proc(g: ^Graph) {
			for i in 0 ..< 4 {
				less := do_(g, g.op, x_(g), y_(g))
				equal := i & 1 == 0 ? do_(g, .Eq, x_(g), y_(g)) : do_(g, .Eq, y_(g), x_(g))
				out(g, i & 2 == 0 ? do_(g, .Or, less, equal) : do_(g, .Or, equal, less))
			}
		}},
		{name = "both of them", want = "ule(x, y), sle(x, y)", fires = twice, make = proc(g: ^Graph) {
			for code in ([]ir.Op_Code{.ULt, .SLt}) do out(g, do_(g, .Or, do_(g, .Eq, y_(g), x_(g)), do_(g, code, x_(g), y_(g))))
		}},
		{name = "with a constant", codes = {.ULt, .SLt}, constants = 1, fires = twice, make = proc(g: ^Graph) {
			out(g, do_(g, .Or, do_(g, g.op, x_(g), k_(g)), do_(g, .Eq, x_(g), k_(g))))
			out(g, do_(g, .Or, do_(g, g.op, k_(g), x_(g)), do_(g, .Eq, x_(g), k_(g))))
		}},
		{name = "each result is used", want = "ult(x, y), eq(x, y), ule(x, y)", make = proc(g: ^Graph) {
			less, equal := do_(g, .ULt, x_(g), y_(g)), do_(g, .Eq, x_(g), y_(g))
			for v in ([]V{less, equal, do_(g, .Or, less, equal)}) do out(g, v)
		}},
		{name = "not of other values", codes = {.ULt, .SLt}, constants = 1, fires = never, make = proc(g: ^Graph) {
			less := do_(g, g.op, x_(g), y_(g))
			x, y, p, k := x_(g), y_(g), p_(g), k_(g)
			for pair in ([][2]V{{x, p}, {p, y}, {y, p}, {p, x}, {x, x}, {y, y}, {x, k}, {k, y}}) {
				out(g, do_(g, .Or, less, do_(g, .Eq, pair[0], pair[1])))
				out(g, do_(g, .Or, do_(g, .Eq, pair[0], pair[1]), less))
			}
		}},
		{name = "not another comparison for the first", codes = {.ULe, .SLe, .Ne, .Eq}, fires = never, make = proc(g: ^Graph) {
			out(g, do_(g, .Or, do_(g, g.op, x_(g), y_(g)), do_(g, .Eq, x_(g), y_(g))))
			out(g, do_(g, .Or, do_(g, .Eq, x_(g), y_(g)), do_(g, g.op, x_(g), y_(g))))
		}},
		{name = "not another comparison for the second", codes = {.ULe, .SLe, .Ne, .ULt, .SLt}, fires = never, make = proc(g: ^Graph) {
			out(g, do_(g, .Or, do_(g, .ULt, x_(g), y_(g)), do_(g, g.op, x_(g), y_(g))))
			out(g, do_(g, .Or, do_(g, .SLt, x_(g), y_(g)), c_(g)))
		}},
		{name = "not another operation on them", codes = {.And, .Xor, .Eq}, fires = never, make = proc(g: ^Graph) {
			for less in ([]ir.Op_Code{.ULt, .SLt}) do out(g, do_(g, g.op, do_(g, less, x_(g), y_(g)), do_(g, .Eq, x_(g), y_(g))))
		}},
	},
}

// --- computing ----------------------------------------------------------------------------------

@(private = "file")
random_value :: proc(bits: u8) -> u64 {
	v := rand.uint64()
	switch rand.int_max(6) {
	case 0: v %= 3
	case 1: v = ~(v % 3)
	case 2: v = (1 << (bits - 1)) - v % 3 + 1
	}
	return v & ir.mask(bits)
}

// The values of a function of one block. False if a division by 0 has ended it. What an Undefined is depends only on `seed` and its id.
@(private = "file")
compute_block :: proc(f: ^ssa.Function, env: []u64, seed: u64) -> bool {
	for id in f.blocks[0].values {
		v := &f.values[id]
		if v.kind != .Op do continue
		if v.code == .Undefined {
			env[id] = oracle_mix(seed ~ u64(id)) & ir.mask(v.bits)
			continue
		}
		err: ir.Exec_Error
		env[id], err = ssa.compute(nil, f, env, id)
		if err != .None do return false
	}
	return true
}

// Whether both forms are one block without memory accesses, so that `compute_block` can compute them.
@(private = "file")
is_simple :: proc(f: ^ssa.Function) -> bool {
	if len(f.blocks) != 1 || len(f.blocks[0].phis) > 0 do return false
	for id in f.blocks[0].values do if v := f.values[id]; v.kind == .Op && (v.code == .Load || v.code == .Store) do return false
	return true
}

// The entry values that something uses in the plain form.
@(private = "file")
inputs_of :: proc(f: ^ssa.Function) -> []ssa.Value_Id {
	list := make([dynamic]ssa.Value_Id, context.temp_allocator)
	for v, i in f.values do if v.kind == .Entry && v.type == .Bits {
		used := false
		for use := v.users; use != 0; use = f.uses[use].next {
			_, _, by_value := ssa.user_value(f.uses[use].user)
			used ||= by_value
		}
		if used do append(&list, ssa.Value_Id(i))
	}
	return list[:]
}

// Computes both forms and compares all that `same_effects` has left to compare, for all inputs, if these have at most
// 17 bits together and there are at most `all`, or 2048. Else it is done for `random` ones and all combinations of those at the
// edges, if these are not more than `most_edges`. "" if they agree.
@(private = "file")
compare_computed :: proc(plain, simplified: ^ssa.Function, checks: []Form_Check, all, random: int, near: []u64, most_edges := max(int)) -> (difference: string, count: int) {
	inputs := inputs_of(plain)
	env: [Ssa_Version][]u64
	env[.Plain], env[.Simplified] = make([]u64, len(plain.values), context.temp_allocator), make([]u64, len(simplified.values), context.temp_allocator)
	compare :: proc(plain, simplified: ^ssa.Function, env: ^[Ssa_Version][]u64, checks: []Form_Check, inputs: []ssa.Value_Id, seed: u64) -> string {
		for id in inputs do env[.Simplified][id] = env[.Plain][id]
		if a, b := compute_block(plain, env[.Plain], seed), compute_block(simplified, env[.Simplified], seed); a != b do return "only one of them divides by 0"
		else if !a do return ""
		for c in checks {
			got, want := check_bits(simplified, env[.Simplified], c, .Simplified), check_bits(plain, env[.Plain], c, .Plain)
			if got == want do continue
			text := difference_text(simplified, 0, c, got, want)
			for id in inputs do text = fmt.tprintf("%s, %s = 0x%x", text, value_text(plain, id), env[.Plain][id])
			return text
		}
		return ""
	}

	total := 0
	for id in inputs do total += int(plain.values[id].bits)
	if total <= 17 && 1 << uint(total) <= max(all, 2048) {
		for n in 0 ..< u64(1) << uint(total) {
			rest := n
			for id in inputs {
				bits := plain.values[id].bits
				env[.Plain][id] = rest & ir.mask(bits)
				rest >>= bits
			}
			count += 1
			difference = compare(plain, simplified, &env, checks, inputs, n)
			if difference != "" do return
		}
		return
	}
	edges := make([][dynamic]u64, len(inputs), context.temp_allocator)
	combinations := 1
	for id, i in inputs {
		edges[i] = make([dynamic]u64, context.temp_allocator)
		bits := plain.values[id].bits
		half := u64(1) << (bits - 1)
		put :: proc(list: ^[dynamic]u64, v: u64, bits: u8) { if w := v & ir.mask(bits); !slice.contains(list[:], w) do append(list, w) }
		for v in ([]u64{0, 1, 2, ~u64(0), ~u64(1), half, half - 1}) do put(&edges[i], v, bits)
		// With more inputs that would be too many.
		if len(inputs) == 1 do for k in near do for v in ([]u64{k - 1, k, k + 1, -k - 1, -k, 1 - k}) do put(&edges[i], v, bits)
		combinations *= len(edges[i])
	}
	if combinations > most_edges do combinations = 0 // `most_edges` random ones then
	for n in 0 ..< (combinations == 0 ? most_edges : combinations) + random {
		rest := n
		for id, i in inputs {
			env[.Plain][id] = n < combinations ? edges[i][rest % len(edges[i])] : rand.int_max(2) == 0 ? rand.uint64() & ir.mask(plain.values[id].bits) : random_value(plain.values[id].bits)
			rest /= len(edges[i])
		}
		count += 1
		difference = compare(plain, simplified, &env, checks, inputs, u64(n))
		if difference != "" do return
	}
	return
}

// Whether `compare_ways` can compute it: only entry values, phis and operations without a memory.
@(private = "file")
has_no_effects :: proc(f: ^ssa.Function) -> bool {
	for v in f.values {
		#partial switch v.kind {
		case .Call, .Intrinsic, .Ordered_Write, .Result: return false
		case .Op: if v.code == .Load || v.code == .Store do return false
		}
	}
	return true
}

// Goes all ways through the first `BRANCHES` branches in both forms, whatever the conditions say, for all inputs if these have at most 10 bits
// together, else for 200 random ones. At the end of each block all is compared that `same_effects` has left to compare. "" if they agree.
@(private = "file")
compare_ways :: proc(plain, simplified: ^ssa.Function, checks: [][]Form_Check) -> (difference: string, count: int) {
	BRANCHES :: 4
	// All phis of a block get their values at once.
	run_block :: proc(f: ^ssa.Function, env, phis: []u64, block: ssa.Block_Id, edge: int, seed: u64) -> ir.Exec_Error {
		b := &f.blocks[block]
		for phi, i in b.phis {
			arg := ssa.args(f, phi)[edge]
			phis[i] = f.values[arg].kind == .Const ? f.values[arg].imm : env[arg]
		}
		for phi, i in b.phis do env[phi] = phis[i]
		for id in b.values do if v := &f.values[id]; v.kind == .Op {
			if v.code == .Undefined do env[id] = oracle_mix(seed ~ u64(id)) & ir.mask(v.bits)
			else do env[id] = ssa.compute(nil, f, env, id) or_return
		}
		return .None
	}
	inputs := inputs_of(plain)
	total := uint(0)
	phis := make([]u64, len(plain.values) + len(simplified.values), context.temp_allocator)
	for id in inputs do total += uint(plain.values[id].bits)
	env := [Ssa_Version][]u64{.Plain = make([]u64, len(plain.values), context.temp_allocator), .Simplified = make([]u64, len(simplified.values), context.temp_allocator)}
	for n in 0 ..< (total <= 10 ? u64(1) << total : 200) do for ways in 0 ..< u64(1) << BRANCHES {
		rest, way := n, ways
		for id in inputs {
			bits := plain.values[id].bits
			env[.Plain][id] = total <= 10 ? rest & ir.mask(bits) : random_value(bits)
			env[.Simplified][id] = env[.Plain][id]
			rest >>= bits
		}
		count += 1
		block, edge, branches := ssa.Block_Id(0), 0, 0
		for step in 0 ..< 20 {
			seed := n << 10 + u64(step)
			a, b := run_block(plain, env[.Plain], phis, block, edge, seed), run_block(simplified, env[.Simplified], phis, block, edge, seed)
			if a != b do return "only one of them divides by 0", count
			if a != .None do break
			for c in checks[block] {
				got, want := check_bits(simplified, env[.Simplified], c, .Simplified), check_bits(plain, env[.Plain], c, .Plain)
				if got != want do return fmt.tprintf("the way %b: %s", ways, difference_text(simplified, block, c, got, want)), count
			}
			succs := plain.blocks[block].term.succs[:]
			if len(succs) == 0 || (len(succs) > 1 && branches == BRANCHES) do break
			slot := 0
			if len(succs) > 1 {
				slot = int(way & 1)
				way >>= 1
				branches += 1
			}
			to := succs[slot]
			edge = 0
			for plain.blocks[to].preds[edge] != (ssa.Pred{block, u32(slot)}) do edge += 1
			block = to
		}
	}
	return
}

// --- running a case -----------------------------------------------------------------------------

// A value written out in full.
@(private = "file")
value_text :: proc(f: ^ssa.Function, id: ssa.Value_Id) -> string {
	v := f.values[id]
	#partial switch v.kind {
	case .Const: return fmt.tprintf("0x%x", v.imm)
	case .Entry: return v.type == .Bits ? f.arch.registers[f.vars[v.imm].reg].name : "memory"
	case .Op:
	case:        return "?"
	}
	args := make([dynamic]string, context.temp_allocator)
	for arg in ssa.args(f, id) do append(&args, value_text(f, arg))
	if v.code == .Extract do return fmt.tprintf("%s[%d:%d]", args[0], v.imm, v.bits)
	name := strings.to_lower(fmt.tprint(v.code), context.temp_allocator)
	if v.code == .ZExt || v.code == .SExt do name = fmt.tprintf("%s%d", name, v.bits)
	if v.code == .Carry do name = fmt.tprintf("%s%d", name, v.imm)
	return fmt.tprintf("%s(%s)", name, strings.join(args[:], ", ", context.temp_allocator))
}

// What the registers have at the end that `out` has made.
@(private = "file")
outputs_text :: proc(f: ^ssa.Function) -> string {
	list := make([dynamic]string, context.temp_allocator)
	for v, i in f.vars do if v.reg != arch.REG_NONE && f.arch.registers[v.reg].name[0] == 'o' {
		append(&list, value_text(f, f.blocks[len(f.blocks) - 1].term.args[i + 1])) // behind the target
	}
	return strings.join(list[:], ", ", context.temp_allocator)
}

@(private = "file")
expect_valid_each_time :: proc(t: ^testing.T, c: ^Made_Up) -> simplify.After_Rule {
	Seen :: struct {
		t: ^testing.T,
		c: ^Made_Up,
	}
	return {user = new_clone(Seen{t, c}, context.temp_allocator), call = proc(user: rawptr, f: ^ssa.Function, rule: int) {
		s := (^Seen)(user)
		ssa.edit_sync(f)
		made_up_valid(s.t, s.c)
	}}
}

// The origins, and both forms along random paths, for what is more than one block.
@(private = "file")
walk_made_up :: proc(plain, simplified: ^Made_Up, walk: ^Two_Forms_Walk, paths, max_blocks: int) -> string {
	if difference := compare_origins(plain.f, simplified.f); difference != "" do return difference
	forms: [Ssa_Version]Ssa_Functions
	defer for form in forms do delete(form.built)
	forms[.Plain].built[MADE_UP_START] = plain.f
	forms[.Simplified].built[MADE_UP_START] = simplified.f
	pair := Two_Forms{forms = &forms}
	defer two_forms_destroy(&pair)
	return walk_two_forms(&pair, walk, MADE_UP_START, paths, max_blocks)
}

@(private = "file")
Tally :: struct {
	functions, computed, bases: int,
}

@(private = "file")
run_case :: proc(t: ^testing.T, rule: simplify.Rule, c: Case, tally: ^Tally) -> bool {
	no_codes := []ir.Op_Code{.Invalid}
	codes := len(c.codes) > 0 ? c.codes : no_codes
	for n in ([]u8{1, 2, 3, 5, 8, 16, 32, 33, 64}) {
		if n < c.least || (c.most != 0 && n > c.most) do continue
		at_start := context.temp_allocator
		ks := make([dynamic][3]u64, at_start)
		all := Graph{n = n}
		if c.choose != nil {
			append(&ks, ..c.choose(&all))
		} else {
			// All of them for a few bits.
			list := make([dynamic]u64, at_start)
			half := u64(1) << (n - 1)
			if n <= 3 || (c.constants == 1 && n <= 5) do for v in 0 ..< u64(1) << n do append(&list, v)
			else do append(&list, 0, 1, 2, half - 1, half, half + 1, ir.mask(n) - 1, ir.mask(n))
			for v in list do for w in list {
				append(&ks, [3]u64{v, w, 0})
				if c.constants < 2 do break
			}
			if c.constants == 0 do resize(&ks, 1)
			// Of the pairs of wide ones only some, others for each width.
			if n > 8 && c.constants == 2 {
				rand.shuffle(ks[:])
				resize(&ks, 20)
			}
		}
		// For a case with many functions only some are computed with all inputs, if these have as many as 17 bits: about four
		// of them, others each time. With 5 bits it is all functions.
		variants := len(ks) * len(codes)
		for op in codes do for k in ks {
			tally.functions += 1
			all := rand.int_max(variants) < 4 ? 1 << 17 : (1 << 17) / variants
			if !run_function(t, rule, c, {n = n, k = k, op = op}, all, 20000 / variants, (n == 3 || n == 8) && rand.int_max(variants) < 40, tally) do return false
		}
		if n == 8 && c.want != "" {
			g := Graph{n = n, k = {3, 5, 0}}
			graph_init(&g)
			c.make(&g)
			finish(&g)
			m: Made_Up
			defer made_up_destroy(&m)
			if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return false
			simplify.simplify(m.f, rules = {rule})
			testing.expectf(t, outputs_text(m.f) == c.want, "%v, %s: %s", rule, c.name, outputs_text(m.f))
		}
	}
	return true
}

@(private = "file")
run_function :: proc(t: ^testing.T, rule: simplify.Rule, c: Case, graph: Graph, all, random: int, bases: bool, tally: ^Tally) -> bool {
	g := graph
	graph_init(&g)
	c.make(&g)
	finish(&g)
	what := fmt.tprintf("%v, %s: %v, %d bits, constants %x", rule, c.name, g.op, g.n, g.k)
	forms: [Ssa_Version]Made_Up
	defer for &m in forms do made_up_destroy(&m)
	for &m in forms do if !testing.expect(t, made_up_init(t, &m, g.regs[:], 0, g.code[:]), what) do return false
	f := forms[.Simplified].f
	made := len(f.values)
	stats, err := simplify.simplify(f, rules = {rule}, after = expect_valid_each_time(t, &forms[.Simplified]))
	if !testing.expect(t, err == .None && !stats.stopped && made_up_valid(t, &forms[.Simplified]), what) do return false
	want := c.fires == nil ? 1 : c.fires(&g)
	testing.expectf(t, stats.applied[rule] == want, "%s: applied %d times and not %d", what, stats.applied[rule], want) or_return
	if want == 0 {
		// Nor was anything made for nothing.
		for v in f.values[made:] do testing.expectf(t, v.kind == .Const, "%s: made something", what) or_return
		return true
	}
	again, _ := simplify.simplify(f, rules = {rule})
	testing.expectf(t, again.applied == {}, "%s: there was more to do", what) or_return

	checks, difference := same_effects(forms[.Plain].f, f, context.temp_allocator)
	if difference == "" do difference = compare_origins(forms[.Plain].f, f)
	if difference == "" {
		if is_simple(f) {
			count: int
			difference, count = compare_computed(forms[.Plain].f, f, checks[0], all, random, g.k[:], 5000)
			tally.computed += count
			if difference == "" && bases do difference = check_bases(t, &g, {rule}, 4, tally)
		} else {
			walk: Two_Forms_Walk
			difference = walk_made_up(&forms[.Plain], &forms[.Simplified], &walk, 100, 10)
			if difference == "" && has_no_effects(forms[.Plain].f) {
				count: int
				difference, count = compare_ways(forms[.Plain].f, f, checks)
				tally.computed += count
			}
		}
	}
	return testing.expectf(t, difference == "", "%s: %s; it gives %s", what, difference, outputs_text(f))
}

// --- what a result rests on ---------------------------------------------------------------------

// Each argument of each operation gets a basis of its own, as if a pass had put it there with an assumption. If that is wrong,
// the argument is another value. So for each of them the plain form is computed with any other value there. What does not rest on
// this assumption in the simplified form must stay right then. "" if that is so. The function must be simple.
@(private = "file")
check_bases :: proc(t: ^testing.T, g: ^Graph, rules: bit_set[simplify.Rule], tries: int, tally: ^Tally) -> string {
	context.allocator = context.temp_allocator
	forms: [Ssa_Version]Made_Up
	defer for &m in forms do made_up_destroy(&m)
	for &m in forms do if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return "no form"
	p, f := forms[.Plain].f, forms[.Simplified].f
	entry_of :: proc(use: int) -> facts.Basis_Entry { return {key = facts.make_key(.Stack_Delta, facts.function(u64(use))), source = .Heuristic} }
	uses := len(p.uses)
	for i in 1 ..< uses do f.uses[i].basis = facts.basis_of(&f.bases, {entry_of(i)})
	if _, err := simplify.simplify(f, rules = rules); err != .None do return "no memory"
	if !made_up_valid(t, &forms[.Simplified]) do return "not valid"

	// What each value rests on with all that it is computed from.
	rests := make([]facts.Basis_Id, len(f.values))
	for id in f.blocks[0].values do for arg, nth in ssa.args(f, id) {
		rests[id] = facts.basis_union(&f.bases, rests[id], facts.basis_union(&f.bases, rests[arg], ssa.arg_basis(f, id, nth)))
	}
	Output :: struct {
		value:  [Ssa_Version]ssa.Value_Id,
		offset: [Ssa_Version]u8,
		bits:   u8,
		basis:  facts.Basis_Id,
	}
	outputs := make([dynamic]Output)
	term := f.blocks[0].term
	for arg, nth in term.args do if f.values[arg].type == .Bits {
		basis := facts.basis_union(&f.bases, rests[arg], f.uses[term.first_use + u32(nth)].basis)
		append(&outputs, Output{value = {.Plain = p.blocks[0].term.args[nth], .Simplified = arg}, bits = f.values[arg].bits, basis = basis})
	}
	for place, i in f.places do if i > 0 && place.gone == .None {
		of := p.places[i]
		append(&outputs, Output{{.Plain = of.value, .Simplified = place.value}, {.Plain = of.offset, .Simplified = place.offset}, of.bits, facts.basis_union(&f.bases, rests[place.value], place.basis)})
	}

	// Any other value of the same width. For what a carry asks about, it is a sum of two others.
	a, b := ssa.Value_Id(len(p.values)), ssa.Value_Id(len(p.values) + 1)
	other := b + 1
	append(&p.values, ssa.Value{kind = .Entry, type = .Bits}, ssa.Value{kind = .Entry, type = .Bits}, ssa.Value{})
	env: [Ssa_Version][]u64
	env[.Plain], env[.Simplified] = make([]u64, len(p.values)), make([]u64, len(f.values))
	inputs := inputs_of(p)
	for use in 1 ..< uses {
		user, _, is_value := ssa.user_value(p.uses[use].user)
		if !is_value do continue // it is that of the output itself
		nth := u32(use) - p.values[user].first_use
		old := ssa.args(p, user)[nth]
		if p.values[old].type != .Bits do continue
		bits := p.values[old].bits
		p.values[a].bits, p.values[b].bits = bits, bits
		p.values[other] = {kind = .Entry, type = .Bits, bits = bits}
		asks := p.values[user].code == .Carry || p.values[user].code == .Overflow
		if asks do p.values[other] = {kind = .Op, code = p.values[old].code, type = .Bits, bits = bits, args = {a, b, 0}, n_args = 2}
		ssa.args(p, user)[nth] = other
		for _ in 0 ..< tries {
			for id in inputs {
				env[.Plain][id] = random_value(p.values[id].bits)
				env[.Simplified][id] = env[.Plain][id]
			}
			env[.Plain][a], env[.Plain][b], env[.Plain][other] = random_value(bits), random_value(bits), random_value(bits)
			if asks do env[.Plain][other], _ = ssa.compute(nil, p, env[.Plain], other)
			seed := rand.uint64()
			if !compute_block(p, env[.Plain], seed) || !compute_block(f, env[.Simplified], seed) do continue
			for o in outputs {
				if slice.contains(facts.basis_entries(&f.bases, o.basis), entry_of(use)) do continue
				tally.bases += 1
				check := Form_Check{bits = o.bits, offset = o.offset, value = o.value}
				if check_bits(p, env[.Plain], check, .Plain) != check_bits(f, env[.Simplified], check, .Simplified) {
					return fmt.tprintf("%s does not rest on argument %d of value %d", value_text(f, o.value[.Simplified]), nth, user)
				}
			}
		}
		ssa.args(p, user)[nth] = old
	}
	return ""
}

// --- the tests ----------------------------------------------------------------------------------

// Four parts, so that they run beside each other.
@(test)
simplify_rules_part_1 :: proc(t: ^testing.T) { run_cases(t, 0) }
@(test)
simplify_rules_part_2 :: proc(t: ^testing.T) { run_cases(t, 1) }
@(test)
simplify_rules_part_3 :: proc(t: ^testing.T) { run_cases(t, 2) }
@(test)
simplify_rules_part_4 :: proc(t: ^testing.T) { run_cases(t, 3) }

@(private = "file")
run_cases :: proc(t: ^testing.T, part: int) {
	random := rand.create(20261229 + u64(part))
	context.random_generator = rand.default_random_generator(&random)
	tally: Tally
	at := 0
	for list, rule in cases {
		fires := false
		for c in list {
			fires ||= c.fires != never
			if at % 4 == part do run_case(t, rule, c, &tally)
			at += 1
			free_all(context.temp_allocator)
		}
		testing.expectf(t, fires, "there is no case for %v", rule)
	}
	log.infof("part %d: %d functions, computed %d times, %d times with another argument", part + 1, tally.functions, tally.computed, tally.bases)
}

@(private = "file")
set :: proc(g: ^Graph, to, v: V) { append(&g.now, ir.Op{code = .Copy, dst = to, a = v}) }

// Where a value becomes equal to one that was looked at before, but is computed after it: only at the end of a loop the rules find
// that p is x all the time. The steps come one after the other, against the order of the code, so each of them would need another
// look at all values if the pair was found only from one side.
@(test)
simplify_rules_equal_after_a_change :: proc(t: ^testing.T) {
	work_for :: proc(t: ^testing.T, steps: int, blocks: bool) -> (work: int) {
		context.allocator = context.temp_allocator
		g := Graph{n = 8}
		graph_init(&g)
		x, p, early, late := make([]V, steps), make([]V, steps), make([]V, steps), make([]V, steps)
		y := y_(&g)
		for i in 0 ..< steps {
			for name in ([]string{"x", "p", "e", "l"}) do register(&g, fmt.tprintf("%s%d", name, i), 8)
			x[i], p[i], early[i], late[i] = ir.reg(arch.Reg_Id(len(g.regs) - 4), 8), ir.reg(arch.Reg_Id(len(g.regs) - 3), 8), ir.reg(arch.Reg_Id(len(g.regs) - 2), 8), ir.reg(arch.Reg_Id(len(g.regs) - 1), 8)
			set(&g, p[i], x[i])
		}
		next_instruction(&g)
		start := len(g.code)
		#reverse for _, i in p {
			set(&g, early[i], do_(&g, .Mul, p[i], y))
			if i == 0 do out(&g, do_(&g, .Neg, early[i])) // before the later one is there
			next_instruction(&g)
		}
		if blocks do branch(&g, len(g.code) + 1, c_(&g))
		#reverse for _, i in p {
			set(&g, late[i], do_(&g, .Mul, x[i], y))
			next_instruction(&g)
		}
		// The next one is x again once the two of this one are equal.
		for _, i in p {
			set(&g, p[i], i == 0 ? add(&g, p[0], num(0, 8)) : do_(&g, .Xor, x[i], do_(&g, .Xor, early[i - 1], late[i - 1])))
			next_instruction(&g)
		}
		branch(&g, start, c_(&g))
		finish(&g)

		forms: [Ssa_Version]Made_Up
		defer for &m in forms do made_up_destroy(&m)
		for &m in forms do if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		stats, err := simplify.simplify(forms[.Simplified].f, rules = {.Equal, .Neutral})
		testing.expect(t, err == .None && !stats.stopped && made_up_valid(t, &forms[.Simplified]))
		testing.expect_value(t, stats.applied, #partial [simplify.Rule]int{.Equal = steps, .Neutral = 1 + 2 * (steps - 1)})
		if steps < 10 {
			walk: Two_Forms_Walk
			difference := walk_made_up(&forms[.Plain], &forms[.Simplified], &walk, 20, 50)
			testing.expect(t, difference == "", difference)
		}
		return stats.work
	}
	for blocks in ([]bool{false, true}) {
		work_for(t, 5, blocks)
		small, large := work_for(t, 50, blocks), work_for(t, 200, blocks)
		log.infof("equal values one after the other, in two blocks %v: work %d for 50 steps, %d for 200", blocks, small, large)
		testing.expectf(t, small > 50 && large < 5 * small, "%v: %d for 50 steps, %d for 200", blocks, small, large)
		free_all(context.temp_allocator)
	}
}

// What was looked at before can be gone since then, or be on another way.
@(test)
simplify_rules_equal_to_nothing :: proc(t: ^testing.T) {
	Way :: enum {
		Gone,          // the first x * y is not used any more when the second one is looked at, but there is a third
		Gone_Behind,   // the one behind it is not used any more when p * y becomes x * y
		Beside,        // p * y becomes x * y, which is there on the other side of a branch
		Beside_Before, // the same with the sides changed
	}
	for way in Way {
		g := Graph{n = 8}
		graph_init(&g)
		x, y, p := x_(&g), y_(&g), register(&g, "p", 8)
		zero := num(0, 8)
		want := [simplify.Rule]int{}
		if way == .Gone {
			out(&g, do_(&g, .And, do_(&g, .Mul, x, y), zero))
			for _ in 0 ..< 2 do out(&g, do_(&g, .Mul, x, y))
			want = #partial {.Neutral = 1, .Equal = 1}
		} else {
			set(&g, p, x)
			next_instruction(&g)
			switch way {
			case .Gone:
			case .Gone_Behind:
				out(&g, do_(&g, .Mul, p, y))
				branch(&g, 2, c_(&g))
				out(&g, do_(&g, .And, do_(&g, .Mul, x, y), zero))
				want = #partial {.Neutral = 2}
			case .Beside, .Beside_Before:
				branch(&g, 3, c_(&g))
				out(&g, do_(&g, .Mul, way == .Beside ? p : x, y))
				append(&g.now, ir.Op{code = .Jump, a = num(MADE_UP_START + 4, 16)})
				next_instruction(&g)
				out(&g, do_(&g, .Mul, way == .Beside ? x : p, y))
				next_instruction(&g)
				want = #partial {.Neutral = 1}
			}
			set(&g, p, add(&g, p, zero))
			branch(&g, 1, c_(&g))
		}
		finish(&g)
		forms: [Ssa_Version]Made_Up
		defer for &m in forms do made_up_destroy(&m)
		for &m in forms do if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		stats, err := simplify.simplify(forms[.Simplified].f, rules = {.Equal, .Neutral})
		testing.expectf(t, err == .None && !stats.stopped && stats.applied == want, "%v: %v", way, stats)
		walk: Two_Forms_Walk
		difference := made_up_valid(t, &forms[.Simplified]) ? walk_made_up(&forms[.Plain], &forms[.Simplified], &walk, 20, 50) : "not valid"
		testing.expectf(t, difference == "", "%v: %s", way, difference)
	}
	free_all(context.temp_allocator)
}

// The same value in many blocks one after the other: each one is found equal to the first at once. If the ones that are replaced
// were in the way of the next ones, many would be left.
@(test)
simplify_rules_equal_one_after_the_other :: proc(t: ^testing.T) {
	BLOCKS :: 256
	g := Graph{n = 8}
	graph_init(&g)
	sum := register(&g, "sum", 8)
	for i in 0 ..< BLOCKS {
		set(&g, sum, do_(&g, .Xor, sum, do_(&g, .Mul, x_(&g), y_(&g))))
		branch(&g, i + 1, c_(&g))
	}
	finish(&g)
	m: Made_Up
	defer made_up_destroy(&m)
	if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
	stats, err := simplify.simplify(m.f, rules = {.Equal})
	testing.expect(t, err == .None && !stats.stopped)
	testing.expect_value(t, stats.applied[.Equal], BLOCKS - 1)
	log.infof("%d equal values one after the other: work %d", BLOCKS, stats.work)
	testing.expectf(t, stats.work < 100 * BLOCKS, "work %d", stats.work)
	free_all(context.temp_allocator)
}

// That two values are equal rests on all arguments of both.
@(test)
simplify_rules_equal_basis :: proc(t: ^testing.T) {
	g := Graph{n = 8}
	graph_init(&g)
	for _ in 0 ..< 2 do out(&g, add(&g, x_(&g), y_(&g), c_(&g)))
	finish(&g)
	m: Made_Up
	defer made_up_destroy(&m)
	if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
	f := m.f
	all: facts.Basis_Id
	for v in f.values do if v.kind == .Op do for i in v.first_use ..< v.first_use + v.n_args {
		f.uses[i].basis = facts.basis_of(&f.bases, {{key = facts.make_key(.Stack_Delta, facts.function(u64(i))), source = .Heuristic}})
		all = facts.basis_union(&f.bases, all, f.uses[i].basis)
	}
	testing.expect_value(t, len(facts.basis_entries(&f.bases, all)), 6)
	stats, _ := simplify.simplify(f, rules = {.Equal})
	testing.expect_value(t, stats.applied[.Equal], 1)
	bases: [2]facts.Basis_Id
	n := 0
	for place in f.places do if place.kind == .Write {
		bases[n] = place.basis
		n += 1
	}
	testing.expect_value(t, bases, [2]facts.Basis_Id{0, all})
	free_all(context.temp_allocator)
}

// Equal values in blocks that a pass has cut off: there nothing says which one is computed first.
@(test)
simplify_rules_equal_out_of_reach :: proc(t: ^testing.T) {
	g := Graph{n = 8}
	graph_init(&g)
	x, y := x_(&g), y_(&g)
	branch(&g, 2, c_(&g))
	finish(&g)
	branch(&g, 4, register(&g, "d", 1))
	for _ in 0 ..< 2 {
		out(&g, sub(&g, x, y))
		finish(&g)
	}
	for cut in ([]bool{false, true}) {
		m: Made_Up
		defer made_up_destroy(&m)
		if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		f := m.f
		sums: [2]ssa.Value_Id
		n := 0
		for v, i in f.values do if v.kind == .Op && v.code == .Sub {
			sums[n] = ssa.Value_Id(i)
			n += 1
		}
		if cut {
			// Both ways of the first branch lead to where there is no difference.
			from := &f.blocks[0]
			for to, slot in from.term.succs do if f.blocks[to].term.kind == .Branch {
				other := from.term.succs[1 - slot]
				clear(&f.blocks[to].preds)
				from.term.succs[slot] = other
				append(&f.blocks[other].preds, ssa.Pred{0, u32(slot)})
				slice.sort_by(f.blocks[other].preds[:], proc(a, b: ssa.Pred) -> bool { return a.slot < b.slot })
				break
			}
		}
		testing.expect(t, made_up_valid(t, &m) && n == 2)
		stats, err := simplify.simplify(f)
		testing.expect(t, err == .None && stats.applied == {} && f.values[sums[0]].kind == .Op && f.values[sums[1]].kind == .Op, fmt.tprint(cut, stats))
	}
	free_all(context.temp_allocator)
}

// The same value in many blocks, each of which goes on to the one before it in the code. So the last one of the code is computed first and
// takes the place of all others. If they were looked at in the order of the code, each would take that of the one before it, with all
// its users.
@(test)
simplify_rules_equal_against_the_order :: proc(t: ^testing.T) {
	work_for :: proc(t: ^testing.T, n: int) -> (work: int) {
		g := Graph{n = 8}
		graph_init(&g)
		jump :: proc(g: ^Graph, to: int) {
			append(&g.now, ir.Op{code = .Jump, a = num(MADE_UP_START + u64(to), 16)})
			next_instruction(g)
		}
		jump(&g, n)
		finish(&g)
		for i in 2 ..= n {
			append(&g.now, ir.Op{code = .Store, space = 1, a = register(&g, "sp", 16), b = do_(&g, .Mul, x_(&g), y_(&g))})
			jump(&g, i - 1)
		}
		m: Made_Up
		defer made_up_destroy(&m)
		if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		stats, err := simplify.simplify(m.f)
		testing.expect(t, err == .None && !stats.stopped && made_up_valid(t, &m))
		testing.expect_value(t, stats.applied, #partial [simplify.Rule]int{.Equal = n - 2})
		return stats.work
	}
	small, large := work_for(t, 1000), work_for(t, 4000)
	log.infof("equal values against the order of the code: work %d for 1000 blocks, %d for 4000", small, large)
	testing.expectf(t, small > 1000 && large < 5 * small, "%d for 1000 blocks, %d for 4000", small, large)
	free_all(context.temp_allocator)
}

// The same value in many blocks, which one answer makes equal all at once: each p is x or q, and q is found to be x only at the end of
// the loop. Before that the outer loop has done this once with q itself, which turns the lists of users round. The one that is
// computed first must take the place of all others then, too.
@(test)
simplify_rules_equal_all_at_once :: proc(t: ^testing.T) {
	work_for :: proc(t: ^testing.T, n: int, up, twice: bool) -> (work: int) {
		g := Graph{n = 8}
		graph_init(&g)
		x, y, c := x_(&g), y_(&g), c_(&g)
		p, q, s := register(&g, "p", 8), register(&g, "q", 8), register(&g, "s", 8)
		jump :: proc(g: ^Graph, to: int) {
			append(&g.now, ir.Op{code = .Jump, a = num(MADE_UP_START + u64(to), 16)})
			next_instruction(g)
		}
		// 0: s = 0. 1: q = x ^ s. Then n steps of three instructions, up or down in the code, and the ends of both loops.
		first := up ? 2 + 3 * (n - 1) : 2
		last := 2 + 3 * n
		set(&g, s, num(0, 8))
		next_instruction(&g)
		set(&g, q, twice ? do_(&g, .Xor, x, s) : x)
		jump(&g, first)
		for i in 0 ..< n {
			at := len(g.code)
			set(&g, p, q)
			branch(&g, at + 2, c)
			set(&g, p, x)
			next_instruction(&g)
			append(&g.now, ir.Op{code = .Store, space = 1, a = register(&g, "sp", 16), b = do_(&g, .Mul, p, y)})
			jump(&g, !up ? at + 3 : i == 0 ? last : at - 3)
		}
		set(&g, q, add(&g, q, num(0, 8)))
		branch(&g, first, c)
		set(&g, s, add(&g, s, num(0, 8)))
		branch(&g, 1, c)
		finish(&g)

		forms: [Ssa_Version]Made_Up
		defer for &m in forms do made_up_destroy(&m)
		for &m in forms do if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		stats, err := simplify.simplify(forms[.Simplified].f)
		testing.expect(t, err == .None && !stats.stopped && made_up_valid(t, &forms[.Simplified]))
		testing.expect_value(t, stats.applied, #partial [simplify.Rule]int{.Neutral = twice ? 3 : 2, .Equal = n - 1})
		if n < 10 {
			walk: Two_Forms_Walk
			difference := walk_made_up(&forms[.Plain], &forms[.Simplified], &walk, 20, 60)
			testing.expect(t, difference == "", difference)
		}
		return stats.work
	}
	for twice in ([]bool{false, true}) do for up in ([]bool{false, true}) {
		work_for(t, 5, up, twice)
		small, large := work_for(t, 1000, up, twice), work_for(t, 4000, up, twice)
		log.infof("equal values all at once, up %v, twice %v: work %d for 1000 blocks, %d for 4000", up, twice, small, large)
		testing.expectf(t, small > 1000 && large < 5 * small, "up %v, twice %v: %d for 1000 blocks, %d for 4000", up, twice, small, large)
		free_all(context.temp_allocator)
	}
}

// A goes on to B or C, and C to B or D, so C dominates D but not B. All but A have the same value: D takes that of C, and that of B stays.
// Depending on which way is the first one of A and C, B is between C and D in the order in which the blocks are looked at.
@(test)
simplify_rules_equal_beside_a_dominated_one :: proc(t: ^testing.T) {
	for a_to_c in ([]bool{false, true}) do for c_to_d in ([]bool{false, true}) {
		B, C, D :: 2, 3, 5
		g := Graph{n = 8}
		graph_init(&g)
		store :: proc(g: ^Graph) { append(&g.now, ir.Op{code = .Store, space = 1, a = register(g, "sp", 16), b = do_(g, .Mul, x_(g), y_(g))}) }
		go :: proc(g: ^Graph, to, other: int, c: V) {
			branch(g, to, c)
			append(&g.now, ir.Op{code = .Jump, a = num(MADE_UP_START + u64(other), 16)})
			next_instruction(g)
		}
		go(&g, a_to_c ? C : B, a_to_c ? B : C, c_(&g))
		store(&g)
		finish(&g)
		store(&g)
		go(&g, c_to_d ? D : B, c_to_d ? B : D, register(&g, "d", 1))
		store(&g)
		finish(&g)
		m: Made_Up
		defer made_up_destroy(&m)
		if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		stats, err := simplify.simplify(m.f)
		testing.expect(t, err == .None && made_up_valid(t, &m))
		testing.expectf(t, stats.applied == #partial [simplify.Rule]int{.Equal = 1}, "%v, %v: %v", a_to_c, c_to_d, stats)
	}
	free_all(context.temp_allocator)
}

// A loop that a pass has cut off, where values are made from each other: there rules would have something to do for ever, or
// nothing to answer. Nothing is done there, also when a value from outside changes that the loop uses, but all is in the other blocks,
// also behind a phi that takes a value of the loop.
@(test)
simplify_rules_out_of_reach :: proc(t: ^testing.T) {
	Way :: enum {
		Two_Sums,
		Three_Sums,
		Two_Nots,
		Carries, // sums of sums, which stay as carries ask about them, and one more that can always become another one
	}
	store :: proc(g: ^Graph, v: V) { append(&g.now, ir.Op{code = .Store, space = 1, a = register(g, "sp", 16), b = v}) }
	for way in Way do for n in ([]u8{8, 64}) do for cut in ([]bool{false, true}) {
		g := Graph{n = n}
		graph_init(&g)
		x, c, d, one := x_(&g), c_(&g), register(&g, "d", 1), register(&g, "one", n)
		set(&g, one, add(&g, num(0, n), num(1, n)))
		branch(&g, 3, c)
		out(&g, add(&g, x, num(0, n)))
		append(&g.now, ir.Op{code = .Jump, a = num(MADE_UP_START + 4, 16)})
		next_instruction(&g)
		set(&g, x, add(&g, x, num(0, n)))
		next_instruction(&g)
		a := way == .Two_Nots ? do_(&g, .Not, x) : add(&g, x, one)
		store(&g, a)
		switch way {
		case .Two_Sums: set(&g, x, add(&g, a, one))
		case .Two_Nots: set(&g, x, do_(&g, .Not, a))
		case .Three_Sums:
			b := add(&g, a, one)
			store(&g, b)
			set(&g, x, add(&g, b, num(3, n)))
		case .Carries:
			b := add(&g, a, one)
			set(&g, x, b)
			for sum in ([]V{a, b}) do store(&g, do_(&g, .Concat, piece(&g, sum, 0, 7), do_(&g, .Carry, sum, imm = u64(n))))
			store(&g, add(&g, a, num(5, n)))
		}
		branch(&g, 2, d)
		out(&g, do_(&g, .And, x, num(~u64(0), n)))
		finish(&g)

		forms: [Ssa_Version]Made_Up
		defer for &m in forms do made_up_destroy(&m)
		for &m in forms {
			if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
			f := m.f
			for to, slot in f.blocks[0].term.succs do if cut && f.blocks[to].addr == MADE_UP_START + 3 {
				made_up_cut(f, 0, slot)
				break
			}
			testing.expect_value(t, f.blocks[0].term.kind, cut ? ssa.Terminator_Kind.Goto : .Branch)
			if !made_up_valid(t, &m) do return
		}
		stats, err := simplify.simplify(forms[.Simplified].f, after = expect_valid_each_time(t, &forms[.Simplified]))
		testing.expectf(t, err == .None && !stats.stopped && made_up_valid(t, &forms[.Simplified]), "%v, %d bits: %v", way, n, stats)
		if cut do testing.expectf(t, stats.applied == #partial [simplify.Rule]int{.Fold = 1, .Neutral = 2}, "%v, %d bits: %v", way, n, stats)
		walk: Two_Forms_Walk
		difference := walk_made_up(&forms[.Plain], &forms[.Simplified], &walk, 20, 30)
		testing.expectf(t, difference == "", "%v, %d bits: %s", way, n, difference)
	}
	free_all(context.temp_allocator)
}

// The same operation on many ways beside each other, and once more in each of them. None of them is computed before another one.
@(test)
simplify_rules_equal_beside_each_other :: proc(t: ^testing.T) {
	work_for :: proc(t: ^testing.T, n: int) -> (work: int) {
		g := Graph{n = 8}
		graph_init(&g)
		x, y, a := x_(&g), y_(&g), register(&g, "a", 8)
		for i in 0 ..< n {
			branch(&g, 2 * i + 2, c_(&g))
			append(&g.now, ir.Op{code = .Store, space = 1, a = register(&g, "sp", 16), b = add(&g, x, y)}, ir.Op{code = .Copy, dst = a, a = add(&g, y, x)})
			next_instruction(&g)
		}
		finish(&g)
		m: Made_Up
		defer made_up_destroy(&m)
		if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		stats, err := simplify.simplify(m.f)
		testing.expect(t, err == .None && !stats.stopped && made_up_valid(t, &m))
		testing.expect_value(t, stats.applied, #partial [simplify.Rule]int{.Equal = n})
		return stats.work
	}
	small, large := work_for(t, 250), work_for(t, 1000)
	testing.expectf(t, small > 250 && large < 5 * small, "%d for 250 ways, %d for 1000", small, large)
	free_all(context.temp_allocator)
}

// --- chains -------------------------------------------------------------------------------------

// The registers of a sum in parts are pieces of the whole one, what they were computed by is not forgotten, and a flag is still set by the
// instruction that set it.
@(test)
simplify_rules_chain_places :: proc(t: ^testing.T) {
	g := Graph{n = 8, op = .Add}
	graph_init(&g)
	x, y, p, q, flag := x_(&g), y_(&g), p_(&g), q_(&g), register(&g, "carry", 1)
	low := add(&g, x, y)
	set(&g, x, low)
	set(&g, flag, carry_of(&g, low))
	next_instruction(&g)
	high := add(&g, p, q, flag)
	set(&g, p, high)
	set(&g, flag, carry_of(&g, high))
	next_instruction(&g)
	finish(&g)
	m: Made_Up
	defer made_up_destroy(&m)
	if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
	f := m.f
	stats, err := simplify.simplify(f)
	testing.expect(t, err == .None && made_up_valid(t, &m))
	testing.expect_value(t, stats.applied, #partial [simplify.Rule]int{.Chain = 1})
	first, _ := ssa.find_place(f, .Write, MADE_UP_START, x.reg)
	second, _ := ssa.find_place(f, .Write, MADE_UP_START + 1, p.reg)
	sum := first.value
	testing.expect_value(t, value_text(f, sum), "add(concat(x, p), concat(y, q))")
	testing.expect_value(t, second.value, sum)
	testing.expect_value(t, [4]u8{first.offset, first.bits, second.offset, second.bits}, [4]u8{0, 8, 8, 8})
	set_at: [2]u64
	at := 0
	for i := f.meta[sum].origins; i != 0; i = f.origins[i].next {
		o := f.origins[i]
		if o.reg == arch.REG_NONE do continue
		testing.expect_value(t, o.offset, o.reg == x.reg ? 0 : 8)
		if at < 2 do set_at[at] = o.addr
		at += 1
	}
	testing.expect(t, at == 2 && set_at[0] + set_at[1] == 2 * MADE_UP_START + 1, fmt.tprint(at, set_at))
	for i in 0 ..< u64(2) {
		place, _ := ssa.find_place(f, .Write, MADE_UP_START + i, flag.reg)
		if i == 0 do testing.expect_value(t, place.gone, ssa.Pass.Unused) // only the high part has used it
		else do testing.expect(t, value_text(f, place.value) == "carry16(add(concat(x, p), concat(y, q)))" && f.values[place.value].addr == MADE_UP_START + 1)
	}
	free_all(context.temp_allocator)
}

// An instruction computes a sum that is there already, and asks for its carries. The sum is the one of the first instruction then,
// but its flags are still those of the second one.
@(test)
simplify_rules_chain_places_of_flags :: proc(t: ^testing.T) {
	g := Graph{n = 8, op = .Add}
	graph_init(&g)
	names := [?]string{"middle", "low_overflow", "carry", "overflow"}
	flags: [4]V
	for &v, i in flags do v = register(&g, names[i], 1)
	out_parts(&g, two_parts(&g))
	next_instruction(&g)
	parts := two_parts(&g)
	low, high := parts[0], parts[1]
	for v, i in ([]V{do_(&g, .Carry, low, imm = 4), do_(&g, .Overflow, low), carry_of(&g, high), do_(&g, .Overflow, high)}) do set(&g, flags[i], v)
	next_instruction(&g)
	finish(&g)
	m: Made_Up
	defer made_up_destroy(&m)
	if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
	f := m.f
	stats, err := simplify.simplify(f)
	testing.expect(t, err == .None && made_up_valid(t, &m))
	testing.expect_value(t, stats.applied[.Chain], 1)
	SUM :: "add(concat(x, p), concat(y, q))"
	for want, i in ([]string{"carry4(" + SUM + ")", "xor(carry8(" + SUM + "), carry7(" + SUM + "))", "carry16(" + SUM + ")", "overflow(" + SUM + ")"}) {
		place, found := ssa.find_place(f, .Write, MADE_UP_START + 1, flags[i].reg)
		if !testing.expect(t, found && place.gone == .None) do continue
		testing.expect_value(t, value_text(f, place.value), want)
		v := f.values[place.value]
		testing.expectf(t, v.addr == MADE_UP_START + 1 && v.site == MADE_UP_START + 1, "%s: %v", names[i], v)
		for arg in ssa.args(f, place.value) {
			// The sum itself is where it was first, and the two carries of an overflow are with it.
			at := MADE_UP_START + (f.values[arg].code == .Carry ? u64(1) : 0)
			testing.expectf(t, f.values[arg].addr == at && f.values[arg].site == at, "%s: %v", names[i], f.values[arg])
		}
	}
	free_all(context.temp_allocator)
}

// Rules together on chains, and the reasons why parts stay apart.
@(test)
simplify_rules_chain_with_others :: proc(t: ^testing.T) {
	Example :: struct {
		make:       proc(g: ^Graph),
		want:       string,
		not_joined: [simplify.Not_Joined]int,
	}
	// v +- k in bytes, for all bytes of v.
	bytes :: proc(g: ^Graph, code: ir.Op_Code, v: []V, k: u64) -> []V {
		list := make([]V, len(v), context.temp_allocator)
		carry: V
		for x, i in v {
			list[i] = do_(g, code, x, num(k >> uint(8 * i), 8), carry)
			carry = carry_of(g, list[i])
		}
		return list
	}
	of :: proc(g: ^Graph, v: V) -> []V {
		list := make([]V, v.bits / 8, context.temp_allocator)
		for &x, i in list do x = piece(g, v, u64(8 * i), 8)
		return list
	}
	whole :: proc(g: ^Graph, v: []V) -> V {
		sum := v[0]
		for x in v[1:] do sum = do_(g, .Concat, sum, x)
		return sum
	}
	long :: proc(g: ^Graph) -> V { return register(g, "long", 32) }
	for x, i in ([]Example{
		{make = proc(g: ^Graph) { out(g, whole(g, bytes(g, .Add, of(g, long(g)), 1))) }, want = "add(long, 0x1)"},
		{make = proc(g: ^Graph) { out(g, whole(g, bytes(g, .Sub, of(g, long(g)), 0xFFFF_FFFF))) }, want = "add(long, 0x1)"},
		// The low parts add nothing and carry nothing. It is one sum all the same.
		{make = proc(g: ^Graph) { out(g, whole(g, bytes(g, .Add, of(g, long(g)), 0x10000))) }, want = "add(long, 0x10000)"},
		{make = proc(g: ^Graph) { out(g, whole(g, bytes(g, .Sub, of(g, long(g)), 0xFFFF_FF00))) }, want = "add(long, 0x100)"},
		{make = proc(g: ^Graph) { out(g, whole(g, bytes(g, .Add, bytes(g, .Add, of(g, long(g)), 1), 1))) }, want = "add(long, 0x2)"},
		{make = proc(g: ^Graph) { out(g, whole(g, bytes(g, .Sub, bytes(g, .Add, of(g, long(g)), 0x1FF), 0x200))) }, want = "sub(long, 0x1)"},
		// A byte that is known does not go in.
		{make = proc(g: ^Graph) { v := of(g, long(g)); v[0] = num(3, 8); out(g, whole(g, bytes(g, .Add, v, 0x1000105)[1:])) }, want = "add(long[8:24], 0x10001)"},
		{make = proc(g: ^Graph) { // cp, cpc, cpc, cpc
			v := bytes(g, .Sub, of(g, long(g)), 0x12345678)
			zero := is_zero(g, v[0])
			for w in v[1:] do zero = do_(g, .And, is_zero(g, w), zero)
			out(g, zero)
			out(g, carry_of(g, v[3]))
			out(g, do_(g, .Xor, piece(g, v[3], 7, 1), do_(g, .Overflow, v[3])))
		}, want = "eq(long, 0x12345678), ult(long, 0x12345678), slt(long, 0x12345678)"},
		{make = proc(g: ^Graph) { // adiw, adc, adc
			x := of(g, long(g))
			low := add(g, do_(g, .Concat, x[0], x[1]), num(0x3F, 16))
			v := add(g, x[2], num(0, 8), carry_of(g, low))
			out(g, whole(g, {low, v, add(g, x[3], num(0, 8), carry_of(g, v))}))
		}, want = "add(long, 0x3f)"},
		{make = proc(g: ^Graph) {
			v := register(g, "all", 64)
			parts := make([]V, 9, context.temp_allocator)
			copy(parts, of(g, v))
			parts[8] = x_(g)
			out(g, bytes(g, .Add, parts, 1)[8])
		}, want = "add(x, 0x0, carry64(add(all, 0x1)))", not_joined = #partial {.Too_Wide = 1}},
		{make = proc(g: ^Graph) {
			low := add(g, x_(g), y_(g))
			out(g, add(g, do_(g, .Mul, low, x_(g)), y_(g), carry_of(g, low)))
		}, want = "add(mul(add(x, y), x), y, carry8(add(x, y)))", not_joined = #partial {.Late_Operand = 1}},
		{make = proc(g: ^Graph) {
			low := add(g, x_(g), y_(g))
			out_parts(g, {add(g, p_(g), q_(g), carry_of(g, low)), add(g, p_(g), x_(g), carry_of(g, low))})
		}, want = "add(concat(x, p), concat(y, q))[8:8], add(p, x, carry8(add(concat(x, p), concat(y, q))))", not_joined = #partial {.From_Inside = 1}},
		// Too wide as well, but then the carry from inside is what counts.
		{make = proc(g: ^Graph) {
			low := add(g, register(g, "all", 64), register(g, "sum", 64))
			out(g, add(g, x_(g), y_(g), do_(g, .Carry, low, imm = 8)))
		}, want = "add(x, y, carry8(add(all, sum)))", not_joined = #partial {.From_Inside = 1}},
		{make = proc(g: ^Graph) {
			set(g, c_(g), carry_of(g, add(g, x_(g), y_(g))))
			branch(g, 2, register(g, "d", 1))
			out(g, x_(g))
			next_instruction(g)
			out(g, add(g, p_(g), q_(g), c_(g)))
		}, want = "?, add(p, q, carry8(add(x, y)))", not_joined = #partial {.Other_Block = 1}},
	}) {
		g := Graph{n = 8}
		graph_init(&g)
		x.make(&g)
		finish(&g)
		forms: [Ssa_Version]Made_Up
		defer for &m in forms do made_up_destroy(&m)
		for &m in forms do if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		f := forms[.Simplified].f
		stats, err := simplify.simplify(f)
		testing.expect(t, err == .None && !stats.stopped && made_up_valid(t, &forms[.Simplified]))
		testing.expectf(t, outputs_text(f) == x.want, "%d: %s", i, outputs_text(f))
		testing.expectf(t, stats.not_joined == x.not_joined, "%d: %v", i, stats.not_joined)
		walk: Two_Forms_Walk
		difference := walk_made_up(&forms[.Plain], &forms[.Simplified], &walk, 200, 10)
		testing.expectf(t, difference == "", "%d: %s", i, difference)
	}
	free_all(context.temp_allocator)
}

// Chains wait until all else is done. Here it turns out only at the end of the loop that p is 3 all the time. Then the low part is a constant and
// so is its carry, and nothing is left to join. If they were joined before that, the low part would stay in the sum.
@(test)
simplify_rules_chain_waits :: proc(t: ^testing.T) {
	g := Graph{n = 8}
	graph_init(&g)
	p := p_(&g)
	set(&g, p, num(3, 8))
	next_instruction(&g)
	low := add(&g, p, num(5, 8))
	out(&g, add(&g, x_(&g), y_(&g), carry_of(&g, low)))
	next_instruction(&g)
	set(&g, p, add(&g, p, num(0, 8)))
	branch(&g, 1, c_(&g))
	finish(&g)
	m: Made_Up
	defer made_up_destroy(&m)
	if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
	stats, err := simplify.simplify(m.f)
	testing.expect(t, err == .None && !stats.stopped && made_up_valid(t, &m))
	testing.expect_value(t, stats.applied[.Chain], 0)
	testing.expect_value(t, outputs_text(m.f), "add(x, y)")
	free_all(context.temp_allocator)
}

// Without any rule what nothing uses is removed all the same.
@(test)
simplify_rules_none :: proc(t: ^testing.T) {
	g := Graph{n = 8}
	graph_init(&g)
	do_(&g, .Not, add(&g, x_(&g), num(0, 8)))
	out(&g, add(&g, y_(&g), num(0, 8)))
	finish(&g)
	m: Made_Up
	defer made_up_destroy(&m)
	if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
	stats, err := simplify.simplify(m.f, rules = {})
	testing.expect(t, err == .None && !stats.stopped && stats.applied == {} && made_up_valid(t, &m))
	testing.expect_value(t, stats.unused, 2)
	testing.expect_value(t, outputs_text(m.f), "add(y, 0x0)")
	free_all(context.temp_allocator)
}

// To count the parts that stay apart needs memory, too: here as many high parts look at one carry once more. Without the rules for comparisons
// nothing comes after it, so the last piece of memory is for that.
@(test)
simplify_rules_count_without_memory :: proc(t: ^testing.T) {
	g := Graph{n = 8}
	graph_init(&g)
	low := add(&g, x_(&g), y_(&g))
	carry := carry_of(&g, low)
	for i in 0 ..< 100 do out(&g, add(&g, do_(&g, .Xor, low, num(u64(i), 8)), p_(&g), carry))
	finish(&g)
	calls := 0
	for i in 0 ..< 2 {
		m: Made_Up
		defer made_up_destroy(&m)
		if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		failing := Failing_Allocator{backing = context.allocator, fail_at = i == 0 ? max(int) : calls}
		stats, err := simplify.simplify(m.f, {failing_allocator_proc, &failing}, rules = {.Chain})
		calls = failing.calls
		testing.expect_value(t, err, i == 0 ? ssa.Edit_Error.None : .Out_Of_Memory)
		if i == 0 do testing.expect_value(t, stats.not_joined, #partial [simplify.Not_Joined]int{.Late_Operand = 100})
		testing.expect(t, stats.applied == {} && made_up_valid(t, &m) && failing.alive == 0)
	}
	free_all(context.temp_allocator)
}

// The time grows with the length of the code: for many chains in one block, for one that never ends, and if each can be joined only
// once the next one is.
@(test)
simplify_rules_chain_is_linear :: proc(t: ^testing.T) {
	Way :: enum {
		Many,      // a += b, each of four bytes with flags as on a real machine
		Constants, // a += 1, so each sum is one of the first a in the end
		Long,      // every byte takes the carry of the one before it
		Backwards,
	}
	work_for :: proc(t: ^testing.T, way: Way, n: int) -> (work: int) {
		g := Graph{n = 8}
		graph_init(&g)
		carry, zero := c_(&g), register(&g, "zero", 1)
		joined := 0
		switch way {
		case .Many, .Constants:
			for i in 0 ..< n {
				at := i % 4
				a, b := register(&g, fmt.tprintf("a%d", at), 8), way == .Many ? register(&g, fmt.tprintf("b%d", at), 8) : num(at == 0 ? 1 : 0, 8)
				sum := add(&g, a, b, at == 0 ? V{} : carry)
				set(&g, a, sum)
				set(&g, carry, carry_of(&g, sum))
				set(&g, zero, at == 0 ? is_zero(&g, sum) : do_(&g, .And, is_zero(&g, sum), zero))
				next_instruction(&g)
			}
			joined = n / 4 * 3
		case .Long:
			for _ in 0 ..< n {
				sum := add(&g, x_(&g), y_(&g), carry)
				set(&g, p_(&g), do_(&g, .Xor, p_(&g), sum))
				set(&g, carry, carry_of(&g, sum))
				next_instruction(&g)
			}
			joined = n / 8 * 7
		case .Backwards:
			// d is 0 at first, and in the loop what the next step has as the difference of the sum in parts and the whole one. As long as
			// that is not known, the operand of the high part is computed too late.
			names := make([]V, n, context.temp_allocator)
			for &d, i in names {
				d = register(&g, fmt.tprintf("d%d", i), 8)
				set(&g, d, num(0, 8))
			}
			next_instruction(&g)
			differences := make([]V, n, context.temp_allocator)
			for d, i in names {
				k := u64(0x101 + i)
				whole := add(&g, do_(&g, .Concat, x_(&g), p_(&g)), num(k, 16))
				low := add(&g, x_(&g), num(k, 8))
				high := add(&g, do_(&g, .Xor, p_(&g), d), num(k >> 8, 8), carry_of(&g, low))
				differences[i] = register(&g, fmt.tprintf("e%d", i), 8)
				set(&g, differences[i], piece(&g, do_(&g, .Xor, do_(&g, .Concat, low, high), whole), 0, 8))
				next_instruction(&g)
			}
			for d, i in names[:n - 1] do set(&g, d, differences[i + 1])
			next_instruction(&g)
			branch(&g, 1, c_(&g))
			joined = n
		}
		finish(&g)
		m: Made_Up
		defer made_up_destroy(&m)
		if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		stats, err := simplify.simplify(m.f)
		testing.expect(t, err == .None && !stats.stopped && made_up_valid(t, &m))
		testing.expectf(t, stats.applied[.Chain] == joined, "%v: joined %d and not %d", way, stats.applied[.Chain], joined)
		return stats.work
	}
	for way in Way {
		n := way == .Backwards ? 50 : 4000
		since := time.tick_now()
		small := work_for(t, way, n)
		between := time.tick_now()
		large := work_for(t, way, 4 * n)
		log.infof("chains, %v: work %d and %d for %d and %d steps, with the building %v and %v", way, small, large, n, 4 * n, time.tick_diff(since, between), time.tick_since(between))
		testing.expectf(t, small > n && large < 5 * small, "%v: %d for %d steps, %d for %d", way, small, n, large, 4 * n)
		free_all(context.temp_allocator)
	}
}

// --- comparisons --------------------------------------------------------------------------------

// What the rules rest on, with numbers that have no end: a borrow comes out of all bits if the difference is below 0, and it overflows if it is no
// number of n bits with a sign. That has nothing to do with how `ir.eval` and `ir.carries` find these.
@(test)
simplify_rules_flags_of_differences :: proc(t: ^testing.T) {
	random := rand.create(20261229)
	context.random_generator = rand.default_random_generator(&random)
	check :: proc(t: ^testing.T, x, y: u64, n: u8) -> bool {
		compare :: proc(code: ir.Op_Code, x, y: u64, n: u8) -> bool { return (ir.eval(code, x, y, 0, n) or_else 2) == 1 }
		signed :: proc(v: u64, n: u8) -> i128 { return v >> (n - 1) & 1 == 1 ? i128(v) - i128(1) << n : i128(v) }
		difference, signed_difference := i128(x) - i128(y), signed(x, n) - signed(y, n)
		half := i128(1) << (n - 1)
		borrow, overflow := difference < 0, signed_difference < -half || signed_difference >= half
		bits := u64(difference & (i128(1) << n - 1))
		sign := bits >> (n - 1) & 1 == 1

		c := ir.carries(.Sub, x, y, (ir.eval(.Sub, x, y, 0, n) or_else 0) & ir.mask(n))
		ok := (ir.eval_carry(c, u64(n)) == 1) == borrow
		if n > 1 do ok &&= (ir.eval_overflow(c, n) == 1) == overflow
		ok &&= compare(.Eq, x, y, n) == (bits == 0) && compare(.Ne, x, y, n) == (bits != 0)
		ok &&= compare(.ULt, x, y, n) == borrow && compare(.SLt, x, y, n) == (sign != overflow)
		// x + K is 0 for x = -K.
		sum := (i128(x) + i128(y)) % (i128(1) << n)
		ok &&= compare(.Eq, x, -y & ir.mask(n), n) == (sum == 0)
		ok &&= compare(.ULe, x, y, n) == (borrow || bits == 0) && compare(.SLe, x, y, n) == (sign != overflow || bits == 0)
		for pair in ([][2]ir.Op_Code{{.ULt, .ULe}, {.SLt, .SLe}}) do ok &&= compare(pair[0], x, y, n) != compare(pair[1], y, x, n)
		return testing.expectf(t, ok, "0x%x and 0x%x of %d bits", x, y, n)
	}
	for n in u8(1) ..= 6 do for x in 0 ..< u64(1) << n do for y in 0 ..< u64(1) << n do if !check(t, x, y, n) do return
	for n in ([]u8{8, 16, 32, 33, 63, 64}) do for _ in 0 ..< 20000 {
		x := random_value(n)
		y := rand.int_max(4) == 0 ? (x + rand.uint64() % 3 - 1) & ir.mask(n) : random_value(n)
		if !check(t, x, y, n) do return
	}
}

// The flags of a comparison of two numbers in parts, as cp and cpc set them.
@(private = "file")
Flags_Of :: struct {
	borrow, zero, less: V, // `less` is with signs
	last:               V,
}

@(private = "file")
compare_parts :: proc(g: ^Graph, a, b: []V) -> (f: Flags_Of) {
	for x, i in a {
		f.last = sub(g, x, b[i], f.borrow)
		f.borrow = carry_of(g, f.last)
		f.zero = i == 0 ? is_zero(g, f.last) : do_(g, .And, is_zero(g, f.last), f.zero)
	}
	if n := f.last.bits; n > 1 do f.less = do_(g, .Xor, piece(g, f.last, u64(n) - 1, 1), do_(g, .Overflow, f.last))
	return
}

// All rules on the flags of numbers of one and more parts.
@(test)
simplify_rules_comparisons_with_others :: proc(t: ^testing.T) {
	Example :: struct {
		make:       proc(g: ^Graph),
		want:       string,
		not_joined: [simplify.Not_Joined]int,
	}
	no :: proc(g: ^Graph, v: V) -> V { return do_(g, .Not, v) }
	any_of :: proc(g: ^Graph, a, b: V) -> V { return do_(g, .Or, a, b) }
	K :: proc(v: u64) -> V { return num(v, 8) }
	for x, i in ([]Example{
		// The borrow of the low part must not become a comparison before the parts are joined.
		{make = proc(g: ^Graph) {
			f := compare_parts(g, {x_(g), p_(g)}, {y_(g), q_(g)})
			for v in ([]V{f.borrow, no(g, f.borrow), f.zero, no(g, f.zero), f.less, no(g, f.less)}) do out(g, v)
		}, want = "ult(concat(x, p), concat(y, q)), ule(concat(y, q), concat(x, p)), " +
			"eq(concat(x, p), concat(y, q)), ne(concat(x, p), concat(y, q)), " +
			"slt(concat(x, p), concat(y, q)), sle(concat(y, q), concat(x, p))"},
		// As other machines have it: jbe, ja, jle, jg.
		{make = proc(g: ^Graph) {
			f := compare_parts(g, {x_(g)}, {y_(g)})
			for pair in ([][2]V{{f.borrow, f.zero}, {f.zero, f.less}}) {
				out(g, any_of(g, pair[0], pair[1]))
				out(g, no(g, any_of(g, pair[0], pair[1])))
			}
		}, want = "ule(x, y), ult(y, x), sle(x, y), slt(y, x)"},
		// More than half of the range: once nothing asks for the borrow any more, x - 0x90 is x + 0x70.
		{make = proc(g: ^Graph) {
			f := compare_parts(g, {x_(g)}, {K(0x90)})
			for v in ([]V{f.zero, f.borrow, f.less, any_of(g, f.zero, f.borrow), any_of(g, f.less, f.zero), f.last}) do out(g, v)
		}, want = "eq(x, 0x90), ult(x, 0x90), slt(x, 0x90), ule(x, 0x90), sle(x, 0x90), add(x, 0x70)"},
		{make = proc(g: ^Graph) {
			out(g, is_zero(g, sub(g, x_(g), K(0x90))))
			out(g, is_zero(g, add(g, x_(g), K(0x90))))
			out(g, no(g, is_zero(g, add(g, K(1), x_(g)))))
		}, want = "eq(x, 0x90), eq(x, 0x70), ne(x, 0xff)"},
		// The constant on the other side.
		{make = proc(g: ^Graph) {
			f := compare_parts(g, {K(5)}, {x_(g)})
			for v in ([]V{f.zero, no(g, f.zero), f.borrow, no(g, f.borrow), any_of(g, f.borrow, f.zero), do_(g, .Eq, K(0), sub(g, x_(g), y_(g)))}) do out(g, v)
		}, want = "eq(x, 0x5), ne(x, 0x5), ult(0x5, x), ule(x, 0x5), ule(0x5, x), eq(x, y)"},
		// Nothing is borrowed by x - 0 and x - x, and x - 0 does not overflow.
		{make = proc(g: ^Graph) {
			for y in ([]V{K(0), x_(g)}) {
				f := compare_parts(g, {x_(g)}, {y})
				for v in ([]V{f.zero, f.borrow, f.less}) do out(g, v)
			}
		}, want = "eq(x, 0x0), 0x0, x[7:1], 0x1, 0x0, 0x0"},
		// A single bit.
		{make = proc(g: ^Graph) {
			f := compare_parts(g, {c_(g)}, {register(g, "d", 1)})
			for v in ([]V{f.zero, f.borrow, no(g, f.borrow)}) do out(g, v)
		}, want = "eq(c, d), ult(c, d), ule(d, c)"},
		// All else that asks about the difference stays, and so does the difference.
		{make = proc(g: ^Graph) {
			f := compare_parts(g, {x_(g)}, {y_(g)})
			for v in ([]V{do_(g, .Carry, f.last, imm = 4), f.borrow, do_(g, .Overflow, f.last), f.less, f.last}) do out(g, v)
		}, want = "carry4(sub(x, y)), ult(x, y), overflow(sub(x, y)), slt(x, y), sub(x, y)"},
		// Nor is there a comparison with a borrow in, or of another number than 0.
		{make = proc(g: ^Graph) {
			difference := sub(g, x_(g), y_(g), c_(g))
			for v in ([]V{carry_of(g, difference), is_zero(g, difference), do_(g, .Eq, sub(g, x_(g), y_(g)), K(1))}) do out(g, v)
		}, want = "carry8(sub(x, y, c)), eq(sub(x, y, c), 0x0), eq(sub(x, y), 0x1)"},
		// Parts that stay apart are counted, though the borrow between them is a comparison in the end.
		{make = proc(g: ^Graph) {
			low := sub(g, x_(g), y_(g))
			out(g, sub(g, do_(g, .Mul, low, x_(g)), y_(g), carry_of(g, low)))
		}, want = "sub(mul(sub(x, y), x), y, ult(x, y))", not_joined = #partial {.Late_Operand = 1}},
		// But not if it is known that nothing is borrowed: then they are no parts.
		{make = proc(g: ^Graph) {
			low := sub(g, x_(g), K(0))
			out(g, sub(g, do_(g, .Mul, low, x_(g)), y_(g), carry_of(g, low)))
		}, want = "sub(mul(x, x), y)"},
	}) {
		g := Graph{n = 8}
		graph_init(&g)
		x.make(&g)
		finish(&g)
		forms: [Ssa_Version]Made_Up
		defer for &m in forms do made_up_destroy(&m)
		for &m in forms do if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		f := forms[.Simplified].f
		stats, err := simplify.simplify(f)
		testing.expect(t, err == .None && !stats.stopped && made_up_valid(t, &forms[.Simplified]))
		testing.expectf(t, outputs_text(f) == x.want, "%d: %s", i, outputs_text(f))
		testing.expectf(t, stats.not_joined == x.not_joined, "%d: %v", i, stats.not_joined)
		walk: Two_Forms_Walk
		difference := walk_made_up(&forms[.Plain], &forms[.Simplified], &walk, 200, 10)
		testing.expectf(t, difference == "", "%d: %s", i, difference)
	}
	free_all(context.temp_allocator)
}

// A flag is the comparison then, by its name and with the address of the instruction that has set it, or it is gone if nothing has used it.
@(test)
simplify_rules_comparison_places :: proc(t: ^testing.T) {
	g := Graph{n = 8}
	graph_init(&g)
	names := [?]string{"zf", "cf", "sf", "vf"}
	flags: [4]V
	for &v, i in flags do v = register(&g, names[i], 1)
	next_instruction(&g)
	compare := compare_parts(&g, {x_(&g)}, {y_(&g)})
	for v, i in ([]V{compare.zero, compare.borrow, compare.less, do_(&g, .Overflow, compare.last)}) do set(&g, flags[i], v)
	next_instruction(&g)
	branch(&g, 4, do_(&g, .Not, flags[0]))
	branch(&g, 4, do_(&g, .Or, flags[1], flags[2]))
	for v in flags do set(&g, v, num(0))
	finish(&g)
	m: Made_Up
	defer made_up_destroy(&m)
	if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
	f := m.f
	stats, err := simplify.simplify(f)
	testing.expect(t, err == .None && made_up_valid(t, &m))
	testing.expect_value(t, stats.applied, #partial [simplify.Rule]int{.Equal_Difference = 1, .Unsigned_Less = 1, .Signed_Less = 1, .Not_Compare = 1})
	for want, i in ([]string{"", "ult(x, y)", "slt(x, y)", ""}) {
		place, found := ssa.find_place(f, .Write, MADE_UP_START + 1, flags[i].reg)
		testing.expect(t, found)
		if want == "" { // the branch has a comparison of its own
			testing.expect_value(t, place.gone, ssa.Pass.Unused)
			continue
		}
		v := f.values[place.value]
		testing.expect(t, place.gone == .None && place.offset == 0 && place.bits == 1)
		testing.expect_value(t, value_text(f, place.value), want)
		testing.expect(t, v.addr == MADE_UP_START + 1 && v.reg == flags[i].reg)
	}
	conditions := 0
	for &b in f.blocks do if b.term.kind == .Branch && b.term.addr == MADE_UP_START + 2 {
		conditions += 1
		testing.expect_value(t, value_text(f, b.term.args[0]), "ne(x, y)")
		testing.expect_value(t, f.values[b.term.args[0]].addr, MADE_UP_START + 2)
	}
	testing.expect_value(t, conditions, 1)
	free_all(context.temp_allocator)
}

// Of numbers in parts, the difference of the whole ones is where that of the low parts was, in the first instruction. The
// flags are set by the last one, and so are the comparisons that they become.
@(test)
simplify_rules_comparison_places_of_parts :: proc(t: ^testing.T) {
	g := Graph{n = 8}
	graph_init(&g)
	names := [?]string{"zf", "cf", "sf"}
	flags: [3]V
	for &v, i in flags do v = register(&g, names[i], 1)
	low, high := register(&g, "low", 8), register(&g, "high", 8)

	difference := sub(&g, x_(&g), y_(&g)) // cp
	zero, borrow := is_zero(&g, difference), carry_of(&g, difference)
	set(&g, low, difference)
	set(&g, flags[0], zero)
	set(&g, flags[1], borrow)
	next_instruction(&g)

	difference = sub(&g, p_(&g), q_(&g), flags[1]) // cpc
	zero, borrow = do_(&g, .And, is_zero(&g, difference), flags[0]), carry_of(&g, difference)
	less := do_(&g, .Xor, piece(&g, difference, 7, 1), do_(&g, .Overflow, difference))
	set(&g, high, difference)
	for v, i in ([]V{zero, borrow, less}) do set(&g, flags[i], v)
	next_instruction(&g)
	finish(&g)

	m: Made_Up
	defer made_up_destroy(&m)
	if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
	f := m.f
	_, err := simplify.simplify(f)
	testing.expect(t, err == .None && made_up_valid(t, &m))
	Expected :: struct {
		reg:  V,
		set:  u64, // by which instruction
		at:   u64, // where the value is computed
		want: string,
	}
	for x in ([]Expected{
		{low, 0, 0, "sub(concat(x, p), concat(y, q))"},
		{high, 1, 0, "sub(concat(x, p), concat(y, q))"},
		{flags[0], 1, 1, "eq(concat(x, p), concat(y, q))"},
		{flags[1], 1, 1, "ult(concat(x, p), concat(y, q))"},
		{flags[2], 1, 1, "slt(concat(x, p), concat(y, q))"},
	}) {
		place, found := ssa.find_place(f, .Write, MADE_UP_START + x.set, x.reg.reg)
		if !testing.expect(t, found && place.gone == .None) do continue
		testing.expect_value(t, value_text(f, place.value), x.want)
		testing.expect_value(t, f.values[place.value].addr, MADE_UP_START + x.at)
	}
	free_all(context.temp_allocator)
}

// The time grows with the length of the code: for comparisons one after the other, and for one value that is compared with many.
@(test)
simplify_rules_comparisons_are_linear :: proc(t: ^testing.T) {
	work_for :: proc(t: ^testing.T, one_value: bool, n: int) -> (work: int) {
		g := Graph{n = 32}
		graph_init(&g)
		x, y, less, all := x_(&g), y_(&g), register(&g, "less", 1), register(&g, "all", 1)
		for i in 0 ..< n {
			f := compare_parts(&g, {x}, {one_value ? num(u64(i) + 1, 32) : y})
			set(&g, less, do_(&g, .Not, do_(&g, .Or, i % 2 == 0 ? f.borrow : f.less, f.zero)))
			set(&g, all, do_(&g, .Xor, all, less))
			if !one_value do set(&g, x, do_(&g, .Mul, x, y))
			next_instruction(&g)
		}
		finish(&g)
		m: Made_Up
		defer made_up_destroy(&m)
		if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		stats, err := simplify.simplify(m.f)
		testing.expect(t, err == .None && !stats.stopped && made_up_valid(t, &m))
		testing.expect_value(t, stats.applied, #partial [simplify.Rule]int{
			.Equal_Difference = n, .Unsigned_Less = (n + 1) / 2, .Signed_Less = n / 2, .Less_Or_Equal = n, .Not_Compare = n,
		})
		return stats.work
	}
	for one_value in ([]bool{false, true}) {
		small, large := work_for(t, one_value, 500), work_for(t, one_value, 2000)
		log.infof("comparisons, one value %v: work %d and %d", one_value, small, large)
		testing.expectf(t, small > 500 && large < 5 * small, "%d for 500, %d for 2000", small, large)
		free_all(context.temp_allocator)
	}
}

// --- phis ---------------------------------------------------------------------------------------

// What the registers were at the start of the loop are pieces of the new phi. That rests on all arguments of both phis and of the concat, and on
// what says that they belong together.
@(test)
simplify_rules_phi_places :: proc(t: ^testing.T) {
	for first in ([]bool{false, true}) do phi_places(t, first)
	free_all(context.temp_allocator)
}

// `first`: that the bytes belong together is known from the first argument, else from the last one.
@(private = "file")
phi_places :: proc(t: ^testing.T, first: bool) {
	g := Graph{n = 8}
	graph_init(&g)
	x, y := x_(&g), y_(&g)
	if first do split(&g, wide_(&g), x, y)
	next_instruction(&g)
	if first {
		out(&g, x_y(&g))
		set(&g, x, do_(&g, .Not, x))
		set(&g, y, do_(&g, .Not, y))
	} else {
		split(&g, add(&g, x_y(&g), wide_(&g)), x, y)
	}
	branch(&g, 1, c_(&g))
	finish(&g)
	m: Made_Up
	defer made_up_destroy(&m)
	if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
	f := m.f
	START :: u64(MADE_UP_START + 1)
	for i in 1 ..< len(f.uses) do f.uses[i].basis = facts.basis_of(&f.bases, {{key = facts.make_key(.Stack_Delta, facts.function(u64(i))), source = .Heuristic}})
	want: facts.Basis_Id
	read := 0
	for v in f.values {
		if v.kind != .Phi && (v.kind != .Op || (v.code != .Concat && v.code != .Extract)) do continue
		for i in v.first_use ..< v.first_use + v.n_args {
			want = facts.basis_union(&f.bases, want, f.uses[i].basis)
			read += 1
		}
	}
	testing.expect_value(t, read, 8)
	stats, err := simplify.simplify(f, rules = {.Join_Phis})
	testing.expect(t, err == .None && stats.applied[.Join_Phis] == 1 && made_up_valid(t, &m))
	low, _ := ssa.find_place(f, .Phi, START, x.reg)
	high, _ := ssa.find_place(f, .Phi, START, y.reg)
	phi := f.values[low.value]
	testing.expect(t, phi.kind == .Phi && phi.imm == ssa.NO_VAR && phi.reg == arch.REG_NONE && high.value == low.value && slice.equal(f.blocks[phi.block].phis[:], []ssa.Value_Id{low.value}))
	testing.expect_value(t, [4]u8{low.offset, low.bits, high.offset, high.bits}, [4]u8{0, 8, 8, 8})
	testing.expect(t, low.gone == .None && high.gone == .None)
	testing.expect_value(t, [2]facts.Basis_Id{low.basis, high.basis}, [2]facts.Basis_Id{want, want})
}

@(private = "file")
long_of :: proc(g: ^Graph, name: string) -> (v: [4]V) {
	for &x, i in v do x = register(g, fmt.tprintf("%s%d", name, i), 8)
	return
}

@(private = "file")
long_part :: proc(g: ^Graph, v: []V) -> V {
	all := v[0]
	for x in v[1:] do all = do_(g, .Concat, all, x)
	return all
}

@(private = "file")
long_value :: proc(g: ^Graph, v: [4]V) -> V { return do_(g, .Concat, do_(g, .Concat, do_(g, .Concat, v[0], v[1]), v[2]), v[3]) }

// a += b in bytes, as an 8 bit machine does it.
@(private = "file")
long_add :: proc(g: ^Graph, a, b: [4]V) {
	sums: [4]V
	carry: V
	for &s, i in sums {
		s = add(g, a[i], b[i], carry)
		carry = carry_of(g, s)
	}
	for s, i in sums do set(g, a[i], s)
}

@(private = "file")
call :: proc(g: ^Graph) {
	append(&g.now, ir.Op{code = .Jump, a = num(0x1000, 16), hint = .Call})
	next_instruction(g)
}

// Which registers the short text names at each call and exit, one line for each: "call p q", "return".
listed_registers :: proc(f: ^ssa.Function) -> string {
	sb := strings.builder_make(context.temp_allocator)
	ssa.write_function(&sb, f)
	list := strings.builder_make(context.temp_allocator)
	for line in strings.split_lines(strings.to_string(sb), context.temp_allocator) {
		if !strings.has_suffix(line, "...") do continue
		what, _, state := strings.partition(line[2:], "  ")
		strings.write_string(&list, strings.has_prefix(what, "return") ? "return" : strings.has_prefix(what, "call") ? "call" : what)
		for x in strings.split(state, ", ", context.temp_allocator) {
			name, is, _ := strings.partition(x, " = ")
			if is != "" do fmt.sbprintf(&list, " %s", name)
		}
		strings.write_byte(&list, '\n')
	}
	return strings.to_string(list)
}

// The same list by another definition: each bit of a register is followed for itself to where it comes from. A bit of a phi is changed if one of
// the arguments has something else there than this bit of the register. That is never so if no other bit of the way there is.
@(private = "file")
listed_by_bits :: proc(f: ^ssa.Function) -> string {
	Bit :: struct {
		id:  ssa.Value_Id, // a phi
		var: int, // this bit of the register,
		bit: u8, // whichever of the phi it is
	}
	is_changed :: proc(f: ^ssa.Function, changed: map[Bit]bool, id: ssa.Value_Id, at: u8, var: int, bit: u8) -> bool {
		v := &f.values[id]
		#partial switch v.kind {
		case .Entry:  return int(v.imm) != var || at != bit
		case .Result: return f.values[v.args[0]].kind != .Call || int(v.imm) != var || at != bit
		case .Phi:
			if v.imm != ssa.NO_VAR do return int(v.imm) != var || at != bit || changed[{id, var, bit}]
			for i := f.meta[id].places; i != 0; i = f.places[i].next {
				if p := f.places[i]; p.kind == .Phi && f.vars[var].reg == p.reg && p.offset + bit == at do return changed[{id, var, bit}]
			}
		case .Op:
			#partial switch v.code {
			case .Extract: return is_changed(f, changed, v.args[0], at + u8(v.imm), var, bit)
			case .Concat, .ZExt:
				border := f.values[v.args[0]].bits
				if at < border do return is_changed(f, changed, v.args[0], at, var, bit)
				if v.code == .Concat do return is_changed(f, changed, v.args[1], at - border, var, bit)
			}
		}
		return true
	}
	changed := make(map[Bit]bool, context.temp_allocator)
	for again := true; again; {
		again = false
		for b in f.blocks do for phi in b.phis {
			if f.values[phi].type != .Bits do continue
			for i := f.meta[phi].places; i != 0; i = f.places[i].next {
				p := f.places[i]
				if p.kind != .Phi do continue
				var := int(f.var_of[p.reg])
				for bit in 0 ..< p.bits do for arg in ssa.args(f, phi) {
					if changed[{phi, var, bit}] || !is_changed(f, changed, arg, p.offset + bit, var, bit) do continue
					changed[{phi, var, bit}] = true
					again = true
				}
			}
		}
	}
	list := strings.builder_make(context.temp_allocator)
	add_line :: proc(list: ^strings.Builder, f: ^ssa.Function, changed: map[Bit]bool, what: string, state: []ssa.Value_Id, is_return: bool) {
		strings.write_string(list, what)
		for id, var in state {
			reg := f.vars[var].reg
			if reg == arch.REG_NONE || f.arch.registers[reg].bits == 1 || (is_return && reg == f.arch.stack_pointer) do continue
			for bit in 0 ..< f.values[id].bits do if is_changed(f, changed, id, bit, var, bit) {
				fmt.sbprintf(list, " %s", f.arch.registers[reg].name)
				break
			}
		}
		strings.write_byte(list, '\n')
	}
	for b in f.blocks {
		for id in b.values do if f.values[id].kind == .Call do add_line(&list, f, changed, "call", ssa.args(f, id)[1:], false)
		if b.term.kind == .Exit do add_line(&list, f, changed, "return", b.term.args[1:], true)
	}
	return strings.to_string(list)
}

// A register of 16 bits, and its two halves.
@(private = "file")
with_halves :: proc(g: ^Graph, name: string) -> (whole, low, high: V) {
	whole = register(g, name, 16)
	low = register(g, fmt.tprintf("%s_low", name), 8)
	high = register(g, fmt.tprintf("%s_high", name), 8)
	for half, i in ([]V{low, high}) {
		r := &g.regs[half.reg]
		r.parent, r.offset = whole.reg, u8(8 * i)
	}
	return
}

// Adds a number to the parts of another one, with a carry in that is always 0, which only the rules find out.
@(private = "file")
add_nothing :: proc(g: ^Graph, number: []V) {
	carry := do_(g, .Carry, add(g, register(g, "e16", 16), num(0x100, 16)), imm = 8)
	sums := make([]V, len(number), context.temp_allocator)
	for &s, i in sums {
		s = add(g, number[i], num(0, number[i].bits), carry)
		carry = carry_of(g, s)
	}
	for s, i in sums do set(g, number[i], s)
}

// A call or exit does not list a register that the function has not written, also if its phi is joined with others.
@(test)
simplify_rules_phis_untouched :: proc(t: ^testing.T) {
	store :: proc(g: ^Graph, v: V) { append(&g.now, ir.Op{code = .Store, space = 1, a = register(g, "sp", 16), b = v}) }
	// Two loops inside of each other put the number together, and that is all that says that it is one. In the inner one there is a call, and then
	// `change` on one of two ways. The part `zero` is 0 at first.
	loops :: proc(g: ^Graph, number: []V, change: proc(g: ^Graph, number: []V) = nil, zero := -1) {
		whole :: proc(g: ^Graph, number: []V) -> V {
			v := number[0]
			for x in number[1:] do v = do_(g, .Concat, v, x)
			return v
		}
		OUTER, INNER, BEHIND :: 1, 2, 7
		store(g, num(1, 8))
		if zero >= 0 do set(g, number[zero], num(0, 8))
		next_instruction(g)
		store(g, whole(g, number))
		next_instruction(g)
		store(g, whole(g, number))
		branch(g, BEHIND, c_(g))
		call(g)
		branch(g, 6, register(g, "e", 1))
		if change != nil do change(g, number)
		next_instruction(g)
		jump_to(g, INNER)
		branch(g, OUTER, register(g, "d", 1))
		call(g)
	}
	Example :: struct {
		name:   string,
		make:   proc(g: ^Graph),
		joined: int,
		want:   string,
		pieces: int, // that have a line
		line:   string, // the text has it
		plain:  string, // the list of the plain form, if it is another one
	}
	for x in ([]Example{
		// In a plain form, what is taken out of a value that was put together counts as written, and so do all bits of a value.
		{name = "taken out again unchanged", want = "call\ncall\nreturn\n", plain = "call p q r\ncall p q r\nreturn\n", make = proc(g: ^Graph) {
			p, q, r := p_(g), q_(g), register(g, "r", 8)
			again :: proc(g: ^Graph, p, q, r: V) {
				split(g, do_(g, .Concat, p, q), p, q)
				set(g, r, piece(g, r, 0, 8))
			}
			again(g, p, q, r)
			call(g)
			branch(g, 3, c_(g))
			again(g, p, q, r)
			next_instruction(g)
			call(g)
		}},
		{name = "nothing is written", joined = 2, want = "call\ncall\nreturn\n", make = proc(g: ^Graph) { loops(g, {p_(g), q_(g)}) }},
		{name = "four bytes", joined = 6, want = "call\ncall\nreturn\n", make = proc(g: ^Graph) {
			a := long_of(g, "a")
			loops(g, a[:])
		}},
		{name = "one byte is written on one way", joined = 2, want = "call q\ncall q\nreturn\n", pieces = 1, make = proc(g: ^Graph) {
			loops(g, {p_(g), q_(g)}, proc(g: ^Graph, v: []V) { set(g, v[1], do_(g, .Not, v[1])) })
		}},
		{name = "the third of four bytes is written on one way", joined = 6, want = "call a2\ncall a2\nreturn\n", pieces = 1, make = proc(g: ^Graph) {
			a := long_of(g, "a")
			loops(g, a[:], proc(g: ^Graph, v: []V) { set(g, v[2], do_(g, .Not, v[2])) })
		}},
		// Each has only values from the entry and from calls, but one of them has those of the other one.
		{name = "they change places on one way", joined = 2, want = "call p q\ncall p q\nreturn\n", pieces = 2, make = proc(g: ^Graph) {
			loops(g, {p_(g), q_(g)}, proc(g: ^Graph, v: []V) {
				low := kept(g, v[0])
				set(g, v[0], v[1])
				set(g, v[1], low)
			})
		}},
		{name = "one gets the other one on one way", joined = 2, want = "call q\ncall q\nreturn\n", pieces = 1, make = proc(g: ^Graph) {
			loops(g, {p_(g), q_(g)}, proc(g: ^Graph, v: []V) { set(g, v[1], v[0]) })
		}},
		// There is no phi of r. The place where it is written leads to the phi, too, but is none of a phi.
		{name = "one always has what another register had, which gets it back", joined = 2, want = "call p r\ncall p r\nreturn\n", pieces = 1, make = proc(g: ^Graph) {
			p, r := p_(g), register(g, "r", 8)
			both := proc(g: ^Graph) {
				set(g, register(g, "r", 8), p_(g))
				store(g, do_(g, .Concat, p_(g), q_(g)))
			}
			set(g, p, r)
			store(g, num(1, 8))
			next_instruction(g)
			both(g)
			next_instruction(g)
			both(g)
			branch(g, 5, c_(g))
			call(g)
			set(g, p, r)
			jump_to(g, 2)
			branch(g, 1, register(g, "d", 1))
			call(g)
		}},
		{name = "written on one way, with more ways behind it", want = "call\ncall p\ncall p\ncall p\nreturn\n", make = proc(g: ^Graph) {
			call(g)
			branch(g, 3, c_(g))
			set(g, p_(g), do_(g, .Not, p_(g)))
			next_instruction(g)
			for _ in 0 ..< 2 {
				branch(g, len(g.code) + 2, c_(g))
				call(g)
			}
			store(g, num(1, 8))
			next_instruction(g)
			call(g)
		}},
		// An argument is a zext then.
		{name = "the high byte is 0 at first", joined = 2, want = "call q\ncall q\nreturn\n", pieces = 1, line = "= zext p.0", make = proc(g: ^Graph) { loops(g, {p_(g), q_(g)}, zero = 1) }},
		// The other argument is concat(concat(a0, a1), a2)[8:16] then, over a border.
		{name = "two of three bytes that get themselves again", joined = 1, want = "call\nreturn\n", line = "[8:16]", make = proc(g: ^Graph) {
			a := long_of(g, "a")
			store(g, do_(g, .Concat, a[1], a[2]))
			branch(g, 2, c_(g))
			add_nothing(g, a[:3])
			next_instruction(g)
			store(g, do_(g, .Concat, a[1], a[2]))
			call(g)
		}},
		// Registers and variables are not counted alike then. Half of what the last call left in `w` is still there.
		{name = "one half of a register is written", joined = 2, want = "call\ncall\ncall w\nreturn\n", pieces = 2, make = proc(g: ^Graph) {
			_, _, high := with_halves(g, "w")
			loops(g, {p_(g), q_(g)})
			set(g, high, do_(g, .Not, high))
			call(g)
		}},
		{name = "one half of a register is written in a loop", joined = 2, want = "call w\ncall w\nreturn\n", pieces = 1, make = proc(g: ^Graph) {
			with_halves(g, "w")
			loops(g, {p_(g), q_(g)}, proc(g: ^Graph, v: []V) { set(g, register(g, "w_high", 8), do_(g, .Not, v[0])) })
		}},
		{name = "the low byte is 0 at first", joined = 2, want = "call p\ncall p\nreturn\n", pieces = 1, line = "= concat 0x0, q.0", make = proc(g: ^Graph) { loops(g, {p_(g), q_(g)}, zero = 0) }},
	}) {
		for join in ([]bool{false, true}) {
			g := Graph{n = 8}
			graph_init(&g)
			x.make(&g)
			finish(&g)
			m: Made_Up
			defer made_up_destroy(&m)
			if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
			plain := listed_registers(m.f)
			testing.expectf(t, plain == x.plain || x.plain == "", "%s, plain:\n%s", x.name, plain)
			stats, err := simplify.simplify(m.f, rules = join ? ~{} : ~{.Join_Phis})
			testing.expect(t, err == .None && made_up_valid(t, &m))
			testing.expectf(t, stats.applied[.Join_Phis] == (join ? x.joined : 0), "%s: joined %d", x.name, stats.applied[.Join_Phis])
			sb := strings.builder_make(context.temp_allocator)
			ssa.write_function(&sb, m.f)
			text := strings.to_string(sb)
			testing.expectf(t, listed_registers(m.f) == x.want, "%s, joined %v:\n%s", x.name, join, text)
			by_bits := listed_by_bits(m.f)
			testing.expectf(t, by_bits == x.want, "%s, joined %v, by bits:\n%s", x.name, join, by_bits)
			pieces := 0
			for v in ([]string{"[0:8]", "[8:8]", "[16:8]", "[24:8]"}) do pieces += strings.count(text, v)
			testing.expectf(t, !join || (pieces == x.pieces && strings.contains(text, x.line)), "%s:\n%s", x.name, text)
		}
	}
	free_all(context.temp_allocator)
}

// The bits of a phi that is joined can come over any number of values of which each is a part of the next one. This is a row
// of them, and at each there is such a phi: the time must grow with the length and not with its square. What was cut off can even be a ring.
@(test)
simplify_rules_phis_untouched_far :: proc(t: ^testing.T) {
	FEW :: 750
	small: int
	for steps in ([]int{0, FEW, 4 * FEW}) {
		ring := steps == 0
		g := Graph{n = 8}
		graph_init(&g)
		p, q, v := p_(&g), q_(&g), register(&g, "v", 24)
		round :: proc(g: ^Graph, v: V) { set(g, v, piece(g, do_(g, .Concat, c_(g), v), 1, 24)) }
		take :: proc(g: ^Graph, p, q, v: V) {
			all := kept(g, v)
			set(g, p, piece(g, all, 0, 8))
			set(g, q, piece(g, all, 8, 8))
		}
		together :: proc(g: ^Graph, p, q: V) { append(&g.now, ir.Op{code = .Store, space = 1, a = register(g, "sp", 16), b = do_(g, .Concat, p, q)}) }
		if ring {
			// 0 goes on to 1 or 3. 1 is cut off, and 2 goes back to it or on to 3.
			branch(&g, 3, c_(&g))
			round(&g, v)
			next_instruction(&g)
			take(&g, p, q, v)
			branch(&g, 1, register(&g, "d", 1))
			together(&g, p, q)
		} else {
			set(&g, v, do_(&g, .Concat, do_(&g, .Concat, p, q), register(&g, "r", 8)))
			for _ in 0 ..< steps {
				round(&g, v)
				branch(&g, len(g.code) + 2, c_(&g))
				take(&g, p, q, v)
				next_instruction(&g)
				together(&g, p, q)
			}
		}
		next_instruction(&g)
		call(&g)
		finish(&g)
		m: Made_Up
		defer made_up_destroy(&m)
		if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		f := m.f
		if ring {
			for to, slot in f.blocks[0].term.succs do if f.blocks[to].addr == MADE_UP_START + 1 {
				made_up_cut(f, 0, slot)
				break
			}
			place, found := ssa.find_place(f, .Phi, MADE_UP_START + 1, v.reg)
			if !testing.expect(t, found) do return
			phi := place.value
			testing.expect_value(t, len(ssa.args(f, phi)), 1)
			testing.expect_value(t, ssa.replace(f, phi, ssa.args(f, phi)[0], pass = .Trivial_Phis), ssa.Replace_Error.None)
			if !made_up_valid(t, &m) do return
		}
		stats, err := simplify.simplify(f, rules = {.Join_Phis})
		testing.expect(t, err == .None && made_up_valid(t, &m))
		testing.expect_value(t, stats.applied[.Join_Phis], ring ? 1 : steps)
		list := listed_registers(f)
		testing.expectf(t, list == (ring ? "call p q v\nreturn\n" : "call v\nreturn\n"), "ring %v: %s", ring, list)
		if ring do continue
		// In an open edit the work is counted.
		testing.expect_value(t, ssa.edit_begin(f, context.temp_allocator), ssa.Edit_Error.None)
		before := f.edit.work
		sb := strings.builder_make(context.temp_allocator)
		ssa.write_function(&sb, f)
		work := f.edit.work - before
		ssa.edit_end(f)
		log.infof("%d values: work %d", len(f.values), work)
		if steps == FEW do small = work
		else do testing.expectf(t, small > len(f.values) / 4 && work <= 5 * small, "work %d and %d", small, work)
	}
	free_all(context.temp_allocator)
}

// The same for random loops and calls, where numbers of several parts become each other: joined or not, the same registers are listed, and these are
// the ones of which a bit was changed.
@(test)
simplify_rules_phis_untouched_random :: proc(t: ^testing.T) {
	joined, some, none := 0, 0, 0
	for n in 0 ..< 1500 {
		seed := 20261230_1 * 10000 + u64(n)
		random := rand.create(seed)
		context.random_generator = rand.default_random_generator(&random)
		g := Graph{n = 8}
		graph_init(&g)
		numbers: [2][]V
		count := rand.choice([]int{2, 2, 3, 4})
		halves := rand.int_max(3) == 0 // of the first part of each
		low, high: [2]V
		for &v, i in numbers {
			v = make([]V, count, context.temp_allocator)
			for &x, k in v {
				if k == 0 && halves do x, low[i], high[i] = with_halves(&g, fmt.tprintf("n%d_0", i))
				else do x = register(&g, fmt.tprintf("n%d_%d", i, k), 8)
			}
		}
		length := 4 + rand.int_max(8)
		for _ in 0 ..< length {
			which := rand.int_max(2)
			a := numbers[which]
			for _ in 0 ..< rand.int_max(3) {
				i, k := rand.int_max(count), rand.int_max(count)
				if a[i].bits != a[k].bits do i = k
				switch rand.int_max(18) {
				case 0:
					x := a[k]
					if x.bits == 16 && rand.int_max(3) > 0 do x = rand.int_max(2) == 0 ? low[which] : high[which]
					set(&g, x, do_(&g, .Not, x))
				case 1: set(&g, a[k], num(0, a[k].bits))
				case 2: set(&g, a[k], rand.choice(numbers[:])[k])
				case 3:
					low := kept(&g, a[i])
					set(&g, a[i], a[k])
					set(&g, a[k], low)
				case 4: add_nothing(&g, a)
				case 5: // all but the first part are taken out of the whole again
					all := kept(&g, long_part(&g, a))
					at := u64(a[0].bits)
					for x in a[1:] {
						set(&g, x, piece(&g, all, at, x.bits))
						at += u64(x.bits)
					}
				case: // a number is put together, mostly one that is the same everywhere, or with two parts swapped
					v := slice.clone(numbers[rand.int_max(6) / 5], context.temp_allocator)
					if rand.int_max(5) == 0 do v[0], v[1] = v[1], v[0]
					if rand.int_max(3) == 0 do v = v[len(v) - 2:]
					append(&g.now, ir.Op{code = .Store, space = 1, a = register(&g, "sp", 16), b = long_part(&g, v)})
				}
			}
			if rand.int_max(4) == 0 do append(&g.now, ir.Op{code = .Jump, a = num(0x1000, 16), hint = .Call})
			else if rand.int_max(3) > 0 {
				branch(&g, rand.int_max(length + 1), register(&g, rand.int_max(2) == 0 ? "c" : "d", 1))
				continue
			}
			next_instruction(&g)
		}
		call(&g)
		finish(&g)
		listed: [2]string
		for &list, join in listed {
			m: Made_Up
			defer made_up_destroy(&m)
			if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
			stats, err := simplify.simplify(m.f, rules = join == 1 ? ~{} : ~{.Join_Phis})
			if !testing.expect(t, err == .None && made_up_valid(t, &m)) do return
			list = listed_registers(m.f)
			by_bits := listed_by_bits(m.f)
			if !testing.expectf(t, list == by_bits, "seed %d, joined %d:\n%s\nand by bits\n%s", seed, join, list, by_bits) do return
			if stats.applied[.Join_Phis] == 0 do continue
			joined += 1
			names := strings.count(list, "n0_") + strings.count(list, "n1_")
			some += names
			none += 2 * count * strings.count(list, "\n") - names
		}
		if !testing.expectf(t, listed[0] == listed[1], "seed %d:\n%s\nand with joined phis\n%s", seed, listed[0], listed[1]) do return
		free_all(context.temp_allocator)
	}
	log.infof("%d functions with joined phis: %d registers listed, %d not", joined, some, none)
	testing.expect(t, joined > 200 && some > 400 && none > 1000)
}

// All rules together, as text.
@(test)
simplify_rules_phis_with_others :: proc(t: ^testing.T) {
	Example :: struct {
		name: string,
		make: proc(g: ^Graph),
		want: string,
	}
	// There are no numbers but in the sums, and in what is done at the end.
	for x in ([]Example{
		{name = "a sum of four bytes in a loop", make = proc(g: ^Graph) {
			a, b := long_of(g, "a"), long_of(g, "b")
			for v in a do set(g, v, num(0, 8))
			next_instruction(g)
			long_add(g, a, b)
			branch(g, 1, c_(g))
			out(g, long_value(g, a))
		}, want = `
b0:  0x0010
  goto b1
b1:  0x0011  from b0, b1
  t1:32 = phi  b0: 0x0, b1: o10.1
  t2:16 = concat b0.0, b1.0
  t3:24 = concat t2, b2.0
  t4:32 = concat t3, b3.0
  o10.1 = add t1, t4
  a0.1  = o10.1[0:8]
  a1.1  = o10.1[8:8]
  a2.1  = o10.1[16:8]
  a3.1  = o10.1[24:8]
  if c.0 goto b1 else b2
b2:  0x0012  from b1
  return  a0 = a0.1, a1 = a1.1, a2 = a2.1, a3 = a3.1, o10 = o10.1, ...
`},
		{name = "loops inside of each other", make = proc(g: ^Graph) {
			a, b, s := long_of(g, "a"), long_of(g, "b"), long_of(g, "s")
			for v in a do set(g, v, num(0, 8))
			for v, i in s do set(g, v, num(i == 0 ? 1 : 0, 8))
			next_instruction(g)
			for v, i in s do set(g, v, a[i])
			next_instruction(g)
			long_add(g, s, b)
			branch(g, 2, c_(g))
			for v, i in a do set(g, v, s[i])
			branch(g, 1, register(g, "d", 1))
			out(g, long_value(g, a))
		}, want = `
b0:  0x0010
  goto b1
b1:  0x0011  from b0, b3
  t1:32 = phi  b0: 0x0, b3: o15.1
  goto b2
b2:  0x0012  from b1, b2
  t2:32 = phi  b1: t1, b2: o15.1
  t3:16 = concat b0.0, b1.0
  t4:24 = concat t3, b2.0
  t5:32 = concat t4, b3.0
  o15.1 = add t2, t5
  s0.1  = o15.1[0:8]
  s1.1  = o15.1[8:8]
  s2.1  = o15.1[16:8]
  s3.1  = o15.1[24:8]
  if c.0 goto b2 else b3
b3:  0x0013  from b2
  if d.0 goto b1 else b4
b4:  0x0014  from b3
  return  a0 = s0.1, a1 = s1.1, a2 = s2.1, a3 = s3.1, s0 = s0.1, s1 = s1.1, s2 = s2.1, s3 = s3.1, o15 = o15.1, ...
`},
		{name = "both ways bring the same", make = proc(g: ^Graph) {
			branch(g, 2, c_(g))
			split(g, wide_(g), x_(g), y_(g))
			jump_to(g, 3)
			split(g, wide_(g), x_(g), y_(g))
			next_instruction(g)
			out(g, x_y(g))
		}, want = `
b0:  0x0010
  if c.0 goto b2 else b1
b1:  0x0011  from b0
  goto b3
b2:  0x0012  from b0
  goto b3
b3:  0x0013  from b1, b2
  y.1 = w.0[8:8]
  x.1 = w.0[0:8]
  return  x = x.1, y = y.1, o5 = w.0, ...
`},
		{name = "three bytes, put together from the high end", make = proc(g: ^Graph) {
			x, y, p := x_(g), y_(g), p_(g)
			split(g, add(g, do_(g, .Concat, x, do_(g, .Concat, y, p)), register(g, "w", 24)), x, y, p)
			branch(g, 0, c_(g))
		}, want = `
b0:  0x0010
  t1:16 = concat y.0, p.0
  t2:24 = concat x.0, t1
  goto b1
b1:  0x0010  from b0, b1
  t3:24 = phi  b0: t2, b1: t4
  t4:24 = add t3, w.0
  x.1   = t4[0:8]
  y.1   = t4[8:8]
  p.1   = t4[16:8]
  if c.0 goto b1 else b2
b2:  0x0011  from b1
  return  x = x.1, y = y.1, p = p.1, ...
`},
		{name = "each byte with the next one", make = proc(g: ^Graph) {
			a := long_of(g, "a")
			out(g, do_(g, .Concat, a[0], a[1]))
			out(g, do_(g, .Concat, a[1], a[2]))
			out(g, do_(g, .Concat, a[2], a[3]))
			split(g, register(g, "l", 32), a[0], a[1], a[2], a[3])
			branch(g, 0, c_(g))
		}, want = `
b0:  0x0010
  t1:16 = concat a0.0, a1.0
  t2:16 = concat a2.0, a3.0
  goto b1
b1:  0x0010  from b0, b1
  t3:16 = phi  b0: t1, b1: t5
  t4:16 = phi  b0: t2, b1: t6
  a2.1  = t4[0:8]
  a1.1  = t3[8:8]
  o6.1  = concat a1.1, a2.1
  a0.1  = l.0[0:8]
  a1.2  = l.0[8:8]
  a2.2  = l.0[16:8]
  a3.1  = l.0[24:8]
  t5:16 = l.0[0:16]
  t6:16 = l.0[16:16]
  if c.0 goto b1 else b2
b2:  0x0011  from b1
  return  a0 = a0.1, a1 = a1.2, a2 = a2.2, a3 = a3.1, o5 = t3, o6 = o6.1, o7 = t4, ...
`},
	}) {
		g := Graph{n = 8}
		graph_init(&g)
		x.make(&g)
		finish(&g)
		forms: [Ssa_Version]Made_Up
		defer for &m in forms do made_up_destroy(&m)
		for &m in forms do if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		f := forms[.Simplified].f
		stats, err := simplify.simplify(f, after = expect_valid_each_time(t, &forms[.Simplified]))
		testing.expect(t, err == .None && !stats.stopped && made_up_valid(t, &forms[.Simplified]))
		sb := strings.builder_make(context.temp_allocator)
		ssa.write_function(&sb, f)
		want, _ := strings.replace_all(x.want, "\r\n", "\n", context.temp_allocator) // a checkout can have CRLF
		testing.expectf(t, strings.to_string(sb) == strings.trim_left(want, "\n"), "%s: %v\n%s", x.name, stats.applied, strings.to_string(sb))
		walk: Two_Forms_Walk
		difference := walk_made_up(&forms[.Plain], &forms[.Simplified], &walk, 200, 20)
		testing.expectf(t, difference == "", "%s: %s", x.name, difference)
	}
	free_all(context.temp_allocator)
}

// If a joined phi turns out to be one value, its places are gone for that reason, like those of any phi.
@(test)
simplify_rules_joined_phi_is_trivial :: proc(t: ^testing.T) {
	g := Graph{n = 8}
	graph_init(&g)
	branch(&g, 2, c_(&g))
	split(&g, wide_(&g), x_(&g), y_(&g))
	jump_to(&g, 3)
	split(&g, wide_(&g), x_(&g), y_(&g))
	next_instruction(&g)
	out(&g, x_y(&g))
	finish(&g)
	m: Made_Up
	defer made_up_destroy(&m)
	if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
	stats, err := simplify.simplify(m.f)
	testing.expect(t, err == .None && stats.applied[.Join_Phis] == 1 && made_up_valid(t, &m))
	testing.expect_value(t, outputs_text(m.f), "w")
	for v in ([]V{x_(&g), y_(&g)}) {
		p, ok := ssa.find_place(m.f, .Phi, MADE_UP_START + 3, v.reg)
		testing.expectf(t, ok && p.value == ssa.NO_VALUE && p.gone == .Trivial_Phis, "%v", p^)
	}
	free_all(context.temp_allocator)
}

// Edges from blocks that cannot be reached have an argument, too, and it can say that two phis belong together. Phis that are in such blocks stay.
@(test)
simplify_rules_phis_out_of_reach :: proc(t: ^testing.T) {
	Way :: enum {
		An_Edge,
		The_Phis,
	}
	for way in Way {
		g := Graph{n = 8}
		graph_init(&g)
		branch(&g, 2, c_(&g))
		if way == .An_Edge {
			split(&g, wide_(&g), x_(&g), y_(&g))
			jump_to(&g, 4)
			branch(&g, 4, register(&g, "d", 1))
			set(&g, x_(&g), do_(&g, .Not, x_(&g)))
			set(&g, y_(&g), do_(&g, .Not, y_(&g)))
			next_instruction(&g)
		} else {
			jump_to(&g, 3)
			split(&g, add(&g, x_y(&g), wide_(&g)), x_(&g), y_(&g))
			branch(&g, 2, register(&g, "d", 1))
		}
		out(&g, way == .An_Edge ? x_y(&g) : x_(&g))
		finish(&g)
		forms: [Ssa_Version]Made_Up
		defer for &m in forms do made_up_destroy(&m)
		for &m in forms {
			if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
			f := m.f
			for to, slot in f.blocks[0].term.succs do if f.blocks[to].addr == MADE_UP_START + (way == .An_Edge ? 1 : 2) {
				made_up_cut(f, 0, slot)
				break
			}
			testing.expect_value(t, f.blocks[0].term.kind, ssa.Terminator_Kind.Goto)
			if !made_up_valid(t, &m) do return
		}
		stats, err := simplify.simplify(forms[.Simplified].f, rules = {.Join_Phis})
		testing.expect(t, err == .None && !stats.stopped && made_up_valid(t, &forms[.Simplified]))
		testing.expectf(t, stats.applied[.Join_Phis] == (way == .An_Edge ? 1 : 0), "%v: %v", way, stats)
		walk: Two_Forms_Walk
		difference := walk_made_up(&forms[.Plain], &forms[.Simplified], &walk, 50, 10)
		testing.expectf(t, difference == "", "%v: %s", way, difference)
	}
	free_all(context.temp_allocator)
}

// Which rule waits for which: a phi of two parts hides that one of them is the same on all ways, and that can come out only when sums are joined. And
// a carry out of zeros still belongs to a sum that can be joined only once phis are.
@(test)
simplify_rules_phis_wait :: proc(t: ^testing.T) {
	Way :: enum {
		For_The_Others,
		For_Chains,
		Before_Carries,
	}
	for way in Way {
		g := Graph{n = 8}
		graph_init(&g)
		x, y, p, zero := x_(&g), y_(&g), p_(&g), num(0, 8)
		split(&g, wide_(&g), x, y)
		next_instruction(&g)
		want: [2]int // chains and phis
		switch way {
		case .For_The_Others:
			out(&g, x_y(&g))
			set(&g, x, add(&g, x, zero)) // x never changes
			set(&g, y, do_(&g, .Mul, y, p))
		case .For_Chains: // x + 1 - 1 is x, but the carries of both ask about the sums
			out(&g, x_y(&g))
			more := add(&g, x, num(1, 8))
			more_y := add(&g, y, zero, carry_of(&g, more))
			less := sub(&g, more, num(1, 8))
			less_y := sub(&g, more_y, zero, carry_of(&g, less))
			set(&g, x, less)
			set(&g, y, do_(&g, .Mul, less_y, p))
			want = {2, 0}
		case .Before_Carries: // the concat is computed after the low part of the sum, but the phi is not
			low := add(&g, p, zero)
			high := add(&g, x_y(&g), num(5, 16), carry_of(&g, low))
			out(&g, low)
			split(&g, high, x, y)
			want = {1, 1}
		}
		branch(&g, 1, c_(&g))
		finish(&g)
		forms: [Ssa_Version]Made_Up
		defer for &m in forms do made_up_destroy(&m)
		for &m in forms do if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		stats, err := simplify.simplify(forms[.Simplified].f)
		testing.expect(t, err == .None && !stats.stopped && made_up_valid(t, &forms[.Simplified]))
		testing.expectf(t, [2]int{stats.applied[.Chain], stats.applied[.Join_Phis]} == want, "%v: %v", way, stats.applied)
		walk: Two_Forms_Walk
		difference := walk_made_up(&forms[.Plain], &forms[.Simplified], &walk, 100, 20)
		testing.expectf(t, difference == "", "%v: %s", way, difference)
	}
	free_all(context.temp_allocator)
}

// One of two concats of a pair has found nothing that speaks for it and is gone then, before there is something: in the next pass it is found from the
// other one.
@(test)
simplify_rules_phis_second_look :: proc(t: ^testing.T) {
	g := Graph{n = 8}
	graph_init(&g)
	pair :: proc(g: ^Graph, name: string) -> [2]V { return {register(g, fmt.tprintf("%sl", name), 8), register(g, fmt.tprintf("%sh", name), 8)} }
	concat :: proc(g: ^Graph, v: [2]V) -> V { return do_(g, .Concat, v[0], v[1]) }
	store :: proc(g: ^Graph, v: V) { append(&g.now, ir.Op{code = .Store, space = 1, a = register(g, "sp", 16), b = v}) }
	// Everything is behind branches. a is one of two numbers of which nothing says that they are ones, b is w on both ways, c is a or
	// w, and d is a or another number.
	a, b, c, d := pair(&g, "a"), pair(&g, "b"), pair(&g, "c"), pair(&g, "d")
	w := wide_(&g)
	branch(&g, 2, c_(&g))
	for v in a do set(&g, v, do_(&g, .Not, v))
	branch(&g, 4, register(&g, "f", 1))
	split(&g, w, b[0], b[1])
	split(&g, w, c[0], c[1])
	for v in d do set(&g, v, do_(&g, .Not, v))
	jump_to(&g, 5)
	split(&g, w, b[0], b[1])
	for v, i in c do set(&g, v, a[i])
	for v, i in d do set(&g, v, a[i])
	next_instruction(&g)
	branch(&g, 7, register(&g, "g", 1))
	store(&g, do_(&g, .And, concat(&g, d), do_(&g, .Xor, concat(&g, b), w))) // it is 0
	next_instruction(&g)
	store(&g, concat(&g, c)) // when this is joined, there is a concat of a
	branch(&g, 9, register(&g, "h", 1))
	store(&g, concat(&g, d))
	next_instruction(&g)
	finish(&g)
	forms: [Ssa_Version]Made_Up
	defer for &m in forms do made_up_destroy(&m)
	for &m in forms do if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
	stats, err := simplify.simplify(forms[.Simplified].f)
	testing.expect(t, err == .None && !stats.stopped && made_up_valid(t, &forms[.Simplified]))
	testing.expect_value(t, stats.applied[.Join_Phis], 3)
	walk: Two_Forms_Walk
	difference := walk_made_up(&forms[.Plain], &forms[.Simplified], &walk, 100, 20)
	testing.expect(t, difference == "", difference)
	free_all(context.temp_allocator)
}

// Without memory it says so, also if that is missed while a pair wakes others.
@(test)
simplify_rules_phis_without_memory :: proc(t: ^testing.T) {
	PAIRS :: 21
	for star in ([]bool{false, true}) {
		g := Graph{n = 8}
		graph_init(&g)
		if star do star_of_pairs(&g, PAIRS)
		else do row_of_pairs(&g, PAIRS)
		finish(&g)
		for fail_at := 1; ; fail_at += 1 {
			m: Made_Up
			defer made_up_destroy(&m)
			if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
			failing := Failing_Allocator{backing = context.allocator, fail_at = fail_at}
			stats, err := simplify.simplify(m.f, {failing_allocator_proc, &failing})
			enough := failing.calls < fail_at
			testing.expectf(t, err == (enough ? ssa.Edit_Error.None : .Out_Of_Memory) && failing.alive == 0 && made_up_valid(t, &m), "a star %v, call %d: %v", star, fail_at, err)
			if !enough do continue
			testing.expect_value(t, stats.applied[.Join_Phis], PAIRS)
			break
		}
	}
	free_all(context.temp_allocator)
}

// All pairs are a number a behind one way, and on the other one a with its parts swapped. Only the last pair is a wide one there, and all others wait
// for the concat of a that it needs then.
@(private = "file")
star_of_pairs :: proc(g: ^Graph, n: int) {
	low, high := p_(g), q_(g)
	branch(g, 2, c_(g))
	for part in ([]V{low, high}) do set(g, part, do_(g, .Not, part))
	next_instruction(g)
	first := len(g.regs)
	for _ in 0 ..< n do append(&g.regs, arch.Register{"l", 8, arch.REG_NONE, 0, false, false}, arch.Register{"h", 8, arch.REG_NONE, 0, false, false})
	pair :: proc(first, i: int) -> [2]V { return {ir.reg(arch.Reg_Id(first + 2 * i), 8), ir.reg(arch.Reg_Id(first + 2 * i + 1), 8)} }
	last := pair(first, n - 1)
	assign :: proc(g: ^Graph, to: [2]V, low, high: V) {
		set(g, to[0], low)
		set(g, to[1], high)
		next_instruction(g)
	}
	for i in 0 ..< n - 1 do assign(g, pair(first, i), high, low)
	split(g, wide_(g), last[0], last[1])
	branch(g, len(g.code) + 1 + n, register(g, "d", 1))
	for i in 0 ..< n do assign(g, pair(first, i), low, high)
	for i in 0 ..< n {
		v := pair(first, i)
		append(&g.now, ir.Op{code = .Store, space = 1, a = register(g, "sp", 16), b = do_(g, .Concat, v[0], v[1])})
		next_instruction(g)
	}
}

// Pair i is one of the numbers i and i - 1, of which each is one of two, behind a branch of its own. Only the last pair can be a wide one,
// too. When that is joined, it needs the concat of the number before it, which is what the pair before it waits for.
@(private = "file")
row_of_pairs :: proc(g: ^Graph, n: int) {
	x, y, c := x_(g), y_(g), c_(g)
	numbers := [2][2]V{{p_(g), q_(g)}, {register(g, "r", 8), register(g, "s", 8)}} // the last two
	for i in 0 ..= n {
		now, before := numbers[i % 2], numbers[1 - i % 2]
		for part, k in now do set(g, part, num(u64(2 * i + k), 8))
		branch(g, len(g.code) + 2, c)
		for part in now do set(g, part, do_(g, .Not, part))
		next_instruction(g)
		if i == 0 do continue
		set(g, x, now[0])
		set(g, y, now[1])
		at := len(g.code)
		branch(g, i == n ? at + 3 : at + 2, c)
		set(g, x, before[0])
		set(g, y, before[1])
		if i == n {
			branch(g, at + 3, register(g, "d", 1))
			split(g, wide_(g), x, y)
		}
		next_instruction(g)
		append(&g.now, ir.Op{code = .Store, space = 1, a = register(g, "sp", 16), b = x_y(g)})
	}
}

// The time grows with the length of the code.
@(test)
simplify_rules_phis_are_linear :: proc(t: ^testing.T) {
	Way :: enum {
		Numbers, // many in one loop
		Edges,   // to one pair
		Copies,  // of one concat of two phis with many edges, which do not belong together
		Nest,    // loops inside of each other
		Row,     // each pair is joined only once the next one is
		Star,    // all pairs are joined only once the last one is
	}
	work_for :: proc(t: ^testing.T, way: Way, n: int) -> (work, size: int) {
		store :: proc(g: ^Graph, v: V) { append(&g.now, ir.Op{code = .Store, space = 1, a = register(g, "sp", 16), b = v}) }
		g := Graph{n = 8}
		graph_init(&g)
		x, y, c, d := x_(&g), y_(&g), c_(&g), register(&g, "d", 1)
		joined := n
		switch way {
		case .Numbers:
			for i in 0 ..< n {
				// By their numbers, as to look for a name takes long.
				append(&g.regs, arch.Register{"l", 8, arch.REG_NONE, 0, false, false}, arch.Register{"h", 8, arch.REG_NONE, 0, false, false})
				low, high := ir.reg(arch.Reg_Id(len(g.regs) - 2), 8), ir.reg(arch.Reg_Id(len(g.regs) - 1), 8)
				split(&g, add(&g, do_(&g, .Concat, low, high), num(u64(i + 1), 16)), low, high)
				next_instruction(&g)
			}
			branch(&g, 0, c)
		case .Edges, .Copies:
			for i in 0 ..< n {
				if way == .Edges do split(&g, add(&g, wide_(&g), num(u64(i), 16)), x, y)
				else {
					set(&g, x, do_(&g, .Mul, x, num(3, 8)))
					set(&g, y, do_(&g, .Mul, y, num(5, 8)))
				}
				branch(&g, n, i % 2 == 0 ? c : d)
			}
			// Beside each other, so that Equal leaves all of them.
			for _ in 0 ..< (way == .Edges ? 1 : n) {
				branch(&g, len(g.code) + 2, c)
				store(&g, x_y(&g))
				next_instruction(&g)
			}
			joined = way == .Edges ? 1 : 0
		case .Nest:
			for _ in 0 ..< n {
				set(&g, c, do_(&g, .Not, c)) // so that each loop has a start of its own
				next_instruction(&g)
			}
			split(&g, add(&g, x_y(&g), num(1, 16)), x, y)
			#reverse for _, i in g.code[:n] do branch(&g, i, i % 2 == 0 ? c : d)
		case .Row:
			row_of_pairs(&g, n)
		case .Star:
			star_of_pairs(&g, n)
		}
		finish(&g)
		m: Made_Up
		defer made_up_destroy(&m)
		if !made_up_init(t, &m, g.regs[:], 0, g.code[:]) do return
		stats, err := simplify.simplify(m.f)
		testing.expect(t, err == .None && !stats.stopped && made_up_valid(t, &m))
		testing.expectf(t, stats.applied[.Join_Phis] == joined, "%v: joined %d and not %d", way, stats.applied[.Join_Phis], joined)
		return stats.work, len(m.f.values)
	}
	for way in Way {
		n := 250
		since := time.tick_now()
		small, few := work_for(t, way, n)
		between := time.tick_now()
		large, many := work_for(t, way, 4 * n)
		log.infof("phis, %v: work %d and %d for %d and %d values, with the building %v and %v", way, small, large, few, many, time.tick_diff(since, between), time.tick_since(between))
		testing.expectf(t, small > n && many > 3 * few && 4 * large * few < 5 * small * many, "%v: work %d for %d values, %d for %d", way, small, few, large, many)
		free_all(context.temp_allocator)
	}
}

// --- random functions ---------------------------------------------------------------------------

// Any value of that width: one of this instruction, a register, a constant, or made from something wider or narrower.
@(private = "file")
random_operand :: proc(g: ^Graph, made: ^[dynamic]V, bits: u8) -> V {
	if rand.int_max(4) == 0 do return num(random_value(bits), bits)
	fit := make([dynamic]V, context.temp_allocator)
	for v in made do if v.bits == bits do append(&fit, v)
	for r, i in g.regs do if r.bits == bits && i > 0 do append(&fit, ir.reg(arch.Reg_Id(i), bits))
	if len(fit) > 0 && rand.int_max(5) > 0 do return rand.choice(fit[:])
	v: V
	if bits > 1 && rand.int_max(2) == 0 {
		low := 1 + u8(rand.int_max(int(bits) - 1))
		if rand.int_max(3) == 0 do v = do_(g, rand.int_max(2) == 0 ? .ZExt : .SExt, random_operand(g, made, low), bits = bits)
		else do v = do_(g, .Concat, random_operand(g, made, low), random_operand(g, made, bits - low))
	} else {
		v = random_piece(g, made, bits)
	}
	append(made, v)
	return v
}

@(private = "file")
random_piece :: proc(g: ^Graph, made: ^[dynamic]V, bits: u8) -> V {
	wide := make([dynamic]V, context.temp_allocator)
	for v in made do if v.bits >= bits do append(&wide, v)
	for r, i in g.regs do if r.bits >= bits && i > 0 do append(&wide, ir.reg(arch.Reg_Id(i), r.bits))
	from := rand.choice(wide[:]) // there is a register of 64 bits
	return piece(g, from, u64(rand.int_max(int(from.bits - bits) + 1)), bits)
}

// A few instructions with all operations. With `several`, there are branches to anywhere, loads and stores. With `parts`, some
// registers are parts of others.
@(private = "file")
random_function :: proc(g: ^Graph, several: bool, parts := false) {
	graph_init(g)
	widths := [?]u8{1, 1, 5, 8, 8, 16, 16, 32, 64}
	names := [?]string{"c", "d", "f", "a", "b", "v", "w", "l", "q"}
	for bits, i in widths do register(g, names[i], bits)
	if parts do append(&g.regs, ..[]arch.Register{ // v is number 6, q number 9
		{"vl", 8, 6, 0, false, false}, {"vh", 8, 6, 8, false, false}, {"vm", 5, 6, 6, false, false},
		{"ql", 32, 9, 0, true, false}, {"qw", 16, 9, 0, false, false}, {"qb", 8, 9, 0, false, false}, {"qt", 1, 9, 63, false, false},
	})
	length := several ? 2 + rand.int_max(7) : 1
	for _ in 0 ..< length {
		made := make([dynamic]V, context.temp_allocator)
		for _ in 0 ..< 1 + rand.int_max(several ? 7 : 14) {
			bits := rand.choice(widths[:])
			any :: proc(g: ^Graph, made: ^[dynamic]V, bits: u8) -> V { return random_operand(g, made, bits) }
			switch rand.int_max(several ? 14 : 12) {
			case 0, 1:
				code := rand.choice(TWO_OPERANDS)
				x := any(g, &made, bits)
				y := rand.int_max(6) == 0 ? x : any(g, &made, ir.is_shift(code) ? rand.choice(widths[:]) : bits)
				append(&made, do_(g, code, x, y))
			case 2:
				append(&made, do_(g, rand.int_max(2) == 0 ? .Not : .Neg, any(g, &made, bits)))
			case 3, 4, 5: // sums, most of them of constants
				c := rand.int_max(3) == 0 ? any(g, &made, 1) : V{}
				y := rand.int_max(3) == 0 ? any(g, &made, bits) : num(random_value(bits), bits)
				sum := do_(g, rand.choice(SUMS), any(g, &made, bits), y, c)
				append(&made, sum)
				if rand.int_max(2) == 0 do append(&made, do_(g, rand.choice(SUMS), sum, num(random_value(bits), bits)))
				if rand.int_max(3) == 0 do append(&made, do_(g, .Carry, sum, imm = 1 + u64(rand.int_max(int(bits)))))
				if rand.int_max(3) == 0 && bits > 1 do append(&made, do_(g, .Overflow, sum))
			case 6:
				append(&made, random_piece(g, &made, bits))
			case 7: // two pieces, mostly neighbours
				x := any(g, &made, bits)
				if bits < 3 do continue
				from := rand.int_max(int(bits) - 1)
				one := 1 + rand.int_max(int(bits) - from - 1)
				two := 1 + rand.int_max(int(bits) - from - one)
				low := piece(g, x, u64(from), u8(one))
				if room := 64 - one - two; room > 0 && rand.int_max(2) == 0 do low = do_(g, .Concat, any(g, &made, 1 + u8(rand.int_max(min(room, 8)))), low)
				shift := rand.int_max(4) == 0 && from + one + two < int(bits) ? 1 : 0
				append(&made, do_(g, .Concat, low, piece(g, x, u64(from + one + shift), u8(two))))
			case 8:
				append(&made, do_(g, .Undefined, bits = bits))
			case 9, 10, 11: // something again, maybe with its operands swapped
				if len(g.now) == 0 do continue
				op := rand.choice(g.now[:])
				if op.dst.kind != .Temp || op.code == .Load || op.code == .Undefined do continue
				if op.a.bits == op.b.bits && ir.is_binary(op.code) && rand.int_max(2) == 0 do op.a, op.b = op.b, op.a
				op.dst.index = g.temps
				g.temps += 1
				append(&g.now, op)
				append(&made, op.dst)
			case 12:
				append(&made, do_(g, .Load, any(g, &made, 16), bits = rand.int_max(2) == 0 ? 8 : 16))
			case 13:
				append(&g.now, ir.Op{code = .Store, space = 1, a = any(g, &made, 16), b = any(g, &made, 8)})
			}
		}
		for v in made do for r, i in g.regs do if i > 0 && r.bits == v.bits && rand.int_max(2) == 0 {
			append(&g.now, ir.Op{code = .Copy, dst = ir.reg(arch.Reg_Id(i), r.bits), a = v})
			break
		}
		if several && rand.int_max(3) > 0 do branch(g, rand.int_max(length + 1), rand.int_max(3) == 0 ? random_operand(g, &made, 1) : c_(g))
		else do next_instruction(g)
	}
	finish(g)
}

// Only registers are still there in the next instruction, so some of the values get one.
@(private = "file")
keep_some :: proc(g: ^Graph, made: ^[dynamic]V) {
	for v in made do for r, i in g.regs do if i > 0 && r.bits == v.bits && rand.int_max(2) == 0 {
		append(&g.now, ir.Op{code = .Copy, dst = ir.reg(arch.Reg_Id(i), r.bits), a = v})
		break
	}
	clear(made)
}

// Sums in parts of any widths, most of them with the carry of the part below them, with questions about any carries, operands that are
// computed too late, two high parts with one low part, and the sums of one chain in the next one. With `several`, also over several
// instructions, with stores and branches in between.
@(private = "file")
random_chains :: proc(g: ^Graph, several: bool) {
	graph_init(g)
	widths := [?]u8{1, 1, 3, 8, 8, 8, 16, 32, 64}
	names := [?]string{"c", "d", "f", "a", "b", "e", "v", "l", "q"}
	for bits, i in widths do register(g, names[i], bits)
	MOST :: 9
	made := make([dynamic]V, context.temp_allocator)
	last, parts: int
	bits: [MOST]u8
	before, sums: [MOST]V // those of the chain before this one
	for _ in 0 ..< (several ? 1 + rand.int_max(3) : 1 + rand.int_max(2)) {
		last = parts
		again := last > 0 && rand.int_max(2) == 0 // on the results of the one before it
		if !again do parts = rand.choice([]int{2, 2, 3, 3, 4, 4, 5, MOST})
		plain := rand.int_max(2) == 0 // plus a constant, and nobody asks for more than the sum
		code := rand.choice(SUMS)
		width := rand.choice([]u8{0, 0, 1, 3, 8, 8, 8, 16}) // 0: each part has another one
		a, b: [MOST]V // the operands that are there before the first part
		for i in 0 ..< parts {
			if !again do bits[i] = width > 0 ? width : rand.choice([]u8{1, 2, 3, 5, 8, 16})
			if again && before[i].bits == bits[i] do a[i] = before[i]
			else if plain || rand.int_max(8) > 0 do a[i] = random_operand(g, &made, bits[i])
			if plain || rand.int_max(8) > 0 do b[i] = plain || rand.int_max(3) == 0 ? num(rand.uint64() % 2, bits[i]) : random_operand(g, &made, bits[i])
		}
		sums = {}
		carry := !plain && rand.int_max(3) == 0 ? random_operand(g, &made, 1) : V{}
		zero: V
		for i in 0 ..< parts {
			x := a[i].kind != .None ? a[i] : random_operand(g, &made, bits[i])
			y := b[i].kind != .None ? b[i] : random_operand(g, &made, bits[i])
			sum := do_(g, rand.int_max(20) == 0 ? rand.choice(SUMS) : code, x, y, carry)
			sums[i] = sum
			append(&made, sum)
			if !plain && carry.kind != .None && rand.int_max(8) == 0 do append(&made, do_(g, code, random_operand(g, &made, bits[i]), y, carry))
			for _ in 0 ..< (plain ? 0 : rand.int_max(3)) do append(&made, do_(g, .Carry, sum, imm = 1 + u64(rand.int_max(int(bits[i])))))
			if !plain && bits[i] > 1 && rand.int_max(4) == 0 do append(&made, do_(g, .Overflow, sum))
			if rand.int_max(4) > 0 {
				now := is_zero(g, sum)
				zero = zero.kind == .None ? now : rand.int_max(2) == 0 ? do_(g, .And, now, zero) : do_(g, .And, zero, now)
			}
			carry = do_(g, .Carry, sum, imm = rand.int_max(20) == 0 ? 1 + u64(rand.int_max(int(bits[i]))) : u64(bits[i]))
			if several && rand.int_max(3) == 0 && i + 1 < parts {
				// Only registers are still there in the next instruction.
				keep_some(g, &made)
				set(g, ir.reg(1, 1), carry)
				carry = ir.reg(1, 1)
				if zero.kind != .None {
					set(g, ir.reg(2, 1), zero)
					zero = ir.reg(2, 1)
				}
				for j in i + 1 ..< parts do for list in ([]^[MOST]V{&a, &b}) do if list[j].kind == .Temp do list[j] = {}
				sums = {}
				if rand.int_max(3) == 0 do append(&g.now, ir.Op{code = .Store, space = 1, a = register(g, "sp", 16), b = ir.reg(4, 8)})
				if rand.int_max(3) == 0 do branch(g, rand.int_max(len(g.code) + 3), register(g, "f1", 1))
				else do next_instruction(g)
			}
		}
		if !plain do append(&made, carry)
		if zero.kind != .None do append(&made, zero)
		before = sums
		if several {
			before = {}
			keep_some(g, &made)
			next_instruction(g)
		}
	}
	keep_some(g, &made)
	// A branch can lead up to two instructions further than there were.
	next_instruction(g)
	next_instruction(g)
	finish(g)
}

// Numbers of two to four parts, which are computed whole or part by part, become each other, change places or get another part, in loops and behind
// branches of all kinds.
@(private = "file")
random_loops :: proc(g: ^Graph) {
	graph_init(g)
	register(g, "c", 1)
	register(g, "d", 1)
	N :: 4
	parts: [N][]V
	width := rand.choice([]u8{8, 8, 8, 3, 16})
	count := rand.choice([]int{2, 2, 3, 4})
	narrow := rand.int_max(4) == 0 // the last part
	for &list, i in parts {
		list = make([]V, count, context.temp_allocator)
		for &v, k in list do v = register(g, fmt.tprintf("n%d_%d", i, k), narrow && k == count - 1 ? 2 : width)
	}
	bits := u8(0)
	for v in parts[0] do bits += v.bits
	whole :: proc(g: ^Graph, list: []V) -> V {
		v := list[0]
		for x in list[1:] do v = do_(g, .Concat, v, x)
		return v
	}
	length := 4 + rand.int_max(8)
	for _ in 0 ..< length {
		for _ in 0 ..< 1 + rand.int_max(2) {
			a, b := rand.choice(parts[:]), rand.choice(parts[:])
			switch rand.int_max(12) {
			case 0, 1, 2: // as a whole
				by := rand.int_max(2) == 0 ? num(random_value(bits), bits) : whole(g, b)
				split(g, do_(g, rand.choice([]ir.Op_Code{.Add, .Sub, .Xor, .Mul}), whole(g, a), by), ..a)
			case 3, 4: // part by part
				carry: V
				sums := make([]V, count, context.temp_allocator)
				for &s, k in sums {
					s = add(g, a[k], b[k], carry)
					carry = carry_of(g, s)
				}
				for s, k in sums do set(g, a[k], s)
			case 5, 6: // another number
				list := make([]V, count, context.temp_allocator)
				for &v, k in list do v = kept(g, b[k])
				for v, k in list do set(g, a[k], v)
			case 7: // a constant
				for v in a do set(g, v, num(random_value(v.bits), v.bits))
			case 8: // something wide that is no number
				split(g, register(g, "w", bits), ..a)
			case 9: // two parts change places
				if a[0].bits != a[1].bits do continue
				first := kept(g, a[0])
				set(g, a[0], a[1])
				set(g, a[1], first)
			case 10: // one part alone
				k := rand.int_max(count)
				set(g, a[k], do_(g, .Not, b[k]))
			case 11: // two numbers in one, with the parts between them in another order
				if count > 2 || bits > 32 do continue
				out(g, do_(g, .Concat, whole(g, a), whole(g, b)))
			}
		}
		if rand.int_max(4) == 0 do out(g, whole(g, rand.choice(parts[:])))
		if rand.int_max(3) > 0 do branch(g, rand.int_max(length + 1), register(g, rand.int_max(2) == 0 ? "c" : "d", 1))
		else do next_instruction(g)
	}
	out(g, whole(g, parts[0]))
	finish(g)
}

// Comparisons as machines do them: a difference in one or more parts, whose flags say what there is to know, and conditions made of these
// flags, the usual ones and any others. With `several`, also over several instructions, and branches go by the conditions.
@(private = "file")
random_comparisons :: proc(g: ^Graph, several: bool) {
	graph_init(g)
	widths := [?]u8{1, 1, 1, 3, 8, 8, 8, 16, 32, 64}
	names := [?]string{"c", "d", "e", "f", "a", "b", "h", "v", "l", "q"}
	for bits, i in widths do register(g, names[i], bits)
	made := make([dynamic]V, context.temp_allocator)
	length := several ? 2 + rand.int_max(4) : 1
	for _ in 0 ..< length {
		conditions := make([dynamic]V, context.temp_allocator)
		for _ in 0 ..< 1 + rand.int_max(3) {
			Flags :: struct {
				borrow, zero, less: V,
			}
			flags: Flags
			parts, width := rand.choice([]int{1, 1, 2, 2, 3, 4}), rand.choice([]u8{8, 8, 8, 1, 2, 3, 16, 32})
			code: ir.Op_Code = rand.int_max(8) == 0 ? .Add : .Sub
			constant := code == .Add || rand.int_max(3) == 0
			carry := rand.int_max(8) == 0 ? rand.choice([]V{num(0), num(1), register(g, "c", 1)}) : V{}
			x, y := make([]V, parts, context.temp_allocator), make([]V, parts, context.temp_allocator)
			for i in 0 ..< parts {
				x[i] = random_operand(g, &made, width)
				y[i] = constant ? num(rand.int_max(2) == 0 ? 0 : random_value(width), width) : rand.int_max(8) == 0 ? x[i] : random_operand(g, &made, width)
			}
			last: V
			for i in 0 ..< parts {
				last = do_(g, code, x[i], y[i], carry)
				carry = carry_of(g, last)
				now := rand.int_max(8) == 0 ? do_(g, .Eq, num(0, width), last) : is_zero(g, last)
				flags.zero = i == 0 ? now : rand.int_max(2) == 0 ? do_(g, .And, now, flags.zero) : do_(g, .And, flags.zero, now)
				if rand.int_max(6) == 0 do append(&made, last)
				if width > 3 && rand.int_max(6) == 0 do append(&made, do_(g, .Carry, last, imm = 4))
			}
			flags.borrow = carry
			sign := piece(g, last, u64(width) - 1 - (width > 1 && rand.int_max(10) == 0 ? 1 : 0), 1)
			if width > 1 {
				overflow := do_(g, .Overflow, last)
				flags.less = rand.int_max(2) == 0 ? do_(g, .Xor, sign, overflow) : do_(g, .Xor, overflow, sign)
				if rand.int_max(6) == 0 do append(&made, overflow)
			} else {
				flags.less = sign
			}
			if rand.int_max(6) == 0 do append(&made, sign)
			// x < y, x <= y, the opposite of these, and the same with other conditions.
			for _ in 0 ..< 1 + rand.int_max(3) {
				v := rand.choice([]V{flags.borrow, flags.less, flags.zero})
				if rand.int_max(5) == 0 do v = do_(g, rand.choice(COMPARISONS), x[0], y[0])
				if rand.int_max(3) == 0 {
					equal := len(conditions) > 0 && rand.int_max(6) == 0 ? rand.choice(conditions[:]) : flags.zero
					v = rand.int_max(2) == 0 ? do_(g, .Or, v, equal) : do_(g, .Or, equal, v)
				}
				if rand.int_max(8) == 0 do v = do_(g, rand.choice([]ir.Op_Code{.And, .Or, .Xor, .Eq}), v, random_operand(g, &made, 1))
				if rand.int_max(2) == 0 do v = do_(g, .Not, v)
				append(&conditions, v)
			}
		}
		append(&made, ..conditions[:])
		keep_some(g, &made)
		if several && rand.int_max(4) > 0 do branch(g, rand.int_max(length + 1), rand.choice(conditions[:]))
		else do next_instruction(g)
	}
	finish(g)
}

// Random functions with all rules together. Four parts, so that they run beside each other.
@(test)
simplify_random_functions_1 :: proc(t: ^testing.T) { random_functions(t, 20261229_1) }
@(test)
simplify_random_functions_2 :: proc(t: ^testing.T) { random_functions(t, 20261229_2) }
@(test)
simplify_random_functions_3 :: proc(t: ^testing.T) { random_functions(t, 20261229_3) }
@(test)
simplify_random_functions_4 :: proc(t: ^testing.T) { random_functions(t, 20261229_4) }

// The same with branches that a pass has cut, so that there are blocks that cannot be reached.
@(test)
simplify_random_functions_cut :: proc(t: ^testing.T) { random_functions(t, 20261229_5, true) }

// And with registers that are parts of others. One instruction can write several of them, so that one value has the origins
// and places of what later comes from different ones.
@(test)
simplify_random_functions_parts :: proc(t: ^testing.T) { random_functions(t, 20261230_6, of = .Parts) }

// Of random chains, where the rules for them have most to do.
@(test)
simplify_random_chains_1 :: proc(t: ^testing.T) { random_functions(t, 20261229_6, of = .Chains) }
@(test)
simplify_random_chains_2 :: proc(t: ^testing.T) { random_functions(t, 20261229_7, of = .Chains) }
@(test)
simplify_random_chains_cut :: proc(t: ^testing.T) { random_functions(t, 20261229_8, true, of = .Chains) }

// Of loops with numbers in parts, where phis have to be joined.
@(test)
simplify_random_loops_1 :: proc(t: ^testing.T) { random_functions(t, 20261229_9, of = .Loops) }
@(test)
simplify_random_loops_cut :: proc(t: ^testing.T) { random_functions(t, 20261230_0, true, of = .Loops) }

// Of comparisons by flags.
@(test)
simplify_random_comparisons_1 :: proc(t: ^testing.T) { random_functions(t, 20261230_1, of = .Comparisons) }
@(test)
simplify_random_comparisons_2 :: proc(t: ^testing.T) { random_functions(t, 20261230_2, of = .Comparisons) }
@(test)
simplify_random_comparisons_cut :: proc(t: ^testing.T) { random_functions(t, 20261230_3, true, of = .Comparisons) }

@(private = "file")
Random_Kind :: enum {
	All, // operations
	Parts, // the same, and some registers are parts of others
	Chains,
	Loops,
	Comparisons,
}

// Cuts up to three branches. How many blocks cannot be reached then?
@(private = "file")
cut_branches :: proc(f: ^ssa.Function, seed: u64) -> (lost: int) {
	random := rand.create(seed)
	context.random_generator = rand.default_random_generator(&random)
	for _ in 0 ..< 3 {
		from := rand.int_max(len(f.blocks))
		if f.blocks[from].term.kind == .Branch do made_up_cut(f, ssa.Block_Id(from), rand.int_max(2))
	}
	doms := ssa.find_dominators(f)
	defer ssa.dominators_destroy(&doms)
	for i in 0 ..< len(f.blocks) do if !ssa.is_reachable(&doms, ssa.Block_Id(i)) do lost += 1
	return
}

@(private = "file")
random_functions :: proc(t: ^testing.T, first_seed: u64, cut := false, of := Random_Kind.All) {
	applied: [simplify.Rule]int
	not_joined: [simplify.Not_Joined]int
	walk: Two_Forms_Walk
	tally: Tally
	loops, lost := 0, 0
	for n in 0 ..< 1000 {
		free_all(context.temp_allocator)
		seed := first_seed * 10000 + u64(n)
		random := rand.create(seed)
		context.random_generator = rand.default_random_generator(&random)
		several := cut || of == .Loops || n % 3 > 0
		g: Graph
		switch of {
		case .All:    random_function(&g, several)
		case .Parts:  random_function(&g, several, parts = true)
		case .Chains: random_chains(&g, several)
		case .Loops:  random_loops(&g)
		case .Comparisons: random_comparisons(&g, several)
		}

		forms: [3]Made_Up
		defer for &m in forms do made_up_destroy(&m)
		for &m in forms do if !testing.expectf(t, made_up_init(t, &m, g.regs[:], 0, g.code[:]), "seed %d", seed) do return
		if cut do for &m, i in forms {
			k := cut_branches(m.f, seed)
			if i == 0 do lost += k
			if !testing.expectf(t, made_up_valid(t, &m), "seed %d: cut", seed) do return
		}
		plain, f := forms[0].f, forms[1].f
		after := n % 5 == 0 ? expect_valid_each_time(t, &forms[1]) : simplify.After_Rule{}
		stats, err := simplify.simplify(f, after = after)
		if !testing.expectf(t, err == .None && !stats.stopped && made_up_valid(t, &forms[1]), "seed %d: %v", seed, stats) do return
		for k, rule in stats.applied do applied[rule] += k
		for k, why in stats.not_joined do not_joined[why] += k
		for b in f.blocks do loops += len(b.phis) > 0 ? 1 : 0

		// The same again gives the same, and then there is nothing left to do.
		same, _ := simplify.simplify(forms[2].f)
		stats.work, same.work = 0, 0 // `after` adds to it
		testing.expectf(t, same == stats && same_values(f, forms[2].f), "seed %d: another form the second time", seed)
		again, _ := simplify.simplify(forms[2].f)
		testing.expectf(t, again.applied == {} && again.unused == 0, "seed %d: there was more to do: %v", seed, again)

		difference := walk_made_up(&forms[0], &forms[1], &walk, several ? 40 : 20, 30)
		if difference == "" && is_simple(f) && is_simple(plain) {
			checks: [][]Form_Check
			checks, difference = same_effects(plain, f, context.temp_allocator)
			if difference == "" do difference, _ = compare_computed(plain, f, checks[0], 0, 0, nil, 500)
			if difference == "" do difference = check_bases(t, &g, ~bit_set[simplify.Rule]{}, 6, &tally)
		}
		if !testing.expectf(t, difference == "", "seed %d: %s", seed, difference) do return
	}
	rare := bit_set[simplify.Rule]{.Chain, .Join_Phis, .Carry_Of_Zeros, .Carry_Of_Constants, .Zero_Chain}
	#partial switch of {
	case .Loops: rare = ~{.Join_Phis, .Chain, .Join_Pieces, .Piece, .Equal}
	case .Chains:
		rare = {.Sums, .Small_Addend, .Join_Phis}
		for k, why in not_joined do testing.expectf(t, k > 20, "%v only %d times", why, k)
	}
	if of != .Comparisons do rare += {.Equal_Difference, .Unsigned_Less, .Signed_Less, .Not_Compare, .Less_Or_Equal}
	else do rare = {.Join_Phis, .Sums, .Join_Pieces}
	for k, rule in applied do if rule not_in rare do testing.expectf(t, k > 60, "%v was applied only %d times", rule, k)
	if cut do testing.expectf(t, lost > (of == .All ? 500 : 100), "only %d blocks cannot be reached", lost)
	log.infof("random functions: rules applied %v, not joined %v, %d blocks with phis, %d out of reach, %v, %d times with another argument", applied, not_joined, loops, lost, walk, tally.bases)
	free_all(context.temp_allocator)
}

@(private = "file")
same_values :: proc(a, b: ^ssa.Function) -> bool {
	if len(a.values) != len(b.values) || !slice.equal(a.uses[:], b.uses[:]) || !slice.equal(a.places[:], b.places[:]) do return false
	for v, i in a.values do if v.kind != b.values[i].kind || v.imm != b.values[i].imm || !slice.equal(ssa.args(a, ssa.Value_Id(i)), ssa.args(b, ssa.Value_Id(i))) do return false
	return true
}
