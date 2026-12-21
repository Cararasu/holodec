package ir

import "core:fmt"
import "../arch"

MAX_TEMPS :: 512

// Checks that the ops of one instruction are well-formed: widths agree, temporaries are
// defined exactly once before use, registers and spaces exist, and a Jump ends the list.
// The returned message is allocated with the temp allocator.
validate :: proc(a: ^arch.Architecture, ops: []Op) -> (ok: bool, msg: string) {
	defined: [MAX_TEMPS]bool

	check_use :: proc(a: ^arch.Architecture, defined: ^[MAX_TEMPS]bool, o: Operand) -> string {
		switch o.kind {
		case .None:
			return "missing operand"
		case .Const:
			if o.bits == 0 || o.bits > 64 do return "constant width out of range"
			if o.value & ~mask(o.bits) != 0 do return "constant not masked to its width"
		case .Reg:
			if int(o.reg) >= len(a.registers) do return "unknown register"
			if a.registers[o.reg].bits != o.bits do return fmt.tprintf("register %s used with %d bits", a.registers[o.reg].name, o.bits)
		case .Temp:
			if int(o.index) >= MAX_TEMPS || !defined[o.index] do return fmt.tprintf("t%d used before definition", o.index)
		}
		return ""
	}

	for op, i in ops {
		fail :: proc(i: int, op: Op, why: string) -> (bool, string) {
			return false, fmt.tprintf("op %d (%v): %s", i, op.code, why)
		}
		if op.code == .Jump && i != len(ops) - 1 do return fail(i, op, "jump must be the last op")

		// operands read
		uses: [2]Operand
		n_uses := 0
		#partial switch op.code {
		case .Invalid:
			return fail(i, op, "invalid op")
		case .Intrinsic, .Undefined:
		case .Copy, .Not, .Neg, .ZExt, .SExt, .Extract, .Load, .Jump:
			uses[0] = op.a; n_uses = 1
		case:
			uses[0] = op.a; uses[1] = op.b; n_uses = 2
		}
		for u in uses[:n_uses] {
			if why := check_use(a, &defined, u); why != "" do return fail(i, op, why)
		}

		// widths
		#partial switch op.code {
		case .Copy:
			if op.dst.bits != op.a.bits do return fail(i, op, "copy width mismatch")
		case .Not, .Neg:
			if op.dst.bits != op.a.bits do return fail(i, op, "unary width mismatch")
		case .ZExt, .SExt:
			if op.dst.bits <= op.a.bits do return fail(i, op, "extension must widen")
		case .Extract:
			if op.b.kind != .Const do return fail(i, op, "extract offset must be constant")
			if op.b.value + u64(op.dst.bits) > u64(op.a.bits) do return fail(i, op, "extract out of range")
		case .Concat:
			if int(op.dst.bits) != int(op.a.bits) + int(op.b.bits) do return fail(i, op, "concat width mismatch")
		case .Load, .Store:
			if int(op.space) >= len(a.spaces) do return fail(i, op, "unknown memory space")
			if op.a.bits != a.spaces[op.space].addr_bits do return fail(i, op, "address width differs from space")
			value_bits := op.code == .Load ? op.dst.bits : op.b.bits
			if value_bits % 8 != 0 do return fail(i, op, "memory access must be whole bytes")
		case .Branch:
			if op.a.bits != 1 do return fail(i, op, "branch condition must be 1 bit")
			if op.b.bits != a.code_bits do return fail(i, op, "branch target width differs from code space")
		case .Jump:
			if op.a.bits != a.code_bits do return fail(i, op, "jump target width differs from code space")
		case:
			if is_binary(op.code) {
				if !is_shift(op.code) && op.a.bits != op.b.bits do return fail(i, op, "operand widths differ")
				want: u8 = is_compare(op.code) ? 1 : op.a.bits
				if op.dst.bits != want do return fail(i, op, "result width wrong")
			}
		}

		// definition
		#partial switch op.code {
		case .Store, .Branch, .Jump, .Intrinsic:
			if op.dst.kind != .None do return fail(i, op, "op has no result")
		case:
			switch op.dst.kind {
			case .Temp:
				if int(op.dst.index) >= MAX_TEMPS do return fail(i, op, "too many temporaries")
				if defined[op.dst.index] do return fail(i, op, "temporary defined twice")
				defined[op.dst.index] = true
			case .Reg:
				if op.code != .Copy && op.code != .Undefined do return fail(i, op, "only copy/undefined may write a register")
				if why := check_use(a, &defined, op.dst); why != "" do return fail(i, op, why)
			case .None, .Const:
				return fail(i, op, "result must be a register or temporary")
			}
		}
	}
	return true, ""
}
