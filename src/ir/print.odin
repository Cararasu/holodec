package ir

import "core:fmt"
import "core:strings"
import "../arch"

write_operand :: proc(sb: ^strings.Builder, a: ^arch.Architecture, o: Operand, with_width := false) {
	switch o.kind {
	case .None:  strings.write_string(sb, "_")
	case .Const: fmt.sbprintf(sb, "0x%x:%d", o.value, o.bits)
	case .Reg:   strings.write_string(sb, a.registers[o.reg].name)
	case .Temp:
		fmt.sbprintf(sb, "t%d", o.index)
		if with_width do fmt.sbprintf(sb, ":%d", o.bits)
	}
}

op_name :: proc(code: Op_Code) -> string {
	#partial switch code {
	case .Copy:  return "copy"
	case .Add:   return "add"
	case .Sub:   return "sub"
	case .Mul:   return "mul"
	case .UDiv:  return "udiv"
	case .URem:  return "urem"
	case .SDiv:  return "sdiv"
	case .SRem:  return "srem"
	case .And:   return "and"
	case .Or:    return "or"
	case .Xor:   return "xor"
	case .Shl:   return "shl"
	case .LShr:  return "lshr"
	case .AShr:  return "ashr"
	case .Not:   return "not"
	case .Neg:   return "neg"
	case .Eq:    return "eq"
	case .Ne:    return "ne"
	case .ULt:   return "ult"
	case .ULe:   return "ule"
	case .SLt:   return "slt"
	case .SLe:   return "sle"
	case .ZExt:  return "zext"
	case .SExt:  return "sext"
	case .Concat: return "concat"
	case .Overflow: return "overflow"
	}
	return "?"
}

write_op :: proc(sb: ^strings.Builder, a: ^arch.Architecture, op: Op) {
	dst :: proc(sb: ^strings.Builder, a: ^arch.Architecture, op: Op) {
		write_operand(sb, a, op.dst, true)
		strings.write_string(sb, " = ")
	}
	#partial switch op.code {
	case .Copy:
		dst(sb, a, op)
		write_operand(sb, a, op.a)
	case .Extract:
		dst(sb, a, op)
		write_operand(sb, a, op.a)
		fmt.sbprintf(sb, "[%d:%d]", op.b.value, op.dst.bits)
	case .Carry:
		dst(sb, a, op)
		strings.write_string(sb, "carry ")
		write_operand(sb, a, op.a)
		fmt.sbprintf(sb, ", %d", op.b.value)
	case .Load:
		dst(sb, a, op)
		fmt.sbprintf(sb, "load %s[", a.spaces[op.space].name)
		write_operand(sb, a, op.a)
		strings.write_string(sb, "]")
	case .Store:
		fmt.sbprintf(sb, "store %s[", a.spaces[op.space].name)
		write_operand(sb, a, op.a)
		strings.write_string(sb, "] = ")
		write_operand(sb, a, op.b)
	case .Branch:
		strings.write_string(sb, "if ")
		write_operand(sb, a, op.a)
		strings.write_string(sb, " goto ")
		write_operand(sb, a, op.b)
	case .Jump:
		strings.write_string(sb, "goto ")
		write_operand(sb, a, op.a)
		switch op.hint {
		case .None:
		case .Call:   strings.write_string(sb, "  (call)")
		case .Return: strings.write_string(sb, "  (return)")
		}
	case .Intrinsic:
		id := int(op.a.value)
		name := id < len(a.intrinsics) ? a.intrinsics[id] : "?"
		fmt.sbprintf(sb, "intrinsic %s", name)
	case .Undefined:
		dst(sb, a, op)
		strings.write_string(sb, "undefined")
	case:
		dst(sb, a, op)
		strings.write_string(sb, op_name(op.code))
		strings.write_string(sb, " ")
		write_operand(sb, a, op.a)
		if op.b.kind != .None {
			strings.write_string(sb, ", ")
			write_operand(sb, a, op.b)
		}
		if op.c.kind != .None {
			strings.write_string(sb, ", ")
			write_operand(sb, a, op.c)
		}
	}
}

op_to_string :: proc(a: ^arch.Architecture, op: Op, allocator := context.temp_allocator) -> string {
	sb := strings.builder_make(allocator)
	write_op(&sb, a, op)
	return strings.to_string(sb)
}
