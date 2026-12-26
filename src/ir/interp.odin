package ir

import "../arch"

// Reads a byte the program did not write (e.g. from the loaded binary).
Memory_Reader :: #type proc(user: rawptr, space: arch.Space_Id, addr: u64) -> (u8, bool)

Mem_Key :: struct {
	space: arch.Space_Id,
	addr:  u64,
}

// A reference interpreter for the flat IR. It is deliberately simple: values are at most
// 64 bits, registers are stored per root register, and memory is a sparse byte map layered
// over the loaded binary.
Machine :: struct {
	arch:         ^arch.Architecture,
	regs:         []u64,
	written:      map[Mem_Key]u8,
	backing:      Memory_Reader,
	backing_user: rawptr,
	// Number of Intrinsic ops executed. They have no modelled effect.
	intrinsics:   int,
}

Exec_Error :: enum u8 {
	None,
	Division_By_Zero,
	Bad_Op,
	Unreadable_Memory, // a load hit memory that is neither written nor in the binary
}

machine_init :: proc(m: ^Machine, a: ^arch.Architecture, allocator := context.allocator) {
	m.arch = a
	m.regs = make([]u64, len(a.registers), allocator)
	m.written = make(map[Mem_Key]u8, allocator)
}

machine_destroy :: proc(m: ^Machine) {
	delete(m.regs)
	delete(m.written)
}

read_reg :: proc(m: ^Machine, id: arch.Reg_Id) -> u64 {
	r := m.arch.registers[id]
	if r.parent == arch.REG_NONE do return m.regs[id] & mask(r.bits)
	return (m.regs[r.parent] >> uint(r.offset)) & mask(r.bits)
}

write_reg :: proc(m: ^Machine, id: arch.Reg_Id, value: u64) {
	r := m.arch.registers[id]
	v := value & mask(r.bits)
	if r.parent == arch.REG_NONE {
		m.regs[id] = v
	} else if r.zero_extends_parent {
		m.regs[r.parent] = v << uint(r.offset)
	} else {
		hole := mask(r.bits) << uint(r.offset)
		m.regs[r.parent] = (m.regs[r.parent] & ~hole) | (v << uint(r.offset))
	}
}

read_byte :: proc(m: ^Machine, space: arch.Space_Id, addr: u64) -> (u8, bool) {
	if v, ok := m.written[Mem_Key{space, addr}]; ok do return v, true
	if m.backing != nil do return m.backing(m.backing_user, space, addr)
	return 0, false
}

write_byte :: proc(m: ^Machine, space: arch.Space_Id, addr: u64, v: u8) {
	m.written[Mem_Key{space, addr}] = v
}

// Executes the ops of one instruction. Returns the code address execution continues at:
// a jump or taken branch target, otherwise `fallthrough_addr`.
execute :: proc(m: ^Machine, ops: []Op, fallthrough_addr: u64) -> (next: u64, err: Exec_Error) {
	temps: [MAX_TEMPS]u64
	carried: [MAX_TEMPS]u64 = --- // `carries` of the temporaries that an Add or Sub made

	value :: proc(m: ^Machine, temps: ^[MAX_TEMPS]u64, o: Operand) -> u64 {
		switch o.kind {
		case .None:  return 0
		case .Const: return o.value
		case .Reg:   return read_reg(m, o.reg)
		case .Temp:  return temps[o.index] & mask(o.bits)
		}
		return 0
	}
	set :: proc(m: ^Machine, temps: ^[MAX_TEMPS]u64, o: Operand, v: u64) {
		#partial switch o.kind {
		case .Reg:  write_reg(m, o.reg, v)
		case .Temp: temps[o.index] = v & mask(o.bits)
		}
	}

	for op in ops {
		x := value(m, &temps, op.a)
		y := value(m, &temps, op.b)
		#partial switch op.code {
		case .Invalid:
			return 0, .Bad_Op
		case .Load:
			bytes := int(op.dst.bits / 8)
			big := m.arch.spaces[op.space].big_endian
			v: u64
			for i in 0 ..< bytes {
				byte, ok := read_byte(m, op.space, (x + u64(i)) & mask(op.a.bits))
				if !ok do return 0, .Unreadable_Memory
				shift := big ? uint(bytes - 1 - i) * 8 : uint(i) * 8
				v |= u64(byte) << shift
			}
			set(m, &temps, op.dst, v)
		case .Store:
			bytes := int(op.b.bits / 8)
			big := m.arch.spaces[op.space].big_endian
			for i in 0 ..< bytes {
				shift := big ? uint(bytes - 1 - i) * 8 : uint(i) * 8
				write_byte(m, op.space, (x + u64(i)) & mask(op.a.bits), u8(y >> shift))
			}
		case .Branch:
			if x != 0 do return y, .None
		case .Jump:
			return x, .None
		case .Intrinsic:
			m.intrinsics += 1
		case .Undefined:
			set(m, &temps, op.dst, 0)
		case .Add, .Sub:
			cin := value(m, &temps, op.c)
			v := op.code == .Add ? x + y + cin : x - y - cin
			if op.dst.kind == .Temp do carried[op.dst.index] = carries(op.code, x, y, v)
			set(m, &temps, op.dst, v)
		case .Carry:
			set(m, &temps, op.dst, eval_carry(carried[op.a.index], y))
		case .Overflow:
			set(m, &temps, op.dst, eval_overflow(carried[op.a.index], op.a.bits))
		case .Concat:
			v, _ := eval_binary(.Concat, x, y, op.a.bits)
			set(m, &temps, op.dst, v)
		case:
			v: u64
			e: Eval_Error
			if is_binary(op.code) {
				v, e = eval_binary(op.code, x, y, op.a.bits)
			} else {
				v, e = eval_unary(op.code, x, op.a.bits, y)
			}
			switch e {
			case .None:
			case .Division_By_Zero: return 0, .Division_By_Zero
			case .Not_A_Value_Op:   return 0, .Bad_Op
			}
			set(m, &temps, op.dst, v)
		}
	}
	return fallthrough_addr, .None
}
