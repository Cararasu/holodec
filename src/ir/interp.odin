package ir

import "../arch"

// Reads a byte the program did not write (e.g. from the loaded binary).
Memory_Reader :: #type proc(user: rawptr, space: arch.Space_Id, addr: u64) -> (u8, bool)

Mem_Key :: struct {
	space: arch.Space_Id,
	addr:  u64,
}

// One Load or Store that was executed.
Access :: struct {
	write: bool,
	space: arch.Space_Id,
	bytes: int,
	addr:  u64,
	value: u64,
}
Access_Observer :: #type proc(user: rawptr, access: Access)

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
	// Told every Load and Store after it was done, in order, by all interpreters. May be nil.
	observer:      Access_Observer,
	observer_user: rawptr,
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

// A Load of a whole value. An address after the last one of the space goes on at 0.
load_value :: proc(m: ^Machine, space: arch.Space_Id, addr: u64, bytes: int) -> (v: u64, err: Exec_Error) {
	s := m.arch.spaces[space]
	for i in 0 ..< bytes {
		byte, ok := read_byte(m, space, (addr + u64(i)) & mask(s.addr_bits))
		if !ok do return 0, .Unreadable_Memory
		shift := s.big_endian ? uint(bytes - 1 - i) * 8 : uint(i) * 8
		v |= u64(byte) << shift
	}
	if m.observer != nil do m.observer(m.observer_user, {space = space, bytes = bytes, addr = addr, value = v})
	return
}

store_value :: proc(m: ^Machine, space: arch.Space_Id, addr: u64, bytes: int, v: u64) {
	s := m.arch.spaces[space]
	for i in 0 ..< bytes {
		shift := s.big_endian ? uint(bytes - 1 - i) * 8 : uint(i) * 8
		write_byte(m, space, (addr + u64(i)) & mask(s.addr_bits), u8(v >> shift))
	}
	if m.observer != nil do m.observer(m.observer_user, {write = true, space = space, bytes = bytes, addr = addr, value = v})
}

// Executes the ops of one instruction. Returns the code address execution continues at:
// a jump or taken branch target, otherwise `fallthrough_addr`.
execute :: proc(m: ^Machine, ops: []Op, fallthrough_addr: u64) -> (next: u64, err: Exec_Error) {
	next, _, err = execute_ops(m, ops, fallthrough_addr)
	return
}

// The same, and which of the ops made the jump, or len(ops). An instruction can have several, and its
// target alone does not tell them apart. Without a meaning after an error.
execute_ops :: proc(m: ^Machine, ops: []Op, fallthrough_addr: u64) -> (next: u64, by: int, err: Exec_Error) {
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

	for op, i in ops {
		x := value(m, &temps, op.a)
		y := value(m, &temps, op.b)
		#partial switch op.code {
		case .Invalid:
			return 0, i, .Bad_Op
		case .Load:
			v := load_value(m, op.space, x, int(op.dst.bits / 8)) or_return
			set(m, &temps, op.dst, v)
		case .Store:
			store_value(m, op.space, x, int(op.b.bits / 8), y)
		case .Branch:
			if x != 0 do return y, i, .None
		case .Jump:
			return x, i, .None
		case .Intrinsic:
			m.intrinsics += 1
		case .Undefined:
			set(m, &temps, op.dst, 0)
		case .Carry:
			set(m, &temps, op.dst, eval_carry(carried[op.a.index], y))
		case .Overflow:
			set(m, &temps, op.dst, eval_overflow(carried[op.a.index], op.a.bits))
		case:
			v, e := eval(op.code, x, y, value(m, &temps, op.c), op.a.bits)
			switch e {
			case .None:
			case .Division_By_Zero: return 0, i, .Division_By_Zero
			case .Not_A_Value_Op:   return 0, i, .Bad_Op
			}
			if op.dst.kind == .Temp && (op.code == .Add || op.code == .Sub) do carried[op.dst.index] = carries(op.code, x, y, v)
			set(m, &temps, op.dst, v)
		}
	}
	return fallthrough_addr, len(ops), .None
}
