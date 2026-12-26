// Package arch describes a processor architecture: its registers and memory spaces.
// It holds data only; the semantics of instructions live in the frontends (e.g. avr).
package arch

Reg_Id   :: distinct u16
Space_Id :: distinct u8

REG_NONE :: Reg_Id(0xFFFF)

Register :: struct {
	name:   string,
	bits:   u8,
	// A sub-register (e.g. x86 `al` inside `rax`) names its root register and its bit offset
	// inside the root. Root registers have parent == REG_NONE.
	parent: Reg_Id,
	offset: u8,
	// Writing this sub-register zeroes the rest of the root register (x86: eax -> rax).
	zero_extends_parent: bool,
	// Memory accesses must not be moved over a write that changes this register, like the one that
	// allows interrupts.
	write_orders_memory: bool,
}

Memory_Space :: struct {
	name:       string,
	addr_bits:  u8,
	big_endian: bool,
}

// What an address range holds. Arch-neutral, so the optimiser can use it without importing a
// frontend.
Region_Kind :: enum u8 {
	// Accesses reach registers (AVR r0..r31 at data 0x00..0x1F). Not volatile, but not plain
	// memory either.
	Register_Alias,
	Io,
	Ext_Io,
	Ram,
}

// An inclusive address range of one memory space.
Memory_Region :: struct {
	space:      Space_Id,
	start, end: u64,
	kind:       Region_Kind,
}

region_at :: proc(regions: []Memory_Region, space: Space_Id, addr: u64) -> (Memory_Region, bool) {
	for r in regions {
		if r.space == space && r.start <= addr && addr <= r.end do return r, true
	}
	return {}, false
}

// True for I/O, and for an address outside every region: with nothing known about it, its
// accesses must not be merged or removed.
is_volatile :: proc(regions: []Memory_Region, space: Space_Id, addr: u64) -> bool {
	r, ok := region_at(regions, space, addr)
	if !ok do return true
	return r.kind == .Io || r.kind == .Ext_Io
}

Architecture :: struct {
	name:       string,
	registers:  []Register,
	spaces:     []Memory_Space,
	// The space instructions are fetched from. Code addresses are byte addresses in this space.
	code_space: Space_Id,
	code_bits:  u8,
	// REG_NONE if the architecture has none. Always set it: the zero value is register 0, not
	// REG_NONE. The stack grows down: a push lowers the register.
	stack_pointer: Reg_Id,
	// Root registers, at most 31, that compiled code expects to be 0 at every function entry, and so to be 0 again after
	// every call. That is a convention of the compiler, not of the processor: hand-written code need not follow it.
	zero_at_entry: []Reg_Id,
	// Names of opaque operations (sleep, watchdog reset, ...) used by ir.Op_Code.Intrinsic.
	intrinsics: []string,
}

root_of :: proc(a: ^Architecture, id: Reg_Id) -> Reg_Id {
	r := a.registers[id]
	return r.parent == REG_NONE ? id : r.parent
}

// Whether a write to `id` also writes at least a part of `other`.
write_changes :: proc(a: ^Architecture, id, other: Reg_Id) -> bool {
	if root_of(a, id) != root_of(a, other) do return false
	r, o := a.registers[id], a.registers[other]
	if r.parent == REG_NONE || o.parent == REG_NONE || r.zero_extends_parent do return true
	return r.offset < o.offset + o.bits && o.offset < r.offset + r.bits
}

find_register :: proc(a: ^Architecture, name: string) -> (Reg_Id, bool) {
	for r, i in a.registers {
		if r.name == name do return Reg_Id(i), true
	}
	return REG_NONE, false
}
