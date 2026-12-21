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
}

Memory_Space :: struct {
	name:       string,
	addr_bits:  u8,
	big_endian: bool,
}

Architecture :: struct {
	name:       string,
	registers:  []Register,
	spaces:     []Memory_Space,
	// The space instructions are fetched from. Code addresses are byte addresses in this space.
	code_space: Space_Id,
	code_bits:  u8,
	// Names of opaque operations (sleep, watchdog reset, ...) used by ir.Op_Code.Intrinsic.
	intrinsics: []string,
}

root_of :: proc(a: ^Architecture, id: Reg_Id) -> Reg_Id {
	r := a.registers[id]
	return r.parent == REG_NONE ? id : r.parent
}

find_register :: proc(a: ^Architecture, name: string) -> (Reg_Id, bool) {
	for r, i in a.registers {
		if r.name == name do return Reg_Id(i), true
	}
	return REG_NONE, false
}
