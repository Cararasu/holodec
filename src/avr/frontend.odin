package avr

import "core:strings"
import "../blocks"
import "../ir"
import "../loader"

// `cfg` must outlive the frontend.
make_frontend :: proc(cfg: ^Config, mem: ^loader.Memory_Map) -> blocks.Frontend {
	return blocks.Frontend{arch = architecture(), mem = mem, lift = frontend_lift, user = cfg}
}

decode_at :: proc(mem: ^loader.Memory_Map, addr: u64) -> (inst: Instruction, ok: bool) {
	w0 := loader.read_u16le(mem, PMEM, addr) or_return
	w1: u16
	if is_two_word(w0) {
		w1 = loader.read_u16le(mem, PMEM, addr + 2) or_return
	}
	return decode(w0, w1)
}

@(private)
frontend_lift :: proc(fe: ^blocks.Frontend, addr: u64, b: ^ir.Builder, text: ^strings.Builder) -> (size: u32, ok: bool) {
	cfg := (^Config)(fe.user)
	if addr & 1 != 0 {
		strings.write_string(text, "(misaligned)")
		return 1, false
	}
	inst, decoded := decode_at(fe.mem, addr)
	if !decoded {
		strings.write_string(text, "(invalid)")
		return 2, false
	}
	format(text, inst, addr)
	if cfg.check_isa {
		if reason := isa_check(cfg, inst); reason != "" {
			strings.write_string(text, "    ; ")
			strings.write_string(text, reason)
			strings.write_byte(text, ' ')
			strings.write_string(text, core_name(cfg.profile.core))
			strings.write_string(text, " (")
			strings.write_string(text, cfg.profile.name)
			strings.write_byte(text, ')')
			return u32(inst.size), false
		}
	}

	next_size: u8 = 2
	if next, next_ok := decode_at(fe.mem, addr + u64(inst.size)); next_ok do next_size = next.size
	return u32(inst.size), lift(cfg, inst, addr, next_size, b)
}

// Heuristic: if address 0 holds a jump, treat the slots before the reset handler as an
// interrupt vector table and return each slot that jumps somewhere as an entry point.
vector_table_entries :: proc(mem: ^loader.Memory_Map, allocator := context.allocator) -> [dynamic]blocks.Entry {
	entries := make([dynamic]blocks.Entry, allocator)
	first, ok := decode_at(mem, 0)
	if !ok || (first.mnemonic != .Jmp && first.mnemonic != .Rjmp) do return entries
	reset := jump_target(first, 0)
	slot := u64(first.size)
	for addr := slot; addr < reset; addr += slot {
		inst, inst_ok := decode_at(mem, addr)
		if !inst_ok || (inst.mnemonic != .Jmp && inst.mnemonic != .Rjmp) do break
		append(&entries, blocks.Entry{addr, .Heuristic})
	}
	return entries
}
