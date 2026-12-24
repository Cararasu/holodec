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
	format(text, inst, addr, code_wrap(cfg.profile))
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

// Interrupt vector slots as entry points. Slot 0 is reset and is never returned: the
// caller adds address 0 itself. The table must start with a jump at address 0 (with a
// profile, jmp only in 4-byte slots); without one, code starts there and there is no table.
//
// With a device profile (vector_count > 0) the table has exactly vector_count slots of
// vector_bytes, ending early where the reset jump lands inside it. A slot is an entry if
// it holds rjmp, reti, or jmp (4-byte slots only); rjmp is accepted in 4-byte slots too,
// because linker relaxation shortens vectors. Any other slot (data, code in assembly
// programs) is skipped. These entries are .Binary_Entry: the datasheet says they are
// vectors.
//
// Without a count, a heuristic guesses the table: slots of vector_bytes (or the size of
// the jump at 0 when that is unknown too) up to the reset target, stopping at the first
// slot that is not a jump. Those entries are .Heuristic.
//
// Not handled: tables moved to the boot section (IVSEL/BOOTRST, e.g. 0x7E00 under an
// Arduino bootloader). The table is always read at address 0.
vector_table_entries :: proc(mem: ^loader.Memory_Map, cfg: ^Config, allocator := context.allocator) -> [dynamic]blocks.Entry {
	entries := make([dynamic]blocks.Entry, allocator)
	p := &cfg.profile
	first, ok := decode_at(mem, 0)
	if !ok || (first.mnemonic != .Jmp && first.mnemonic != .Rjmp) do return entries
	reset := jump_target(first, 0, code_wrap(p^))

	if p.vector_count > 0 {
		slot := u64(p.vector_bytes)
		if first.mnemonic == .Jmp && slot != 4 do return entries
		end := min(u64(p.vector_count) * slot, reset)
		for addr := slot; addr < end; addr += slot {
			inst := decode_at(mem, addr) or_continue
			#partial switch inst.mnemonic {
			case .Rjmp, .Reti:
				append(&entries, blocks.Entry{addr, .Binary_Entry})
			case .Jmp:
				if slot == 4 do append(&entries, blocks.Entry{addr, .Binary_Entry})
			}
		}
		return entries
	}

	slot := u64(p.vector_bytes) if p.vector_bytes != 0 else u64(first.size)
	for addr := slot; addr < reset; addr += slot {
		inst, inst_ok := decode_at(mem, addr)
		if !inst_ok || (inst.mnemonic != .Jmp && inst.mnemonic != .Rjmp) do break
		append(&entries, blocks.Entry{addr, .Heuristic})
	}
	return entries
}
