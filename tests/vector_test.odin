package tests

// Interrupt vector entries: from the device profile when the device is known, from the
// heuristic otherwise.

import "core:slice"
import "core:testing"
import "../src/avr"
import "../src/facts"
import "../src/loader"

@(private = "file")
INETSEC_HEX :: #load("../workingdir/inetsec-challenge.ino.hex", string)

@(private = "file")
NOP :: u16(0x0000)
@(private = "file")
RETI :: u16(0x9518)

@(private = "file")
put_jmp :: proc(words: []u16, at, target: u64) {
	words[at / 2] = 0x940C
	words[at / 2 + 1] = u16(target / 2)
}

@(private = "file")
put_rjmp :: proc(words: []u16, at, target: u64) {
	k := (i64(target) - i64(at) - 2) / 2
	words[at / 2] = 0xC000 | (u16(i16(k)) & 0x0FFF)
}

// Takes the words into a pmem image at address 0 and deletes them.
@(private = "file")
image_memory :: proc(words: []u16) -> (mem: loader.Memory_Map) {
	data := make([]u8, 2 * len(words))
	for w, i in words {
		data[2 * i] = u8(w)
		data[2 * i + 1] = u8(w >> 8)
	}
	delete(words)
	loader.add_segment(&mem, loader.Segment{space = avr.PMEM, base = 0, data = data, perms = {.Read, .Exec}})
	return
}

// atmega8 (19 x 2): 19 rjmp slots, then an rjmp at 0x26 that is code; reset at 0x40.
@(private = "file")
atmega8_overrun_image :: proc() -> loader.Memory_Map {
	w := make([]u16, 0x44 / 2)
	put_rjmp(w, 0, 0x40)
	for at := u64(2); at < 0x26; at += 2 do put_rjmp(w, at, 0x42)
	put_rjmp(w, 0x26, 0x30)
	put_rjmp(w, 0x40, 0x40)
	w[0x42 / 2] = RETI
	return image_memory(w)
}

// avr5 generic (4-byte slots): reset is an rjmp padded with a nop, then jmp slots up to
// the reset target 0x20.
@(private = "file")
generic_avr5_image :: proc() -> loader.Memory_Map {
	w := make([]u16, 0x24 / 2)
	put_rjmp(w, 0, 0x20)
	for at := u64(4); at < 0x20; at += 4 do put_jmp(w, at, 0x22)
	put_rjmp(w, 0x20, 0x20)
	w[0x22 / 2] = RETI
	return image_memory(w)
}

@(private = "file")
vectors_for :: proc(t: ^testing.T, mem: ^loader.Memory_Map, device: string, loc := #caller_location) -> ([dynamic]u64, facts.Source) {
	cfg := avr.DEFAULT_CONFIG
	if device != "" {
		p, ok := avr.find_profile(device)
		testing.expectf(t, ok, "no profile %q", device, loc = loc)
		cfg = avr.config_for(p)
	}
	return avr.vector_table_entries(mem, &cfg)
}

@(private = "file")
addr_range :: proc(first, last, step: u64) -> [dynamic]u64 {
	r := make([dynamic]u64, context.temp_allocator)
	for a := first; a <= last; a += step do append(&r, a)
	return r
}

@(private = "file")
expect_vectors :: proc(t: ^testing.T, got: []u64, got_source: facts.Source, want: []u64, source: facts.Source, loc := #caller_location) {
	testing.expectf(t, slice.equal(got, want) && got_source == source, "got %x as %v, want %x as %v", got, got_source, want, source, loc = loc)
}

// The heuristic as it was before vectors came from the profile; the reference for
// DEFAULT_CONFIG.
@(private = "file")
old_vector_table_entries :: proc(mem: ^loader.Memory_Map, allocator := context.allocator) -> [dynamic]u64 {
	addrs := make([dynamic]u64, allocator)
	first, ok := avr.decode_at(mem, 0)
	if !ok || (first.mnemonic != .Jmp && first.mnemonic != .Rjmp) do return addrs
	reset := avr.jump_target(first, 0, avr.CODE_WRAP)
	slot := u64(first.size)
	for addr := slot; addr < reset; addr += slot {
		inst, inst_ok := avr.decode_at(mem, addr)
		if !inst_ok || (inst.mnemonic != .Jmp && inst.mnemonic != .Rjmp) do break
		append(&addrs, addr)
	}
	return addrs
}

@(test)
vectors_from_profile_arduino_hex :: proc(t: ^testing.T) {
	bin, err := loader.load_ihex(INETSEC_HEX, avr.PMEM, {.Read, .Exec})
	defer loader.binary_destroy(&bin)
	if !testing.expect_value(t, err.kind, loader.Ihex_Error_Kind.None) do return
	want := addr_range(0x04, 0x64, 4)

	from_profile, profile_source := vectors_for(t, &bin.memory, "atmega328p")
	defer delete(from_profile)
	expect_vectors(t, from_profile[:], profile_source, want[:], .Binary_Metadata)

	heuristic, heuristic_source := vectors_for(t, &bin.memory, "")
	defer delete(heuristic)
	expect_vectors(t, heuristic[:], heuristic_source, want[:], .Heuristic)
}

@(test)
vectors_profile_stops_at_count :: proc(t: ^testing.T) {
	mem := atmega8_overrun_image()
	defer loader.memory_destroy(&mem)

	from_profile, profile_source := vectors_for(t, &mem, "atmega8")
	defer delete(from_profile)
	want := addr_range(0x02, 0x24, 2)
	expect_vectors(t, from_profile[:], profile_source, want[:], .Binary_Metadata)

	// The heuristic also takes the code at 0x26: the bug the profile fixes.
	heuristic, heuristic_source := vectors_for(t, &mem, "")
	defer delete(heuristic)
	want_heuristic := addr_range(0x02, 0x26, 2)
	expect_vectors(t, heuristic[:], heuristic_source, want_heuristic[:], .Heuristic)
}

@(test)
vectors_accept_reti_and_short_jumps :: proc(t: ^testing.T) {
	// atmega328p (26 x 4): reti in slot 1, rjmp+nop in slot 2, data in slot 3.
	{
		w := make([]u16, 0x6C / 2)
		put_jmp(w, 0, 0x68)
		w[0x04 / 2] = RETI
		put_rjmp(w, 0x08, 0x6A)
		w[0x0C / 2] = 0xFFFF
		w[0x0E / 2] = 0xFFFF
		for at := u64(0x10); at < 0x68; at += 4 do put_jmp(w, at, 0x6A)
		put_rjmp(w, 0x68, 0x68)
		w[0x6A / 2] = RETI
		mem := image_memory(w)
		defer loader.memory_destroy(&mem)

		got, source := vectors_for(t, &mem, "atmega328p")
		defer delete(got)
		want := addr_range(0x10, 0x64, 4)
		inject_at(&want, 0, 0x04, 0x08)
		expect_vectors(t, got[:], source, want[:], .Binary_Metadata)
	}
	// atmega8 (19 x 2): jmp does not fit a 2-byte slot, so it is no vector. Slot 1 holds a
	// jmp whose second word fills slot 2; the rjmp slots after it are still read.
	{
		w := make([]u16, 0x28 / 2)
		put_rjmp(w, 0, 0x26)
		put_jmp(w, 0x02, 0x26)
		for at := u64(0x06); at < 0x26; at += 2 do put_rjmp(w, at, 0x26)
		w[0x26 / 2] = RETI
		mem := image_memory(w)
		defer loader.memory_destroy(&mem)

		got, source := vectors_for(t, &mem, "atmega8")
		defer delete(got)
		want := addr_range(0x06, 0x24, 2)
		expect_vectors(t, got[:], source, want[:], .Binary_Metadata)
	}
	// A jmp at address 0 on a device with 2-byte slots means there is no vector table.
	{
		w := make([]u16, 0x28 / 2)
		put_jmp(w, 0, 0x26)
		for at := u64(0x04); at < 0x26; at += 2 do put_rjmp(w, at, 0x26)
		mem := image_memory(w)
		defer loader.memory_destroy(&mem)

		got, source := vectors_for(t, &mem, "atmega8")
		defer delete(got)
		expect_vectors(t, got[:], source, nil, .Binary_Metadata)
	}
}

@(test)
vectors_reset_rjmp_in_jmp_table :: proc(t: ^testing.T) {
	// atmega328p (26 x 4) after linker relaxation: the reset slot is rjmp+nop to just past
	// the table, the other slots stay jmp. The slot size comes from the profile, not from
	// the rjmp.
	w := make([]u16, 0x6C / 2)
	put_rjmp(w, 0, 0x68)
	w[0x02 / 2] = NOP
	for at := u64(0x04); at < 0x68; at += 4 do put_jmp(w, at, 0x6A)
	put_rjmp(w, 0x68, 0x68)
	w[0x6A / 2] = RETI
	mem := image_memory(w)
	defer loader.memory_destroy(&mem)

	got, source := vectors_for(t, &mem, "atmega328p")
	defer delete(got)
	want := addr_range(0x04, 0x64, 4)
	expect_vectors(t, got[:], source, want[:], .Binary_Metadata)
}

@(test)
vectors_stop_at_reset_target_inside_table :: proc(t: ^testing.T) {
	// atmega328p: reset jumps to 0x0C, where code starts that looks like more vectors.
	w := make([]u16, 0x44 / 2)
	put_jmp(w, 0, 0x0C)
	for at := u64(0x04); at < 0x40; at += 4 do put_jmp(w, at, 0x40)
	w[0x40 / 2] = RETI
	mem := image_memory(w)
	defer loader.memory_destroy(&mem)

	got, source := vectors_for(t, &mem, "atmega328p")
	defer delete(got)
	expect_vectors(t, got[:], source, []u64{0x04, 0x08}, .Binary_Metadata)
}

@(test)
vectors_generic_core_uses_slot_size :: proc(t: ^testing.T) {
	mem := generic_avr5_image()
	defer loader.memory_destroy(&mem)

	got, source := vectors_for(t, &mem, "avr5")
	defer delete(got)
	want := addr_range(0x04, 0x1C, 4)
	expect_vectors(t, got[:], source, want[:], .Heuristic)

	// Without a slot size the heuristic takes the 2-byte rjmp as the slot size and stops
	// at the nop that pads slot 0.
	unknown, unknown_source := vectors_for(t, &mem, "")
	defer delete(unknown)
	expect_vectors(t, unknown[:], unknown_source, nil, .Heuristic)
}

@(test)
vectors_unknown_device_matches_old_heuristic :: proc(t: ^testing.T) {
	fibrec, fibrec_err := loader.load_ihex(FIBREC_HEX, avr.PMEM, {.Read, .Exec})
	defer loader.binary_destroy(&fibrec)
	inetsec, inetsec_err := loader.load_ihex(INETSEC_HEX, avr.PMEM, {.Read, .Exec})
	defer loader.binary_destroy(&inetsec)
	testing.expect_value(t, fibrec_err.kind, loader.Ihex_Error_Kind.None)
	testing.expect_value(t, inetsec_err.kind, loader.Ihex_Error_Kind.None)
	overrun := atmega8_overrun_image()
	defer loader.memory_destroy(&overrun)
	generic := generic_avr5_image()
	defer loader.memory_destroy(&generic)

	Case :: struct {
		name: string,
		mem:  ^loader.Memory_Map,
	}
	cases := [?]Case{
		{"fibrec.hex", &fibrec.memory},
		{"inetsec-challenge.ino.hex", &inetsec.memory},
		{"atmega8 overrun", &overrun},
		{"generic avr5", &generic},
	}

	nonempty := 0
	for c in cases {
		want := old_vector_table_entries(c.mem)
		defer delete(want)
		got, source := vectors_for(t, c.mem, "")
		defer delete(got)
		testing.expectf(t, slice.equal(got[:], want[:]), "%s: got %x, want %x", c.name, got, want)
		testing.expectf(t, source == .Heuristic, "%s: source %v", c.name, source)
		if len(want) > 0 do nonempty += 1
	}
	// The comparison means something only if the old heuristic found vectors somewhere.
	testing.expect_value(t, nonempty, 2)
}
