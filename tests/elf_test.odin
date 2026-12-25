package tests

import "core:encoding/endian"
import "core:mem"
import "core:slice"
import "core:strings"
import "core:testing"
import "../src/arch"
import "../src/avr"
import "../src/loader"
import "../src/session"

PRIME_ELF :: #load("../workingdir/prime.elf")
LEO_ELF64 :: #load("../workingdir/leo") // x86-64
FIBREC_I386_ELF :: #load("../workingdir/fibrec") // i386, ET_DYN

// Offsets in fibrec.elf, checked with readelf: file header fields, program header 1 (.data:
// vaddr 0x800060, paddr 0x680, 12 bytes at file offset 0x714) and 2 (.bss, no file bytes).
@(private = "file")
E_TYPE :: 16
@(private = "file")
E_ENTRY :: 24
@(private = "file")
E_PHOFF :: 28
@(private = "file")
E_SHOFF :: 32
@(private = "file")
E_PHENTSIZE :: 42
@(private = "file")
E_VERSION :: 20
@(private = "file")
E_PHNUM :: 44
@(private = "file")
E_SHNUM :: 48
@(private = "file")
E_SHSTRNDX :: 50
@(private = "file")
PHDR0 :: 52
@(private = "file")
PHDR1 :: 52 + 32
@(private = "file")
PHDR2 :: 52 + 64
@(private = "file")
P_OFFSET :: 4
@(private = "file")
P_VADDR :: 8
@(private = "file")
P_PADDR :: 12
@(private = "file")
P_FILESZ :: 16
@(private = "file")
P_MEMSZ :: 20

@(private = "file")
FIBREC_DATA :: "Result %d\n\x00\x00"

@(private = "file")
load_avr :: proc(data: []u8) -> (loader.Binary, loader.Elf_Error) {
	return loader.load_elf(data, avr.elf_config())
}

// A copy of fibrec.elf with a little-endian value written at `off`. Free with delete.
@(private = "file")
patched :: proc(off: int, value: u32, size := 4) -> []u8 {
	c := slice.clone(FIBREC_ELF)
	if size == 1 do c[off] = u8(value)
	if size == 2 do endian.unchecked_put_u16le(c[off:], u16(value))
	if size == 4 do endian.unchecked_put_u32le(c[off:], value)
	return c
}

// `n` bytes from `addr`, or ok = false if any byte is unmapped.
@(private = "file")
read_bytes :: proc(bin: ^loader.Binary, space: arch.Space_Id, addr: u64, n: int) -> (out: []u8, ok: bool) {
	out = make([]u8, n, context.temp_allocator)
	for i in 0 ..< n {
		out[i] = loader.read_u8(&bin.memory, space, addr + u64(i)) or_return
	}
	return out, true
}

@(private = "file")
expect_bytes :: proc(t: ^testing.T, bin: ^loader.Binary, space: arch.Space_Id, addr: u64, want: []u8, loc := #caller_location) {
	got, ok := read_bytes(bin, space, addr, len(want))
	testing.expectf(t, ok && slice.equal(got, want), "space %d 0x%x..0x%x differs or is unmapped", space, addr, addr + u64(len(want)), loc = loc)
}

@(private = "file")
expect_unmapped :: proc(t: ^testing.T, bin: ^loader.Binary, space: arch.Space_Id, addr: u64, loc := #caller_location) {
	testing.expectf(t, loader.find_segment(&bin.memory, space, addr) == nil, "space %d 0x%x is mapped", space, addr, loc = loc)
}

@(private = "file")
expect_error :: proc(t: ^testing.T, data: []u8, kind: loader.Elf_Error_Kind, loc := #caller_location) {
	bin, err := load_avr(data)
	// A failed load owns no memory; the leak check proves it.
	if err.kind == .None do loader.binary_destroy(&bin)
	testing.expectf(t, err.kind == kind, "got %v, want %v", err.kind, kind, loc = loc)
}

// The checks shared by the full file and the file without section headers.
@(private = "file")
expect_fibrec_image :: proc(t: ^testing.T, bin: ^loader.Binary, loc := #caller_location) {
	testing.expect_value(t, len(bin.memory.segments), 4, loc = loc)
	file := FIBREC_ELF
	expect_bytes(t, bin, avr.PMEM, 0, file[0x94:][:0x680], loc = loc)
	expect_bytes(t, bin, avr.PMEM, 0x680, transmute([]u8)string(FIBREC_DATA), loc = loc)
	expect_bytes(t, bin, avr.DMEM, 0x60, transmute([]u8)string(FIBREC_DATA), loc = loc)
	expect_bytes(t, bin, avr.DMEM, 0x6c, make([]u8, 6, context.temp_allocator), loc = loc)
	expect_unmapped(t, bin, avr.DMEM, 0x72, loc = loc)
	expect_unmapped(t, bin, avr.PMEM, 0x68c, loc = loc)
	for s in bin.memory.segments {
		testing.expectf(t, !(0x800060 >= s.base && 0x800060 - s.base < u64(len(s.data))), "space %d maps 0x800060", s.space, loc = loc)
	}
	// RAM images are writable, the flash copy of .data is not code.
	if text := loader.find_segment(&bin.memory, avr.PMEM, 0); text != nil do testing.expect_value(t, text.perms, bit_set[loader.Perm]{.Read, .Exec}, loc = loc)
	if lma := loader.find_segment(&bin.memory, avr.PMEM, 0x680); lma != nil do testing.expect_value(t, lma.perms, bit_set[loader.Perm]{.Read}, loc = loc)
	if data := loader.find_segment(&bin.memory, avr.DMEM, 0x60); data != nil do testing.expect_value(t, data.perms, bit_set[loader.Perm]{.Read, .Write}, loc = loc)
	testing.expectf(t, slice.equal(bin.entry_points[:], []u64{0}), "entry points %v", bin.entry_points[:], loc = loc)
	testing.expect_value(t, len(bin.elf.skipped), 0, loc = loc)
}

@(test)
elf_loads_fibrec_segments :: proc(t: ^testing.T) {
	bin, err := load_avr(FIBREC_ELF)
	defer loader.binary_destroy(&bin)
	if !testing.expect_value(t, err.kind, loader.Elf_Error_Kind.None) do return
	testing.expect_value(t, bin.format, loader.Format.Elf)
	testing.expect_value(t, bin.elf.machine, u16(avr.EM_AVR))
	testing.expect_value(t, bin.elf.flags, u32(0x82))
	testing.expect_value(t, bin.elf.file_type, u16(loader.ET_EXEC))
	testing.expect_value(t, bin.elf.entry, u64(0))
	expect_fibrec_image(t, &bin)
}

@(test)
elf_data_copy_in_flash_and_ram :: proc(t: ^testing.T) {
	bin, err := load_avr(PRIME_ELF)
	defer loader.binary_destroy(&bin)
	if !testing.expect_value(t, err.kind, loader.Elf_Error_Kind.None) do return
	// readelf: .data is 0x22 bytes at file offset 0xeee, vaddr 0x800060, paddr 0xe5a.
	file := PRIME_ELF
	expect_bytes(t, &bin, avr.PMEM, 0xe5a, file[0xeee:][:0x22])
	expect_bytes(t, &bin, avr.DMEM, 0x60, file[0xeee:][:0x22])
	expect_bytes(t, &bin, avr.DMEM, 0x82, make([]u8, 6, context.temp_allocator))
	expect_unmapped(t, &bin, avr.DMEM, 0x88)
}

@(test)
elf_reads_section_headers :: proc(t: ^testing.T) {
	bin, err := load_avr(FIBREC_ELF)
	defer loader.binary_destroy(&bin)
	if !testing.expect_value(t, err.kind, loader.Elf_Error_Kind.None) do return
	secs := bin.elf.sections[:]
	if !testing.expect_value(t, len(secs), 10) do return
	testing.expect_value(t, secs[0].name, "")
	testing.expect_value(t, secs[0].sh_type, u32(loader.SHT_NULL))

	find :: proc(secs: []loader.Elf_Section, name: string) -> (loader.Elf_Section, bool) {
		for s in secs do if s.name == name do return s, true
		return {}, false
	}
	text, has_text := find(secs, ".text")
	testing.expect(t, has_text && text.addr == 0 && text.size == 0x680 && text.offset == 0x94)
	data, has_data := find(secs, ".data")
	testing.expect(t, has_data && data.addr == 0x800060 && data.size == 0xc)
	bss, has_bss := find(secs, ".bss")
	testing.expect(t, has_bss && bss.sh_type == loader.SHT_NOBITS && bss.size == 6)
	symtab, has_symtab := find(secs, ".symtab")
	testing.expect(t, has_symtab && symtab.sh_type == loader.SHT_SYMTAB && symtab.link == 9)
	strtab, has_strtab := find(secs, ".strtab")
	testing.expect(t, has_strtab && strtab.sh_type == loader.SHT_STRTAB)
}

@(test)
elf_header_errors :: proc(t: ^testing.T) {
	cases := []struct {
		off, size: int,
		value:     u32,
		want:      loader.Elf_Error_Kind,
	} {
		{0, 1, 0x7E, .Bad_Magic},
		{4, 1, 2, .Not_Elf32}, // EI_CLASS = ELFCLASS64
		{5, 1, 2, .Not_Little_Endian}, // EI_DATA = ELFDATA2MSB
		{6, 1, 0, .Bad_Version},
		{E_VERSION, 4, 2, .Bad_Version},
		{E_TYPE, 2, loader.ET_REL, .Not_Executable},
		{E_TYPE, 2, loader.ET_CORE, .Not_Executable},
		{E_PHENTSIZE, 2, 31, .Bad_Header},
		{50, 2, 10, .Bad_Header}, // e_shstrndx >= e_shnum
		{E_PHOFF, 4, u32(len(FIBREC_ELF)) - 16, .Out_Of_Bounds},
		{E_PHOFF, 4, 0xFFFF_FFF0, .Out_Of_Bounds},
		{E_SHOFF, 4, u32(len(FIBREC_ELF)) - 40, .Out_Of_Bounds},
		{PHDR0 + P_FILESZ, 4, 0x681, .Bad_Segment}, // filesz > memsz
		{PHDR1 + 4, 4, 0xFFFF_FFF8, .Out_Of_Bounds}, // p_offset past the end
		{PHDR1 + P_VADDR, 4, 0x80FFFA, .Bad_Segment}, // runs past the end of data memory
	}
	for c in cases {
		data := patched(c.off, c.value, c.size)
		defer delete(data)
		bin, err := load_avr(data)
		if err.kind == .None do loader.binary_destroy(&bin)
		testing.expectf(t, err.kind == c.want, "patch at %d = 0x%x: got %v, want %v", c.off, c.value, err.kind, c.want)
	}

	expect_error(t, LEO_ELF64, .Not_Elf32)

	// A section name table without file bytes is reported at its index.
	file := FIBREC_ELF
	shstrndx := int(endian.unchecked_get_u16le(file[E_SHSTRNDX:]))
	shoff := int(endian.unchecked_get_u32le(file[E_SHOFF:]))
	nobits := patched(shoff + shstrndx * 40 + 4, loader.SHT_NOBITS)
	defer delete(nobits)
	bin_nb, err_nb := load_avr(nobits)
	if err_nb.kind == .None do loader.binary_destroy(&bin_nb)
	testing.expect_value(t, err_nb, loader.Elf_Error{.Bad_Header, shstrndx})

	// The header survives a failed load so the caller can say which machine it was.
	bin, err := load_avr(FIBREC_I386_ELF)
	if err.kind == .None do loader.binary_destroy(&bin)
	testing.expect_value(t, err.kind, loader.Elf_Error_Kind.Wrong_Machine)
	testing.expect_value(t, bin.elf.machine, u16(3))
	testing.expect_value(t, bin.format, loader.Format.Elf)
}

@(test)
elf_truncated_inputs_never_crash :: proc(t: ^testing.T) {
	// fibrec.elf ends with .strtab, so every proper prefix is missing something.
	file := FIBREC_ELF
	for n in 0 ..= len(file) {
		bin, err := load_avr(file[:n])
		if err.kind == .None {
			loader.binary_destroy(&bin)
			testing.expectf(t, n == len(FIBREC_ELF), "prefix of %d bytes loaded", n)
		} else {
			testing.expectf(t, n < len(FIBREC_ELF), "full file failed with %v", err)
		}
		if n < 52 && n >= 4 do testing.expectf(t, err.kind == .Too_Short, "prefix of %d bytes: %v", n, err.kind)
	}
}

@(test)
elf_without_section_headers_still_loads :: proc(t: ^testing.T) {
	data := patched(E_SHOFF, 0)
	defer delete(data)
	endian.unchecked_put_u16le(data[E_SHNUM:], 0)
	bin, err := load_avr(data)
	defer loader.binary_destroy(&bin)
	if !testing.expect_value(t, err.kind, loader.Elf_Error_Kind.None) do return
	expect_fibrec_image(t, &bin)
	testing.expect_value(t, len(bin.elf.sections), 0)
	testing.expect_value(t, len(bin.symbols), 0)
	testing.expect_value(t, len(bin.owned), 0)
}

@(test)
elf_ignores_offsets_of_empty_tables_and_segments :: proc(t: ^testing.T) {
	// e_shnum 0 with a stale e_shoff: no section headers, not an error.
	no_shdrs := patched(E_SHNUM, 0, 2)
	defer delete(no_shdrs)
	endian.unchecked_put_u32le(no_shdrs[E_SHOFF:], 0xFFFF_FFF0)
	bin, err := load_avr(no_shdrs)
	defer loader.binary_destroy(&bin)
	if testing.expect_value(t, err.kind, loader.Elf_Error_Kind.None) do expect_fibrec_image(t, &bin)
	testing.expect_value(t, len(bin.symbols), 0)

	// e_phnum 0 with a stale e_phoff: nothing loaded.
	no_phdrs := patched(E_PHNUM, 0, 2)
	defer delete(no_phdrs)
	endian.unchecked_put_u32le(no_phdrs[E_PHOFF:], 0xFFFF_FFF0)
	bin2, err2 := load_avr(no_phdrs)
	defer loader.binary_destroy(&bin2)
	testing.expect_value(t, err2.kind, loader.Elf_Error_Kind.None)
	testing.expect_value(t, len(bin2.memory.segments), 0)

	// .bss has no file bytes, so its p_offset is not checked.
	bss := patched(PHDR2 + P_OFFSET, 0xFFFF_FFF8)
	defer delete(bss)
	bin3, err3 := load_avr(bss)
	defer loader.binary_destroy(&bin3)
	if testing.expect_value(t, err3.kind, loader.Elf_Error_Kind.None) do expect_fibrec_image(t, &bin3)
}

// A failed load frees with the allocator it was given, also after segments were made.
@(test)
elf_error_path_uses_given_allocator :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	alloc := mem.tracking_allocator(&track)

	// Section 1 (.text) points past the end: fails after the segments were loaded.
	file := FIBREC_ELF
	shoff := int(endian.unchecked_get_u32le(file[E_SHOFF:]))
	data := patched(shoff + 40 + 16, 0xFFFF_FFF0)
	defer delete(data)
	bin, err := loader.load_elf(data, avr.elf_config(), alloc)
	if err.kind == .None do loader.binary_destroy(&bin, alloc)
	testing.expect_value(t, err, loader.Elf_Error{.Out_Of_Bounds, 1})
	testing.expect_value(t, len(track.allocation_map), 0)
	testing.expect_value(t, len(track.bad_free_array), 0)

	bin2, err2 := loader.load_elf(FIBREC_ELF, avr.elf_config(), alloc)
	testing.expect_value(t, err2.kind, loader.Elf_Error_Kind.None)
	testing.expect(t, len(track.allocation_map) > 0)
	loader.binary_destroy(&bin2, alloc)
	testing.expect_value(t, len(track.allocation_map), 0)
	testing.expect_value(t, len(track.bad_free_array), 0)
}

// Program header contents for synthetic_elf.
@(private = "file")
Phdr :: struct {
	vaddr, filesz, memsz: u32,
}

// An AVR ELF header followed by one PT_LOAD per entry (paddr = vaddr, file offset 0). Free
// with delete.
@(private = "file")
synthetic_elf :: proc(phdrs: []Phdr) -> []u8 {
	d := make([]u8, 52 + 32 * len(phdrs))
	copy(d, []u8{0x7F, 'E', 'L', 'F', 1, 1, 1})
	endian.unchecked_put_u16le(d[E_TYPE:], loader.ET_EXEC)
	endian.unchecked_put_u16le(d[18:], avr.EM_AVR)
	endian.unchecked_put_u32le(d[E_VERSION:], 1)
	endian.unchecked_put_u32le(d[E_PHOFF:], 52)
	endian.unchecked_put_u16le(d[E_PHENTSIZE:], 32)
	endian.unchecked_put_u16le(d[E_PHNUM:], u16(len(phdrs)))
	for ph, i in phdrs {
		p := d[52 + 32 * i:]
		endian.unchecked_put_u32le(p[0:], loader.PT_LOAD)
		endian.unchecked_put_u32le(p[P_VADDR:], ph.vaddr)
		endian.unchecked_put_u32le(p[P_PADDR:], ph.vaddr)
		endian.unchecked_put_u32le(p[P_FILESZ:], ph.filesz)
		endian.unchecked_put_u32le(p[P_MEMSZ:], ph.memsz)
	}
	return d
}

@(test)
elf_many_segments_load_fast :: proc(t: ^testing.T) {
	// Descending addresses, the worst case for sorting the memory map on every insert. The old
	// one-by-one loading took over 2 s for 4000 headers.
	N :: 4000
	phdrs := make([]Phdr, N)
	defer delete(phdrs)
	for &ph, i in phdrs do ph = {vaddr = u32(N - i) * 2, memsz = 1}
	data := synthetic_elf(phdrs)
	defer delete(data)
	bin, err := load_avr(data)
	defer loader.binary_destroy(&bin)
	if !testing.expect_value(t, err.kind, loader.Elf_Error_Kind.None) do return
	segs := bin.memory.segments[:]
	if !testing.expect_value(t, len(segs), N) do return
	for s, i in segs {
		if s.base != u64(i + 1) * 2 || len(s.data) != 1 {
			testing.expectf(t, false, "segment %d at 0x%x size %d", i, s.base, len(s.data))
			break
		}
	}

	// The last header overlaps the first.
	phdrs[N - 1].vaddr = phdrs[0].vaddr
	overlapping := synthetic_elf(phdrs)
	defer delete(overlapping)
	bin2, err2 := load_avr(overlapping)
	if err2.kind == .None do loader.binary_destroy(&bin2)
	testing.expect_value(t, err2, loader.Elf_Error{.Overlapping_Segments, N - 1})
}

@(test)
elf_overlap_reported_in_file_order :: proc(t: ^testing.T) {
	cases := []struct {
		phdrs: []Phdr,
		want:  loader.Elf_Error,
	} {
		// 1 lies inside 0; 2 lies inside 0 too but sorts between them. The first header that
		// overlaps an earlier one is 1, although only 0 and 2 are neighbours by address.
		{{{0x100, 0, 0x100}, {0x180, 0, 0x10}, {0x110, 0, 0x10}}, {.Overlapping_Segments, 1}},
		{{{0x100, 0, 0x10}, {0x108, 0, 0x10}, {0x200, 2, 1}}, {.Overlapping_Segments, 1}},
		// A bad header before any overlap is reported first.
		{{{0x100, 0, 0x10}, {0x200, 2, 1}, {0x108, 0, 0x10}}, {.Bad_Segment, 1}},
		{{{0x100, 0, 0x10}, {0x110, 0, 0x10}, {0x120, 0, 0x10}}, {}},
		// Other spaces and adjacent ranges never overlap.
		{{{0x100, 0, 0x10}, {0x800100, 0, 0x10}, {0xf0, 0, 0x10}}, {}},
	}
	for c, i in cases {
		data := synthetic_elf(c.phdrs)
		defer delete(data)
		bin, err := load_avr(data)
		if err.kind == .None do loader.binary_destroy(&bin)
		testing.expectf(t, err == c.want, "case %d: got %v, want %v", i, err, c.want)
	}
}

@(test)
elf_overlapping_segments_rejected :: proc(t: ^testing.T) {
	// The flash copy of .data at 0x600 lands inside .text.
	data := patched(PHDR1 + P_PADDR, 0x600)
	defer delete(data)
	bin, err := load_avr(data)
	if err.kind == .None do loader.binary_destroy(&bin)
	testing.expect_value(t, err, loader.Elf_Error{.Overlapping_Segments, 1})
}

@(test)
elf_entry_from_header :: proc(t: ^testing.T) {
	data := patched(E_ENTRY, 0x68)
	defer delete(data)
	bin, err := load_avr(data)
	defer loader.binary_destroy(&bin)
	testing.expect_value(t, err.kind, loader.Elf_Error_Kind.None)
	testing.expectf(t, slice.equal(bin.entry_points[:], []u64{0x68}), "entry points %v", bin.entry_points[:])

	// An entry in data memory is not a code entry.
	in_ram := patched(E_ENTRY, 0x800060)
	defer delete(in_ram)
	bin2, err2 := load_avr(in_ram)
	defer loader.binary_destroy(&bin2)
	testing.expect_value(t, err2.kind, loader.Elf_Error_Kind.None)
	testing.expect_value(t, len(bin2.entry_points), 0)
}

@(test)
elf_skips_unmapped_segments :: proc(t: ^testing.T) {
	// .data moved to the EEPROM window.
	data := patched(PHDR1 + P_VADDR, 0x810000)
	defer delete(data)
	endian.unchecked_put_u32le(data[PHDR1 + P_PADDR:], 0x810000)
	bin, err := load_avr(data)
	defer loader.binary_destroy(&bin)
	if !testing.expect_value(t, err.kind, loader.Elf_Error_Kind.None) do return
	testing.expectf(t, slice.equal(bin.elf.skipped[:], []loader.Elf_Skipped{{addr = 0x810000, size = 0xc}}), "skipped %v", bin.elf.skipped[:])
	expect_unmapped(t, &bin, avr.DMEM, 0x60)
	expect_unmapped(t, &bin, avr.PMEM, 0x680)
	expect_bytes(t, &bin, avr.DMEM, 0x6c, make([]u8, 6, context.temp_allocator))

	// Only the flash copy of .data maps nowhere: RAM keeps .data, the copy is listed.
	lma := patched(PHDR1 + P_PADDR, 0x810000)
	defer delete(lma)
	bin2, err2 := load_avr(lma)
	defer loader.binary_destroy(&bin2)
	if !testing.expect_value(t, err2.kind, loader.Elf_Error_Kind.None) do return
	testing.expectf(t, slice.equal(bin2.elf.skipped[:], []loader.Elf_Skipped{{addr = 0x810000, size = 0xc, physical = true}}), "skipped %v", bin2.elf.skipped[:])
	expect_bytes(t, &bin2, avr.DMEM, 0x60, transmute([]u8)string(FIBREC_DATA))
	expect_unmapped(t, &bin2, avr.PMEM, 0x680)
}

@(test)
overlaps_helper_ignores_adjacent :: proc(t: ^testing.T) {
	mm: loader.Memory_Map
	defer loader.memory_destroy(&mm)
	loader.add_segment(&mm, {space = avr.PMEM, base = 0x10, data = make([]u8, 0x10)})
	testing.expect(t, !loader.overlaps(&mm, avr.PMEM, 0, 0x10))
	testing.expect(t, !loader.overlaps(&mm, avr.PMEM, 0x20, 0x10))
	testing.expect(t, !loader.overlaps(&mm, avr.DMEM, 0x10, 0x10))
	testing.expect(t, !loader.overlaps(&mm, avr.PMEM, 0x18, 0))
	testing.expect(t, loader.overlaps(&mm, avr.PMEM, 0, 0x11))
	testing.expect(t, loader.overlaps(&mm, avr.PMEM, 0x1f, 1))
	testing.expect(t, loader.overlaps(&mm, avr.PMEM, 0, 0x100))
	testing.expect(t, loader.overlaps(&mm, avr.PMEM, 0x18, 0xFFFF_FFFF_FFFF_FFFF))
}

// Indices in fibrec.elf, checked with readelf -S and -s: .symtab is section 8 (link 9,
// .strtab), with 74 entries; entry 9 is .do_clear_bss_loop and 60 is fibonacci.
@(private = "file")
SYMTAB_INDEX :: 8
@(private = "file")
STRTAB_INDEX :: 9
@(private = "file")
SYM_CLEAR_BSS_LOOP :: 9
@(private = "file")
SYM_FIBONACCI :: 60
// Field offsets in a section header and a symbol entry.
@(private = "file")
SH_OFFSET :: 16
@(private = "file")
SH_SIZE :: 20
@(private = "file")
SH_LINK :: 24
@(private = "file")
SH_ENTSIZE :: 36
@(private = "file")
ST_NAME :: 0
@(private = "file")
ST_INFO :: 12
@(private = "file")
ST_SHNDX :: 14

// File offset of section header `index` in fibrec.elf.
@(private = "file")
shdr_at :: proc(index: int) -> int {
	file := FIBREC_ELF
	return int(endian.unchecked_get_u32le(file[E_SHOFF:])) + index * 40
}

// File offset of a field of fibrec.elf's section `index`, and the field's value.
@(private = "file")
shdr_field :: proc(index, field: int) -> (at: int, value: u32) {
	file := FIBREC_ELF
	at = shdr_at(index) + field
	return at, endian.unchecked_get_u32le(file[at:])
}

// File offset of symbol entry `index` in fibrec.elf.
@(private = "file")
sym_at :: proc(index: int) -> int {
	_, off := shdr_field(SYMTAB_INDEX, SH_OFFSET)
	return int(off) + index * 16
}

@(private = "file")
find_symbol :: proc(bin: ^loader.Binary, name: string) -> (loader.Symbol, bool) {
	for s in bin.symbols do if s.name == name do return s, true
	return {}, false
}

@(test)
elf_symbols_from_symtab :: proc(t: ^testing.T) {
	bin, err := load_avr(FIBREC_ELF)
	defer loader.binary_destroy(&bin)
	if !testing.expect_value(t, err.kind, loader.Elf_Error_Kind.None) do return

	Want :: struct {
		name:   string,
		space:  arch.Space_Id,
		addr:   u64,
		size:   u64,
		kind:   loader.Symbol_Kind,
		global: bool,
	}
	wants := []Want {
		{"fibonacci", avr.PMEM, 0x28, 64, .Function, true},
		{"main", avr.PMEM, 0x68, 34, .Function, true},
		{"__iob", avr.DMEM, 0x6c, 6, .Object, true},
		{"__do_copy_data", avr.PMEM, 0, 24, .Other, true}, // NOTYPE, hidden
		{".do_clear_bss_loop", avr.PMEM, 0x20, 0, .Other, false},
		// In .stab, but its value maps to DMEM like any other.
		{"_end", avr.DMEM, 0x72, 0, .Other, true},
	}
	for w in wants {
		s, found := find_symbol(&bin, w.name)
		if !testing.expectf(t, found, "no symbol %s", w.name) do continue
		got := Want{s.name, s.space, s.addr, s.size, s.kind, s.global}
		testing.expect_value(t, got, w)
	}

	// Exactly the FUNC symbols readelf lists.
	funcs: [dynamic]string
	defer delete(funcs)
	for s in bin.symbols do if s.kind == .Function do append(&funcs, s.name)
	slice.sort(funcs[:])
	want_funcs := []string{"__ultoa_invert", "fibonacci", "fputc", "main", "printf", "strnlen", "strnlen_P", "vfprintf"}
	testing.expectf(t, slice.equal(funcs[:], want_funcs), "functions %v", funcs[:])

	// Absolute (I/O numbers and __data_load_*), SECTION, FILE, the null entry and the unmapped
	// __eeprom_end are dropped.
	for name in ([]string{"__SREG__", "__tmp_reg__", "__data_load_start", "fibrec.c", "_clear_bss.o", ".text", "__eeprom_end", ""}) {
		_, found := find_symbol(&bin, name)
		testing.expectf(t, !found, "symbol %q kept", name)
	}
	// 74 entries: 4 local labels (8, 9, 41, 42) and 27 of the 30 globals 44..73.
	testing.expect_value(t, len(bin.symbols), 31)
	// File order.
	if len(bin.symbols) > 0 {
		testing.expect_value(t, bin.symbols[0].name, ".do_clear_bss_start")
		testing.expect_value(t, bin.symbols[len(bin.symbols) - 1].name, "vfprintf")
	}
	// .shstrtab and .strtab.
	testing.expect_value(t, len(bin.owned), 2)
}

@(test)
elf_symbol_names_prefer_functions :: proc(t: ^testing.T) {
	bin, err := load_avr(FIBREC_ELF)
	defer loader.binary_destroy(&bin)
	if !testing.expect_value(t, err.kind, loader.Elf_Error_Kind.None) do return

	pmem := loader.symbol_names(&bin, avr.PMEM)
	defer delete(pmem)
	testing.expect_value(t, pmem[0x28], "fibonacci")
	testing.expect_value(t, pmem[0x68], "main")
	// Sized global NOTYPE over __trampolines_start, __ctors_start and the other markers at 0.
	testing.expect_value(t, pmem[0], "__do_copy_data")
	_, has_dmem_addr := pmem[0x6c]
	testing.expect(t, !has_dmem_addr, "PMEM map holds the DMEM address 0x6c")

	dmem := loader.symbol_names(&bin, avr.DMEM)
	defer delete(dmem)
	// The Object over __data_end, __bss_start and _edata.
	testing.expect_value(t, dmem[0x6c], "__iob")
	testing.expect_value(t, dmem[0x60], "__data_start")

	// Each rule on its own, with literal names. Every symbol shares address 0x10 and each one
	// added wins over all before it, except where noted.
	hand: loader.Binary
	defer loader.binary_destroy(&hand)
	steps := []struct {
		sym:  loader.Symbol,
		want: string,
	} {
		{{"first", avr.PMEM, 0x10, 0, .Other, false}, "first"},
		{{"later_tie", avr.PMEM, 0x10, 0, .Other, false}, "first"},
		{{"", avr.PMEM, 0x10, 4, .Function, true}, "first"}, // no name
		{{"in_dmem", avr.DMEM, 0x10, 4, .Function, true}, "first"},
		{{"global", avr.PMEM, 0x10, 0, .Other, true}, "global"},
		{{"sized_local", avr.PMEM, 0x10, 2, .Other, false}, "sized_local"},
		{{"sized_global", avr.PMEM, 0x10, 2, .Other, true}, "sized_global"},
		{{"object", avr.PMEM, 0x10, 0, .Object, false}, "object"},
		{{"function", avr.PMEM, 0x10, 0, .Function, false}, "function"},
		{{"sized_object", avr.PMEM, 0x10, 8, .Object, true}, "function"},
	}
	for step in steps {
		append(&hand.symbols, step.sym)
		names := loader.symbol_names(&hand, avr.PMEM)
		testing.expectf(t, len(names) == 1 && names[0x10] == step.want, "after %q: %v, want %s", step.sym.name, names, step.want)
		delete(names)
	}
	// Literals that leave out the newer fields give an unsized local Other.
	old_style := loader.Symbol{name = "x", space = avr.PMEM, addr = 0x10}
	testing.expect_value(t, old_style.kind, loader.Symbol_Kind.Other)
}

@(test)
elf_bad_strtab_link_rejected :: proc(t: ^testing.T) {
	at, _ := shdr_field(SYMTAB_INDEX, SH_LINK)
	// 99 is past the 10 sections; 1 is .text (PROGBITS), 0 the null section.
	for link in ([]u32{99, 1, 0, 10, 0xFFFF_FFFF}) {
		data := patched(at, link)
		defer delete(data)
		bin, err := load_avr(data)
		if err.kind == .None do loader.binary_destroy(&bin)
		testing.expectf(t, err == loader.Elf_Error{.Bad_Symbol_Table, SYMTAB_INDEX}, "sh_link %d: %v", link, err)
	}
}

@(test)
elf_bad_symbol_entries_rejected :: proc(t: ^testing.T) {
	entsize_at, _ := shdr_field(SYMTAB_INDEX, SH_ENTSIZE)
	size_at, symtab_size := shdr_field(SYMTAB_INDEX, SH_SIZE)
	_, strtab_off := shdr_field(STRTAB_INDEX, SH_OFFSET)
	_, strtab_size := shdr_field(STRTAB_INDEX, SH_SIZE)
	cases := []struct {
		off, size: int,
		value:     u32,
		what:      string,
	} {
		{entsize_at, 4, 0, "sh_entsize 0"},
		{entsize_at, 4, 24, "sh_entsize 24"},
		{size_at, 4, symtab_size - 1, "size not a multiple of 16"},
		{sym_at(SYM_FIBONACCI) + ST_NAME, 4, strtab_size, "st_name at the end of .strtab"},
		{sym_at(SYM_FIBONACCI) + ST_NAME, 4, 0xFFFF_FFFF, "st_name far past .strtab"},
		// A dropped symbol (FILE) is checked too.
		{sym_at(10) + ST_NAME, 4, strtab_size, "st_name of a FILE symbol"},
		{sym_at(SYM_FIBONACCI) + ST_SHNDX, 2, 10, "st_shndx past the sections"},
		{sym_at(SYM_FIBONACCI) + ST_SHNDX, 2, 0xfeff, "st_shndx below SHN_LORESERVE"},
		// The last name loses its NUL.
		{int(strtab_off + strtab_size) - 1, 1, 'x', "unterminated last name"},
	}
	for c in cases {
		data := patched(c.off, c.value, c.size)
		defer delete(data)
		bin, err := load_avr(data)
		if err.kind == .None do loader.binary_destroy(&bin)
		testing.expectf(t, err == loader.Elf_Error{.Bad_Symbol_Table, SYMTAB_INDEX}, "%s: %v", c.what, err)
	}
}

// Symbols and sections can share a name in the string table, so a small file can have very long names
// in all.
@(test)
elf_shared_names_are_limited :: proc(t: ^testing.T) {
	NAME :: 1 << 16
	COUNT :: 24 // more than are needed to reach the limit
	EHDR_SHOFF, EHDR_SHNUM, EHDR_SHSTRNDX :: 32, 48, 50
	put :: proc(data: []u8, at: int, v: u32) { endian.put_u32(data[at:], .Little, v) }
	get :: proc(data: []u8, at: int) -> int {
		v, _ := endian.get_u32(data[at:], .Little)
		return int(v)
	}
	// Names of `total` bytes in all, for entries of `size` bytes that begin with the offset of the name.
	// A name can begin in the middle of another one.
	share :: proc(data: []u8, at, size, total: int) -> (used: int) {
		left := total
		for i in 0 ..< COUNT {
			n := min(left, NAME)
			put(data, at + i * size, n > 0 ? u32(1 + NAME - n) : 0)
			left -= n
			if n > 0 do used += 1
		}
		assert(left == 0)
		return
	}
	symbols: [COUNT]Elf_Symbol
	for &sym in symbols do sym.value = 0x100
	symbols[0].name = strings.repeat("x", NAME, context.temp_allocator) // at offset 1
	for of_sections in ([?]bool{false, true}) {
		for over in 0 ..= 1 {
			data := make_elf({0x9508}, symbols[:])
			shdrs := get(data, EHDR_SHOFF)
			table := get(data, shdrs + 2 * 40 + 16)
			limit := loader.NAMES_BASE + 2 * get(data, shdrs + 3 * 40 + 20)
			used, at_fault := 0, 2 // .symtab
			if of_sections {
				// More section headers, of type NULL, behind the four that are there.
				more := make([]u8, len(data) + COUNT * 40, context.temp_allocator)
				copy(more, data)
				data = more
				endian.put_u16(data[EHDR_SHNUM:], .Little, 4 + COUNT)
				endian.put_u16(data[EHDR_SHSTRNDX:], .Little, 3)
				put(data, table, 0) // the one symbol with a name
				used = share(data, shdrs + 4 * 40, 40, limit + over)
				at_fault = 4 + used - 1
			} else {
				used = share(data, table, 16, limit + over)
			}
			bin, err := load_avr(data)
			defer loader.binary_destroy(&bin)
			if over == 0 {
				testing.expect_value(t, err, loader.Elf_Error{})
				testing.expect_value(t, len(bin.symbols), of_sections ? 0 : used)
				continue
			}
			testing.expect_value(t, err, loader.Elf_Error{.Names_Too_Long, at_fault})
			if of_sections do continue
			// Undefined symbols are dropped, but reading their names takes time as well.
			for i in 0 ..< COUNT do endian.put_u16(data[table + i * 16 + 14:], .Little, 0)
			s, open_err := session.open({binary = data, binary_path = "a.elf"})
			defer session.close(s)
			defer session.error_destroy(&open_err)
			testing.expect_value(t, open_err.kind, session.Error_Kind.Binary_Invalid)
			testing.expect_value(t, open_err.text, "a.elf: ELF: Names_Too_Long (index 2)")
		}
	}
}

@(test)
elf_symbol_types_and_bindings :: proc(t: ^testing.T) {
	Case :: struct {
		off, size: int,
		value:     u32,
		name:      string,
		kept:      bool,
		global:    bool,
	}
	STB_LOCAL_NOTYPE :: 0x00
	STB_WEAK_NOTYPE :: 0x20
	STB_GLOBAL_TLS :: 0x16
	STB_GLOBAL_SECTION :: 0x13
	SHN_LORESERVE :: 0xff00
	SHN_ABS :: 0xfff1
	SHN_COMMON :: 0xfff2
	cases := []Case {
		{sym_at(SYM_CLEAR_BSS_LOOP) + ST_INFO, 1, STB_WEAK_NOTYPE, ".do_clear_bss_loop", true, true},
		{sym_at(SYM_FIBONACCI) + ST_INFO, 1, STB_LOCAL_NOTYPE, "fibonacci", true, false},
		{sym_at(SYM_FIBONACCI) + ST_INFO, 1, STB_GLOBAL_TLS, "fibonacci", false, false},
		{sym_at(SYM_FIBONACCI) + ST_INFO, 1, STB_GLOBAL_SECTION, "fibonacci", false, false},
		// SHN_LORESERVE itself is reserved (dropped), unlike 0xfeff (an error, see above).
		{sym_at(SYM_FIBONACCI) + ST_SHNDX, 2, SHN_LORESERVE, "fibonacci", false, false},
		{sym_at(SYM_FIBONACCI) + ST_SHNDX, 2, SHN_ABS, "fibonacci", false, false},
		{sym_at(SYM_FIBONACCI) + ST_SHNDX, 2, SHN_COMMON, "fibonacci", false, false},
		{sym_at(SYM_FIBONACCI) + ST_SHNDX, 2, 0, "fibonacci", false, false}, // undefined
		{sym_at(SYM_FIBONACCI) + 4, 4, 0x810000, "fibonacci", false, false}, // EEPROM window
	}
	for c in cases {
		data := patched(c.off, c.value, c.size)
		defer delete(data)
		bin, err := load_avr(data)
		defer loader.binary_destroy(&bin)
		if !testing.expectf(t, err.kind == .None, "patch at %d = 0x%x: %v", c.off, c.value, err) do continue
		s, found := find_symbol(&bin, c.name)
		testing.expectf(t, found == c.kept && s.global == c.global, "patch at %d = 0x%x: %s kept %v global %v", c.off, c.value, c.name, found, s.global)
		testing.expect_value(t, len(bin.symbols), c.kept ? 31 : 30)
	}
}

// The truncation sweep stops at the section headers, so .symtab and .strtab are shrunk
// through their headers instead: every size is either rejected or gives a prefix of the full
// list, and no load crashes or leaks.
@(test)
elf_shrunk_symbol_tables_never_crash :: proc(t: ^testing.T) {
	full, full_err := load_avr(FIBREC_ELF)
	defer loader.binary_destroy(&full)
	if !testing.expect_value(t, full_err.kind, loader.Elf_Error_Kind.None) do return

	symtab_at, symtab_size := shdr_field(SYMTAB_INDEX, SH_SIZE)
	data := slice.clone(FIBREC_ELF)
	defer delete(data)
	for n in 0 ..= symtab_size {
		endian.unchecked_put_u32le(data[symtab_at:], n)
		bin, err := load_avr(data)
		if n % 16 != 0 {
			testing.expectf(t, err == loader.Elf_Error{.Bad_Symbol_Table, SYMTAB_INDEX}, "symtab size %d: %v", n, err)
		} else if testing.expectf(t, err.kind == .None, "symtab size %d: %v", n, err) {
			syms := bin.symbols[:]
			testing.expectf(t, len(syms) <= len(full.symbols) && slice.equal(syms, full.symbols[:len(syms)]), "symtab size %d: not a prefix", n)
		}
		if err.kind == .None do loader.binary_destroy(&bin)
	}
	endian.unchecked_put_u32le(data[symtab_at:], symtab_size)

	// Every name is used and the last one ends at the last byte, so any shorter .strtab cuts
	// a name or leaves it outside.
	strtab_at, strtab_size := shdr_field(STRTAB_INDEX, SH_SIZE)
	for n in 0 ..= strtab_size {
		endian.unchecked_put_u32le(data[strtab_at:], n)
		bin, err := load_avr(data)
		if n < strtab_size {
			testing.expectf(t, err == loader.Elf_Error{.Bad_Symbol_Table, SYMTAB_INDEX}, "strtab size %d: %v", n, err)
		} else {
			testing.expectf(t, err.kind == .None && len(bin.symbols) == len(full.symbols), "full strtab: %v", err)
		}
		if err.kind == .None do loader.binary_destroy(&bin)
	}
}

@(test)
ihex_symbols_empty :: proc(t: ^testing.T) {
	bin, err := loader.load_ihex(FIBREC_HEX, avr.PMEM, {.Read, .Exec})
	defer loader.binary_destroy(&bin)
	testing.expect_value(t, err, loader.Ihex_Error{})
	testing.expect_value(t, len(bin.symbols), 0)
	testing.expect_value(t, len(bin.owned), 0)
	sym: loader.Symbol
	testing.expect_value(t, sym.kind, loader.Symbol_Kind.Other)
}
