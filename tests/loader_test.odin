package tests

import "core:slice"
import "core:strings"
import "core:testing"
import "../src/avr"
import "../src/loader"

FIBREC_ELF :: #load("../workingdir/fibrec.elf")
MEDIA_RAW :: #load("../workingdir/media")

@(test)
detect_format_by_content :: proc(t: ^testing.T) {
	testing.expect_value(t, loader.detect_format(FIBREC_ELF), loader.Format.Elf)
	testing.expect_value(t, loader.detect_format(transmute([]u8)FIBREC_HEX), loader.Format.Ihex)

	bom_hex := "\xEF\xBB\xBF\r\n\n  \t:00000001FF\r\n"
	testing.expect_value(t, loader.detect_format(transmute([]u8)bom_hex), loader.Format.Ihex)

	// Raw flash image (starts with a jmp, 0c 94), neither ELF nor HEX.
	testing.expect_value(t, loader.detect_format(MEDIA_RAW), loader.Format.Unknown)

	testing.expect_value(t, loader.detect_format(nil), loader.Format.Unknown)
	testing.expect_value(t, loader.detect_format([]u8{0x7F, 0x45, 0x4C}), loader.Format.Unknown)
	// Only whitespace, or a BOM alone, is not HEX either.
	testing.expect_value(t, loader.detect_format(transmute([]u8)string(" \r\n")), loader.Format.Unknown)
	testing.expect_value(t, loader.detect_format([]u8{0xEF, 0xBB, 0xBF}), loader.Format.Unknown)
}

// detect_format accepts a UTF-8 BOM, so load_ihex must too, with the same result.
@(test)
ihex_skips_utf8_bom :: proc(t: ^testing.T) {
	plain, plain_err := loader.load_ihex(FIBREC_HEX, avr.PMEM, {.Read, .Exec})
	defer loader.binary_destroy(&plain)
	testing.expect_value(t, plain_err, loader.Ihex_Error{})

	bom_text := strings.concatenate({"\xEF\xBB\xBF", FIBREC_HEX}, context.temp_allocator)
	testing.expect_value(t, loader.detect_format(transmute([]u8)bom_text), loader.Format.Ihex)
	bom, bom_err := loader.load_ihex(bom_text, avr.PMEM, {.Read, .Exec})
	defer loader.binary_destroy(&bom)
	testing.expect_value(t, bom_err, loader.Ihex_Error{})

	if !testing.expect_value(t, len(bom.memory.segments), len(plain.memory.segments)) do return
	for s, i in bom.memory.segments {
		p := plain.memory.segments[i]
		testing.expect_value(t, s.space, p.space)
		testing.expect_value(t, s.base, p.base)
		testing.expect_value(t, s.perms, p.perms)
		testing.expect(t, slice.equal(s.data, p.data), "segment data differs")
	}
	testing.expect(t, slice.equal(bom.entry_points[:], plain.entry_points[:]), "entry points differ")
}

// load picks the reader from the content. On every error the Binary owns nothing, so the
// deferred binary_destroy is a no-op, and an ELF error still carries the header fields.
@(test)
load_dispatches_by_content :: proc(t: ^testing.T) {
	elf, elf_err := loader.load(FIBREC_ELF, avr.PMEM, {.Read, .Exec}, avr.elf_config())
	defer loader.binary_destroy(&elf)
	testing.expect_value(t, elf_err, nil)
	testing.expect_value(t, elf.format, loader.Format.Elf)
	testing.expect_value(t, elf.elf.machine, u16(avr.EM_AVR))
	// Three PT_LOADs: .text, .data (in flash and in RAM) and .bss.
	testing.expect_value(t, len(elf.memory.segments), 4)

	hex_bytes := transmute([]u8)FIBREC_HEX
	hex, hex_err := loader.load(hex_bytes, avr.PMEM, {.Read, .Exec}, avr.elf_config())
	defer loader.binary_destroy(&hex)
	testing.expect_value(t, hex_err, nil)
	testing.expect_value(t, hex.format, loader.Format.Ihex)
	direct, direct_err := loader.load_ihex(FIBREC_HEX, avr.PMEM, {.Read, .Exec})
	defer loader.binary_destroy(&direct)
	testing.expect_value(t, direct_err, loader.Ihex_Error{})
	if testing.expect_value(t, len(hex.memory.segments), len(direct.memory.segments)) {
		for s, i in hex.memory.segments {
			d := direct.memory.segments[i]
			testing.expect_value(t, s.space, d.space)
			testing.expect_value(t, s.base, d.base)
			testing.expect_value(t, s.perms, d.perms)
			testing.expect(t, slice.equal(s.data, d.data), "segment data differs")
		}
	}
	testing.expect(t, slice.equal(hex.entry_points[:], direct.entry_points[:]), "entry points differ")

	raw, raw_err := loader.load(MEDIA_RAW, avr.PMEM, {.Read, .Exec}, avr.elf_config())
	defer loader.binary_destroy(&raw)
	testing.expect_value(t, raw_err, loader.Unknown_Format{})
	testing.expect_value(t, raw.format, loader.Format.Unknown)
	testing.expect_value(t, len(raw.memory.segments), 0)

	i386, i386_err := loader.load(FIBREC_I386_ELF, avr.PMEM, {.Read, .Exec}, avr.elf_config())
	defer loader.binary_destroy(&i386)
	testing.expect_value(t, i386_err, loader.Elf_Error{.Wrong_Machine, -1})
	testing.expect_value(t, i386.format, loader.Format.Elf)
	testing.expect_value(t, i386.elf.machine, u16(3))

	// 0x12 overlaps the record at 0x10. load_ihex fails after it made the segment at 0 and
	// read the start record; load must free both (the leak check would catch it).
	bad_hex := ":0400000001020304F2\n:0400100005060708D2\n:020012000909DA\n:0400000300000028D1\n:00000001FF\n"
	bad, bad_err := loader.load(transmute([]u8)string(bad_hex), avr.PMEM, {.Read, .Exec}, avr.elf_config())
	defer loader.binary_destroy(&bad)
	testing.expect_value(t, bad_err, loader.Ihex_Error{.Overlapping_Data, 0})
	testing.expect_value(t, bad.format, loader.Format.Ihex)
	testing.expect_value(t, len(bad.memory.segments), 0)
	testing.expect_value(t, len(bad.entry_points), 0)
}
