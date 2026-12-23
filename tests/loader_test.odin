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
