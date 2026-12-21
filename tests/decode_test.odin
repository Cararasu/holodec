package tests

import "core:strings"
import "core:testing"
import "../src/avr"
import "../src/blocks"
import "../src/loader"

FIBREC_HEX :: #load("../workingdir/fibrec.hex", string)
FIBSEQ_HEX :: #load("../workingdir/fibseq.hex", string)

// The recursive fibonacci function as listed in the thesis (listing "AVR assembly of the
// recursive fibonacci implementation"), which came from an independent disassembler.
FIBREC_LISTING :: `0x28 push r8
0x2a push r9
0x2c push r10
0x2e push r11
0x30 push r12
0x32 push r13
0x34 push r14
0x36 push r15
0x38 cp r22, r1
0x3a cpc r23, r1
0x3c cpc r24, r1
0x3e cpc r25, r1
0x40 breq 0x82
0x42 cpi r22, 0x01
0x44 cpc r23, r1
0x46 cpc r24, r1
0x48 cpc r25, r1
0x4a breq 0x8c
0x4c mov r12, r22
0x4e mov r13, r23
0x50 mov r14, r24
0x52 mov r15, r25
0x54 subi r22, 0x01
0x56 sbc r23, r1
0x58 sbc r24, r1
0x5a sbc r25, r1
0x5c rcall 0x28
0x5e mov r8, r22
0x60 mov r9, r23
0x62 mov r10, r24
0x64 mov r11, r25
0x66 mov r25, r15
0x68 mov r24, r14
0x6a mov r23, r13
0x6c mov r22, r12
0x6e subi r22, 0x02
0x70 sbc r23, r1
0x72 sbc r24, r1
0x74 sbc r25, r1
0x76 rcall 0x28
0x78 add r22, r8
0x7a adc r23, r9
0x7c adc r24, r10
0x7e adc r25, r11
0x80 rjmp 0x94
0x82 ldi r22, 0x00
0x84 ldi r23, 0x00
0x86 ldi r24, 0x00
0x88 ldi r25, 0x00
0x8a rjmp 0x94
0x8c ldi r22, 0x01
0x8e ldi r23, 0x00
0x90 ldi r24, 0x00
0x92 ldi r25, 0x00
0x94 pop r15
0x96 pop r14
0x98 pop r13
0x9a pop r12
0x9c pop r11
0x9e pop r10
0xa0 pop r9
0xa2 pop r8
0xa4 ret`

// Same for the iterative version (the thesis listing prints `push r8` twice; that is a typo).
FIBSEQ_LISTING :: `0x28 push r8
0x2a push r9
0x2c push r10
0x2e push r11
0x30 push r12
0x32 push r13
0x34 push r14
0x36 push r15
0x38 push r16
0x3a push r17
0x3c mov r8, r22
0x3e mov r9, r23
0x40 mov r10, r24
0x42 mov r11, r25
0x44 or r22, r23
0x46 or r22, r24
0x48 or r22, r25
0x4a breq 0xac
0x4c ldi r24, 0x02
0x4e cp r8, r24
0x50 cpc r9, r1
0x52 cpc r10, r1
0x54 cpc r11, r1
0x56 brcs 0xb6
0x58 ldi r20, 0x01
0x5a ldi r21, 0x00
0x5c ldi r22, 0x00
0x5e ldi r23, 0x00
0x60 ldi r24, 0x01
0x62 ldi r25, 0x00
0x64 ldi r26, 0x00
0x66 ldi r27, 0x00
0x68 mov r12, r1
0x6a mov r13, r1
0x6c mov r14, r1
0x6e mov r15, r1
0x70 mov r19, r15
0x72 mov r18, r14
0x74 mov r17, r13
0x76 mov r16, r12
0x78 add r16, r24
0x7a adc r17, r25
0x7c adc r18, r26
0x7e adc r19, r27
0x80 subi r20, 0xff
0x82 sbci r21, 0xff
0x84 sbci r22, 0xff
0x86 sbci r23, 0xff
0x88 mov r12, r24
0x8a mov r13, r25
0x8c mov r14, r26
0x8e mov r15, r27
0x90 mov r27, r19
0x92 mov r26, r18
0x94 mov r25, r17
0x96 mov r24, r16
0x98 cp r8, r20
0x9a cpc r9, r21
0x9c cpc r10, r22
0x9e cpc r11, r23
0xa0 brne 0x70
0xa2 mov r22, r16
0xa4 mov r23, r17
0xa6 mov r24, r18
0xa8 mov r25, r19
0xaa rjmp 0xbe
0xac ldi r22, 0x00
0xae ldi r23, 0x00
0xb0 ldi r24, 0x00
0xb2 ldi r25, 0x00
0xb4 rjmp 0xbe
0xb6 ldi r22, 0x01
0xb8 ldi r23, 0x00
0xba ldi r24, 0x00
0xbc ldi r25, 0x00
0xbe pop r17
0xc0 pop r16
0xc2 pop r15
0xc4 pop r14
0xc6 pop r13
0xc8 pop r12
0xca pop r11
0xcc pop r10
0xce pop r9
0xd0 pop r8
0xd2 ret`

@(private = "file")
check_listing :: proc(t: ^testing.T, hex: string, listing: string) {
	f: Fixture
	testing.expect(t, fixture_init_hex(&f, hex))
	defer fixture_destroy(&f)

	rest := listing
	for line in strings.split_lines_iterator(&rest) {
		space := strings.index_byte(line, ' ')
		addr_text, want := line[:space], line[space + 1:]
		addr, _ := parse_hex(addr_text[2:])
		idx, ok := blocks.get(&f.store, addr)
		got := blocks.instr(&f.store, idx).text
		testing.expectf(t, ok && got == want, "0x%x: got %q, want %q", addr, got, want)
	}
}

@(private = "file")
parse_hex :: proc(s: string) -> (v: u64, ok: bool) {
	for c in s {
		v <<= 4
		switch c {
		case '0' ..= '9': v |= u64(c - '0')
		case 'a' ..= 'f': v |= u64(c - 'a' + 10)
		case: return 0, false
		}
	}
	return v, true
}

@(test)
decode_matches_thesis_fibrec :: proc(t: ^testing.T) {
	check_listing(t, FIBREC_HEX, FIBREC_LISTING)
}

@(test)
decode_matches_thesis_fibseq :: proc(t: ^testing.T) {
	check_listing(t, FIBSEQ_HEX, FIBSEQ_LISTING)
}

@(test)
ihex_merges_records_and_checks_sums :: proc(t: ^testing.T) {
	good := ":0400000001020304F2\n:02000004ABCD82\n:03100000AABBCCBC\n:00000001FF\n"
	// second data record lands at 0xABCD1000 via the extended linear address record
	bin, err := loader.load_ihex(good, avr.PMEM, {.Read})
	defer loader.binary_destroy(&bin)
	testing.expect_value(t, err.kind, loader.Ihex_Error_Kind.None)
	testing.expect_value(t, len(bin.memory.segments), 2)
	v, ok := loader.read_u8(&bin.memory, avr.PMEM, 3)
	testing.expect(t, ok && v == 0x04)
	v, ok = loader.read_u8(&bin.memory, avr.PMEM, 0xABCD1002)
	testing.expect(t, ok && v == 0xCC)

	bad := ":0400000001020304F3\n:00000001FF\n"
	bin2, err2 := loader.load_ihex(bad, avr.PMEM, {.Read})
	defer loader.binary_destroy(&bin2)
	testing.expect_value(t, err2.kind, loader.Ihex_Error_Kind.Bad_Checksum)
	testing.expect_value(t, err2.line, 1)
}
