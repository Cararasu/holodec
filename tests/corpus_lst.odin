// Parser for the corpus listings, corpus/out/<mcu>/*.lst (`avr-objdump -d -z`),
// shared by the corpus tests that read them. It only parses: the strings in a
// Lst_Line are slices of the line they came from.
package tests

import "core:strconv"
import "core:strings"

Lst_Line :: struct {
	line_no:  int,
	addr:     u64,
	bytes:    [16]u8,
	n:        int,
	data:     bool,   // a data dump, not an instruction
	code:     string, // mnemonic and operands as printed, before normalisation
	comment:  string, // after ';', trimmed; "" if none
	ascii:    string, // data dump: the ASCII column, one character per byte
}

Lst_Kind :: enum u8 {
	Skip,  // blank, file header or section header
	Label, // "<addr8> <symbol>:"
	Line,
	Bad,
}

// One line of `avr-objdump -d -z`:
//   instruction: "<addr>:\t<bytes> \t<mnemonic>[\t<operands>][\t; <comment>]"
//   data dump:   "<addr>:\t<up to 16 bytes>  <ASCII column>"
// Everything else must be blank, the file header, the section header or a
// "<addr8> <symbol>:" label.
objdump_parse_line :: proc(raw: string, line_no: int) -> (l: Lst_Line, kind: Lst_Kind) {
	l.line_no = line_no
	s := strings.trim_left_space(raw)
	colon := strings.index(s, ":\t")
	if colon <= 0 {
		if strings.has_suffix(raw, ">:") do return l, .Label
		known := len(strings.trim_space(raw)) == 0 || strings.has_prefix(raw, "Disassembly of section ") ||
			strings.contains(raw, ":     file format ")
		return l, known ? .Skip : .Bad
	}
	addr, addr_ok := strconv.parse_u64_of_base(s[:colon], 16)
	if !addr_ok do return l, .Bad
	l.addr = addr
	body := s[colon + 2:]

	tab := strings.index_byte(body, '\t')
	byte_text: string
	if tab < 0 {
		// Data dump: the bytes end at the first double space; spaces pad them to 16
		// and the ASCII column, one character per byte, ends the line.
		l.data = true
		end := strings.index(body, "  ")
		if end < 0 do return l, .Bad
		byte_text = body[:end]
		n := len(strings.fields(byte_text, context.temp_allocator))
		if len(body) - n < end + 2 || strings.trim_left(body[end:len(body) - n], " ") != "" do return l, .Bad
		l.ascii = body[len(body) - n:]
	} else {
		byte_text = strings.trim_space(body[:tab])
		code, _, comment := strings.partition(body[tab + 1:], ";")
		l.code = code
		l.comment = strings.trim_space(comment)
	}
	parts := strings.fields(byte_text, context.temp_allocator)
	if len(parts) == 0 || len(parts) > len(l.bytes) || !l.data && len(parts) > 4 do return l, .Bad
	for p, i in parts {
		v, ok := strconv.parse_u64_of_base(p, 16)
		if !ok || len(p) != 2 do return l, .Bad
		l.bytes[i] = u8(v)
	}
	l.n = len(parts)
	if !l.data && len(strings.trim_space(l.code)) == 0 do return l, .Bad
	return l, .Line
}

// "0x" followed by hex digits.
objdump_parse_hex :: proc(s: string) -> (v: u64, ok: bool) {
	if !strings.has_prefix(s, "0x") || len(s) == 2 do return 0, false
	return strconv.parse_u64_of_base(s[2:], 16)
}
