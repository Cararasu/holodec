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

Lst_Branch_Mnemonic :: enum u8 {
	Call,
	Rcall,
	Jmp,
	Rjmp,
}

// A direct call or jump in a listing: the instruction at `at` goes to `target`.
Lst_Branch :: struct {
	at:       u64,
	mnemonic: Lst_Branch_Mnemonic,
	target:   u64,
}

// The direct calls and jumps of a listing, in listing order: call/jmp with their
// absolute operand (objdump prints the target 0 as `0`), rcall/rjmp at addr+2+N
// modulo `flash` (avr-ld's __TEXT_REGION_LENGTH__, as in the objdump test).
// Conditional branches stay inside a function, so they are not returned. Data dump
// lines are skipped. A line that does not parse, or a branch whose operand does
// not, fails the whole listing (ok false, `line` its number, `branches` nil): a
// dropped branch would make its target look indirect-only.
lst_direct_branches :: proc(text: string, flash: u64, allocator := context.allocator) -> (branches: []Lst_Branch, line: int, ok: bool) {
	if flash == 0 do return nil, 0, false
	out := make([dynamic]Lst_Branch, allocator)
	rest := text
	line_no := 0
	for raw in strings.split_lines_iterator(&rest) {
		line_no += 1
		l, kind := objdump_parse_line(raw, line_no)
		switch kind {
		case .Skip, .Label:
			continue
		case .Bad:
			delete(out)
			return nil, line_no, false
		case .Line:
		}
		if l.data do continue
		fields := strings.fields(l.code, context.temp_allocator)
		b := Lst_Branch{at = l.addr}
		relative := false
		switch fields[0] {
		case "call":  b.mnemonic = .Call
		case "jmp":   b.mnemonic = .Jmp
		case "rcall": b.mnemonic, relative = .Rcall, true
		case "rjmp":  b.mnemonic, relative = .Rjmp, true
		case:         continue
		}
		target_ok := len(fields) == 2
		if target_ok && relative {
			operand := fields[1]
			n: i64
			target_ok = strings.has_prefix(operand, ".+") || strings.has_prefix(operand, ".-")
			if target_ok do n, target_ok = strconv.parse_i64_of_base(operand[1:], 10)
			b.target = u64((i64(l.addr) + 2 + n) %% i64(flash))
		} else if target_ok {
			if fields[1] == "0" do b.target = 0
			else do b.target, target_ok = objdump_parse_hex(fields[1])
		}
		if !target_ok {
			delete(out)
			return nil, line_no, false
		}
		append(&out, b)
	}
	return out[:], 0, true
}
