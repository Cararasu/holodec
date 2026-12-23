package loader

import "core:slice"
import "core:strings"
import "../arch"

Ihex_Error_Kind :: enum u8 {
	None,
	Missing_Colon,
	Bad_Hex,
	Bad_Length,
	Bad_Checksum,
	Unknown_Record,
	Overlapping_Data,
	Missing_Eof,
}

Ihex_Error :: struct {
	kind: Ihex_Error_Kind,
	line: int,
}

// Parses Intel HEX into `space`. Contiguous records are merged into one segment.
// Start-address records (types 03 and 05) become entry points.
load_ihex :: proc(text: string, space: arch.Space_Id, perms: bit_set[Perm], allocator := context.allocator) -> (bin: Binary, err: Ihex_Error) {
	Chunk :: struct {
		addr: u64,
		data: []u8,
	}
	chunks := make([dynamic]Chunk, context.temp_allocator)
	bin.format = .Ihex
	bin.memory.segments = make([dynamic]Segment, allocator)
	bin.entry_points = make([dynamic]u64, allocator)
	bin.symbols = make([dynamic]Symbol, allocator)

	hex_nibble :: proc(c: u8) -> (u8, bool) {
		switch c {
		case '0' ..= '9': return c - '0', true
		case 'a' ..= 'f': return c - 'a' + 10, true
		case 'A' ..= 'F': return c - 'A' + 10, true
		}
		return 0, false
	}

	upper: u64 // from type 02 (segment * 16) or type 04 (linear << 16)
	seen_eof := false
	// Editors may save a UTF-8 BOM; detect_format accepts one, so skip it here too.
	rest := strings.trim_prefix(text, "\xEF\xBB\xBF")
	line_no := 0
	buf: [260]u8
	for line_raw in strings.split_lines_iterator(&rest) {
		line_no += 1
		line := strings.trim_space(line_raw)
		if len(line) == 0 do continue
		if line[0] != ':' do return bin, {.Missing_Colon, line_no}
		digits := line[1:]
		if len(digits) % 2 != 0 || len(digits) / 2 > len(buf) || len(digits) < 10 do return bin, {.Bad_Length, line_no}
		n := len(digits) / 2
		for i in 0 ..< n {
			hi, ok1 := hex_nibble(digits[2 * i])
			lo, ok2 := hex_nibble(digits[2 * i + 1])
			if !ok1 || !ok2 do return bin, {.Bad_Hex, line_no}
			buf[i] = hi << 4 | lo
		}
		rec := buf[:n]
		count := int(rec[0])
		if count + 5 != n do return bin, {.Bad_Length, line_no}
		sum: u8
		for b in rec do sum += b
		if sum != 0 do return bin, {.Bad_Checksum, line_no}

		addr := u64(rec[1]) << 8 | u64(rec[2])
		payload := rec[4:4 + count]
		switch rec[3] {
		case 0x00:
			append(&chunks, Chunk{upper + addr, slice.clone(payload, context.temp_allocator)})
		case 0x01:
			seen_eof = true
		case 0x02:
			if count != 2 do return bin, {.Bad_Length, line_no}
			upper = (u64(payload[0]) << 8 | u64(payload[1])) * 16
		case 0x03:
			if count != 4 do return bin, {.Bad_Length, line_no}
			cs := u64(payload[0]) << 8 | u64(payload[1])
			ip := u64(payload[2]) << 8 | u64(payload[3])
			append(&bin.entry_points, cs * 16 + ip)
		case 0x04:
			if count != 2 do return bin, {.Bad_Length, line_no}
			upper = (u64(payload[0]) << 8 | u64(payload[1])) << 16
		case 0x05:
			if count != 4 do return bin, {.Bad_Length, line_no}
			append(&bin.entry_points, u64(payload[0]) << 24 | u64(payload[1]) << 16 | u64(payload[2]) << 8 | u64(payload[3]))
		case:
			return bin, {.Unknown_Record, line_no}
		}
		if seen_eof do break
	}
	if !seen_eof do return bin, {.Missing_Eof, line_no}

	slice.sort_by(chunks[:], proc(x, y: Chunk) -> bool { return x.addr < y.addr })
	i := 0
	for i < len(chunks) {
		start := chunks[i].addr
		end := start + u64(len(chunks[i].data))
		j := i + 1
		for j < len(chunks) && chunks[j].addr <= end {
			if chunks[j].addr < end do return bin, {.Overlapping_Data, 0}
			end += u64(len(chunks[j].data))
			j += 1
		}
		data := make([]u8, int(end - start), allocator)
		for c in chunks[i:j] do copy(data[c.addr - start:], c.data)
		add_segment(&bin.memory, Segment{space = space, base = start, data = data, perms = perms})
		i = j
	}
	return bin, {}
}
