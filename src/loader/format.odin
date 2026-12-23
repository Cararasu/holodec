package loader

// File format, decided by content because file names lie (workingdir has an x86 ELF and a raw
// flash image, both without an extension).
Format :: enum u8 {
	Unknown,
	Ihex,
	Elf,
}

// ELF if the file starts with the ELF magic. Intel HEX if the first byte after an optional
// UTF-8 BOM and ASCII whitespace is ':'. Anything else, including empty input, is Unknown.
detect_format :: proc(data: []u8) -> Format {
	if len(data) >= 4 && data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F' {
		return .Elf
	}
	rest := data
	if len(rest) >= 3 && rest[0] == 0xEF && rest[1] == 0xBB && rest[2] == 0xBF {
		rest = rest[3:]
	}
	for c in rest {
		switch c {
		case ' ', '\t', '\r', '\n', '\v', '\f':
			continue
		case ':':
			return .Ihex
		case:
			return .Unknown
		}
	}
	return .Unknown
}
