package loader

import "../arch"

// The file is neither ELF nor Intel HEX (see detect_format), e.g. a raw flash image.
Unknown_Format :: struct {}

// nil on success.
Load_Error :: union {
	Ihex_Error,
	Elf_Error,
	Unknown_Format,
}

// Loads `data` as whatever detect_format says it is. Intel HEX goes into `ihex_space` with
// `ihex_perms`; ELF is mapped by `elf_cfg`.
//
// On success free the Binary with binary_destroy(&bin, allocator). On error it owns nothing
// (binary_destroy is still safe) and holds only its format and, for ELF, the header fields
// load_elf read, so the caller can report e.g. the e_machine of a Wrong_Machine file.
load :: proc(data: []u8, ihex_space: arch.Space_Id, ihex_perms: bit_set[Perm], elf_cfg: Elf_Config, allocator := context.allocator) -> (bin: Binary, err: Load_Error) {
	switch detect_format(data) {
	case .Elf:
		e: Elf_Error
		bin, e = load_elf(data, elf_cfg, allocator)
		if e.kind != .None do err = e
	case .Ihex:
		e: Ihex_Error
		bin, e = load_ihex(string(data), ihex_space, ihex_perms, allocator)
		if e.kind != .None {
			// load_ihex leaves what it parsed so far; drop it so every error path is alike.
			binary_destroy(&bin, allocator)
			bin = Binary{format = .Ihex}
			err = e
		}
	case .Unknown:
		err = Unknown_Format{}
	}
	return
}
