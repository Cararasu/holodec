package loader

import "core:encoding/endian"
import "core:slice"
import "../arch"

// ELF32 little-endian reader. It knows nothing about any architecture: the caller says which
// e_machine values it accepts and how ELF addresses map to its memory spaces.
//
// Program headers decide what is loaded (a stripped file without section headers must still
// load). Section headers are only read as metadata for symbols and later debug info.

ET_REL  :: 1
ET_EXEC :: 2
ET_DYN  :: 3
ET_CORE :: 4

PT_LOAD :: 1

PF_X :: 0x1
PF_W :: 0x2
PF_R :: 0x4

SHT_NULL     :: 0
SHT_PROGBITS :: 1
SHT_SYMTAB   :: 2
SHT_STRTAB   :: 3
SHT_NOBITS   :: 8

STT_NOTYPE :: 0
STT_OBJECT :: 1
STT_FUNC   :: 2

STB_GLOBAL :: 1
STB_WEAK   :: 2

// Section indices from SHN_LORESERVE up (SHN_ABS, SHN_COMMON, SHN_XINDEX, ...) are not sections.
SHN_UNDEF     :: 0
SHN_LORESERVE :: 0xff00

// The names of all symbols, and those of all sections, may together have NAMES_BASE bytes and twice
// the size of their string table. Many entries can point at one long name, so without a limit a small
// file takes minutes to read, and gigabytes when the symbols are written out. The names of a real
// file share ends of names and stay near the size of the table, also in a large one.
NAMES_BASE :: 1 << 20

@(private = "file")
EHDR32_SIZE :: 52
@(private = "file")
PHDR32_SIZE :: 32
@(private = "file")
SHDR32_SIZE :: 40
@(private = "file")
SYM32_SIZE :: 16

// An ELF address in [lo, hi) maps to (space, addr - bias).
Elf_Region :: struct {
	lo, hi: u64,
	space:  arch.Space_Id,
	bias:   u64,
}

Elf_Config :: struct {
	machines:   []u16,
	regions:    []Elf_Region,
	// e_entry becomes an entry point only if it maps into this space.
	code_space: arch.Space_Id,
}

// One section header. All sections are kept, including the null section 0, so that indices
// match the file's section indices (sh_link, st_shndx).
Elf_Section :: struct {
	name:    string, // points into a string table in Binary.owned
	sh_type: u32,
	flags:   u64,
	addr:    u64,
	offset:  u64,
	size:    u64,
	link:    u32,
	info:    u32,
	align:   u64,
	entsize: u64,
}

// A PT_LOAD whose virtual address maps to no region (e.g. AVR EEPROM at 0x810000): addr is
// p_vaddr and size p_memsz. Or, with `physical`, a loaded segment whose load copy was dropped
// because its physical address maps to no region: addr is p_paddr and size p_filesz.
Elf_Skipped :: struct {
	addr:     u64,
	size:     u64,
	physical: bool,
}

// Header metadata of an ELF file. Zero for other formats.
Elf_Info :: struct {
	machine:   u16,
	flags:     u32,
	file_type: u16,
	entry:     u64,
	sections:  [dynamic]Elf_Section,
	skipped:   [dynamic]Elf_Skipped,
}

Elf_Error_Kind :: enum u8 {
	None,
	Too_Short,
	Bad_Magic,
	Not_Elf32,
	Not_Little_Endian,
	Bad_Version,
	Not_Executable, // ET_REL, ET_CORE and anything but ET_EXEC/ET_DYN
	Wrong_Machine,
	Bad_Header, // entry sizes or the section name table index
	Out_Of_Bounds, // a table, segment, section or name outside the file or its table
	Bad_Segment, // filesz > memsz, or a segment that does not fit its region
	Overlapping_Segments, // index: the first program header that overlaps an earlier one or itself
	Bad_Symbol_Table, // index: the .symtab section; bad entry size, string table link or entry
	Names_Too_Long, // index: the .symtab section, or the section whose name is one too many; see NAMES_BASE
}

Elf_Error :: struct {
	kind:  Elf_Error_Kind,
	// Index of the program header (segment errors) or section header (section errors) at
	// fault, -1 when the error is about the file header or a whole table.
	index: int,
}

// Loads an ELF32 little-endian executable. Each PT_LOAD puts memsz bytes (file bytes, then
// zeros) at its mapped virtual address. If its physical address maps somewhere else and it
// has file bytes, those are also put there: for AVR this is the .data copy in flash that the
// startup code copies to RAM. Segments whose virtual address maps nowhere are skipped and
// listed in elf.skipped; their physical copy is skipped too. A physical copy that maps
// nowhere is listed as well.
//
// Symbols come from the first SHT_SYMTAB section (see read_symbols).
//
// On error everything allocated is freed; the returned Binary holds only the header fields
// read so far (so a caller can report e.g. the e_machine of a Wrong_Machine file). On success
// free the Binary with binary_destroy(&bin, allocator).
load_elf :: proc(data: []u8, cfg: Elf_Config, allocator := context.allocator) -> (bin: Binary, err: Elf_Error) {
	bin.format = .Elf
	err = parse_elf(&bin, data, cfg, allocator)
	if err.kind != .None {
		header := bin.elf
		binary_destroy(&bin, allocator)
		bin = Binary{format = .Elf}
		bin.elf = {machine = header.machine, flags = header.flags, file_type = header.file_type, entry = header.entry}
	}
	return
}

@(private = "file")
in_bounds :: proc(n: int, off, size: u64) -> bool {
	return off <= u64(n) && size <= u64(n) - off
}

// Field readers for entries whose range was checked before; out of range reads give 0.
@(private = "file")
le16 :: proc(b: []u8, at: int) -> u16 {
	if at > len(b) do return 0
	v, _ := endian.get_u16(b[at:], .Little)
	return v
}

@(private = "file")
le32 :: proc(b: []u8, at: int) -> u32 {
	if at > len(b) do return 0
	v, _ := endian.get_u32(b[at:], .Little)
	return v
}

@(private = "file")
map_addr :: proc(cfg: Elf_Config, addr: u64) -> (region: Elf_Region, ok: bool) {
	for r in cfg.regions {
		if addr >= r.lo && addr < r.hi do return r, true
	}
	return {}, false
}

@(private = "file")
perms_of :: proc(p_flags: u32) -> (perms: bit_set[Perm]) {
	if p_flags & PF_R != 0 do perms += {.Read}
	if p_flags & PF_W != 0 do perms += {.Write}
	if p_flags & PF_X != 0 do perms += {.Exec}
	return
}

// A range to load: `bytes` (file bytes, at most `size`) followed by zeros.
@(private = "file")
Elf_Range :: struct {
	space: arch.Space_Id,
	base:  u64,
	size:  u64,
	bytes: []u8,
	perms: bit_set[Perm],
	phdr:  int,
}

@(private = "file")
range_less :: proc(x, y: Elf_Range) -> bool {
	if x.space != y.space do return x.space < y.space
	return x.base < y.base
}

// Whether the ranges of program headers 0..k overlap. `ranges` is sorted by (space, base) and
// has no empty range, so checking each range against the previous one kept is enough.
@(private = "file")
ranges_overlap_upto :: proc(ranges: []Elf_Range, k: int) -> bool {
	prev: ^Elf_Range
	for &r in ranges {
		if r.phdr > k do continue
		if prev != nil && prev.space == r.space && r.base - prev.base < prev.size do return true
		prev = &r
	}
	return false
}

// The program header that loading the headers one by one would report: the smallest k such
// that the ranges of headers 0..k overlap. `ranges` is sorted by (space, base). A binary
// search keeps this O(n log n), as a crafted file may have 65535 program headers.
@(private = "file")
first_overlap :: proc(ranges: []Elf_Range) -> (k: int, found: bool) {
	if len(ranges) == 0 do return
	lo, hi := 0, 0
	for r in ranges do hi = max(hi, r.phdr)
	if !ranges_overlap_upto(ranges, hi) do return
	for lo < hi {
		mid := lo + (hi - lo) / 2
		if ranges_overlap_upto(ranges, mid) {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo, true
}

// Reads the program headers into `ranges`, stopping at the first bad one. Overlaps are left
// to first_overlap.
@(private = "file")
read_program_headers :: proc(bin: ^Binary, data: []u8, cfg: Elf_Config, phoff: u64, phnum: int, ranges: ^[dynamic]Elf_Range) -> Elf_Error {
	for i in 0 ..< phnum {
		p := data[phoff + u64(i) * PHDR32_SIZE:][:PHDR32_SIZE]
		if le32(p, 0) != PT_LOAD do continue
		offset := u64(le32(p, 4))
		vaddr := u64(le32(p, 8))
		paddr := u64(le32(p, 12))
		filesz := u64(le32(p, 16))
		memsz := u64(le32(p, 20))
		if filesz > memsz do return {.Bad_Segment, i}
		// p_offset is meaningless without file bytes (linkers write any value for .bss).
		file_bytes: []u8
		if filesz > 0 {
			if !in_bounds(len(data), offset, filesz) do return {.Out_Of_Bounds, i}
			file_bytes = data[offset:][:filesz]
		}
		if memsz == 0 do continue

		vr, vmapped := map_addr(cfg, vaddr)
		if !vmapped {
			append(&bin.elf.skipped, Elf_Skipped{addr = vaddr, size = memsz})
			continue
		}
		if memsz > vr.hi - vaddr do return {.Bad_Segment, i}
		vbase := vaddr - vr.bias
		append(ranges, Elf_Range{space = vr.space, base = vbase, size = memsz, bytes = file_bytes, perms = perms_of(le32(p, 24)), phdr = i})

		// The load copy only holds the file bytes and is never written by the program.
		if filesz == 0 do continue
		pr, pmapped := map_addr(cfg, paddr)
		if !pmapped {
			append(&bin.elf.skipped, Elf_Skipped{addr = paddr, size = filesz, physical = true})
			continue
		}
		pbase := paddr - pr.bias
		if pr.space == vr.space && pbase == vbase do continue
		if filesz > pr.hi - paddr do return {.Bad_Segment, i}
		append(ranges, Elf_Range{space = pr.space, base = pbase, size = filesz, bytes = file_bytes, perms = {.Read}, phdr = i})
	}
	return {}
}

@(private = "file")
parse_elf :: proc(bin: ^Binary, data: []u8, cfg: Elf_Config, allocator := context.allocator) -> Elf_Error {
	NONE :: -1
	bin.memory.segments = make([dynamic]Segment, allocator)
	bin.entry_points = make([dynamic]u64, allocator)
	bin.symbols = make([dynamic]Symbol, allocator)
	bin.owned = make([dynamic][]u8, allocator)
	bin.elf.sections = make([dynamic]Elf_Section, allocator)
	bin.elf.skipped = make([dynamic]Elf_Skipped, allocator)

	if len(data) < 4 do return {.Too_Short, NONE}
	if data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' do return {.Bad_Magic, NONE}
	if len(data) < 16 do return {.Too_Short, NONE}
	if data[4] != 1 do return {.Not_Elf32, NONE}
	if data[5] != 1 do return {.Not_Little_Endian, NONE}
	if data[6] != 1 do return {.Bad_Version, NONE}
	if len(data) < EHDR32_SIZE do return {.Too_Short, NONE}

	h := data[:EHDR32_SIZE]
	bin.elf.file_type = le16(h, 16)
	bin.elf.machine = le16(h, 18)
	bin.elf.entry = u64(le32(h, 24))
	bin.elf.flags = le32(h, 36)
	if le32(h, 20) != 1 do return {.Bad_Version, NONE}
	if bin.elf.file_type != ET_EXEC && bin.elf.file_type != ET_DYN do return {.Not_Executable, NONE}
	machine_ok := false
	for m in cfg.machines do if m == bin.elf.machine do machine_ok = true
	if !machine_ok do return {.Wrong_Machine, NONE}

	phoff := u64(le32(h, 28))
	shoff := u64(le32(h, 32))
	phentsize := le16(h, 42)
	phnum := int(le16(h, 44))
	shentsize := le16(h, 46)
	// e_shnum 0 means no section headers. (Extended numbering, where 0 means "count in
	// section 0", is only used above 0xff00 sections and is not supported.)
	shnum := int(le16(h, 48))
	shstrndx := int(le16(h, 50))
	if phnum > 0 && phentsize != PHDR32_SIZE do return {.Bad_Header, NONE}
	if shnum > 0 && shentsize != SHDR32_SIZE do return {.Bad_Header, NONE}
	if shnum > 0 && shstrndx >= shnum do return {.Bad_Header, NONE}
	// A table offset is only meaningful when its count is not zero.
	if phnum > 0 && !in_bounds(len(data), phoff, u64(phnum) * PHDR32_SIZE) do return {.Out_Of_Bounds, NONE}
	if shnum > 0 && !in_bounds(len(data), shoff, u64(shnum) * SHDR32_SIZE) do return {.Out_Of_Bounds, NONE}

	// The memory map starts empty, so the ranges are all the segments there will be. They are
	// collected first and checked for overlaps together; an error in a header is reported
	// only if no earlier header overlaps, as if the headers were loaded one by one.
	ranges := make([dynamic]Elf_Range, allocator)
	defer delete(ranges)
	phdr_err := read_program_headers(bin, data, cfg, phoff, phnum, &ranges)
	// Memory_Map keeps segments in this order too.
	slice.sort_by(ranges[:], range_less)
	if k, found := first_overlap(ranges[:]); found do return {.Overlapping_Segments, k}
	if phdr_err.kind != .None do return phdr_err
	reserve(&bin.memory.segments, len(ranges))
	for r in ranges {
		image := make([]u8, int(r.size), allocator)
		copy(image, r.bytes)
		append(&bin.memory.segments, Segment{space = r.space, base = r.base, data = image, perms = r.perms})
	}

	if er, ok := map_addr(cfg, bin.elf.entry); ok && er.space == cfg.code_space {
		append(&bin.entry_points, bin.elf.entry - er.bias)
	}

	if shnum == 0 do return {}
	// Without a name table (e_shstrndx 0) all names stay empty.
	names: []u8
	has_names := shstrndx != 0
	if has_names {
		s := data[shoff + u64(shstrndx) * SHDR32_SIZE:][:SHDR32_SIZE]
		if le32(s, 4) == SHT_NOBITS do return {.Bad_Header, shstrndx}
		off, size := u64(le32(s, 16)), u64(le32(s, 20))
		if !in_bounds(len(data), off, size) do return {.Out_Of_Bounds, shstrndx}
		names = slice.clone(data[off:][:size], allocator)
		append(&bin.owned, names)
	}
	names_len := 0
	for i in 0 ..< shnum {
		s := data[shoff + u64(i) * SHDR32_SIZE:][:SHDR32_SIZE]
		sec := Elf_Section {
			sh_type = le32(s, 4),
			flags   = u64(le32(s, 8)),
			addr    = u64(le32(s, 12)),
			offset  = u64(le32(s, 16)),
			size    = u64(le32(s, 20)),
			link    = le32(s, 24),
			info    = le32(s, 28),
			align   = u64(le32(s, 32)),
			entsize = u64(le32(s, 36)),
		}
		if sec.sh_type != SHT_NULL && sec.sh_type != SHT_NOBITS && !in_bounds(len(data), sec.offset, sec.size) {
			return {.Out_Of_Bounds, i}
		}
		if has_names {
			name, ok := string_at(names, u64(le32(s, 0)))
			if !ok do return {.Out_Of_Bounds, i}
			if !count_name(&names_len, name, names) do return {.Names_Too_Long, i}
			sec.name = name
		}
		append(&bin.elf.sections, sec)
	}
	return read_symbols(bin, data, cfg, allocator)
}

// Reads the first SHT_SYMTAB section into bin.symbols, in file order. Its string table (from
// sh_link) is copied into bin.owned. Kept are named NOTYPE, OBJECT and FUNC symbols defined in
// a section, whose value maps through a region. Dropped are SECTION and FILE symbols,
// undefined, absolute (AVR I/O numbers like __SREG__ = 0x3f are no address in any space) and
// common symbols, and values outside every region (__eeprom_end at 0x810000). Every entry is
// checked, also a dropped one, so a bad table fails whatever it holds, and
// NAMES_BASE counts all of them, which also bounds the time.
@(private = "file")
read_symbols :: proc(bin: ^Binary, data: []u8, cfg: Elf_Config, allocator := context.allocator) -> Elf_Error {
	secs := bin.elf.sections[:]
	symtab := -1
	for s, i in secs {
		if s.sh_type == SHT_SYMTAB {
			symtab = i
			break
		}
	}
	if symtab < 0 do return {}
	st := secs[symtab]
	if st.entsize != SYM32_SIZE || st.size % SYM32_SIZE != 0 do return {.Bad_Symbol_Table, symtab}
	if u64(st.link) >= u64(len(secs)) || secs[st.link].sh_type != SHT_STRTAB do return {.Bad_Symbol_Table, symtab}
	// Both ranges were checked against the file when the section headers were read.
	strs := secs[st.link]
	names := slice.clone(data[strs.offset:][:strs.size], allocator)
	append(&bin.owned, names)

	table := data[st.offset:][:st.size]
	count := int(st.size / SYM32_SIZE)
	reserve(&bin.symbols, count)
	names_len := 0
	for i in 0 ..< count {
		e := table[i * SYM32_SIZE:][:SYM32_SIZE]
		name, name_ok := string_at(names, u64(le32(e, 0)))
		if !name_ok do return {.Bad_Symbol_Table, symtab}
		if !count_name(&names_len, name, names) do return {.Names_Too_Long, symtab}
		value := u64(le32(e, 4))
		info := e[12]
		shndx := le16(e, 14)
		defined := shndx != SHN_UNDEF && shndx < SHN_LORESERVE
		if defined && int(shndx) >= len(secs) do return {.Bad_Symbol_Table, symtab}

		kind: Symbol_Kind
		switch info & 0xf {
		case STT_NOTYPE: kind = .Other
		case STT_OBJECT: kind = .Object
		case STT_FUNC:   kind = .Function
		case:            continue
		}
		if name == "" || !defined do continue
		r, mapped := map_addr(cfg, value)
		if !mapped do continue
		bind := info >> 4
		append(&bin.symbols, Symbol {
			name   = name,
			space  = r.space,
			addr   = value - r.bias,
			size   = u64(le32(e, 8)),
			kind   = kind,
			global = bind == STB_GLOBAL || bind == STB_WEAK,
		})
	}
	return {}
}

// Adds a name from `table` to the length of those before it. False: over the limit, see NAMES_BASE.
@(private = "file")
count_name :: proc(total: ^int, name: string, table: []u8) -> bool {
	total^ += len(name)
	return total^ <= NAMES_BASE + 2 * len(table)
}

// The NUL-terminated string at `off` in a string table, without the NUL. Fails if `off` is
// outside the table or the string runs to its end without a NUL.
@(private = "file")
string_at :: proc(table: []u8, off: u64) -> (s: string, ok: bool) {
	if off >= u64(len(table)) do return "", false
	for c, i in table[off:] {
		if c == 0 do return string(table[off:][:i]), true
	}
	return "", false
}
