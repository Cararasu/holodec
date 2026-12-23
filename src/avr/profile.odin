package avr

// Device profiles: which core, memory layout and I/O map a device has. The data lives in
// devices.json (embedded at compile time) so that scripts can read the same table; every
// entry cites where its values come from.

import "base:runtime"
import "core:encoding/json"
import "core:fmt"
import "core:mem/virtual"
import "core:slice"
import "core:strings"

// avr-gcc -mmcu architecture classes. avrtiny is missing on purpose: its encodings differ.
Core :: enum u8 {
	Unknown,
	Avr1,
	Avr2,
	Avr25,
	Avr3,
	Avr31,
	Avr35,
	Avr4,
	Avr5,
	Avr51,
	Avr6,
	Xmega2,
	Xmega3,
	Xmega4,
	Xmega5,
	Xmega6,
	Xmega7,
}

// Marks an Io_Map register the device does not have.
IO_NONE :: u8(0xFF)

// I/O numbers as used by in/out; the data address is io_base + number.
Io_Map :: struct {
	spl, sph, sreg, rampz, eind, rampd: u8,
}

// Plain data that owns nothing, so it can be copied, compared and used in constants.
Profile :: struct {
	name:        string, // avr-gcc -mmcu / simavr name, lower case
	core:        Core,
	generic:     bool, // per-core fallback, not a real device
	flash_bytes: u32, // 0 = unknown
	pc_bytes:    u8, // return address bytes: 2, or 3 above 128 KiB
	// The single source for RAMPZ/EIND/RAMPD presence; see has_rampz and friends.
	io:          Io_Map,
	io_base:     u16, // data address of I/O 0: 0x20 classic, 0x0000 XMEGA/AVRxt
	regs_mapped: bool, // r0..r31 visible at data 0x00..0x1F (classic only)
	io_end:      u16, // last data address of I/O + extended I/O
	// Inclusive, like avr-libc RAMSTART/RAMEND.
	ram_start, ram_end: u16,
	vector_count: u16, // 0 = unknown: use the heuristic
	vector_bytes: u8, // 2 (rjmp), 4 (jmp), 0 = unknown
	source:      string, // where the values come from
}

// "No device data": classic layout with the largest classic extended I/O, so that unknown
// addresses below 0x200 count as I/O rather than RAM.
UNKNOWN_PROFILE :: Profile{
	name         = "unknown",
	core         = .Unknown,
	generic      = true,
	pc_bytes     = 2,
	io           = {spl = 0x3D, sph = 0x3E, sreg = 0x3F, rampz = IO_NONE, eind = IO_NONE, rampd = IO_NONE},
	io_base      = 0x20,
	regs_mapped  = true,
	io_end       = 0x01FF,
	ram_start    = 0x0200,
	ram_end      = 0xFFFF,
	source       = "no device data",
}

// Presence is derived from the I/O map, so it cannot disagree with it.
has_rampz :: proc(p: Profile) -> bool { return p.io.rampz != IO_NONE }
has_eind :: proc(p: Profile) -> bool { return p.io.eind != IO_NONE }
has_rampd :: proc(p: Profile) -> bool { return p.io.rampd != IO_NONE }

// Owns the name and source strings of its profiles, and the error text.
Profile_Table :: struct {
	profiles:  [dynamic]Profile,
	err:       string,
	allocator: runtime.Allocator,
}

@(private, rodata)
core_names := [Core]string{
	.Unknown = "unknown",
	.Avr1    = "avr1",
	.Avr2    = "avr2",
	.Avr25   = "avr25",
	.Avr3    = "avr3",
	.Avr31   = "avr31",
	.Avr35   = "avr35",
	.Avr4    = "avr4",
	.Avr5    = "avr5",
	.Avr51   = "avr51",
	.Avr6    = "avr6",
	.Xmega2  = "xmega2",
	.Xmega3  = "xmega3",
	.Xmega4  = "xmega4",
	.Xmega5  = "xmega5",
	.Xmega6  = "xmega6",
	.Xmega7  = "xmega7",
}

core_name :: proc(c: Core) -> string {
	return core_names[c]
}

// Cores with jmp/call, so 4-byte vectors are possible.
@(private)
JMP_CORES :: bit_set[Core]{.Avr3, .Avr31, .Avr35, .Avr5, .Avr51, .Avr6, .Xmega2, .Xmega3, .Xmega4, .Xmega5, .Xmega6, .Xmega7}

@(private, rodata)
top_keys := [?]string{"about", "profiles"}
@(private, rodata)
profile_keys := [?]string{
	"name", "core", "generic", "flash_bytes", "pc_bytes", "io", "io_base", "regs_mapped",
	"io_end", "ram_start", "ram_end", "vector_count", "vector_bytes", "source",
}
@(private, rodata)
io_keys := [?]string{"spl", "sph", "sreg", "rampz", "eind", "rampd"}

profile_table_destroy :: proc(t: ^Profile_Table) {
	for p in t.profiles {
		delete(p.name, t.allocator)
		delete(p.source, t.allocator)
	}
	delete(t.profiles)
	delete(t.err, t.allocator)
	t^ = {}
}

// Parses strict JSON. Unknown keys, unknown core names and inconsistent values are errors
// that name the entry and the field. On error the table holds no profiles; `err` is owned
// by the table, so profile_table_destroy is always the only cleanup.
parse_profiles :: proc(text: string, allocator := context.allocator) -> (table: Profile_Table, err: string) {
	table.allocator = allocator
	table.profiles = make([dynamic]Profile, allocator)

	// The json.Value tree is temporary; an arena frees it in one go, also after a parse error.
	arena: virtual.Arena
	if virtual.arena_init_growing(&arena) != nil {
		table.err = strings.clone("devices: out of memory", allocator)
		return table, table.err
	}
	defer virtual.arena_destroy(&arena)

	msg := parse_into(&table, text, virtual.arena_allocator(&arena))
	if msg != "" {
		for p in table.profiles {
			delete(p.name, allocator)
			delete(p.source, allocator)
		}
		clear(&table.profiles)
		table.err = strings.clone(msg, allocator)
	}
	return table, table.err
}

// Returns "" or an error message allocated in `scratch`.
@(private)
parse_into :: proc(table: ^Profile_Table, text: string, scratch: runtime.Allocator) -> string {
	root, jerr := json.parse_string(text, .JSON, true, scratch)
	if jerr != .None {
		return fmt.aprintf("devices: invalid JSON (%v)", jerr, allocator = scratch)
	}
	top, is_obj := root.(json.Object)
	if !is_obj do return "devices: top level is not an object"
	if k := unknown_key(top, top_keys[:], scratch); k != "" {
		return fmt.aprintf("devices: %s: unknown key", k, allocator = scratch)
	}
	list, is_arr := top["profiles"].(json.Array)
	if !is_arr do return "devices: profiles: missing or not a list"

	for v, i in list {
		r := Reader{scratch = scratch, entry = fmt.aprintf("profile #%d", i, allocator = scratch)}
		p, ok := read_profile(&r, v)
		if !ok do return r.msg
		for q in table.profiles {
			if q.name == p.name do return fmt.aprintf("devices: profile %q: name: duplicate", p.name, allocator = scratch)
		}
		p.name = strings.clone(p.name, table.allocator)
		p.source = strings.clone(p.source, table.allocator)
		append(&table.profiles, p)
	}
	return ""
}

// The first key of `obj` (in sorted order, so the message is deterministic) not in `known`.
@(private)
unknown_key :: proc(obj: json.Object, known: []string, scratch: runtime.Allocator) -> string {
	keys := make([dynamic]string, scratch)
	for k in obj do append(&keys, k)
	slice.sort(keys[:])
	outer: for k in keys {
		for n in known do if k == n do continue outer
		return k
	}
	return ""
}

@(private)
Reader :: struct {
	scratch: runtime.Allocator,
	entry:   string, // `profile "name"` once the name is known
	msg:     string,
}

@(private)
fail :: proc(r: ^Reader, field, format: string, args: ..any) -> bool {
	what := fmt.aprintf(format, ..args, allocator = r.scratch)
	r.msg = fmt.aprintf("devices: %s: %s: %s", r.entry, field, what, allocator = r.scratch)
	return false
}

@(private)
read_profile :: proc(r: ^Reader, v: json.Value) -> (p: Profile, ok: bool) {
	obj, is_obj := v.(json.Object)
	if !is_obj do return p, fail(r, "entry", "not an object")

	p.name = read_string(r, obj, "name") or_return
	r.entry = fmt.aprintf("profile %q", p.name, allocator = r.scratch)
	if p.name == "" do return p, fail(r, "name", "empty")
	if p.name != strings.to_lower(p.name, r.scratch) do return p, fail(r, "name", "must be lower case")
	if k := unknown_key(obj, profile_keys[:], r.scratch); k != "" do return p, fail(r, k, "unknown key")

	core := read_string(r, obj, "core") or_return
	found := false
	for c in Core {
		if c != .Unknown && core_name(c) == core {
			p.core, found = c, true
		}
	}
	if !found do return p, fail(r, "core", "unknown core %q", core)

	if "generic" in obj {
		p.generic = read_bool(r, obj, "generic") or_return
	}
	p.flash_bytes = u32(read_int(r, obj, "flash_bytes", max(u32)) or_return)
	p.pc_bytes = u8(read_int(r, obj, "pc_bytes", max(u8)) or_return)
	p.io = read_io(r, obj) or_return
	p.io_base = read_hex(r, obj, "io_base") or_return
	p.regs_mapped = read_bool(r, obj, "regs_mapped") or_return
	p.io_end = read_hex(r, obj, "io_end") or_return
	p.ram_start = read_hex(r, obj, "ram_start") or_return
	p.ram_end = read_hex(r, obj, "ram_end") or_return
	p.vector_count = u16(read_int(r, obj, "vector_count", max(u16)) or_return)
	p.vector_bytes = u8(read_int(r, obj, "vector_bytes", max(u8)) or_return)
	p.source = read_string(r, obj, "source") or_return
	if p.source == "" do return p, fail(r, "source", "empty")

	switch {
	case p.pc_bytes != 2 && p.pc_bytes != 3:
		return p, fail(r, "pc_bytes", "%d is not 2 or 3", p.pc_bytes)
	case p.pc_bytes == 3 && !has_eind(p):
		return p, fail(r, "pc_bytes", "3 needs io.eind")
	case p.vector_bytes != 0 && p.vector_bytes != 2 && p.vector_bytes != 4:
		return p, fail(r, "vector_bytes", "%d is not 0, 2 or 4", p.vector_bytes)
	case p.vector_bytes == 4 && p.core not_in JMP_CORES:
		return p, fail(r, "vector_bytes", "4 needs a core with jmp, %s has none", core_name(p.core))
	case p.ram_start > p.ram_end:
		return p, fail(r, "ram_start", "0x%04X is above ram_end 0x%04X", p.ram_start, p.ram_end)
	case !p.generic && p.io_end >= p.ram_start:
		return p, fail(r, "io_end", "0x%04X is not below ram_start 0x%04X", p.io_end, p.ram_start)
	case !p.generic && p.vector_count == 0:
		return p, fail(r, "vector_count", "a device needs a vector count")
	case !p.generic && p.vector_bytes == 0:
		return p, fail(r, "vector_bytes", "a device needs a vector size")
	case !p.generic && p.flash_bytes == 0:
		return p, fail(r, "flash_bytes", "a device needs a flash size")
	case p.flash_bytes != 0 && u32(p.vector_count) * u32(p.vector_bytes) > p.flash_bytes:
		return p, fail(r, "vector_count", "%d vectors of %d bytes do not fit in %d bytes of flash", p.vector_count, p.vector_bytes, p.flash_bytes)
	}
	return p, true
}

@(private)
read_io :: proc(r: ^Reader, obj: json.Object) -> (io: Io_Map, ok: bool) {
	v, present := obj["io"]
	if !present do return io, fail(r, "io", "missing")
	m, is_obj := v.(json.Object)
	if !is_obj do return io, fail(r, "io", "not an object")
	if k := unknown_key(m, io_keys[:], r.scratch); k != "" {
		return io, fail(r, fmt.aprintf("io.%s", k, allocator = r.scratch), "unknown key")
	}
	fields := [?]struct{key: string, dst: ^u8}{
		{"spl", &io.spl}, {"sph", &io.sph}, {"sreg", &io.sreg},
		{"rampz", &io.rampz}, {"eind", &io.eind}, {"rampd", &io.rampd},
	}
	for f in fields {
		name := fmt.aprintf("io.%s", f.key, allocator = r.scratch)
		f.dst^ = IO_NONE
		if f.key not_in m {
			// SREG exists on every core; the others may be absent.
			if f.key == "sreg" do return io, fail(r, name, "missing")
			continue
		}
		a := read_hex(r, m, f.key, name) or_return
		if a >= 0x40 do return io, fail(r, name, "0x%02X is not below 0x40", a)
		f.dst^ = u8(a)
	}
	return io, true
}

@(private)
field_value :: proc(r: ^Reader, obj: json.Object, key, name: string) -> (v: json.Value, ok: bool) {
	present: bool
	v, present = obj[key]
	if !present do return v, fail(r, name, "missing")
	return v, true
}

@(private)
read_string :: proc(r: ^Reader, obj: json.Object, key: string) -> (s: string, ok: bool) {
	v := field_value(r, obj, key, key) or_return
	str, is_str := v.(json.String)
	if !is_str do return "", fail(r, key, "not a string")
	return str, true
}

@(private)
read_bool :: proc(r: ^Reader, obj: json.Object, key: string) -> (b: bool, ok: bool) {
	v := field_value(r, obj, key, key) or_return
	val, is_bool := v.(json.Boolean)
	if !is_bool do return false, fail(r, key, "not true or false")
	return val, true
}

@(private)
read_int :: proc(r: ^Reader, obj: json.Object, key: string, limit: $T) -> (n: i64, ok: bool) {
	v := field_value(r, obj, key, key) or_return
	val, is_int := v.(json.Integer)
	if !is_int do return 0, fail(r, key, "not a decimal integer")
	if val < 0 || val > i64(limit) do return 0, fail(r, key, "%d is out of range", val)
	return val, true
}

// Addresses are written as hex strings ("0x08FF"), like the datasheets. At most 4 digits,
// so every accepted value fits the u16 fields.
@(private)
HEX_FORM :: `"0x" and 1-4 hex digits`

@(private)
read_hex :: proc(r: ^Reader, obj: json.Object, key: string, name := "") -> (a: u16, ok: bool) {
	label := name if name != "" else key
	v := field_value(r, obj, key, label) or_return
	s, is_str := v.(json.String)
	if !is_str do return 0, fail(r, label, "bad hex string: not a string (want %s)", HEX_FORM)
	if len(s) < 3 || len(s) > 6 || s[0] != '0' || (s[1] != 'x' && s[1] != 'X') {
		return 0, fail(r, label, "bad hex string %q (want %s)", s, HEX_FORM)
	}
	for c in transmute([]u8)s[2:] {
		d: u16
		switch c {
		case '0' ..= '9': d = u16(c - '0')
		case 'a' ..= 'f': d = u16(c - 'a' + 10)
		case 'A' ..= 'F': d = u16(c - 'A' + 10)
		case: return 0, fail(r, label, "bad hex string %q (want %s)", s, HEX_FORM)
		}
		a = a << 4 | d
	}
	return a, true
}

@(private = "file")
DEVICES_JSON :: #load("devices.json", string)

@(private = "file")
embedded: Profile_Table

// Parsed once before main and before any test thread starts. A failure is kept and shows
// up in embedded_profiles() and as find_profile failing.
@(init, private = "file")
load_embedded_profiles :: proc "contextless" () {
	context = runtime.default_context()
	embedded, _ = parse_profiles(DEVICES_JSON)
}

@(fini, private = "file")
free_embedded_profiles :: proc "contextless" () {
	context = runtime.default_context()
	profile_table_destroy(&embedded)
}

// The embedded table; `err` is "" unless devices.json failed to parse.
embedded_profiles :: proc() -> (profiles: []Profile, err: string) {
	return embedded.profiles[:], embedded.err
}

// Case-insensitive, over devices and generic cores.
find_profile :: proc(name: string) -> (p: Profile, ok: bool) {
	for q in embedded.profiles {
		if strings.equal_fold(q.name, name) do return q, true
	}
	return {}, false
}

// "devices: atmega8, ...; generic cores: avr1, ..." in table order.
write_known_profiles :: proc(sb: ^strings.Builder) {
	for generic, part in ([2]bool{false, true}) {
		strings.write_string(sb, "generic cores: " if generic else "devices: ")
		first := true
		for p in embedded.profiles {
			if p.generic != generic do continue
			if !first do strings.write_string(sb, ", ")
			strings.write_string(sb, p.name)
			first = false
		}
		if part == 0 do strings.write_string(sb, "; ")
	}
}
