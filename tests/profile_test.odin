package tests

import "core:encoding/json"
import "core:fmt"
import "core:strings"
import "core:testing"
import "../src/avr"

@(private = "file")
is_lower :: proc(s: string) -> bool {
	for c in transmute([]u8)s do if c >= 'A' && c <= 'Z' do return false
	return true
}

@(test)
embedded_profiles_parse :: proc(t: ^testing.T) {
	profiles, err := avr.embedded_profiles()
	testing.expectf(t, err == "", "devices.json: %s", err)
	devices, generics := 0, 0
	for p, i in profiles {
		if p.generic {
			generics += 1
		} else {
			devices += 1
		}
		testing.expectf(t, p.name != "" && is_lower(p.name), "name %q is not lower case", p.name)
		for q in profiles[:i] do testing.expectf(t, q.name != p.name, "duplicate name %q", p.name)
	}
	testing.expect_value(t, devices, 7)
	testing.expect_value(t, generics, 16)
}

// Expected values written in the form the avr-libc 2.0.0 headers give them (FLASHEND + 1,
// RAMSTART, RAMEND, _VECTORS_SIZE), so they are a second copy that does not come from
// devices.json. The headers are not needed at test time.
@(test)
device_values_match_datasheets :: proc(t: ^testing.T) {
	Row :: struct {
		name, header:       string,
		core:               avr.Core,
		flash:              u32,
		pc_bytes:           u8,
		ram_start, ram_end: u16,
		rampz, eind:        bool,
		vectors_size:       int,
	}
	rows := [?]Row{
		{"atmega8", "iom8.h", .Avr4, 0x1FFF + 1, 2, 0x60, 0x45F, false, false, 38},
		{"atmega16", "iom16.h", .Avr5, 0x3FFF + 1, 2, 0x60, 0x45F, false, false, 84},
		{"atmega328p", "iom328p.h", .Avr5, 0x7FFF + 1, 2, 0x100, 0x8FF, false, false, 26 * 4},
		{"atmega32u4", "iom32u4.h", .Avr5, 0x7FFF + 1, 2, 0x100, 0x100 + 0xA00 - 1, true, true, 43 * 4},
		{"atmega128", "iom128.h", .Avr51, 0x1FFFF + 1, 2, 0x100, 0x10FF, true, false, 140},
		{"atmega2560", "iom2560.h", .Avr6, 0x3FFFF + 1, 3, 0x200, 0x21FF, true, true, 228},
		{"attiny85", "iotn85.h", .Avr25, 0x1FFF + 1, 2, 0x60, 0x25F, false, false, 30},
	}
	for row in rows {
		p, ok := avr.find_profile(row.name)
		if !testing.expectf(t, ok, "%s: not found", row.name) do continue
		testing.expectf(t, !p.generic, "%s: marked generic", row.name)
		testing.expectf(t, p.core == row.core, "%s: core %v, want %v", row.name, p.core, row.core)
		testing.expectf(t, p.flash_bytes == row.flash, "%s: flash %d, want %d", row.name, p.flash_bytes, row.flash)
		testing.expectf(t, p.pc_bytes == row.pc_bytes, "%s: pc_bytes %d, want %d", row.name, p.pc_bytes, row.pc_bytes)
		testing.expectf(t, p.ram_start == row.ram_start && p.ram_end == row.ram_end,
			"%s: RAM 0x%X-0x%X, want 0x%X-0x%X", row.name, p.ram_start, p.ram_end, row.ram_start, row.ram_end)
		// Classic parts: everything below RAMSTART is registers and I/O.
		testing.expectf(t, p.io_end == row.ram_start - 1, "%s: io_end 0x%X", row.name, p.io_end)
		testing.expectf(t, avr.has_rampz(p) == row.rampz && avr.has_eind(p) == row.eind && !avr.has_rampd(p),
			"%s: rampz/eind/rampd %v/%v/%v", row.name, avr.has_rampz(p), avr.has_eind(p), avr.has_rampd(p))
		testing.expectf(t, int(p.vector_count) * int(p.vector_bytes) == row.vectors_size,
			"%s: %d x %d vectors, want _VECTORS_SIZE %d", row.name, p.vector_count, p.vector_bytes, row.vectors_size)
		testing.expectf(t, strings.contains(p.source, row.header), "%s: source does not cite %s", row.name, row.header)

		// avr-libc common.h: SPL/SPH/SREG are I/O 0x3D/0x3E/0x3F; RAMPZ/EIND are 0x3B/0x3C.
		testing.expectf(t, p.io_base == 0x20 && p.regs_mapped, "%s: not the classic layout", row.name)
		testing.expectf(t, p.io.spl == 0x3D && p.io.sph == 0x3E && p.io.sreg == 0x3F,
			"%s: SPL/SPH/SREG at %X/%X/%X", row.name, p.io.spl, p.io.sph, p.io.sreg)
		testing.expect_value(t, p.io.rampz, row.rampz ? 0x3B : avr.IO_NONE)
		testing.expect_value(t, p.io.eind, row.eind ? 0x3C : avr.IO_NONE)
	}
	// A device added to devices.json needs a row here.
	profiles, _ := avr.embedded_profiles()
	devices := 0
	for p in profiles do if !p.generic do devices += 1
	testing.expect_value(t, devices, len(rows))
}

@(test)
generic_profiles_cover_every_core :: proc(t: ^testing.T) {
	profiles, _ := avr.embedded_profiles()
	for c in avr.Core {
		count := 0
		for p in profiles {
			if !p.generic || p.core != c do continue
			count += 1
			testing.expectf(t, p.name == avr.core_name(c), "generic profile %q has core %s", p.name, avr.core_name(c))
			testing.expectf(t, p.vector_count == 0, "%s: generic profile with a vector count", p.name)
		}
		testing.expectf(t, count == (0 if c == .Unknown else 1), "core %s has %d generic profiles", avr.core_name(c), count)
	}
}

// A generic profile stands for every avr-libc device of its core (2.0.0, and 2.2.1 for
// xmega3, which 2.0.0 lacks), so it lists a register only where all of them have it;
// otherwise a write to a peripheral at that address (GICR, OCR0, XDIV, GIMSK, ...) would be
// lifted as a register write. The values come from the headers (see each entry's source). Two exceptions, both used by code built for the
// core (devices.json about): SPH on avr2/avr25, where the parts without it leave 0x3E
// reserved, and RAMPZ on avr31, which has ELPM although io43u32x.h has GIMSK at 0x3B.
@(test)
generic_registers_are_intersection :: proc(t: ^testing.T) {
	N :: avr.IO_NONE
	CLASSIC :: avr.Io_Map{0x3D, 0x3E, 0x3F, N, N, N}
	XMEGA :: avr.Io_Map{0x3D, 0x3E, 0x3F, 0x3B, 0x3C, 0x38}
	want := [avr.Core]avr.Io_Map{
		.Unknown = {},
		.Avr1    = {N, N, 0x3F, N, N, N},
		.Avr2    = CLASSIC,
		.Avr25   = CLASSIC,
		.Avr3    = CLASSIC,
		.Avr31   = {0x3D, 0x3E, 0x3F, 0x3B, N, N}, // RAMPZ kept: libc.a writes 0x3B before elpm
		.Avr35   = CLASSIC, // iotn1634.h: GIMSK at 0x3C
		.Avr4    = CLASSIC,
		.Avr5    = CLASSIC, // iom16.h: GICR at 0x3B, OCR0 at 0x3C
		.Avr51   = {0x3D, 0x3E, 0x3F, 0x3B, N, N}, // iom128.h: XDIV at 0x3C
		.Avr6    = {0x3D, 0x3E, 0x3F, 0x3B, 0x3C, N},
		.Xmega2  = XMEGA,
		.Xmega3  = CLASSIC, // the avr-libc 2.2.1 intersection, not a fallback: RAMPZ only on avr16eb/avr32db
		.Xmega4  = XMEGA,
		.Xmega5  = XMEGA,
		.Xmega6  = XMEGA,
		.Xmega7  = XMEGA,
	}
	for c in avr.Core {
		if c == .Unknown do continue
		p, ok := avr.find_profile(avr.core_name(c))
		if !testing.expectf(t, ok && p.generic, "%s: no generic profile", avr.core_name(c)) do continue
		testing.expectf(t, p.io == want[c], "%s: io %v, want %v", p.name, p.io, want[c])
		testing.expectf(t, avr.has_rampz(p) == (want[c].rampz != N) && avr.has_eind(p) == (want[c].eind != N) &&
			avr.has_rampd(p) == (want[c].rampd != N), "%s: has_* do not match io", p.name)
	}
}

// Odin's .JSON spec accepts a trailing comma and silently drops "" keys, so the parser alone
// would not notice devices.json turning into something Python's json.load rejects. Returns
// "" or the first problem. Known limitation, not checked: Odin's parser wraps integers of
// more than 19 digits instead of failing.
@(private = "file")
strict_json_problem :: proc(text: string) -> string {
	tok := json.make_tokenizer(text, .JSON)
	prev: json.Token
	for {
		tk, err := json.get_token(&tok)
		if tk.kind == .EOF do return ""
		if err != .None do return fmt.tprintf("line %d: %v", tk.line, err)
		if prev.kind == .Comma && (tk.kind == .Close_Brace || tk.kind == .Close_Bracket) {
			return fmt.tprintf("line %d: trailing comma", prev.line)
		}
		if prev.kind == .String && prev.text == `""` && tk.kind == .Colon {
			return fmt.tprintf("line %d: empty key", prev.line)
		}
		prev = tk
	}
}

@(test)
devices_json_is_strict_json :: proc(t: ^testing.T) {
	problem := strict_json_problem(#load("../src/avr/devices.json", string))
	testing.expectf(t, problem == "", "devices.json: %s", problem)

	// The check itself catches what the parser lets through.
	bad := [?]string{`{"a": [1, 2,]}`, `{"a": 1,}`, `{"a": 1, "": 2}`, `{"a": 1 // c
}`}
	for b in bad do testing.expectf(t, strict_json_problem(b) != "", "%q passed", b)
}

@(test)
profile_lookup_is_case_insensitive :: proc(t: ^testing.T) {
	p, ok := avr.find_profile("ATmega328P")
	testing.expect(t, ok)
	testing.expect_value(t, p.name, "atmega328p")
	p, ok = avr.find_profile("AVR5")
	testing.expect(t, ok && p.generic && p.core == .Avr5)
	_, ok = avr.find_profile("atmega9999")
	testing.expect(t, !ok)
	_, ok = avr.find_profile("unknown")
	testing.expect(t, !ok)

	sb := strings.builder_make()
	defer strings.builder_destroy(&sb)
	avr.write_known_profiles(&sb)
	s := strings.to_string(sb)
	testing.expectf(t, strings.has_prefix(s, "devices: atmega8, atmega16, "), "%s", s)
	testing.expectf(t, strings.contains(s, ", attiny85; generic cores: avr1, avr2, "), "%s", s)
	testing.expectf(t, strings.has_suffix(s, ", xmega7"), "%s", s)
}

@(private = "file")
ENTRY :: `{"name": "dev", "core": "avr5", "flash_bytes": 32768, "pc_bytes": 2,
	"io": {"spl": "0x3D", "sph": "0x3E", "sreg": "0x3F"}, "io_base": "0x20", "regs_mapped": true,
	"io_end": "0x00FF", "ram_start": "0x0100", "ram_end": "0x08FF",
	"vector_count": 26, "vector_bytes": 4, "source": "test"}`

@(private = "file")
ONE_ENTRY :: `{"profiles": [` + ENTRY + `]}`

@(test)
profile_parser_accepts_minimal_entry :: proc(t: ^testing.T) {
	table, err := avr.parse_profiles(ONE_ENTRY)
	defer avr.profile_table_destroy(&table)
	testing.expectf(t, err == "", "%s", err)
	if !testing.expect_value(t, len(table.profiles), 1) do return
	p := table.profiles[0]
	testing.expect_value(t, p.name, "dev")
	testing.expect_value(t, p.ram_end, 0x08FF)
	testing.expect(t, !p.generic && !avr.has_rampz(p) && !avr.has_eind(p) && !avr.has_rampd(p))
	testing.expect_value(t, p.io, avr.Io_Map{0x3D, 0x3E, 0x3F, avr.IO_NONE, avr.IO_NONE, avr.IO_NONE})
}

@(test)
profile_parser_rejects_bad_data :: proc(t: ^testing.T) {
	Case :: struct {
		old, new: string, // edit applied to ONE_ENTRY
		want:     string, // must appear in the error
	}
	cases := [?]Case{
		{`"vector_count"`, `"vector_cuont"`, `profile "dev": vector_cuont: unknown key`},
		{`"sph"`, `"spx"`, `profile "dev": io.spx: unknown key`},
		{`"core": "avr5"`, `"core": "avr9"`, `profile "dev": core: unknown core "avr9"`},
		{`"core": "avr5"`, `"core": "unknown"`, `profile "dev": core: unknown core`},
		{`"name": "dev"`, `"name": "Dev"`, `profile "Dev": name: must be lower case`},
		{`"ram_end": "0x08FF"`, `"ram_end": "0x00F0"`, `profile "dev": ram_start:`},
		{`"io_end": "0x00FF"`, `"io_end": "0x0100"`, `profile "dev": io_end:`},
		{`"vector_bytes": 4`, `"vector_bytes": 3`, `profile "dev": vector_bytes: 3 is not`},
		{`"core": "avr5"`, `"core": "avr4"`, `profile "dev": vector_bytes: 4 needs a core with jmp`},
		{`"pc_bytes": 2`, `"pc_bytes": 3`, `profile "dev": pc_bytes: 3 needs io.eind`},
		{`"io_end": "0x00FF"`, `"io_end": "00FF"`, `profile "dev": io_end: bad hex string`},
		{`"io_end": "0x00FF"`, `"io_end": "0x0FG"`, `profile "dev": io_end: bad hex string`},
		{`"io_end": "0x00FF"`, `"io_end": 255`, `profile "dev": io_end: bad hex string: not a string`},
		{`"io_end": "0x00FF"`, `"io_end": "0x"`, `profile "dev": io_end: bad hex string "0x"`},
		{`"io_end": "0x00FF"`, `"io_end": "0x10000"`, `profile "dev": io_end: bad hex string "0x10000"`},
		{`"sreg": "0x3F"`, `"sreg": "0x40"`, `profile "dev": io.sreg: 0x40 is not below 0x40`},
		{`, "sreg": "0x3F"`, ``, `profile "dev": io.sreg: missing`},
		{`"vector_count": 26, `, ``, `profile "dev": vector_count: missing`},
		{`"vector_count": 26`, `"vector_count": 0`, `profile "dev": vector_count: a device needs`},
		{`"vector_count": 26`, `"vector_count": 9000`, `profile "dev": vector_count: 9000 vectors`},
		{`"vector_count": 26`, `"vector_count": 2.5`, `profile "dev": vector_count: not a decimal integer`},
		{`"flash_bytes": 32768`, `"flash_bytes": -1`, `profile "dev": flash_bytes: -1 is out of range`},
		{`"regs_mapped": true`, `"regs_mapped": 1`, `profile "dev": regs_mapped: not true or false`},
		{`"source": "test"`, `"source": ""`, `profile "dev": source: empty`},
		{`{"name": "dev", `, `{`, `profile #0: name: missing`},
		{`{"profiles"`, `{"profilez"`, `devices: profilez: unknown key`},
		{`"source": "test"}`, `"source": "test"`, `devices: invalid JSON`},
		// JSON5 syntax is rejected: the file must stay readable by plain JSON parsers.
		{`"name": "dev"`, `name: "dev"`, `devices: invalid JSON`},
	}
	for c in cases {
		text, allocated := strings.replace(ONE_ENTRY, c.old, c.new, 1)
		defer if allocated do delete(text)
		if !testing.expectf(t, text != ONE_ENTRY, "edit %q not found", c.old) do continue
		table, err := avr.parse_profiles(text)
		defer avr.profile_table_destroy(&table)
		testing.expectf(t, strings.contains(err, c.want), "%q -> %q: error %q, want %q", c.old, c.new, err, c.want)
		testing.expectf(t, len(table.profiles) == 0, "%q: profiles kept after an error", c.want)
	}

	dup := `{"profiles": [` + ENTRY + `, ` + ENTRY + `]}`
	table, err := avr.parse_profiles(dup)
	defer avr.profile_table_destroy(&table)
	testing.expectf(t, strings.contains(err, `profile "dev": name: duplicate`), "%q", err)
}
