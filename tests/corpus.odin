// The AVR corpus (oracle plan, decisions 14-16): C sources in corpus/src, the
// call-mode manifest corpus/manifest.txt, and the outputs of corpus/build.sh in
// corpus/out/<mcu>/<prog>-O<lvl>.{elf,hex,lst,sym}. corpus/out is git-ignored and
// built in Linux/WSL; tests that need it skip when it is absent. Paths are
// relative to the repository root, the current directory when tests run.
//
// This file parses the manifest, the avr-nm .sym files and the skip lines of
// TOOLCHAIN.txt. Parsed strings are slices of the text they came from, so the
// text must outlive the result. Its only file access is corpus_programs and
// corpus_read, which report a failure through the test.
package tests

import "base:runtime"
import "core:fmt"
import "core:os"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:testing"

CORPUS_SRC       :: "corpus/src"
CORPUS_OUT       :: "corpus/out"
CORPUS_MANIFEST  :: "corpus/manifest.txt"
CORPUS_TOOLCHAIN :: "corpus/out/TOOLCHAIN.txt"

Corpus_Device :: enum u8 {
	Atmega328p,
	Atmega2560,
	Attiny85,
}

corpus_device_names := [Corpus_Device]string {
	.Atmega328p = "atmega328p",
	.Atmega2560 = "atmega2560",
	.Attiny85   = "attiny85",
}

// The levels of corpus/build.sh, as they appear in file names.
corpus_levels := [?]string{"O0", "O1", "O2", "O3", "Os"}

// The four outputs of every (program, level, device).
corpus_extensions := [?]string{"elf", "hex", "lst", "sym"}

Corpus_Type :: enum u8 {
	Void,
	U8,
	I8,
	U16,
	I16,
	U32,
	I32,
	U64,
	I64,
}

corpus_type_names := [Corpus_Type]string {
	.Void = "void",
	.U8   = "u8",
	.I8   = "i8",
	.U16  = "u16",
	.I16  = "i16",
	.U32  = "u32",
	.I32  = "i32",
	.U64  = "u64",
	.I64  = "i64",
}

// Bytes the type takes in registers.
corpus_type_size :: proc(t: Corpus_Type) -> int {
	switch t {
	case .Void:      return 0
	case .U8, .I8:   return 1
	case .U16, .I16: return 2
	case .U32, .I32: return 4
	case .U64, .I64: return 8
	}
	return 0
}

// The whole range of a type; i128 holds both u64 and i64 bounds.
corpus_type_range :: proc(t: Corpus_Type) -> (lo, hi: i128) {
	size := corpus_type_size(t)
	if size == 0 do return 0, 0
	bits := uint(size * 8)
	#partial switch t {
	case .I8, .I16, .I32, .I64: return -(i128(1) << (bits - 1)), (i128(1) << (bits - 1)) - 1
	}
	return 0, (i128(1) << bits) - 1
}

// An argument and the inclusive range call mode draws it from.
Corpus_Arg :: struct {
	type:   Corpus_Type,
	lo, hi: i128,
}

// One manifest line.
Corpus_Function :: struct {
	program: string,
	name:    string,
	result:  Corpus_Type,
	devices: bit_set[Corpus_Device],
	args:    []Corpus_Arg,
	line:    int,
}

Corpus_Manifest_Error_Kind :: enum u8 {
	None,
	Too_Few_Fields,
	Bad_Type,      // unknown type, or void as an argument
	Bad_Devices,
	Bad_Range,     // malformed, lo > hi, or outside the type
	Duplicate,     // the same (program, function) twice
}

Corpus_Manifest_Error :: struct {
	kind: Corpus_Manifest_Error_Kind,
	line: int,
}

// Parses corpus/manifest.txt (its format is documented at the top of that file).
// On error `fns` is nil and nothing needs freeing.
corpus_parse_manifest :: proc(text: string, allocator := context.allocator) -> (fns: []Corpus_Function, err: Corpus_Manifest_Error) {
	out := make([dynamic]Corpus_Function, allocator)
	fail :: proc(out: ^[dynamic]Corpus_Function, kind: Corpus_Manifest_Error_Kind, line: int, allocator: runtime.Allocator) -> ([]Corpus_Function, Corpus_Manifest_Error) {
		corpus_manifest_destroy(out[:], allocator)
		return nil, {kind, line}
	}

	rest := text
	line_no := 0
	for raw in strings.split_lines_iterator(&rest) {
		line_no += 1
		line := strings.trim_space(raw)
		if len(line) == 0 || line[0] == '#' do continue

		fields := strings.fields(line, context.temp_allocator)
		if len(fields) < 4 do return fail(&out, .Too_Few_Fields, line_no, allocator)
		f := Corpus_Function{program = fields[0], name = fields[1], line = line_no}
		ok: bool
		if f.result, ok = corpus_parse_type(fields[2]); !ok do return fail(&out, .Bad_Type, line_no, allocator)
		if f.devices, ok = corpus_parse_devices(fields[3]); !ok do return fail(&out, .Bad_Devices, line_no, allocator)
		for g in out {
			if g.program == f.program && g.name == f.name do return fail(&out, .Duplicate, line_no, allocator)
		}

		f.args = make([]Corpus_Arg, len(fields) - 4, allocator)
		append(&out, f) // owned by `out` from here, so fail frees the args
		for field, i in fields[4:] {
			type_text, _, range_text := strings.partition(field, ":")
			a: Corpus_Arg
			a.type, ok = corpus_parse_type(type_text)
			if !ok || a.type == .Void do return fail(&out, .Bad_Type, line_no, allocator)
			a.lo, a.hi = corpus_type_range(a.type)
			if strings.contains_rune(field, ':') {
				lo_text, sep, hi_text := strings.partition(range_text, "..")
				lo, lo_ok := corpus_parse_bound(lo_text)
				hi, hi_ok := corpus_parse_bound(hi_text)
				if sep == "" || !lo_ok || !hi_ok || lo > hi || lo < a.lo || hi > a.hi do return fail(&out, .Bad_Range, line_no, allocator)
				a.lo, a.hi = lo, hi
			}
			f.args[i] = a
		}
	}
	return out[:], {}
}

// A range bound: decimal or 0x hex, with an optional leading '-'. Nothing else
// (no '+', '_', other prefixes or upper-case 0X), so the manifest stays in its
// documented syntax. At most 20 digits, so the value fits in an i128.
@(private = "file")
corpus_parse_bound :: proc(s: string) -> (v: i128, ok: bool) {
	digits := s
	negative := strings.has_prefix(digits, "-")
	if negative do digits = digits[1:]
	base := i128(10)
	if strings.has_prefix(digits, "0x") {
		base = 16
		digits = digits[2:]
	}
	if len(digits) == 0 || len(digits) > 20 do return 0, false
	for c in transmute([]u8)digits {
		d: i128
		switch c {
		case '0' ..= '9':
			d = i128(c - '0')
		case 'a' ..= 'f', 'A' ..= 'F':
			if base != 16 do return 0, false
			d = i128((c | 0x20) - 'a') + 10
		case:
			return 0, false
		}
		v = v * base + d
	}
	return -v if negative else v, true
}

corpus_manifest_destroy :: proc(fns: []Corpus_Function, allocator := context.allocator) {
	for f in fns do delete(f.args, allocator)
	delete(fns, allocator)
}

corpus_parse_type :: proc(s: string) -> (t: Corpus_Type, ok: bool) {
	for name, k in corpus_type_names {
		if name == s do return k, true
	}
	return {}, false
}

corpus_parse_device :: proc(s: string) -> (d: Corpus_Device, ok: bool) {
	for name, k in corpus_device_names {
		if name == s do return k, true
	}
	return {}, false
}

// "all", or a comma-separated list of device names.
@(private = "file")
corpus_parse_devices :: proc(s: string) -> (set: bit_set[Corpus_Device], ok: bool) {
	if s == "all" {
		for d in Corpus_Device do set += {d}
		return set, true
	}
	rest := s
	for part in strings.split_iterator(&rest, ",") {
		d := corpus_parse_device(part) or_return
		set += {d}
	}
	return set, card(set) > 0
}

// One line of `avr-nm -n --defined-only`: "<hex address> <kind letter> <name>".
// Data symbols carry avr-gcc's 0x800000 offset, as in the ELF.
Corpus_Symbol :: struct {
	addr: u64,
	kind: u8,
	name: string,
}

// Parses a .sym file. On a malformed line, ok is false, `line` is its number
// (from 1) and `syms` is nil.
corpus_parse_sym :: proc(text: string, allocator := context.allocator) -> (syms: []Corpus_Symbol, line: int, ok: bool) {
	out := make([dynamic]Corpus_Symbol, allocator)
	rest := text
	for raw in strings.split_lines_iterator(&rest) {
		line += 1
		s := strings.trim_space(raw)
		if len(s) == 0 do continue
		addr_text, _, tail := strings.partition(s, " ")
		kind_text, _, name := strings.partition(tail, " ")
		addr, addr_ok := strconv.parse_u64_of_base(addr_text, 16)
		if !addr_ok || len(addr_text) == 0 || len(kind_text) != 1 || len(name) == 0 {
			delete(out)
			return nil, line, false
		}
		append(&out, Corpus_Symbol{addr = addr, kind = kind_text[0], name = name})
	}
	return out[:], 0, true
}

corpus_symbol_lookup :: proc(syms: []Corpus_Symbol, name: string) -> (sym: Corpus_Symbol, ok: bool) {
	for s in syms {
		if s.name == name do return s, true
	}
	return {}, false
}

// A (device, program) pair corpus/build.sh skipped because the program does not
// fit the device: TOOLCHAIN.txt has a line "skip <mcu> <prog>: <reason>".
Corpus_Skip :: struct {
	device:  Corpus_Device,
	program: string,
}

corpus_parse_skips :: proc(toolchain_text: string, allocator := context.allocator) -> (skips: []Corpus_Skip, ok: bool) {
	out := make([dynamic]Corpus_Skip, allocator)
	rest := toolchain_text
	for raw in strings.split_lines_iterator(&rest) {
		s := strings.trim_space(raw)
		if !strings.has_prefix(s, "skip ") do continue
		head, _, _ := strings.partition(s[len("skip "):], ":")
		dev_text, _, program := strings.partition(head, " ")
		dev, dev_ok := corpus_parse_device(dev_text)
		if !dev_ok || len(program) == 0 {
			delete(out)
			return nil, false
		}
		append(&out, Corpus_Skip{dev, program})
	}
	return out[:], true
}

corpus_is_skipped :: proc(skips: []Corpus_Skip, dev: Corpus_Device, program: string) -> bool {
	for s in skips {
		if s.device == dev && s.program == program do return true
	}
	return false
}

// Names of the corpus programs: corpus/src/*.c without the extension, sorted.
corpus_programs :: proc(t: ^testing.T, allocator := context.allocator) -> (programs: []string, ok: bool) {
	infos, err := os.read_all_directory_by_path(CORPUS_SRC, allocator)
	if !testing.expectf(t, err == nil, "cannot list %s: %v", CORPUS_SRC, err) do return nil, false
	out := make([dynamic]string, allocator)
	for fi in infos {
		if fi.type == .Regular && strings.has_suffix(fi.name, ".c") do append(&out, strings.trim_suffix(fi.name, ".c"))
	}
	slice.sort(out[:])
	return out[:], true
}

corpus_read :: proc(t: ^testing.T, path: string, allocator := context.allocator) -> (text: string, ok: bool) {
	data, err := os.read_entire_file(path, allocator)
	if !testing.expectf(t, err == nil, "cannot read %s: %v", path, err) do return "", false
	return string(data), true
}

// "corpus/out/<mcu>/<program>-<level>.<ext>".
corpus_output_path :: proc(dev: Corpus_Device, program, level, ext: string, allocator := context.allocator) -> string {
	return fmt.aprintf("%s/%s/%s-%s.%s", CORPUS_OUT, corpus_device_names[dev], program, level, ext, allocator = allocator)
}
