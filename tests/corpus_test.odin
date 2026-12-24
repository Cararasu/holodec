package tests

import "core:log"
import "core:mem/virtual"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"
import "../src/avr"
import "../src/loader"

// Names of the corpus programs: corpus/src/*.c without the extension, sorted.
@(private = "file")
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

@(private = "file")
corpus_read :: proc(t: ^testing.T, path: string, allocator := context.allocator) -> (text: string, ok: bool) {
	data, err := os.read_entire_file(path, allocator)
	if !testing.expectf(t, err == nil, "cannot read %s: %v", path, err) do return "", false
	return string(data), true
}

// The manifest parses and lists the programs of corpus/src, every one of them.
// Needs only the sources, so it runs everywhere.
@(test)
corpus_manifest_matches_sources :: proc(t: ^testing.T) {
	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil) do return
	defer virtual.arena_destroy(&arena)
	context.allocator = virtual.arena_allocator(&arena)

	text := corpus_read(t, CORPUS_MANIFEST) or_else ""
	fns, err := corpus_parse_manifest(text)
	if !testing.expectf(t, err.kind == .None, "%s:%d: %v", CORPUS_MANIFEST, err.line, err.kind) do return
	programs, ok := corpus_programs(t)
	if !ok do return
	testing.expect(t, len(programs) > 0)
	for p in programs {
		found := false
		for f in fns do found ||= f.program == p
		testing.expectf(t, found, "%s/%s.c has no function in %s", CORPUS_SRC, p, CORPUS_MANIFEST)
	}
	for f in fns {
		_, found := slice.binary_search(programs, f.program)
		testing.expectf(t, found, "%s:%d: no program %s in %s", CORPUS_MANIFEST, f.line, f.program, CORPUS_SRC)
	}
}

@(test)
corpus_manifest_parser_rejects_bad_lines :: proc(t: ^testing.T) {
	Case :: struct {
		text: string,
		kind: Corpus_Manifest_Error_Kind,
	}
	cases := [?]Case {
		{"p f u8 all u8:0..255 i16:-5..0x10\n", .None},
		{"# comment\n\np f void atmega328p,attiny85\n", .None},
		{"p f u8\n", .Too_Few_Fields},
		{"p f u7 all\n", .Bad_Type},
		{"p f u8 all void\n", .Bad_Type},
		{"p f u8 atmega8 u8\n", .Bad_Devices},
		{"p f u8 all u8:0..256\n", .Bad_Range},
		{"p f u8 all i8:-129..0\n", .Bad_Range},
		{"p f u8 all u8:5..4\n", .Bad_Range},
		{"p f u8 all u8:5\n", .Bad_Range},
		{"p f u8 all u8:0x0..0xfF\n", .None},
		{"p f u8 all u8:+1..2\n", .Bad_Range},
		{"p f u8 all u8:1_0..20\n", .Bad_Range},
		{"p f u8 all u8:0b1..2\n", .Bad_Range},
		{"p f u8 all u8:0X1..2\n", .Bad_Range},
		{"p f u8 all u8:1a..20\n", .Bad_Range},
		{"p f u8 all u8:0x..20\n", .Bad_Range},
		{"p f u8 all u8:-..20\n", .Bad_Range},
		{"p f u64 all u64:0..0x1ffffffffffffffff\n", .Bad_Range},
		{"p f u8 all u8\np f u8 all u8\n", .Duplicate},
	}
	for c in cases {
		fns, err := corpus_parse_manifest(c.text)
		testing.expectf(t, err.kind == c.kind, "%q: got %v, want %v", c.text, err.kind, c.kind)
		corpus_manifest_destroy(fns)
	}

	fns, err := corpus_parse_manifest("p f u8 atmega2560 u64 i16:-5..0x10\n")
	defer corpus_manifest_destroy(fns)
	if !testing.expect(t, err.kind == .None && len(fns) == 1 && len(fns[0].args) == 2) do return
	f := fns[0]
	testing.expect(t, f.devices == {.Atmega2560})
	testing.expect(t, f.args[0] == Corpus_Arg{.U64, 0, 0xFFFF_FFFF_FFFF_FFFF})
	testing.expect(t, f.args[1] == Corpus_Arg{.I16, -5, 16})
}

// Checks the built corpus (corpus/build.sh) against the manifest. Every
// (program, level, device) that TOOLCHAIN.txt does not list as skipped has its
// four outputs, its .hex loads, its .sym has main and every manifest function
// for the device, and their addresses lie in the .hex image. corpus/out holds
// nothing else. Skips when corpus/out is absent (it is git-ignored).
@(test)
corpus_files_are_consistent :: proc(t: ^testing.T) {
	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil) do return
	defer virtual.arena_destroy(&arena)
	context.allocator = virtual.arena_allocator(&arena)

	manifest_text := corpus_read(t, CORPUS_MANIFEST) or_else ""
	fns, merr := corpus_parse_manifest(manifest_text)
	if !testing.expectf(t, merr.kind == .None, "%s:%d: %v", CORPUS_MANIFEST, merr.line, merr.kind) do return
	toolchain_text, tok := corpus_read(t, CORPUS_TOOLCHAIN)
	if !tok do return
	skips, sok := corpus_parse_skips(toolchain_text)
	if !testing.expectf(t, sok, "%s: malformed skip line", CORPUS_TOOLCHAIN) do return
	programs, pok := corpus_programs(t)
	if !pok do return

	// At the top: the device directories and TOOLCHAIN.txt, nothing else.
	{
		top, terr := os.read_all_directory_by_path(CORPUS_OUT, context.allocator)
		if !testing.expectf(t, terr == nil, "cannot list %s: %v", CORPUS_OUT, terr) do return
		for fi in top {
			_, is_device := corpus_parse_device(fi.name)
			known := fi.type == .Directory && is_device || fi.type == .Regular && fi.name == "TOOLCHAIN.txt"
			testing.expectf(t, known, "%s/%s is not an output of corpus/build.sh", CORPUS_OUT, fi.name)
		}
	}

	builds, hex_files, functions := 0, 0, 0
	for dev in Corpus_Device {
		mcu := corpus_device_names[dev]

		// Nothing in the device directory but the expected outputs.
		dir := strings.concatenate({CORPUS_OUT, "/", mcu})
		infos, derr := os.read_all_directory_by_path(dir, context.allocator)
		if !testing.expectf(t, derr == nil, "cannot list %s: %v", dir, derr) do continue
		for fi in infos {
			stem, _, ext := strings.partition(fi.name, ".")
			program, _, level := strings.partition(stem, "-")
			_, known_program := slice.binary_search(programs, program)
			known := fi.type == .Regular && known_program && !corpus_is_skipped(skips, dev, program) &&
				slice.contains(corpus_levels[:], level) && slice.contains(corpus_extensions[:], ext)
			testing.expectf(t, known, "%s/%s is not an output of corpus/build.sh", dir, fi.name)
		}

		for program in programs {
			if corpus_is_skipped(skips, dev, program) do continue
			for level in corpus_levels {
				builds += 1
				for ext in corpus_extensions {
					path := corpus_output_path(dev, program, level, ext)
					testing.expectf(t, os.is_file(path), "%s is missing", path)
				}

				hex_path := corpus_output_path(dev, program, level, "hex")
				hex_text := corpus_read(t, hex_path) or_continue
				bin, herr := loader.load_ihex(hex_text, avr.PMEM, {.Read, .Exec})
				defer loader.binary_destroy(&bin)
				if !testing.expectf(t, herr.kind == .None, "%s:%d: %v", hex_path, herr.line, herr.kind) do continue
				testing.expectf(t, len(bin.memory.segments) > 0, "%s is empty", hex_path)
				hex_files += 1

				sym_path := corpus_output_path(dev, program, level, "sym")
				sym_text := corpus_read(t, sym_path) or_continue
				syms, bad_line, symok := corpus_parse_sym(sym_text)
				if !testing.expectf(t, symok, "%s:%d: malformed line", sym_path, bad_line) do continue

				corpus_check_code(t, syms, &bin, "main", sym_path, hex_path)
				for f in fns {
					if f.program != program || dev not_in f.devices do continue
					corpus_check_code(t, syms, &bin, f.name, sym_path, hex_path)
					functions += 1
				}
			}
		}
	}
	log.infof("corpus: %d builds, %d .hex files loaded, %d manifest functions found, %d (device, program) pairs skipped",
		builds, hex_files, functions, len(skips))
}

// A function symbol is a byte address in flash ("T" in avr-nm) that the .hex covers.
@(private = "file")
corpus_check_code :: proc(t: ^testing.T, syms: []Corpus_Symbol, bin: ^loader.Binary, name, sym_path, hex_path: string) {
	s, found := corpus_symbol_lookup(syms, name)
	if !testing.expectf(t, found, "%s has no %s", sym_path, name) do return
	testing.expectf(t, s.kind == 'T', "%s: %s has kind %c, not T", sym_path, name, s.kind)
	_, in_hex := loader.read_u16le(&bin.memory, avr.PMEM, s.addr)
	testing.expectf(t, in_hex, "%s: %s at %#x is outside %s", sym_path, name, s.addr, hex_path)
}
