// Tests of the recall evaluation harness (tests/recall.odin): unit tests on
// synthetic symbols and branches, which run everywhere, and the corpus tests,
// which skip when corpus/out is absent.
package tests

import "core:log"
import "core:mem/virtual"
import "core:os"
import "core:slice"
import "core:testing"
import "../src/avr"
import "../src/loader"

// Decision 2.1: which symbols are truth, and how aliases and tiers combine.
@(test)
recall_truth_tiers :: proc(t: ^testing.T) {
	bin: loader.Binary
	defer loader.binary_destroy(&bin)
	append(&bin.symbols,
		loader.Symbol{name = "f1", space = avr.PMEM, addr = 0x100, size = 4, kind = .Function, global = true},
		// An alias at the same address counts once, under the first name.
		loader.Symbol{name = "f1_alias", space = avr.PMEM, addr = 0x100, size = 4, kind = .Function, global = true},
		// An untyped routine label at a function's address does not make it Runtime.
		loader.Symbol{name = "f1_label", space = avr.PMEM, addr = 0x100, size = 8, kind = .Other, global = true},
		// Static C functions are local FUNC symbols, and count.
		loader.Symbol{name = "static_fn", space = avr.PMEM, addr = 0x110, size = 2, kind = .Function},
		// Zero-size FUNC: left out, counted.
		loader.Symbol{name = "unsized", space = avr.PMEM, addr = 0x200, kind = .Function, global = true},
		loader.Symbol{name = "__udivmodhi4", space = avr.PMEM, addr = 0x300, size = 0x28, kind = .Other, global = true},
		// Local labels (sized or not), unsized globals and objects are no truth.
		loader.Symbol{name = ".do_clear_bss_loop", space = avr.PMEM, addr = 0x310, kind = .Other},
		loader.Symbol{name = "__divmodhi4_neg1", space = avr.PMEM, addr = 0x320, size = 6, kind = .Other},
		loader.Symbol{name = "__bad_interrupt", space = avr.PMEM, addr = 0x330, kind = .Other, global = true},
		loader.Symbol{name = "table", space = avr.PMEM, addr = 0x340, size = 16, kind = .Object, global = true},
		// Only code counts.
		loader.Symbol{name = "data_fn", space = avr.DMEM, addr = 0x100, size = 4, kind = .Function, global = true},
	)
	p := avr.Profile{vector_count = 26, vector_bytes = 4}
	truth := recall_truth(&bin, nil, p)
	defer recall_truth_destroy(&truth)
	defer free_all(context.temp_allocator)

	want := [?]Recall_Truth_Function {
		{addr = 0x100, size = 4, name = "f1", tier = .Function},
		{addr = 0x110, size = 2, name = "static_fn", tier = .Function},
		{addr = 0x300, size = 0x28, name = "__udivmodhi4", tier = .Runtime},
	}
	testing.expectf(t, slice.equal(truth.functions, want[:]), "truth %v, want %v", truth.functions, want)
	testing.expect_value(t, truth.unsized_functions, 1)
	testing.expect(t, !truth.has_trampolines)
	testing.expect_value(t, truth.trampolines, [2]u64{})

	// The real vector slots: multiples of the slot size inside the table.
	testing.expect(t, recall_is_vector_slot(&truth, 0))
	testing.expect(t, recall_is_vector_slot(&truth, 25 * 4))
	testing.expect(t, !recall_is_vector_slot(&truth, 26 * 4))
	testing.expect(t, !recall_is_vector_slot(&truth, 6))
	none := Recall_Truth{}
	testing.expect(t, !recall_is_vector_slot(&none, 0))
}

// Decision 2.2: the direct rule and its fixed point.
@(test)
recall_truth_direct_rule :: proc(t: ^testing.T) {
	bin: loader.Binary
	defer loader.binary_destroy(&bin)
	fn :: proc(name: string, addr: u64) -> loader.Symbol {
		return {name = name, space = avr.PMEM, addr = addr, size = 0x10, kind = .Function, global = true}
	}
	append(&bin.symbols,
		loader.Symbol{name = "__trampolines_start", space = avr.PMEM, addr = 0x80, kind = .Other, global = true},
		loader.Symbol{name = "__trampolines_end", space = avr.PMEM, addr = 0x88, kind = .Other, global = true},
		fn("k", 0xc0),       // called by f only, so direct only on a second pass
		fn("a", 0x100),      // called from startup
		fn("b", 0x110),      // reached only through a trampoline jmp
		fn("c", 0x120),      // called only by b, which is indirect-only
		fn("e", 0x140),      // only calls itself
		fn("f", 0x150),      // tail call from a
		fn("m", 0x190),      // called from a runtime routine
		loader.Symbol{name = "__mulhi3", space = avr.PMEM, addr = 0x200, size = 0x10, kind = .Other, global = true},
		loader.Symbol{name = "__tablejump2__", space = avr.PMEM, addr = 0x210, size = 0x10, kind = .Other, global = true},
	)
	branches := [?]Lst_Branch {
		{at = 0x60, mnemonic = .Call, target = 0x100},
		{at = 0x62, mnemonic = .Call, target = 0x200},
		{at = 0x84, mnemonic = .Jmp, target = 0x110},
		{at = 0x112, mnemonic = .Call, target = 0x120},
		{at = 0x142, mnemonic = .Rcall, target = 0x140},
		{at = 0x10e, mnemonic = .Rjmp, target = 0x150},
		{at = 0x152, mnemonic = .Rcall, target = 0xc0},
		{at = 0x204, mnemonic = .Call, target = 0x190},
		{at = 0x10a, mnemonic = .Jmp, target = 0x210}, // a jump, not a call
		{at = 0x300, mnemonic = .Call, target = 0x1234}, // to no truth address
	}
	truth := recall_truth(&bin, branches[:], {})
	defer recall_truth_destroy(&truth)
	defer free_all(context.temp_allocator)

	testing.expect(t, truth.has_trampolines)
	testing.expect_value(t, truth.trampolines, [2]u64{0x80, 0x88})
	Want :: struct {
		name:           string,
		direct, called: bool,
	}
	wants := [?]Want {
		{"k", true, true},
		{"a", true, true},
		{"b", false, false},
		{"c", false, true},
		{"e", false, false}, // a self-rcall is no outside call either
		{"f", true, false},
		{"m", true, true},
		{"__mulhi3", false, true}, // direct is for the Function tier only
		{"__tablejump2__", false, false},
	}
	if !testing.expectf(t, len(truth.functions) == len(wants), "%d truth addresses, want %d", len(truth.functions), len(wants)) do return
	for w, i in wants {
		f := truth.functions[i]
		testing.expectf(t, f.name == w.name && f.direct == w.direct && f.called == w.called,
			"%d: %s direct %v called %v, want %s direct %v called %v", i, f.name, f.direct, f.called, w.name, w.direct, w.called)
	}
}

// Real listing lines, a wrapped relative target and malformed input.
@(test)
recall_lst_direct_branches :: proc(t: ^testing.T) {
	text := "arith64-O0.elf:     file format elf32-avr\n\n\nDisassembly of section .text:\n\n" +
		"00000000 <__vectors>:\n" +
		"   0:\t0c 94 7e 00 \tjmp\t0xfc\t; 0xfc <__ctors_end>\n" +
		" 11e:\t0e 94 54 03 \tcall\t0x6a8\t; 0x6a8 <main>\n" +
		" 13e:\t0c 94 00 00 \tjmp\t0\t; 0x0 <__vectors>\n" +
		"  7e:\t02 c0       \trjmp\t.+4      \t; 0x84 <__do_copy_data+0x10>\n" +
		"  88:\td9 f7       \tbrne\t.-10     \t; 0x80 <__do_copy_data+0xc>\n" +
		"  aa:\t00 d0       \trcall\t.+0      \t; 0xac <a16_add_sub+0x6>\n" +
		"  52:\td9 c9       \trjmp\t.-3150   \t; 0xfffff406 <__eeprom_end+0xff7ef406>\n" +
		"  ca:\t6a d9       \trcall\t.-3372   \t; 0xfffff3a0 <__eeprom_end+0xff7ef3a0>\n" +
		"  e0:\t09 95       \ticall\n" +
		"\n00000070 <squares>:\n" +
		"  70:\t02 00 03 00 05 00 07 00 0b 00 0d 00 fd 03 f1 ff     ................\n"
	branches, line, ok := lst_direct_branches(text, 0x2000)
	defer delete(branches)
	want := [?]Lst_Branch {
		{0x0, .Jmp, 0xfc},
		{0x11e, .Call, 0x6a8},
		{0x13e, .Jmp, 0},
		{0x7e, .Rjmp, 0x84},
		{0xaa, .Rcall, 0xac},
		{0x52, .Rjmp, 0x1406}, // 0xfffff406 modulo the 8 KiB flash
		{0xca, .Rcall, 0x13a0},
	}
	testing.expectf(t, ok && line == 0, "failed at line %d", line)
	testing.expectf(t, slice.equal(branches, want[:]), "branches %v, want %v", branches, want)

	bad := [?]string {
		"Disassembly of section .text:\n  7e:\t02 c0       \trjmp\t0x84\n", // not relative
		"Disassembly of section .text:\n  7e:\t02 c0       \trjmp\t.+x\n",
		"Disassembly of section .text:\n 11e:\t0e 94 54 03 \tcall\t.+4\n", // not absolute
		"Disassembly of section .text:\n 11e:\t0e 94 54 03 \tcall\n",
		"Disassembly of section .text:\ngarbage\n",
	}
	for b in bad {
		got, bad_line, bad_ok := lst_direct_branches(b, 0x2000)
		testing.expectf(t, !bad_ok && got == nil && bad_line == 2, "%q: ok %v at line %d", b, bad_ok, bad_line)
	}
	_, _, zero_ok := lst_direct_branches(text, 0)
	testing.expect(t, !zero_ok)
	free_all(context.temp_allocator)
}

// The loader-vs-avr-nm cross-check finds a symbol missing on either side.
@(test)
recall_check_symbols_both_ways :: proc(t: ^testing.T) {
	bin: loader.Binary
	defer loader.binary_destroy(&bin)
	append(&bin.symbols,
		loader.Symbol{name = "main", space = avr.PMEM, addr = 0x100, size = 4, kind = .Function, global = true},
		loader.Symbol{name = "__vector_1", space = avr.PMEM, addr = 0x80, kind = .Other, global = true},
		loader.Symbol{name = "in_a", space = avr.DMEM, addr = 0x100, size = 2, kind = .Object, global = true},
	)
	syms := [?]Corpus_Symbol {
		{0x80, 'W', "__vector_1"},
		{0x100, 'T', "main"},
		{0x21ff, 'W', "__stack"},      // weak absolute: dropped by the loader, not required
		{0x2000, 'A', "__DATA_REGION_LENGTH__"},
		{0x800100, 'D', "in_a"},
	}
	problems := recall_check_symbols(&bin, syms[:])
	testing.expectf(t, problems == nil, "%v", problems)

	syms[1].addr = 0x102 // main moved: missing both ways
	problems = recall_check_symbols(&bin, syms[:])
	defer {
		for p in problems do delete(p)
		delete(problems)
	}
	want := [?]string {
		"main (T) at 0x102 is not a code symbol of the ELF",
		"code symbol main at 0x100 is not in the .sym",
	}
	testing.expectf(t, slice.equal(problems, want[:]), "%v", problems)
}

@(private = "file")
Recall_Truth_Sums :: struct {
	builds:            int,
	functions:         int, // Function-tier addresses
	indirect:          int,
	runtime:           int,
	runtime_called:    int,
	unsized:           int,
	no_trampolines:    int,
}

// The pointer targets of fnptr.c, and the functions that reach them.
@(private = "file")
recall_fnptr_targets := [?]string{"op_add", "op_sub", "op_and", "op_max", "twice", "negate"}
@(private = "file")
recall_fnptr_direct := [?]string{"apply", "apply_unop", "main"}

// The truth of every corpus build: the loader agrees with avr-nm, and the direct
// rule classifies exactly fnptr's pointer targets as indirect-only (decision 2.2).
// When the corpus grows, the guard grows with it.
@(test)
recall_truth_matches_corpus :: proc(t: ^testing.T) {
	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil) do return
	defer virtual.arena_destroy(&arena)
	context.allocator = virtual.arena_allocator(&arena)

	toolchain_text, tok := corpus_read(t, CORPUS_TOOLCHAIN)
	if !tok do return
	skips, sok := corpus_parse_skips(toolchain_text)
	if !testing.expectf(t, sok, "%s: malformed skip line", CORPUS_TOOLCHAIN) do return
	programs, pok := corpus_programs(t)
	if !pok do return

	sums: Recall_Truth_Sums
	for dev in Corpus_Device {
		for program in programs {
			if corpus_is_skipped(skips, dev, program) do continue
			for level in corpus_levels {
				recall_truth_check_build(t, &sums, dev, program, level)
				free_all(context.temp_allocator)
			}
		}
	}
	log.infof("recall truth: %d builds, %d function addresses (%d indirect-only, %d unsized function symbols), %d runtime routines (%d called), %d builds without a trampoline range",
		sums.builds, sums.functions, sums.indirect, sums.unsized, sums.runtime, sums.runtime_called, sums.no_trampolines)
}

@(private = "file")
recall_truth_check_build :: proc(t: ^testing.T, sums: ^Recall_Truth_Sums, dev: Corpus_Device, program, level: string) {
	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil) do return
	defer virtual.arena_destroy(&arena)
	context.allocator = virtual.arena_allocator(&arena)

	mcu := corpus_device_names[dev]
	elf_path := corpus_output_path(dev, program, level, "elf")
	lst_path := corpus_output_path(dev, program, level, "lst")
	sym_path := corpus_output_path(dev, program, level, "sym")
	elf_text, elf_ok := corpus_read(t, elf_path)
	if !elf_ok do return
	lst_text, lst_ok := corpus_read(t, lst_path)
	if !lst_ok do return
	sym_text, sym_ok := corpus_read(t, sym_path)
	if !sym_ok do return

	bin, err := loader.load_elf(transmute([]u8)elf_text, avr.elf_config())
	if !testing.expectf(t, err.kind == .None, "%s: %v", elf_path, err) do return
	syms, bad_line, syms_ok := corpus_parse_sym(sym_text)
	if !testing.expectf(t, syms_ok, "%s:%d: malformed line", sym_path, bad_line) do return
	flash, flash_ok := corpus_symbol_lookup(syms, "__TEXT_REGION_LENGTH__")
	if !testing.expectf(t, flash_ok && flash.addr > 0, "%s has no __TEXT_REGION_LENGTH__", sym_path) do return
	branches, lst_line, branches_ok := lst_direct_branches(lst_text, flash.addr)
	if !testing.expectf(t, branches_ok, "%s:%d: cannot parse the line", lst_path, lst_line) do return
	profile, profile_ok := avr.find_profile(mcu)
	if !testing.expectf(t, profile_ok, "no profile for %s", mcu) do return
	testing.expectf(t, profile.vector_count > 0 && profile.vector_bytes > 0, "%s: the profile has no vector table", mcu)

	problems := recall_check_symbols(&bin, syms)
	testing.expectf(t, len(problems) == 0, "%s: %d symbols differ from %s, first: %s", elf_path, len(problems), sym_path,
		problems[0] if len(problems) > 0 else "")

	truth := recall_truth(&bin, branches, profile)
	sums.builds += 1
	sums.unsized += truth.unsized_functions
	if !truth.has_trampolines do sums.no_trampolines += 1
	for f in truth.functions {
		switch f.tier {
		case .Function:
			sums.functions += 1
			if !f.direct do sums.indirect += 1
		case .Runtime:
			sums.runtime += 1
			if f.called do sums.runtime_called += 1
		}
	}

	// The guard.
	lookup :: proc(truth: ^Recall_Truth, name: string) -> (f: Recall_Truth_Function, ok: bool) {
		for g in truth.functions {
			if g.tier == .Function && g.name == name do return g, true
		}
		return {}, false
	}
	if program == "fnptr" {
		for name in recall_fnptr_targets {
			f, ok := lookup(&truth, name)
			testing.expectf(t, ok && !f.direct, "%s: pointer target %s is %s", elf_path, name, "direct" if ok else "missing")
		}
		for name in recall_fnptr_direct {
			f, ok := lookup(&truth, name)
			testing.expectf(t, ok && f.direct, "%s: %s is %s", elf_path, name, "indirect-only" if ok else "missing")
		}
	}
	for f in truth.functions {
		if f.tier != .Function || f.direct do continue
		expected := program == "fnptr" && slice.contains(recall_fnptr_targets[:], f.name)
		testing.expectf(t, expected, "%s: %s at 0x%x is indirect-only", elf_path, f.name, f.addr)
	}
}
