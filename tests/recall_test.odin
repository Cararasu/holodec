// Tests of the recall evaluation harness (tests/recall.odin): unit tests on
// synthetic symbols and branches, which run everywhere, and the corpus tests,
// which skip when corpus/out is absent.
package tests

import "core:fmt"
import "core:log"
import "core:mem/virtual"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"
import "../src/avr"
import "../src/facts"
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
		{at = 0x154, mnemonic = .Rcall, target = 0x156}, // rcall .+0, twice
		{at = 0x146, mnemonic = .Rcall, target = 0x148},
		{at = 0x154, mnemonic = .Rcall, target = 0x156},
	}
	truth := recall_truth(&bin, branches[:], {})
	defer recall_truth_destroy(&truth)
	defer free_all(context.temp_allocator)

	testing.expect(t, truth.has_trampolines)
	testing.expect_value(t, truth.trampolines, [2]u64{0x80, 0x88})
	testing.expectf(t, slice.equal(truth.next_calls, []u64{0x148, 0x156}), "next calls %v", truth.next_calls)
	want_labels := [?]Recall_Label {
		{0x80, "__trampolines_start"}, {0x88, "__trampolines_end"}, {0xc0, "k"}, {0x100, "a"}, {0x110, "b"},
		{0x120, "c"}, {0x140, "e"}, {0x150, "f"}, {0x190, "m"}, {0x200, "__mulhi3"}, {0x210, "__tablejump2__"},
	}
	testing.expectf(t, slice.equal(truth.labels, want_labels[:]), "labels %v", truth.labels)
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
	next_calls:        int, // targets of an rcall .+0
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
	log.infof("recall truth: %d builds, %d function addresses (%d indirect-only, %d unsized function symbols), %d runtime routines (%d called), %d targets of a call to the next instruction, %d builds without a trampoline range",
		sums.builds, sums.functions, sums.indirect, sums.unsized, sums.runtime, sums.runtime_called, sums.next_calls, sums.no_trampolines)
	// Without any, the check that none of them is an entry (discovery_recall_against_elf_symbols) shows nothing.
	testing.expect(t, sums.next_calls > 0, "no rcall .+0 in the corpus")
}

// The inputs of one corpus build, allocated in context.allocator.
@(private = "file")
Recall_Build_Input :: struct {
	elf_path: string,
	bin:      loader.Binary,
	syms:     []Corpus_Symbol,
	branches: []Lst_Branch,
	profile:  avr.Profile,
}

// Loads the .elf, .sym and .lst of a build and the device profile; failures are
// reported through the test.
@(private = "file")
recall_load_build :: proc(t: ^testing.T, dev: Corpus_Device, program, level: string) -> (input: Recall_Build_Input, ok: bool) {
	mcu := corpus_device_names[dev]
	input.elf_path = corpus_output_path(dev, program, level, "elf")
	lst_path := corpus_output_path(dev, program, level, "lst")
	sym_path := corpus_output_path(dev, program, level, "sym")
	elf_text := corpus_read(t, input.elf_path) or_return
	lst_text := corpus_read(t, lst_path) or_return
	sym_text := corpus_read(t, sym_path) or_return

	err: loader.Elf_Error
	input.bin, err = loader.load_elf(transmute([]u8)elf_text, avr.elf_config())
	if !testing.expectf(t, err.kind == .None, "%s: %v", input.elf_path, err) do return input, false
	bad_line: int
	syms_ok: bool
	input.syms, bad_line, syms_ok = corpus_parse_sym(sym_text)
	if !testing.expectf(t, syms_ok, "%s:%d: malformed line", sym_path, bad_line) do return input, false
	flash, flash_ok := corpus_symbol_lookup(input.syms, "__TEXT_REGION_LENGTH__")
	if !testing.expectf(t, flash_ok && flash.addr > 0, "%s has no __TEXT_REGION_LENGTH__", sym_path) do return input, false
	lst_line: int
	branches_ok: bool
	input.branches, lst_line, branches_ok = lst_direct_branches(lst_text, flash.addr)
	if !testing.expectf(t, branches_ok, "%s:%d: cannot parse the line", lst_path, lst_line) do return input, false
	profile_ok: bool
	input.profile, profile_ok = avr.find_profile(mcu)
	if !testing.expectf(t, profile_ok, "no profile for %s", mcu) do return input, false
	testing.expectf(t, input.profile.vector_count > 0 && input.profile.vector_bytes > 0, "%s: the profile has no vector table", mcu)
	return input, true
}

@(private = "file")
recall_truth_check_build :: proc(t: ^testing.T, sums: ^Recall_Truth_Sums, dev: Corpus_Device, program, level: string) {
	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil) do return
	defer virtual.arena_destroy(&arena)
	context.allocator = virtual.arena_allocator(&arena)

	input, loaded := recall_load_build(t, dev, program, level)
	if !loaded do return
	bin, syms, elf_path := &input.bin, input.syms, input.elf_path

	problems := recall_check_symbols(bin, syms)
	testing.expectf(t, len(problems) == 0, "%s: %d symbols differ from its .sym, first: %s", elf_path, len(problems),
		problems[0] if len(problems) > 0 else "")

	truth := recall_truth(bin, input.branches, input.profile)
	sums.builds += 1
	sums.unsized += truth.unsized_functions
	if !truth.has_trampolines do sums.no_trampolines += 1
	sums.next_calls += len(truth.next_calls)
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

// Decision 2.6: every bucket, in priority order, and the miss split. Each pair of
// neighbouring rules that can overlap (all but Function/Runtime and Inside/Outside) has
// an entry that matches both, so moving any one rule changes the counts.
@(test)
recall_score_buckets_in_priority_order :: proc(t: ^testing.T) {
	truth := Recall_Truth {
		functions = []Recall_Truth_Function {
			{addr = 0x8, size = 4, name = "vec_fn", tier = .Function, direct = true}, // also a vector slot
			{addr = 0x10, size = 8, name = "vec_body", tier = .Function, direct = true}, // the slot 0x14 is inside it
			{addr = 0x18, size = 4, name = "vec_rt", tier = .Runtime}, // a runtime routine at a vector slot
			{addr = 0x38, size = 8, name = "t_rt", tier = .Runtime}, // 0x3c is inside it and the trampolines
			{addr = 0x100, size = 0x20, name = "f1", tier = .Function, direct = true},
			{addr = 0x140, size = 0x10, name = "f2", tier = .Function, direct = true},
			{addr = 0x160, size = 0x10, name = "f3", tier = .Function, direct = true},
			{addr = 0x180, size = 0x10, name = "f4", tier = .Function},
			{addr = 0x200, size = 0x10, name = "r1", tier = .Runtime, called = true},
			{addr = 0x220, size = 0x10, name = "r2", tier = .Runtime, called = true},
			{addr = 0x240, size = 0x10, name = "r3", tier = .Runtime},
		},
		trampolines = {0x30, 0x40},
		has_trampolines = true,
		vector_bytes = 4,
		vector_count = 8,
		entry_points = []u64{0x30, 0x40}, // 0x30 is in the trampolines too
		next_calls = []u64{0x34, 0x10a}, // 0x34 is in the trampolines too
		labels = []Recall_Label{{0, "__vectors"}, {0x8, "vec_fn"}, {0x30, "__trampolines_start"}, {0x100, "f1"}, {0x300, "__bad_interrupt"}},
	}
	// Built in reverse order: the result comes out sorted anyway.
	found := []Found_Function{{entry = 0x302}, {entry = 0x204}, {entry = 0x200}, {entry = 0x110}, {entry = 0x10a},
		{entry = 0x100}, {entry = 0x40}, {entry = 0x3c}, {entry = 0x34}, {entry = 0x32}, {entry = 0x30},
		{entry = 0x18}, {entry = 0x14}, {entry = 0x10}, {entry = 0x8}, {entry = 0x4}, {entry = 0}}
	r := recall_score(&truth, found, []u64{0x140, 0}, nil, context.temp_allocator)
	defer free_all(context.temp_allocator)

	want_counts := Recall_Counts {
		builds = 1,
		functions = 5,
		indirect = 1,
		found = 3,
		block_only = 1,
		unreached = 1,
		runtime_called = 2,
		runtime_called_found = 1,
		runtime_other = 3,
		runtime_other_found = 1,
		// Function: 0x8 and 0x10 (vector slots too), 0x100. Runtime: 0x18 (a vector slot
		// too), 0x200. Structural: 0, 0x4, 0x14 (inside vec_body too), the entry points
		// 0x30 (in the trampolines too) and 0x40. Trampoline: 0x32, 0x34 (a call to the
		// next instruction too), 0x3c (inside t_rt too).
		entries = {.Function = 3, .Runtime = 2, .Structural = 5, .Trampoline = 3, .Next_Call = 1, .Inside = 2, .Outside = 1},
	}
	testing.expectf(t, r.counts == want_counts, "counts %v, want %v", r.counts, want_counts)
	want_false := [?]Recall_False_Entry {
		{0x32, .Trampoline, "__trampolines_start", 2},
		{0x34, .Trampoline, "__trampolines_start", 4},
		{0x3c, .Trampoline, "t_rt", 4},
		{0x10a, .Next_Call, "f1", 0xa}, // inside f1 too: the call to the next instruction wins
		{0x110, .Inside, "f1", 0x10},
		{0x204, .Inside, "r1", 4},
		{0x302, .Outside, "__bad_interrupt", 2},
	}
	testing.expectf(t, slice.equal(r.false_entries, want_false[:]), "false %v, want %v", r.false_entries, want_false)
	want_misses := [?]Recall_Miss{{addr = 0x140, name = "f2", block_only = true}, {addr = 0x160, name = "f3"}}
	testing.expectf(t, slice.equal(r.misses, want_misses[:]), "misses %v, want %v", r.misses, want_misses)
	want_indirect := [?]Recall_Label{{0x180, "f4"}}
	testing.expectf(t, slice.equal(r.indirect, want_indirect[:]), "indirect %v, want %v", r.indirect, want_indirect)

	// Without labels an outside entry has no name; its offset is the address.
	empty := Recall_Truth{}
	bucket, name, offset := recall_bucket(&empty, 0x302)
	testing.expect(t, bucket == .Outside && name == "" && offset == 0x302)
	// An exact label hit names the entry with offset 0.
	bucket, name, offset = recall_bucket(&truth, 0x300)
	testing.expect(t, bucket == .Outside && name == "__bad_interrupt" && offset == 0)
}

// The format of the totals line, with the numbers measured in phase 1 (not today's) and with
// nothing.
@(test)
recall_counts_line_format :: proc(t: ^testing.T) {
	sb := strings.builder_make()
	defer strings.builder_destroy(&sb)
	c := Recall_Counts {
		builds = 240,
		functions = 1335,
		indirect = 90,
		found = 1326,
		block_only = 9,
		runtime_called = 328,
		runtime_called_found = 327,
		entries = #partial {.Function = 1326, .Runtime = 327, .Structural = 7840, .Next_Call = 268, .Inside = 45},
	}
	recall_write_counts(&sb, "device", c)
	testing.expect_value(t, strings.to_string(sb),
		"recall device: 240 builds, 1335 non-indirect functions (90 indirect-only left out), 1326 found (99.3%), 9 as block only, 0 unreached; runtime 327/328 called found; precision 84.1% (1653 correct, 313 false, 7840 structural); 0 lift failures")
	strings.builder_reset(&sb)
	recall_write_counts(&sb, "elf", {failed = 3})
	testing.expect_value(t, strings.to_string(sb),
		"recall elf: 0 builds, 0 non-indirect functions (0 indirect-only left out), 0 found (n/a), 0 as block only, 0 unreached; runtime 0/0 called found; precision n/a (0 correct, 0 false, 0 structural); 3 lift failures")
	strings.builder_reset(&sb)
	recall_write_percent(&sb, 1, 3)
	recall_write_percent(&sb, 2, 3)
	recall_write_percent(&sb, 1, 2000) // 0.05% rounds up
	testing.expect_value(t, strings.to_string(sb), "33.3%66.7%0.1%")
}

// Two builds summed per configuration, device and level, and the log they give.
@(test)
recall_aggregates_two_builds :: proc(t: ^testing.T) {
	r1 := Recall_Build_Result {
		config = .Device,
		build = {.Attiny85, "b", 2},
		counts = {builds = 1, functions = 3, indirect = 1, found = 2, block_only = 1, entries = #partial {.Function = 2, .Next_Call = 1}},
		misses = []Recall_Miss{{addr = 0x50, name = "g", block_only = true}},
		false_entries = []Recall_False_Entry{{0x62, .Next_Call, "g", 0x12}},
		indirect = []Recall_Label{{0x90, "h"}},
	}
	r2 := Recall_Build_Result {
		config = .Device,
		build = {.Atmega328p, "a", 0},
		counts = {builds = 1, functions = 3, found = 2, unreached = 1, runtime_called = 1, runtime_called_found = 1, entries = #partial {.Function = 2, .Runtime = 1, .Structural = 5}, failed = 1},
		misses = []Recall_Miss{{addr = 0x70, name = "k", lift_failed = true}},
		failed = []u64{0x70},
	}
	sums: Recall_Sums
	recall_add(&sums, r1)
	recall_add(&sums, r2)
	want_total := Recall_Counts {
		builds = 2,
		functions = 6,
		indirect = 1,
		found = 4,
		block_only = 1,
		unreached = 1,
		runtime_called = 1,
		runtime_called_found = 1,
		entries = #partial {.Function = 4, .Runtime = 1, .Structural = 5, .Next_Call = 1},
		failed = 1,
	}
	testing.expectf(t, sums.total[.Device] == want_total, "total %v, want %v", sums.total[.Device], want_total)
	testing.expect(t, sums.total[.Elf] == {})
	testing.expect(t, sums.device[.Device][.Attiny85] == r1.counts)
	testing.expect(t, sums.device[.Device][.Atmega328p] == r2.counts)
	testing.expect(t, sums.device[.Device][.Atmega2560] == {})
	testing.expect(t, sums.level[.Device][.Attiny85][2] == r1.counts)
	testing.expect(t, sums.level[.Device][.Atmega328p][0] == r2.counts)
	testing.expect(t, sums.level[.Device][.Atmega328p][2] == {})

	results := [?]Recall_Build_Result{r1, r2}
	lines := recall_log_lines(&sums, results[:], context.temp_allocator)
	defer free_all(context.temp_allocator)
	want := [?]string {
		"recall device: 2 builds, 6 non-indirect functions (1 indirect-only left out), 4 found (66.7%), 1 as block only, 1 unreached; runtime 1/1 called found; precision 83.3% (5 correct, 1 false, 5 structural); 1 lift failures",
		"recall device atmega328p: 1 builds, 3 non-indirect functions (0 indirect-only left out), 2 found (66.7%), 0 as block only, 1 unreached; runtime 1/1 called found; precision 100.0% (3 correct, 0 false, 5 structural); 1 lift failures",
		"recall device atmega328p O0: 1 builds, 3 non-indirect functions (0 indirect-only left out), 2 found (66.7%), 0 as block only, 1 unreached; runtime 1/1 called found; precision 100.0% (3 correct, 0 false, 5 structural); 1 lift failures",
		"recall device attiny85: 1 builds, 3 non-indirect functions (1 indirect-only left out), 2 found (66.7%), 1 as block only, 0 unreached; runtime 0/0 called found; precision 66.7% (2 correct, 1 false, 0 structural); 0 lift failures",
		"recall device attiny85 O2: 1 builds, 3 non-indirect functions (1 indirect-only left out), 2 found (66.7%), 1 as block only, 0 unreached; runtime 0/0 called found; precision 66.7% (2 correct, 1 false, 0 structural); 0 lift failures",
		"recall device false entries: 1 (0 trampoline, 1 call to next instruction, 0 inside a function, 0 outside); first: attiny85 b-O2 0x62 call to next instruction (g+0x12)",
		"recall device miss: atmega328p a-O0 0x70 k (unreached, lift failed)",
		"recall device miss: attiny85 b-O2 0x50 g (block only)",
		"recall device lift failure: atmega328p a-O0 0x70",
		"recall elf: 0 builds, 0 non-indirect functions (0 indirect-only left out), 0 found (n/a), 0 as block only, 0 unreached; runtime 0/0 called found; precision n/a (0 correct, 0 false, 0 structural); 0 lift failures",
		"recall elf false entries: 0 (0 trampoline, 0 call to next instruction, 0 inside a function, 0 outside)",
		"recall indirect-only: attiny85 b-O2: h",
	}
	testing.expectf(t, len(lines) == len(want), "%d lines, want %d: %v", len(lines), len(want), lines)
	for i in 0 ..< min(len(lines), len(want)) do testing.expect_value(t, lines[i], want[i])
}

// The Markdown report of two builds in both configurations, given out of order, and
// the report of nothing.
@(test)
recall_report_golden :: proc(t: ^testing.T) {
	a, b := Recall_Build{.Atmega328p, "a", 0}, Recall_Build{.Attiny85, "b", 2}
	indirect := []Recall_Label{{0x90, "h"}, {0x94, "op_add"}}
	results := [?]Recall_Build_Result {
		{
			config = .Elf,
			build = b,
			counts = {builds = 1, functions = 3, indirect = 1, found = 2, block_only = 1, entries = #partial {.Function = 2, .Trampoline = 1, .Inside = 1}},
			misses = []Recall_Miss{{addr = 0x50, name = "g", block_only = true}},
			false_entries = []Recall_False_Entry{{0x40, .Trampoline, "__trampolines_start", 0}, {0x22, .Inside, "__divmodhi4", 4}},
			indirect = indirect,
		},
		{
			config = .Device,
			build = a,
			counts = {builds = 1, functions = 3, found = 2, unreached = 1, runtime_called = 1, runtime_called_found = 1, runtime_other = 2, runtime_other_found = 1,
				entries = #partial {.Function = 2, .Runtime = 2, .Structural = 5}, failed = 1},
			misses = []Recall_Miss{{addr = 0x70, name = "k", lift_failed = true}},
			failed = []u64{0x70},
		},
		{
			config = .Device,
			build = b,
			counts = {builds = 1, functions = 3, indirect = 1, found = 2, block_only = 1, entries = #partial {.Function = 2, .Next_Call = 1}},
			misses = []Recall_Miss{{addr = 0x50, name = "g", block_only = true}},
			false_entries = []Recall_False_Entry{{0x62, .Next_Call, "g", 0x12}},
			indirect = indirect,
		},
		{
			config = .Elf,
			build = a,
			counts = {builds = 1, functions = 3, found = 3, entries = #partial {.Function = 3, .Structural = 5, .Outside = 1}},
			false_entries = []Recall_False_Entry{{0x302, .Outside, "", 0x302}},
		},
	}
	sums: Recall_Sums
	for r in results do recall_add(&sums, r)
	sb := strings.builder_make()
	defer strings.builder_destroy(&sb)
	recall_write_report(&sb, &sums, results[:])
	want := "# Function-entry recall\n\n" +
		"Discovery and function analysis without symbol seeds, scored against the ELF function symbols of the corpus (`tests/recall_test.odin`). Entries guessed from tail calls count as found. Recall counts the non-indirect functions; precision leaves out the structural entries (the entry point, 0, the real vector slots).\n" +
		"\n## Totals\n\n" +
		"| configuration | scope | builds | non-indirect functions | found | recall | block only | unreached | indirect-only | runtime called found | runtime not called found | precision | correct | false | structural | lift failures |\n" +
		"|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n" +
		"| device | all | 2 | 6 | 4 | 66.7% | 1 | 1 | 1 | 1/1 | 1/2 | 85.7% | 6 | 1 | 5 | 1 |\n" +
		"| device | atmega328p | 1 | 3 | 2 | 66.7% | 0 | 1 | 0 | 1/1 | 1/2 | 100.0% | 4 | 0 | 5 | 1 |\n" +
		"| device | attiny85 | 1 | 3 | 2 | 66.7% | 1 | 0 | 1 | 0/0 | 0/0 | 66.7% | 2 | 1 | 0 | 0 |\n" +
		"| elf | all | 2 | 6 | 5 | 83.3% | 1 | 0 | 1 | 0/0 | 0/0 | 62.5% | 5 | 3 | 5 | 0 |\n" +
		"| elf | atmega328p | 1 | 3 | 3 | 100.0% | 0 | 0 | 0 | 0/0 | 0/0 | 75.0% | 3 | 1 | 5 | 0 |\n" +
		"| elf | attiny85 | 1 | 3 | 2 | 66.7% | 1 | 0 | 1 | 0/0 | 0/0 | 50.0% | 2 | 2 | 0 | 0 |\n" +
		"\n## Recall by device and level: device\n\n" +
		"| device | O0 | O1 | O2 | O3 | Os |\n" +
		"|---|---:|---:|---:|---:|---:|\n" +
		"| atmega328p | 2/3 (66.7%) | | | | |\n" +
		"| attiny85 | | | 2/3 (66.7%) | | |\n" +
		"\n## Recall by device and level: elf\n\n" +
		"| device | O0 | O1 | O2 | O3 | Os |\n" +
		"|---|---:|---:|---:|---:|---:|\n" +
		"| atmega328p | 3/3 (100.0%) | | | | |\n" +
		"| attiny85 | | | 2/3 (66.7%) | | |\n" +
		"\n## False entries by bucket\n\n" +
		"| configuration | trampoline | call to next instruction | inside a function | outside | total |\n" +
		"|---|---:|---:|---:|---:|---:|\n" +
		"| device | 0 | 1 | 0 | 0 | 1 |\n" +
		"| elf | 1 | 0 | 1 | 1 | 3 |\n" +
		"\n## Misses\n\n" +
		"| configuration | build | address | function | kind |\n" +
		"|---|---|---:|---|---|\n" +
		"| device | atmega328p a-O0 | 0x70 | `k` | unreached, lift failed |\n" +
		"| device | attiny85 b-O2 | 0x50 | `g` | block only |\n" +
		"| elf | attiny85 b-O2 | 0x50 | `g` | block only |\n" +
		"\n## Lift failures\n\n" +
		"| configuration | build | address |\n" +
		"|---|---|---:|\n" +
		"| device | atmega328p a-O0 | 0x70 |\n" +
		"\n## Indirect-only functions\n\n" +
		"| build | functions |\n" +
		"|---|---|\n" +
		"| attiny85 b-O2 | `h`, `op_add` |\n" +
		"\n## False entries\n\n" +
		"| configuration | build | address | bucket | at |\n" +
		"|---|---|---:|---|---|\n" +
		"| device | attiny85 b-O2 | 0x62 | call to next instruction | `g+0x12` |\n" +
		"| elf | atmega328p a-O0 | 0x302 | outside | - |\n" +
		"| elf | attiny85 b-O2 | 0x22 | inside a function | `__divmodhi4+0x4` |\n" +
		"| elf | attiny85 b-O2 | 0x40 | trampoline | `__trampolines_start` |\n"
	recall_report_expect(t, strings.to_string(sb), want)

	// Nothing measured: n/a instead of a division by zero, and every list says so.
	strings.builder_reset(&sb)
	empty: Recall_Sums
	recall_write_report(&sb, &empty, nil)
	got := strings.to_string(sb)
	testing.expectf(t, strings.contains(got, "| device | all | 0 | 0 | 0 | n/a | 0 | 0 | 0 | 0/0 | 0/0 | n/a | 0 | 0 | 0 | 0 |\n| elf | all |"), "%s", got)
	testing.expectf(t, strings.contains(got, "## Recall by device and level: device\n\n| device | O0 | O1 | O2 | O3 | Os |\n|---|---:|---:|---:|---:|---:|\n\n"), "%s", got)
	sections := [?]string{"Misses", "Lift failures", "Indirect-only functions", "False entries"}
	for section in sections {
		testing.expectf(t, strings.contains(got, fmt.tprintf("\n## %s\n\nNone.\n", section)), "%s: %s", section, got)
	}
	free_all(context.temp_allocator)
}

// Line by line, so a failure names the first differing line.
@(private = "file")
recall_report_expect :: proc(t: ^testing.T, got, want: string) {
	got_lines := strings.split(got, "\n", context.temp_allocator)
	want_lines := strings.split(want, "\n", context.temp_allocator)
	for i in 0 ..< min(len(got_lines), len(want_lines)) {
		if got_lines[i] != want_lines[i] {
			testing.expectf(t, false, "report line %d:\n got %q\nwant %q", i + 1, got_lines[i], want_lines[i])
			return
		}
	}
	testing.expectf(t, len(got_lines) == len(want_lines), "report has %d lines, want %d", len(got_lines), len(want_lines))
}

// The 95% threshold is exact in integers, and an empty denominator fails.
@(test)
recall_threshold_at_exactly_95_percent :: proc(t: ^testing.T) {
	testing.expect(t, recall_meets_threshold({functions = 20, found = 19}))
	testing.expect(t, recall_meets_threshold({functions = 40, found = 38}))
	testing.expect(t, !recall_meets_threshold({functions = 1000, found = 949}))
	testing.expect(t, recall_meets_threshold({functions = 1000, found = 950}))
	testing.expect(t, !recall_meets_threshold({functions = 20, found = 18}))
	testing.expect(t, !recall_meets_threshold({}))
}

// The misses and false entries come out by device, program, level and address, and
// only for the asked configuration, whatever order the results are in.
@(test)
recall_lists_sorted_from_reverse_order :: proc(t: ^testing.T) {
	miss :: proc(addr: u64) -> []Recall_Miss {
		m := make([]Recall_Miss, 1, context.temp_allocator)
		m[0] = {addr = addr, name = "m"}
		return m
	}
	wrong :: proc(addr: u64) -> []Recall_False_Entry {
		e := make([]Recall_False_Entry, 1, context.temp_allocator)
		e[0] = {addr = addr, bucket = .Outside}
		return e
	}
	defer free_all(context.temp_allocator)
	results := [?]Recall_Build_Result {
		{config = .Elf, build = {.Atmega328p, "a", 0}, misses = miss(0x1), false_entries = wrong(0x1)},
		{config = .Device, build = {.Attiny85, "a", 0},
			misses = []Recall_Miss{{addr = 0x20, name = "m"}, {addr = 0x10, name = "m"}},
			false_entries = []Recall_False_Entry{{addr = 0x20, bucket = .Outside}, {addr = 0x10, bucket = .Outside}}},
		{config = .Device, build = {.Atmega328p, "b", 4}, misses = miss(0x30), false_entries = wrong(0x30)},
		{config = .Device, build = {.Atmega328p, "b", 1}, misses = miss(0x40), false_entries = wrong(0x40)},
		{config = .Device, build = {.Atmega328p, "a", 3}, misses = miss(0x50), false_entries = wrong(0x50)},
	}
	Want :: struct {
		build: Recall_Build,
		addr:  u64,
	}
	wants := [?]Want {
		{{.Atmega328p, "a", 3}, 0x50},
		{{.Atmega328p, "b", 1}, 0x40},
		{{.Atmega328p, "b", 4}, 0x30},
		{{.Attiny85, "a", 0}, 0x10},
		{{.Attiny85, "a", 0}, 0x20},
	}
	misses := recall_list_misses(results[:], .Device, context.temp_allocator)
	falses := recall_list_false(results[:], .Device, context.temp_allocator)
	if !testing.expectf(t, len(misses) == len(wants) && len(falses) == len(wants), "%d misses, %d false, want %d", len(misses), len(falses), len(wants)) do return
	for w, i in wants {
		testing.expectf(t, misses[i].build == w.build && misses[i].miss.addr == w.addr, "miss %d: %v", i, misses[i])
		testing.expectf(t, falses[i].build == w.build && falses[i].entry.addr == w.addr, "false %d: %v", i, falses[i])
	}
	elf := recall_list_misses(results[:], .Elf, context.temp_allocator)
	testing.expect(t, len(elf) == 1 && elf[0].miss.addr == 0x1)
}

// The settled decision on a tiny image: function symbols do not seed the eval's
// discovery, and the reset vector is a seed only when the file gives no entry.
@(test)
recall_discover_ignores_symbols :: proc(t: ^testing.T) {
	bin: loader.Binary
	defer loader.binary_destroy(&bin)
	data := make([]u8, 4)
	copy(data, []u8{0x08, 0x95, 0x08, 0x95}) // ret; ret
	loader.add_segment(&bin.memory, loader.Segment{space = avr.PMEM, base = 0, data = data, perms = {.Read, .Exec}})
	append(&bin.symbols,
		loader.Symbol{name = "main", space = avr.PMEM, addr = 0, size = 2, kind = .Function, global = true},
		loader.Symbol{name = "spare", space = avr.PMEM, addr = 2, size = 2, kind = .Function, global = true},
	)

	fns, starts, failed, err := recall_discover(&bin, avr.DEFAULT_CONFIG)
	testing.expect_value(t, err, Recall_Discover_Error.None)
	testing.expectf(t, len(fns) == 1 && fns[0].entry == 0 && slice.equal(fns[0].ranges, [][2]u64{{0, 2}}), "functions %v", fns)
	testing.expectf(t, slice.equal(starts, []u64{0}), "block starts %v", starts)
	testing.expectf(t, len(failed) == 0, "lift failures %v", failed)
	recall_found_destroy(fns)
	delete(starts)
	delete(failed)

	append(&bin.entry_points, 2)
	fns, starts, failed, err = recall_discover(&bin, avr.DEFAULT_CONFIG)
	testing.expect_value(t, err, Recall_Discover_Error.None)
	testing.expectf(t, len(fns) == 1 && fns[0].entry == 2, "functions %v", fns)
	testing.expectf(t, slice.equal(starts, []u64{2}), "block starts %v", starts)
	testing.expectf(t, len(failed) == 0, "lift failures %v", failed)
	recall_found_destroy(fns)
	delete(starts)
	delete(failed)
	free_all(context.temp_allocator)
}

// A function that only a tail call reaches is found through the analysis's guess, and the
// bytes are split there. The guess is a derived fact, which the symbol check lets pass.
@(test)
recall_discover_finds_guessed_entries :: proc(t: ^testing.T) {
	bin: loader.Binary
	defer loader.binary_destroy(&bin)
	words := [?]u16 {
		0xD001, // 0x0  rcall 0x4
		0xCFFF, // 0x2  rjmp 0x2
		0x0000, // 0x4  nop
		0xC001, // 0x6  rjmp 0xa
		0x9508, // 0x8  ret, unreached
		0x0000, // 0xa  nop
		0x9508, // 0xc  ret
	}
	data := make([]u8, 2 * len(words))
	for w, i in words do data[2 * i], data[2 * i + 1] = u8(w), u8(w >> 8)
	loader.add_segment(&bin.memory, loader.Segment{space = avr.PMEM, base = 0, data = data, perms = {.Read, .Exec}})

	fns, starts, failed, err := recall_discover(&bin, avr.DEFAULT_CONFIG)
	defer recall_found_destroy(fns)
	defer delete(starts)
	defer delete(failed)
	testing.expect_value(t, err, Recall_Discover_Error.None)
	want := [?]Found_Function{{0, {{0, 4}}}, {0x4, {{0x4, 0x8}}}, {0xa, {{0xa, 0xe}}}}
	if !testing.expectf(t, len(fns) == len(want), "functions %v, want %v", fns, want) do return
	for w, i in want {
		testing.expectf(t, fns[i].entry == w.entry && slice.equal(fns[i].ranges, w.ranges), "function %d: %v, want %v", i, fns[i], w)
	}
}

// Discovery lists an entry it cannot lift among its functions and in its failures.
// Such an entry has no code, so it is no found function and no scored entry, and every
// failure is counted, so a lifting regression cannot hide behind a full recall.
@(test)
recall_score_leaves_out_lift_failures :: proc(t: ^testing.T) {
	bin: loader.Binary
	defer loader.binary_destroy(&bin)
	data := make([]u8, 2)
	copy(data, []u8{0x08, 0x95}) // ret
	loader.add_segment(&bin.memory, loader.Segment{space = avr.PMEM, base = 0, data = data, perms = {.Read, .Exec}})
	append(&bin.entry_points, 0, 0x10) // 0x10 lies outside the image
	fns, starts, failed, err := recall_discover(&bin, avr.DEFAULT_CONFIG)
	defer recall_found_destroy(fns)
	defer delete(starts)
	defer delete(failed)
	defer free_all(context.temp_allocator)
	testing.expect_value(t, err, Recall_Discover_Error.None)
	testing.expectf(t, len(fns) == 2 && fns[0].entry == 0 && fns[1].entry == 0x10, "functions %v", fns)
	testing.expectf(t, slice.equal(starts, []u64{0}), "block starts %v", starts)
	testing.expectf(t, slice.equal(failed, []u64{0x10}), "lift failures %v", failed)

	truth := Recall_Truth {
		functions = []Recall_Truth_Function {
			{addr = 0, size = 2, name = "main", tier = .Function, direct = true},
			{addr = 0x10, size = 2, name = "lost", tier = .Function, direct = true},
		},
		entry_points = []u64{0, 0x10},
	}
	r := recall_score(&truth, fns, starts, failed, context.temp_allocator)
	want := Recall_Counts{builds = 1, functions = 2, found = 1, unreached = 1, entries = #partial {.Function = 1}, failed = 1,
		// main is exact; both bytes of lost are missed.
		bounds = {builds = 1, compared = 2, exact = 1, non_indirect = 2, non_indirect_exact = 1, discovered = 1, tp = 2, fn = 2}}
	testing.expectf(t, r.counts == want, "counts %v, want %v", r.counts, want)
	want_misses := [?]Recall_Miss{{addr = 0x10, name = "lost", lift_failed = true}}
	testing.expectf(t, slice.equal(r.misses, want_misses[:]), "misses %v", r.misses)

	// Failures that are no entry (a jump target, a runtime routine, junk) count too,
	// each once, and none of them is scored.
	truth.functions = []Recall_Truth_Function {
		{addr = 0x100, size = 4, name = "f", tier = .Function, direct = true},
		{addr = 0x200, size = 4, name = "g", tier = .Function, direct = true},
		{addr = 0x300, size = 4, name = "r", tier = .Runtime, called = true},
	}
	truth.entry_points = nil
	found := []Found_Function{{entry = 0x400}, {entry = 0x300}, {entry = 0x200}, {entry = 0x100}}
	r = recall_score(&truth, found, []u64{0x100}, []u64{0x500, 0x400, 0x300, 0x200, 0x200}, context.temp_allocator)
	want = {builds = 1, functions = 2, found = 1, unreached = 1, runtime_called = 1, entries = #partial {.Function = 1}, failed = 4}
	testing.expectf(t, r.counts == want, "counts %v, want %v", r.counts, want)
	testing.expectf(t, slice.equal(r.failed, []u64{0x200, 0x300, 0x400, 0x500}), "failed %v", r.failed)
	testing.expectf(t, len(r.false_entries) == 0, "false entries %v", r.false_entries)
}

// The invariant of decision 2.3 catches a symbol fact and a named entry, given or derived,
// any input fact that is no seed, and a fact of an unknown producer.
@(test)
recall_seed_invariant :: proc(t: ^testing.T) {
	bin: loader.Binary
	defer loader.binary_destroy(&bin)
	append(&bin.symbols, loader.Symbol{name = "main", space = avr.PMEM, addr = 0x100, size = 2, kind = .Function, global = true})
	append(&bin.entry_points, 0)

	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	_, err := facts.add_entry_points(&fs, &bin)
	testing.expect_value(t, err, facts.Error.None)
	_, err = facts.add_reset_vector(&fs, 0)
	testing.expect_value(t, err, facts.Error.None)
	testing.expect(t, recall_facts_without_symbols(&fs, 2))
	testing.expect(t, !recall_facts_without_symbols(&fs, 1)) // one more than was seeded

	// Derived facts pass if their producer is known, and do not count as seeds.
	producer := facts.new_producer(&fs)
	key := facts.make_key(.Function_Entry, facts.code(0x200))
	_, err = facts.add(&fs, key, facts.Entry_Info{is_entry = true}, .Heuristic, "tail call from 0x0104", producer)
	testing.expect_value(t, err, facts.Error.None)
	testing.expect(t, recall_facts_without_symbols(&fs, 2, producer))
	testing.expect(t, !recall_facts_without_symbols(&fs, 2))
	derived: facts.Fact_Id
	derived, err = facts.add(&fs, key, facts.Entry_Info{is_entry = true, name = "main"}, .Heuristic, "", producer)
	testing.expect_value(t, err, facts.Error.None)
	testing.expect(t, !recall_facts_without_symbols(&fs, 2, producer))
	testing.expect_value(t, facts.retract(&fs, derived), facts.Error.None)
	_, err = facts.add_symbols(&fs, &bin, avr.PMEM)
	testing.expect_value(t, err, facts.Error.None)
	testing.expect(t, !recall_facts_without_symbols(&fs, 3, producer)) // three input facts, one a symbol

	// An unnamed entry that is no seed: from the user, or a No_Return fact.
	other: facts.Store
	facts.store_init(&other)
	defer facts.store_destroy(&other)
	_, err = facts.add(&other, facts.make_key(.Function_Entry, facts.code(0x100)), facts.Entry_Info{is_entry = true}, .User, "command line")
	testing.expect_value(t, err, facts.Error.None)
	testing.expect(t, !recall_facts_without_symbols(&other, 1))

	named: facts.Store
	facts.store_init(&named)
	defer facts.store_destroy(&named)
	_, err = facts.add(&named, facts.make_key(.Function_Entry, facts.code(0x100)), facts.Entry_Info{is_entry = true, name = "main"}, .User, "command line")
	testing.expect_value(t, err, facts.Error.None)
	testing.expect(t, !recall_facts_without_symbols(&named, 1))
}

// The function that may have other bytes than its symbol: `dense` in switch_dense. Its symbol has the jump table in it,
// which is no code, and `dense` contains __tablejump2__. On the attiny85 the table is code, but at -O0 the cases are reached by
// `push; push; ret`, which nobody follows.
@(private = "file")
recall_may_differ :: proc(build: Recall_Build, name: string) -> bool {
	if build.program != "switch_dense" || name != "dense" do return false
	return build.device != .Attiny85 || corpus_levels[build.level] == "O0"
}

// The phase 1 exit (decisions 2.3-2.7): discovery without the symbols, scored against
// the truth of every corpus build in both configurations, the .hex check, and the
// thresholds. And that of 2.2: the boundaries of the found functions.
@(test)
discovery_recall_against_elf_symbols :: proc(t: ^testing.T) {
	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	start := time.tick_now()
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

	sums: Recall_Sums
	results := make([dynamic]Recall_Build_Result)
	builds, hex_same := 0, 0
	for dev in Corpus_Device {
		for program in programs {
			if corpus_is_skipped(skips, dev, program) do continue
			for _, level in corpus_levels {
				builds += 1
				if recall_eval_build(t, &sums, &results, {dev, program, level}) do hex_same += 1
				free_all(context.temp_allocator)
			}
		}
	}

	for line in recall_log_lines(&sums, results[:]) do log.info(line)
	log.infof("recall: .hex matches .elf without symbols in %d builds", hex_same)
	// Before the thresholds, so a failing run still leaves the report (CI uploads it).
	// The directory must exist: the test creates none.
	if path, found := os.lookup_env(RECALL_REPORT_ENV, context.allocator); found && path != "" {
		sb := strings.builder_make()
		recall_write_report(&sb, &sums, results[:])
		werr := os.write_entire_file(path, strings.to_string(sb))
		if testing.expectf(t, werr == nil, "%s=%s: cannot write the recall report: %v", RECALL_REPORT_ENV, path, werr) {
			log.infof("recall: report written to %s", path)
		}
	}
	testing.expectf(t, hex_same == builds, ".hex and .elf without symbols differ in %d of %d builds", builds - hex_same, builds)
	for config in Recall_Config {
		name := recall_config_names[config]
		c := sums.total[config]
		testing.expectf(t, c.builds == builds, "recall %s: %d of %d builds scored", name, c.builds, builds)
		testing.expectf(t, recall_meets_threshold(c), "recall %s: %d of %d found, below 95%%", name, c.found, c.functions)
		// A lift failure would hide a function's code from every later layer, even when
		// its entry still counts as listed.
		testing.expectf(t, c.failed == 0, "recall %s: %d addresses could not be lifted", name, c.failed)
		// avr-gcc's stack allocation is straight-line code, no function.
		testing.expectf(t, c.entries[.Next_Call] == 0, "recall %s: %d entries from a call to the next instruction", name, c.entries[.Next_Call])
		testing.expectf(t, c.bounds.builds == builds, "recall %s: boundaries measured in %d of %d builds", name, c.bounds.builds, builds)
		testing.expectf(t, recall_bounds_meets_threshold(c.bounds), "recall %s: boundaries of %d of %d functions exact, below 95%%", name, c.bounds.non_indirect_exact, c.bounds.non_indirect)
		for dev in Corpus_Device {
			d := sums.device[config][dev]
			if d.builds == 0 do continue // every program skipped on this device
			testing.expectf(t, recall_meets_threshold(d), "recall %s %s: %d of %d found, below 95%%", name, corpus_device_names[dev], d.found, d.functions)
			testing.expectf(t, recall_bounds_meets_threshold(d.bounds), "recall %s %s: boundaries of %d of %d functions exact, below 95%%",
				name, corpus_device_names[dev], d.bounds.non_indirect_exact, d.bounds.non_indirect)
		}
	}
	log.infof("recall: %d builds evaluated in %.2f s", builds, time.duration_seconds(time.tick_since(start)))
}

// Scores one build in both configurations into `sums` and `results` (which live in
// the caller's allocator), and checks that its .hex gives the same discovery as the
// .elf without symbols under the device configuration. Returns that check.
@(private = "file")
recall_eval_build :: proc(t: ^testing.T, sums: ^Recall_Sums, results: ^[dynamic]Recall_Build_Result, build: Recall_Build) -> (hex_same: bool) {
	outer := context.allocator
	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil) do return false
	defer virtual.arena_destroy(&arena)
	context.allocator = virtual.arena_allocator(&arena)

	level := corpus_levels[build.level]
	mcu := corpus_device_names[build.device]
	input, loaded := recall_load_build(t, build.device, build.program, level)
	if !loaded do return false
	truth := recall_truth(&input.bin, input.branches, input.profile)

	elf_fns: []Found_Function
	elf_starts, elf_failed: []u64
	for config in Recall_Config {
		name := recall_config_names[config]
		cfg, note, cfg_ok := avr.resolve_config(mcu if config == .Device else "", input.bin.elf.flags, {})
		if !testing.expectf(t, cfg_ok, "%s, %s configuration: %s", input.elf_path, name, note) do return false
		fns, starts, failed, err := recall_discover(&input.bin, cfg)
		if !testing.expectf(t, err == .None, "%s, %s configuration: %v", input.elf_path, name, err) do return false
		// Only what cannot be lifted has no bytes.
		for f in fns {
			_, lift_failed := slice.binary_search(failed, f.entry)
			testing.expectf(t, (len(f.ranges) == 0) == lift_failed, "%s, %s configuration: the function at 0x%x has the ranges %v", input.elf_path, name, f.entry, f.ranges)
		}
		r := recall_score(&truth, fns, starts, failed, outer)
		r.config, r.build = config, build
		recall_add(sums, r)
		append(results, r)
		// A few functions can go wrong without missing the 95%: all of the corpus that need the
		// split at a tail call are only 18. A miss is one with no right byte.
		wrong := make([dynamic]Recall_Label, context.temp_allocator)
		for m in r.misses do append(&wrong, Recall_Label{m.addr, m.name})
		for e in r.bounds_errors {
			i, _ := recall_truth_find(&truth, e.addr)
			if truth.functions[i].tier == .Function && truth.functions[i].direct do append(&wrong, Recall_Label{e.addr, e.name})
		}
		for w in wrong {
			testing.expectf(t, recall_may_differ(build, w.name), "%s, %s configuration: %s at 0x%x does not have the bytes of its symbol; the recall report lists the bytes",
				input.elf_path, name, w.name, w.addr)
		}
		if config == .Device do elf_fns, elf_starts, elf_failed = fns, starts, failed
	}

	hex_path := corpus_output_path(build.device, build.program, level, "hex")
	hex_text, hex_ok := corpus_read(t, hex_path)
	if !hex_ok do return false
	hex_bin, hex_err := loader.load_ihex(hex_text, avr.PMEM, {.Read, .Exec})
	if !testing.expectf(t, hex_err.kind == .None, "%s: %v", hex_path, hex_err) do return false
	cfg, note, cfg_ok := avr.resolve_config(mcu, nil, {})
	if !testing.expectf(t, cfg_ok, "%s: %s", hex_path, note) do return false
	hex_fns, hex_starts, hex_failed, err := recall_discover(&hex_bin, cfg)
	if !testing.expectf(t, err == .None, "%s: %v", hex_path, err) do return false

	if diff := recall_discovery_difference(elf_fns, elf_starts, elf_failed, hex_fns, hex_starts, hex_failed); diff != "" {
		testing.expectf(t, false, "%s differs from %s without symbols: %s", hex_path, input.elf_path, diff)
		return false
	}
	return true
}

// "" when both discoveries have the same functions (entries and bytes), block starts and
// lift failures (all sorted), else the first difference, in context.temp_allocator.
@(private = "file")
recall_discovery_difference :: proc(a_fns: []Found_Function, a_starts, a_failed: []u64, b_fns: []Found_Function, b_starts, b_failed: []u64) -> string {
	a_entries := make([]u64, len(a_fns), context.temp_allocator)
	b_entries := make([]u64, len(b_fns), context.temp_allocator)
	for f, i in a_fns do a_entries[i] = f.entry
	for f, i in b_fns do b_entries[i] = f.entry
	first :: proc(what: string, a, b: []u64) -> string {
		for i in 0 ..< max(len(a), len(b)) {
			x, y: Maybe(u64)
			if i < len(a) do x = a[i]
			if i < len(b) do y = b[i]
			if x != y do return fmt.tprintf("%s %d: %v vs %v (%d vs %d)", what, i, x, y, len(a), len(b))
		}
		return ""
	}
	if d := first("entry", a_entries, b_entries); d != "" do return d
	for f, i in a_fns {
		if !slice.equal(f.ranges, b_fns[i].ranges) do return fmt.tprintf("bytes of 0x%x: %v vs %v", f.entry, f.ranges, b_fns[i].ranges)
	}
	if d := first("block start", a_starts, b_starts); d != "" do return d
	return first("lift failure", a_failed, b_failed)
}
