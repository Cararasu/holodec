package tests

import "core:fmt"
import "core:log"
import "core:math/rand"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"
import "../src/facts"
import "../src/functions"
import "../src/session"
import "../src/simplify"
import "../src/ssa"
import "../src/tables"

// Package simplify on real programs: the simplified form of every function beside the plain one, see two_forms.odin.
// Whole programs in simplified forms against the flat IR are in ssa_call_test.odin and ssa_interp_test.odin.

@(test)
simplify_media_unit_fw :: proc(t: ^testing.T) {
	f: Fixture
	defer fixture_destroy(&f)
	if !testing.expect(t, fixture_init_hex(&f, MEDIA_UNIT_FW)) do return
	walk: Two_Forms_Walk
	shrunk: Shrunk
	testing.expect_value(t, simplify_program(t, &f, "media_unit_fw.hex", 5, 40, 300, &walk, &shrunk), 199)
	expect_walk(t, "media_unit_fw.hex", walk)
	expect_shrunk(t, "media_unit_fw.hex", shrunk, 74.7)
	free_all(context.temp_allocator)
}

// One test per device, so that they run beside each other.
@(test)
simplify_the_corpus_atmega328p :: proc(t: ^testing.T) { simplify_corpus(t, .Atmega328p) }
@(test)
simplify_the_corpus_atmega2560 :: proc(t: ^testing.T) { simplify_corpus(t, .Atmega2560) }
@(test)
simplify_the_corpus_attiny85 :: proc(t: ^testing.T) { simplify_corpus(t, .Attiny85) }

// Of the device that this thread is at.
@(private = "file", thread_local)
corpus_walk: Two_Forms_Walk
@(private = "file", thread_local)
corpus_shrunk: Shrunk

@(private = "file")
simplify_corpus :: proc(t: ^testing.T, dev: Corpus_Device) {
	most := [Corpus_Device]f64{.Atmega328p = 87, .Atmega2560 = 91.3, .Attiny85 = 84.5}
	corpus_walk, corpus_shrunk = {}, {}
	for_each_corpus_build(t, dev, proc(t: ^testing.T, x: ^Fixture, name: string) -> int { return simplify_program(t, x, name, 1, 50, 30, &corpus_walk, &corpus_shrunk) })
	if corpus_walk.reachable == 0 do return // there is no corpus
	expect_walk(t, corpus_device_names[dev], corpus_walk)
	expect_shrunk(t, corpus_device_names[dev], corpus_shrunk, most[dev])
}

// How much smaller the simplified forms are.
@(private = "file")
Shrunk :: struct {
	values: [Ssa_Version]int, // phis and values of blocks
	stats:  simplify.Stats,
}

@(private = "file")
expect_shrunk :: proc(t: ^testing.T, name: string, x: Shrunk, at_most: f64, loc := #caller_location) {
	percent := 100 * f64(x.values[.Simplified]) / f64(x.values[.Plain])
	log.infof("%s: %d phis and values in the simplified forms, %d in the plain ones (%.1f%%); %d were not used; rules applied %v, parts not joined %v", name, x.values[.Simplified], x.values[.Plain], percent, x.stats.unused, x.stats.applied, x.stats.not_joined)
	testing.expectf(t, percent <= at_most, "%s: the simplified forms have %.1f%% of the values", name, percent, loc = loc)
}

// tools/oracle/ci_check_log.sh looks for this line.
@(private = "file")
expect_walk :: proc(t: ^testing.T, name: string, w: Two_Forms_Walk) {
	log.infof("%s: random paths through both SSA forms: %d of %d blocks reached (%.1f%%), %d values", name, w.reached, w.reachable, 100 * f64(w.reached) / f64(max(w.reachable, 1)), w.values)
	testing.expectf(t, 100 * w.reached >= 95 * w.reachable, "%s: random paths reached only %d of %d blocks", name, w.reached, w.reachable)
}

// Compares both forms of every function of a program, along `paths` random paths and in runs from `states` random states, in
// which it calls the others. The runs must come to at least `min_reached` percent of the blocks.
@(private = "file")
simplify_program :: proc(t: ^testing.T, x: ^Fixture, name: string, states, min_reached, paths: int, walk: ^Two_Forms_Walk, shrunk: ^Shrunk) -> (count: int) {
	testing.set_fail_timeout(t, 120 * time.Second)
	random := rand.create(20261229)
	context.random_generator = rand.default_random_generator(&random)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	testing.expect_value(t, session.add_seeds(&fs, &x.bin, &x.cfg), facts.Error.None)
	a: functions.Analysis
	functions.analysis_init(&a, &fs)
	defer functions.analysis_destroy(&a)
	jump_tables: tables.Updater
	tables.updater_init(&jump_tables, &fs)
	err := tables.update(&jump_tables, &a, &x.store, &fs)
	if !testing.expectf(t, err.kind == .None, "%s: %v", name, err) do return

	forms: [Ssa_Version]Ssa_Functions
	for &form, version in forms do form = {s = &x.store, fns = &a.fns, version = version}
	defer for &form in forms do ssa_functions_destroy(&form)
	pair := Two_Forms{forms = &forms}
	defer two_forms_destroy(&pair)

	values: [Ssa_Version]int
	blocks := 0
	for &fn in a.fns.list {
		_, difference := two_forms_checks(&pair, fn.entry)
		if !testing.expectf(t, difference == "", "%s, 0x%x: %s", name, fn.entry, difference) do return
		simplified := forms[.Simplified].built[fn.entry]
		difference = compare_origins(forms[.Plain].built[fn.entry], simplified)
		if !testing.expectf(t, difference == "", "%s, 0x%x: %s", name, fn.entry, difference) do return
		invalid := ssa.validate(simplified)
		if invalid.kind == .None do invalid = ssa.validate_places(simplified, &x.store, &fn)
		if !testing.expectf(t, invalid.kind == .None, "%s, 0x%x: %v", name, fn.entry, invalid) do return
		for form, version in forms do for b in form.built[fn.entry].blocks do values[version] += len(b.phis) + len(b.values)
		difference = walk_two_forms(&pair, walk, fn.entry, paths, 100)
		if !testing.expectf(t, difference == "", "%s: %s", name, difference) do return
		blocks += len(simplified.blocks)
		count += 1
	}
	for form in forms do testing.expect_value(t, form.failed, 0)
	testing.expectf(t, values[.Simplified] < values[.Plain], "%s: %v", name, values)
	for n, version in values do shrunk.values[version] += n
	shrunk.stats.unused += forms[.Simplified].stats.unused
	for n, rule in forms[.Simplified].stats.applied do shrunk.stats.applied[rule] += n
	for n, why in forms[.Simplified].stats.not_joined do shrunk.stats.not_joined[why] += n

	memory: Avr_Memory
	defer x.m.backing_user = nil
	ends: [ssa.Run_End]int
	for &fn in a.fns.list do for _ in 0 ..< states {
		stop := random_avr_call(x, &memory)
		r, difference := run_two_forms(&pair, &x.m, fn.entry, stop, 2000)
		if !testing.expectf(t, difference == "", "%s: %s", name, difference) do return
		ends[r.end] += 1
	}
	// What the runs came to is what they have compared.
	testing.expectf(t, 100 * len(pair.reached) >= min_reached * blocks, "%s: the runs came to only %d of %d blocks", name, len(pair.reached), blocks)
	for n, kind in pair.compared do testing.expectf(t, n > 100, "%s: only %d of %v compared", name, n, kind)
	if states > 1 do log.infof("%s: phis and values %v, ends %v, %d of %d blocks reached, compared %v", name, values, ends, len(pair.reached), blocks, pair.compared)
	return
}

// The loop of `fibonacci` in fibseq.elf with numbers of four bytes, of which the registers of the sum are pieces. Two of the numbers become
// each other: only the concats of the sum say that their bytes belong together.
@(private = "file")
FIBONACCI_LOOP :: `
b2:  0x0058  from b1
  t12:16 = concat 0x1, r1.0
  t13:24 = concat t12, r1.0
  t14:32 = concat t13, r1.0
  t15:16 = concat 0x2, r1.0
  t16:24 = concat t15, r1.0
  t17:32 = concat t16, r1.0
  goto b3
b3:  0x0076  from b2, b4
  t18:32 = phi  b2: t14, b4: t21
  t19:32 = phi  b2: t17, b4: t22
  t20:32 = phi  b2: t6, b4: t18
  t21:32 = add t20, t18
  r16.1  = t21[0:8]
  r17.1  = t21[8:8]
  r18.1  = t21[16:8]
  r19.1  = t21[24:8]
  t22:32 = add t19, 0x1
  t23:32 = sub t22, t5
  zf.2   = eq t23, 0x0
  if zf.2 goto b7 else b4
b4:  0x009a  from b3
  goto b3
`

@(test)
simplify_fibonacci_text :: proc(t: ^testing.T) {
	f: Fixture
	defer fixture_destroy(&f)
	if !testing.expect(t, fixture_init_elf(&f, #load("../workingdir/fibseq.elf"))) do return
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	entries := make(map[u64]bool, context.temp_allocator)
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	fn := functions.build(&f.store, &fs, FIB_ENTRY, entries, &rs)
	fn.reads = rs
	defer functions.function_destroy(&fn)
	form, _ := ssa.build(&f.store, &fn)
	defer ssa.destroy(form)
	simplify.simplify(form)
	sb := strings.builder_make(context.temp_allocator)
	ssa.write_function(&sb, form)
	text := strings.to_string(sb)
	from, to := max(strings.index(text, "b2:  "), 0), max(strings.index(text, "b5:  "), 0)
	want, _ := strings.replace_all(FIBONACCI_LOOP, "\r\n", "\n", context.temp_allocator) // a checkout can have CRLF
	testing.expect(t, from < to && text[from:to] == want[1:], text)
	free_all(context.temp_allocator)
}

// Functions of media_unit_fw.hex that do not write r28 and r29, or not on the way to some of their calls, but have joined phis of them.
@(test)
simplify_untouched_registers :: proc(t: ^testing.T) {
	x: Fixture
	defer fixture_destroy(&x)
	if !testing.expect(t, fixture_init_hex(&x, MEDIA_UNIT_FW)) do return
	expect_same_listed(t, &x, {0x8da, 0xa08, 0xd14, 0x2b84})
}

// If the branch is not taken, r25 to r27 get what they have already, minus 0 and a carry that is always 0. r26 and r27 are
// the address of a load, which is bits 8 to 23 of a concat of r25, r26 and r27 on that way.
@(test)
simplify_untouched_address :: proc(t: ^testing.T) {
	words := [?]u16{
		0x3080, // cpi r24, 0
		0xF01E, // brts over the next three
		0x4090, // sbci r25, 0
		0x40A0, // sbci r26, 0
		0x40B0, // sbci r27, 0
		0x900C, // ld r0, X
		0xD001, // rcall the last one
		0x9508, // ret
		0x9508, // ret
	}
	data := make([]u8, 2 * len(words))
	for w, i in words do data[2 * i], data[2 * i + 1] = u8(w), u8(w >> 8)
	x: Fixture
	defer fixture_destroy(&x)
	fixture_init_bytes(&x, data, 0)
	expect_same_listed(t, &x, {0}, "call r0 sp\nreturn\n")
}

// Calls and exits of these functions list the same registers with and without joined phis, which each of them has.
// `want`: for the last one, if it is not "".
@(private = "file")
expect_same_listed :: proc(t: ^testing.T, x: ^Fixture, entries: []u64, want := "") {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	testing.expect_value(t, session.add_seeds(&fs, &x.bin, &x.cfg), facts.Error.None)
	a: functions.Analysis
	functions.analysis_init(&a, &fs)
	defer functions.analysis_destroy(&a)
	jump_tables: tables.Updater
	tables.updater_init(&jump_tables, &fs)
	err := tables.update(&jump_tables, &a, &x.store, &fs)
	if !testing.expectf(t, err.kind == .None, "%v", err) do return
	found := 0
	for &fn in a.fns.list {
		if !slice.contains(entries, fn.entry) do continue
		found += 1
		listed: [2]string
		for &list, join in listed {
			form, _ := ssa.build(&x.store, &fn)
			defer ssa.destroy(form)
			stats, _ := simplify.simplify(form, rules = join == 1 ? ~{} : ~{.Join_Phis})
			testing.expectf(t, (stats.applied[.Join_Phis] > 0) == (join == 1), "0x%x: %v", fn.entry, stats)
			list = listed_registers(form)
		}
		testing.expectf(t, listed[0] == listed[1], "0x%x:\n%s\nand with joined phis\n%s", fn.entry, listed[0], listed[1])
		testing.expectf(t, want == "" || listed[1] == want, "0x%x:\n%s", fn.entry, listed[1])
	}
	testing.expect_value(t, found, len(entries))
	free_all(context.temp_allocator)
}

// Without memory it says so, leaves nothing behind, and the form is still a right one.
@(test)
simplify_out_of_memory :: proc(t: ^testing.T) {
	f: Fixture
	defer fixture_destroy(&f)
	if !testing.expect(t, fixture_init_hex(&f, FIBSEQ_HEX)) do return
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	entries := make(map[u64]bool, context.temp_allocator)
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	fn := functions.build(&f.store, &fs, FIB_ENTRY, entries, &rs)
	fn.reads = rs
	defer functions.function_destroy(&fn)
	for fail_at := 1; ; fail_at += 1 {
		forms: [Ssa_Version]^ssa.Function
		defer for form in forms do ssa.destroy(form)
		for &form in forms do form, _ = ssa.build(&f.store, &fn)
		failing := Failing_Allocator{backing = context.allocator, fail_at = fail_at}
		// All memory comes from the allocator that it is given, and none from those of the context.
		others := [2]Failing_Allocator{{backing = context.allocator}, {backing = context.temp_allocator}}
		stats: simplify.Stats
		err: ssa.Edit_Error
		{
			context.allocator, context.temp_allocator = {failing_allocator_proc, &others[0]}, {failing_allocator_proc, &others[1]}
			stats, err = simplify.simplify(forms[.Simplified], {failing_allocator_proc, &failing})
		}
		testing.expect(t, others[0].calls == 0 && others[1].calls == 0, fmt.tprint(fail_at, others))
		testing.expect(t, failing.alive == 0 && forms[.Simplified].edit == nil, fmt.tprint(fail_at))
		testing.expect_value(t, ssa.validate(forms[.Simplified]).kind, ssa.Invalid_Kind.None)
		_, difference := same_effects(forms[.Plain], forms[.Simplified], context.temp_allocator)
		if difference == "" do difference = compare_origins(forms[.Plain], forms[.Simplified])
		testing.expect(t, difference == "", difference)
		if failing.calls < fail_at { // enough for all
			testing.expect(t, err == .None && stats.unused > 0 && fail_at > 7, fmt.tprint(fail_at, stats, err))
			break
		}
		testing.expect_value(t, err, ssa.Edit_Error.Out_Of_Memory)
	}
	free_all(context.temp_allocator)
}
