package tests

import "core:fmt"
import "core:log"
import "core:math/rand"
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
	expect_shrunk(t, "media_unit_fw.hex", shrunk, 76)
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
	corpus_walk, corpus_shrunk = {}, {}
	for_each_corpus_build(t, dev, proc(t: ^testing.T, x: ^Fixture, name: string) -> int { return simplify_program(t, x, name, 1, 50, 30, &corpus_walk, &corpus_shrunk) })
	if corpus_walk.reachable == 0 do return // there is no corpus
	expect_walk(t, corpus_device_names[dev], corpus_walk)
	expect_shrunk(t, corpus_device_names[dev], corpus_shrunk, 92)
}

// How much smaller the simplified forms are.
@(private = "file")
Shrunk :: struct {
	values: [Ssa_Version]int, // phis and values of blocks
	stats:  simplify.Stats,
}

@(private = "file")
expect_shrunk :: proc(t: ^testing.T, name: string, x: Shrunk, at_most: int, loc := #caller_location) {
	percent := 100 * f64(x.values[.Simplified]) / f64(x.values[.Plain])
	log.infof("%s: %d phis and values in the simplified forms, %d in the plain ones (%.1f%%); %d were not used; rules applied %v, parts not joined %v", name, x.values[.Simplified], x.values[.Plain], percent, x.stats.unused, x.stats.applied, x.stats.not_joined)
	testing.expectf(t, percent <= f64(at_most), "%s: the simplified forms have %.1f%% of the values", name, percent, loc = loc)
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
