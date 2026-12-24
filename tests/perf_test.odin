package tests

import "core:log"
import "core:testing"
import "core:time"
import "../src/avr"
import "../src/blocks"

// Largest tracked firmware: the input for the lifting and discovery budget (roadmap 1.5).
@(private = "file")
MEDIA_UNIT_FW :: #load("../workingdir/media_unit_fw.hex", string)

// The default (unoptimised) test build takes about 40 ms here, so this bound fails only on a
// slowdown of more than about 50x, such as a cubic blow-up. A quadratic cost at 6902
// instructions stays under it (a linear-scan store lookup measured ~130 ms), and
// media_unit_fw_lifts_each_address_once guards double lifting, not lookup cost.
@(private = "file")
TIME_LIMIT :: 2000 * time.Millisecond

// The roadmap's 50 ms budget holds only for an -o:speed build, so it is off (0) by default.
// CI's lift-budget job builds the tests with -o:speed and sets it to 50; the fastest run must
// then stay under it. Taking the fastest of more runs keeps runner noise from failing the job.
@(private = "file")
LIFT_BUDGET_MS :: #config(HOLODEC_LIFT_BUDGET_MS, 0)

// A hang never reaches the TIME_LIMIT check and the runner has no default timeout, so both
// tests here fail after this (the runner kills the thread; in rare cases, such as a kill
// while a lock is held, it may still not finish). Other tests have no timeout: a CI job
// timeout is the real backstop (set only on the lift-budget job so far).
@(private = "file")
HANG_LIMIT :: 60 * time.Second

// Entries as `main` builds them: the default reset address 0, then the vector heuristic.
@(private = "file")
media_unit_fw_entries :: proc(f: ^Fixture) -> [dynamic]blocks.Entry {
	entries := blocks.initial_entries(&f.bin, 0)
	vectors := avr.vector_table_entries(&f.bin.memory)
	defer delete(vectors)
	append(&entries, ..vectors[:])
	return entries
}

@(test)
media_unit_fw_lifts_each_address_once :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, HANG_LIMIT)
	f: Fixture
	defer fixture_destroy(&f)
	if !testing.expect(t, fixture_init_hex(&f, MEDIA_UNIT_FW), "media_unit_fw.hex does not load") do return
	entries := media_unit_fw_entries(&f)
	defer delete(entries)

	d := blocks.discover(&f.store, entries[:])
	defer blocks.discovery_destroy(&d)

	// Every lift comes from a reached address, which is either in a block or failed. Count
	// instructions once: chains that overlap and rejoin share their tail instructions.
	in_block := make(map[u32]bool, context.temp_allocator)
	for &b in d.blocks {
		for idx in b.instrs do in_block[idx] = true
	}
	testing.expectf(t, len(in_block) + len(d.failed) == len(f.store.instrs),
		"%d instructions in blocks + %d failed, but %d lifted", len(in_block), len(d.failed), len(f.store.instrs))
	testing.expectf(t, len(f.store.instrs) >= 6000, "only %d instructions lifted", len(f.store.instrs))

	instrs, ops := len(f.store.instrs), len(f.store.ops)
	again := blocks.discover(&f.store, entries[:])
	defer blocks.discovery_destroy(&again)
	testing.expect_value(t, len(f.store.instrs), instrs)
	testing.expect_value(t, len(f.store.ops), ops)
	// Same result from cached lifts.
	testing.expect_value(t, len(again.failed), len(d.failed))
	testing.expect_value(t, len(again.functions), len(d.functions))
	if testing.expect_value(t, len(again.blocks), len(d.blocks)) {
		for b, i in d.blocks {
			if !testing.expectf(t, again.blocks[i].start == b.start,
				"block %d starts at %04x on the second run, %04x on the first", i, again.blocks[i].start, b.start) {
				break
			}
		}
	}
}

@(test)
media_unit_fw_lift_and_discover_time :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, HANG_LIMIT)
	RUNS :: 5 when LIFT_BUDGET_MS > 0 else 3
	fastest, slowest: time.Duration
	instrs: int
	for run in 0 ..< RUNS {
		// A fresh store each run, so nothing is cached. Loading the HEX text is not timed.
		f: Fixture
		defer fixture_destroy(&f)
		if !testing.expect(t, fixture_init_hex(&f, MEDIA_UNIT_FW), "media_unit_fw.hex does not load") do return
		start := time.tick_now()
		entries := media_unit_fw_entries(&f)
		d := blocks.discover(&f.store, entries[:])
		took := time.tick_since(start)

		instrs = len(f.store.instrs)
		blocks.discovery_destroy(&d)
		delete(entries)

		if run == 0 || took < fastest do fastest = took
		if run == 0 || took > slowest do slowest = took
	}
	// Logged on every run so CI output shows the numbers.
	log.infof("media_unit_fw.hex: %d instructions, lift+discover min %.2f ms, max %.2f ms over %d runs",
		instrs, time.duration_milliseconds(fastest), time.duration_milliseconds(slowest), RUNS)
	testing.expectf(t, fastest <= TIME_LIMIT, "lift+discover took at least %.1f ms (limit %.0f ms)",
		time.duration_milliseconds(fastest), time.duration_milliseconds(TIME_LIMIT))
	when LIFT_BUDGET_MS > 0 {
		budget := LIFT_BUDGET_MS * time.Millisecond
		testing.expectf(t, fastest <= budget, "lift+discover took at least %.2f ms, over the %d ms budget",
			time.duration_milliseconds(fastest), LIFT_BUDGET_MS)
	}
}
