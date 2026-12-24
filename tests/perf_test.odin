package tests

import "core:log"
import "core:slice"
import "core:testing"
import "core:time"
import "../src/avr"
import "../src/blocks"
import "../src/facts"

// Largest tracked firmware: the input for the lifting and discovery budget (roadmap 1.5).
@(private = "file")
MEDIA_UNIT_FW :: #load("../workingdir/media_unit_fw.hex", string)

// The default (unoptimised) test build takes about 40-65 ms here, so this bound fails only on
// a slowdown of more than about 30x, such as a cubic blow-up. A quadratic cost at 6902
// instructions stays under it (a linear-scan store lookup measured 120-195 ms, a pairwise
// overlap check 1.1-1.8 s); SYNTH_TIME_LIMIT on ten copies catches that.
// media_unit_fw_lifts_each_address_once guards double lifting, not lookup cost.
@(private = "file")
TIME_LIMIT :: 2000 * time.Millisecond

// The roadmap's 50 ms budget holds only for an -o:speed build, so it is off (0) by default.
// CI's lift-budget job builds the tests with -o:speed and sets it to 50; the fastest run must
// then stay under it. Taking the fastest of more runs keeps runner noise from failing the job.
@(private = "file")
LIFT_BUDGET_MS :: #config(HOLODEC_LIFT_BUDGET_MS, 0)

// A hang never reaches the time checks and the runner has no default timeout, so the tests
// here fail after this (the runner kills the thread; in rare cases, such as a kill
// while a lock is held, it may still not finish). Other tests have no timeout: the CI job
// timeouts (both jobs) are the real backstop.
@(private = "file")
HANG_LIMIT :: 60 * time.Second

// Adds the entry facts `main` starts from (session_setup): the file's own, the default reset
// address 0, then the vector heuristic.
@(private = "file")
media_unit_fw_facts :: proc(t: ^testing.T, f: ^Fixture, fs: ^facts.Store, loc := #caller_location) {
	_, ferr := facts.add_binary(fs, &f.bin, avr.PMEM)
	testing.expectf(t, ferr == .None, "cannot add the binary's entries: %v", ferr, loc = loc)
	_, ferr = facts.add_default_entry(fs, &f.bin, 0)
	testing.expectf(t, ferr == .None, "cannot add the default entry: %v", ferr, loc = loc)
	vectors, source := avr.vector_table_entries(&f.bin.memory, &f.cfg)
	defer delete(vectors)
	_, ferr = facts.add_entries(fs, vectors[:], source, "vector table")
	testing.expectf(t, ferr == .None, "cannot add the vector table entries: %v", ferr, loc = loc)
}

@(test)
media_unit_fw_lifts_each_address_once :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, HANG_LIMIT)
	f: Fixture
	defer fixture_destroy(&f)
	if !testing.expect(t, fixture_init_hex(&f, MEDIA_UNIT_FW), "media_unit_fw.hex does not load") do return
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	media_unit_fw_facts(t, &f, &fs)

	d := blocks.discover_facts(&f.store, &fs)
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
	again := blocks.discover_facts(&f.store, &fs)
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
		fs: facts.Store
		defer facts.store_destroy(&fs)
		start := time.tick_now()
		facts.store_init(&fs)
		media_unit_fw_facts(t, &f, &fs)
		d := blocks.discover_facts(&f.store, &fs)
		took := time.tick_since(start)

		instrs = len(f.store.instrs)
		blocks.discovery_destroy(&d)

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

// The synthetic large input: SYNTH_TILES copies of media_unit_fw's flash, built in memory.
// Ten copies give about 69000 instructions, so a cost that grows with n^2 is 100x slower than
// on media_unit_fw instead of 10x, which TIME_LIMIT alone cannot see.
@(private = "file")
SYNTH_TILES :: 10

// Ten copies take 510-660 ms in the default test build here, about 10x media_unit_fw, so the
// bound leaves 4.5-6x for slower runners. Quadratic variants measured over it: a linear-scan
// store lookup 10.5-12 s, a pairwise overlap check over 60 s (HANG_LIMIT). In an -o:speed
// build the real code takes ~190 ms and the variants 3.5-4.7 s.
@(private = "file")
SYNTH_TIME_LIMIT :: 3000 * time.Millisecond

// Copies media_unit_fw's flash SYNTH_TILES times into one segment of `f`, adds the shifted
// entry facts of every copy to `fs`, and returns the instructions and blocks discovery must
// find: exactly SYNTH_TILES times those of the original. Relative branches stay inside their
// copy as they are; reached jmp and call instructions are moved to their own copy. Only
// reached ones, so data that happens to look like a jump is left alone.
@(private = "file")
tiled_firmware_init :: proc(t: ^testing.T, f: ^Fixture, fs: ^facts.Store) -> (want_instrs, want_blocks: int, ok: bool) {
	orig: Fixture
	defer fixture_destroy(&orig)
	if !testing.expect(t, fixture_init_hex(&orig, MEDIA_UNIT_FW), "media_unit_fw.hex does not load") do return
	orig_fs: facts.Store
	facts.store_init(&orig_fs)
	defer facts.store_destroy(&orig_fs)
	media_unit_fw_facts(t, &orig, &orig_fs)
	d := blocks.discover_facts(&orig.store, &orig_fs)
	defer blocks.discovery_destroy(&d)

	// Each copy starts on the first 4 KiB boundary at least one word past the end of the
	// image. The gaps hold 0xFFFF (erased flash), which does not decode, so running off a copy
	// fails as it does past the end of the original instead of reaching the next copy.
	size: u64
	for s in orig.bin.memory.segments do size = max(size, s.base + u64(len(s.data)))
	stride := (size + 2 + 0xFFF) &~ u64(0xFFF)
	data := make([]u8, stride * SYNTH_TILES)
	slice.fill(data, 0xFF)
	// An unrecorded read is fine here: the seeds are test input, not an artifact that can go
	// stale.
	seeds := facts.peek_kind(&orig_fs, .Function_Entry, context.temp_allocator)
	for tile in u64(0) ..< SYNTH_TILES {
		base := tile * stride
		for s in orig.bin.memory.segments do copy(data[base + s.base:], s.data)
		for e in seeds {
			key := facts.make_key(.Function_Entry, facts.code(base + e.key.subject.addr))
			_, err := facts.add(fs, key, e.value, e.source, e.note)
			testing.expectf(t, err == .None, "cannot add an entry of copy %d: %v", tile, err)
		}
	}
	// The store holds each reached address once, so no jump is moved twice.
	for i in orig.store.instrs {
		inst, decoded := avr.decode_at(&orig.bin.memory, i.addr)
		if !decoded || (inst.mnemonic != .Jmp && inst.mnemonic != .Call) do continue
		for tile in u64(1) ..< SYNTH_TILES {
			at := tile * stride + i.addr
			// 22-bit word address: bits 21..17 in bits 8..4 of the first word, bit 16 in bit 0.
			k := u32(inst.k) + u32(tile * stride / 2)
			w0 := (u16(data[at]) | u16(data[at + 1]) << 8) &~ 0x01F1
			w0 |= u16(k >> 17 & 0x1F) << 4 | u16(k >> 16 & 1)
			data[at], data[at + 1], data[at + 2], data[at + 3] = u8(w0), u8(w0 >> 8), u8(k), u8(k >> 8)
		}
	}
	// The image is larger than 128 KiB, so calls push 3-byte return addresses.
	cfg := avr.DEFAULT_CONFIG
	cfg.profile.pc_bytes = 3
	fixture_init_bytes(f, data, 0, cfg)
	return len(orig.store.instrs) * SYNTH_TILES, len(d.blocks) * SYNTH_TILES, true
}

@(test)
tiled_firmware_lift_and_discover_time :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, HANG_LIMIT)
	f: Fixture
	defer fixture_destroy(&f)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	want_instrs, want_blocks, ok := tiled_firmware_init(t, &f, &fs)
	if !ok do return

	// One run takes ten times as long as on media_unit_fw, so a second runs only when the
	// first is over the limit, to rule out a stall on a busy runner.
	MAX_RUNS :: 2
	fastest: time.Duration
	runs := 0
	for runs < MAX_RUNS && (runs == 0 || fastest > SYNTH_TIME_LIMIT) {
		// A fresh store each run, so nothing is cached. Building the image and
		// its entry facts is not timed.
		store: blocks.Store
		blocks.store_init(&store, &f.fe)
		defer blocks.store_destroy(&store)
		start := time.tick_now()
		d := blocks.discover_facts(&store, &fs)
		took := time.tick_since(start)
		defer blocks.discovery_destroy(&d)

		// Each copy is discovered exactly like the original: ten times the work, no more.
		if runs == 0 {
			testing.expect_value(t, len(store.instrs), want_instrs)
			testing.expect_value(t, len(d.blocks), want_blocks)
		}
		if runs == 0 || took < fastest do fastest = took
		runs += 1
	}
	log.infof("%d copies of media_unit_fw.hex: %d instructions, lift+discover min %.2f ms over %d runs",
		SYNTH_TILES, want_instrs, time.duration_milliseconds(fastest), runs)
	testing.expectf(t, fastest <= SYNTH_TIME_LIMIT, "lift+discover took at least %.1f ms (limit %.0f ms)",
		time.duration_milliseconds(fastest), time.duration_milliseconds(SYNTH_TIME_LIMIT))
}
