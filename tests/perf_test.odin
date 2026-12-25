package tests

import "core:log"
import "core:slice"
import "core:testing"
import "core:time"
import "../src/avr"
import "../src/blocks"
import "../src/facts"
import "../src/functions"
import "../src/session"

// Largest tracked firmware: the input for the lifting and discovery budget (roadmap 1.5).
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
// while a lock is held, it may still not finish). Only two tests elsewhere set one, too:
// the CI job timeouts (both jobs) are the real backstop.
@(private = "file")
HANG_LIMIT :: 60 * time.Second

// Adds the entry facts a run of the CLI without flags starts from.
add_session_entries :: proc(t: ^testing.T, f: ^Fixture, fs: ^facts.Store, loc := #caller_location) {
	err := session.add_seeds(fs, &f.bin, &f.cfg)
	testing.expectf(t, err == .None, "cannot add the entry seeds: %v", err, loc = loc)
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
	add_session_entries(t, &f, &fs)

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
		add_session_entries(t, &f, &fs)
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

// The whole function analysis: lifting, discovery, functions, No_Return claims and guesses, in as
// many passes as it takes.
@(test)
media_unit_fw_analysis_time :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, HANG_LIMIT)
	RUNS :: 3
	fastest, slowest: time.Duration
	for run in 0 ..< RUNS {
		// As in media_unit_fw_lift_and_discover_time, nothing is cached and loading is not timed.
		x: Claim_Prog
		defer claim_prog_destroy(&x)
		if !testing.expect(t, fixture_init_hex(&x.f, MEDIA_UNIT_FW), "media_unit_fw.hex does not load") do return
		start := time.tick_now()
		facts.store_init(&x.fs)
		add_session_entries(t, &x.f, &x.fs)
		functions.analysis_init(&x.a, &x.fs)
		err := functions.update(&x.a, &x.f.store, &x.fs)
		took := time.tick_since(start)
		testing.expect_value(t, err, functions.Update_Error{})
		if run == 0 || took < fastest do fastest = took
		if run == 0 || took > slowest do slowest = took
		if run < RUNS - 1 do continue

		log.infof("media_unit_fw.hex: %d functions (%d guessed), %d do not return, %d passes with %d discovery runs, full analysis min %.2f ms, max %.2f ms over %d runs",
			len(x.a.fns.list), len(guess_facts(&x)), count_claims(&x), x.a.passes, x.a.discoveries,
			time.duration_milliseconds(fastest), time.duration_milliseconds(slowest), RUNS)
		for b in x.a.discovery.blocks {
			testing.expectf(t, len(functions.owners(&x.a.fns, b.start)) > 0, "the block at %04x is in no function", b.start)
		}
		// Every function that is an entry without the guesses was searched for guesses once.
		testing.expect_value(t, x.a.proposed, len(x.a.fns.list) - len(guess_facts(&x)))
		// With an unchanged store update returns at once, so a fact that nobody has read changes.
		instrs, discoveries := len(x.f.store.instrs), x.a.discoveries
		_, ferr := facts.set_user(&x.fs, facts.make_key(.Stack_Delta, facts.function(0)), facts.Stack_Delta_Info{})
		testing.expect_value(t, ferr, facts.Error.None)
		testing.expect_value(t, functions.update(&x.a, &x.f.store, &x.fs), functions.Update_Error{})
		testing.expect_value(t, len(x.a.built), 0)
		testing.expect_value(t, len(x.f.store.instrs), instrs)
		testing.expect_value(t, x.a.discoveries, discoveries)
		time_one_change(t, &x)
	}
	testing.expectf(t, fastest <= TIME_LIMIT, "the function analysis took at least %.1f ms (limit %.0f ms)",
		time.duration_milliseconds(fastest), time.duration_milliseconds(TIME_LIMIT))
}

@(private = "file")
count_claims :: proc(x: ^Claim_Prog) -> (n: int) {
	for f in x.fs.facts do if f.producer == x.a.producer && f.state != .Retracted do n += 1
	return
}

@(private = "file")
count_builds :: proc(x: ^Claim_Prog) -> (n: int) {
	for f in x.a.fns.list do n += f.builds
	return
}

// Logs what an update costs after one fact has changed, what one run of discovery in it costs
// (nothing is lifted any more), and how much of the update is asking every function, solution and
// proposal whether something it read has changed. An index from facts to their readers would save
// only that part (roadmap 2.2). The fact is one that nobody has read, or whether a called function
// returns.
@(private = "file")
time_one_change :: proc(t: ^testing.T, x: ^Claim_Prog) {
	scan :: proc(x: ^Claim_Prog) -> (functions_only, all: time.Duration) {
		start := time.tick_now()
		for &f in x.a.fns.list do _ = facts.is_stale(&x.fs, &f.reads)
		functions_only = time.tick_since(start)
		for _, &sol in x.a.solutions do _ = facts.is_stale(&x.fs, &sol.reads)
		for _, &p in x.a.proposals do _ = facts.is_stale(&x.fs, &p.reads)
		return functions_only, time.tick_since(start)
	}
	callee: u64
	for start in x.a.discovery.functions do if start.call_target do callee = max(callee, start.addr)
	Change :: struct {
		what:  string,
		key:   facts.Key,
		value: facts.Value,
	}
	for c in ([]Change{
		{"a fact nobody read", facts.make_key(.Stack_Delta, facts.function(callee)), facts.Stack_Delta_Info{}},
		{"a No_Return fact", no_return_key(callee), facts.No_Return_Info{no_return = true}},
	}) {
		id, err := facts.set_user(&x.fs, c.key, c.value)
		testing.expect_value(t, err, facts.Error.None)
		testing.expect_value(t, functions.update(&x.a, &x.f.store, &x.fs), functions.Update_Error{})

		// Asking a current read set makes the next time free, so the scan and the update are timed
		// after different changes.
		ROUNDS :: 3
		scan_functions, scan_all, update := max(time.Duration), max(time.Duration), max(time.Duration)
		discovery := max(time.Duration)
		discoveries := 0
		for _ in 0 ..< ROUNDS {
			facts.disable(&x.fs, id)
			some, all := scan(x)
			scan_functions, scan_all = min(scan_functions, some), min(scan_all, all)
			testing.expect_value(t, functions.update(&x.a, &x.f.store, &x.fs), functions.Update_Error{})

			facts.enable(&x.fs, id)
			before := x.a.discoveries
			start := time.tick_now()
			uerr := functions.update(&x.a, &x.f.store, &x.fs)
			update = min(update, time.tick_since(start))
			testing.expect_value(t, uerr, functions.Update_Error{})
			discoveries = x.a.discoveries - before

			start = time.tick_now()
			d := blocks.discover_facts(&x.f.store, &x.fs)
			discovery = min(discovery, time.tick_since(start))
			blocks.discovery_destroy(&d)
		}
		log.infof("media_unit_fw.hex, %s changed: update %.3f ms (%d functions built, %d discovery runs of %.3f ms), is_stale scan %.4f ms for all functions, %.4f ms with solutions and proposals",
			c.what, time.duration_milliseconds(update), len(x.a.built), discoveries, time.duration_milliseconds(discovery),
			time.duration_milliseconds(scan_functions), time.duration_milliseconds(scan_all))
	}
}

// Logs what one change costs in a long session while the user contradicts himself, so that each
// update adds all claims and guesses again: with a new fact store now and then (see session.update),
// and with one store that only grows. Only the number of facts is checked, the times are not.
@(test)
media_unit_fw_long_contradiction_time :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, HANG_LIMIT)
	// A change takes 5 times as long in the default build. So there are only as many then as one
	// rebuild takes, and fewer for the store that only grows, which is there for the log alone.
	// session_long_contradiction_stays_small has many rebuilds.
	EDITS :: 300 when LIFT_BUDGET_MS > 0 else 12
	EDITS_GROWING :: 300 when LIFT_BUDGET_MS > 0 else 5
	for grows in ([?]bool{false, true}) {
		edits := grows ? EDITS_GROWING : EDITS
		s, open_err := session.open({binary = transmute([]u8)string(MEDIA_UNIT_FW)})
		defer session.error_destroy(&open_err)
		if !testing.expect(t, s != nil, open_err.text) do return
		defer session.close(s)
		// The default needs more than 30 changes for a rebuild, this one 8.
		s.growth_limit = grows ? max(int) : 1000
		CALLED :: u64(0x3270) // and it returns
		says :: proc(t: ^testing.T, s: ^session.Session, key: facts.Key, value: facts.Value) {
			testing.expect_value(t, session.set_fact(s, key, value, "wrong"), facts.Error.None)
		}
		says(t, s, no_return_key(CALLED), facts.No_Return_Info{no_return = true})
		says(t, s, facts.make_key(.Function_Entry, facts.code(CALLED)), facts.Entry_Info{is_entry = false})
		testing.expect_value(t, session.update(s), functions.Update_Error{})
		fresh, instrs := len(s.fs.facts), len(s.code.instrs)

		first, last, total, rebuild: time.Duration
		rebuilds, most, per_edit, built, discoveries := 0, 0, 0, 0, 0
		for i in 0 ..< edits {
			says(t, s, facts.make_key(.Stack_Delta, facts.function(0)), facts.Stack_Delta_Info{delta = i64(i)}) // nobody reads it
			before, runs_before := len(s.fs.facts), s.analysis.discoveries
			start := time.tick_now()
			err := session.update(s)
			took := time.tick_since(start)
			testing.expect_value(t, err, functions.Update_Error{})
			total += took
			most = max(most, len(s.fs.facts))
			if len(s.fs.facts) < before {
				rebuilds += 1
				rebuild = max(rebuild, took)
				continue
			}
			per_edit = max(per_edit, len(s.fs.facts) - before + 1)
			built = max(built, len(s.analysis.built))
			discoveries = max(discoveries, s.analysis.discoveries - runs_before)
			if first == 0 do first = took
			last = took
		}
		log.infof("media_unit_fw.hex, %d changes with contradicting facts, %s: %d facts at first, up to %d per change, at most %d; %.2f ms per change (first %.2f ms, last %.2f ms; %d functions built, %d discovery runs), %d rebuilds of up to %.2f ms",
			edits, grows ? "one store" : "with rebuilds", fresh, per_edit, most, time.duration_milliseconds(total) / f64(edits),
			time.duration_milliseconds(first), time.duration_milliseconds(last), built, discoveries, rebuilds, time.duration_milliseconds(rebuild))
		testing.expect_value(t, len(s.code.instrs), instrs)
		if grows do testing.expect_value(t, rebuilds, 0)
		// A store over the limit is replaced by the next update, so it is over by one change at most.
		else do testing.expectf(t, rebuilds > 0 && most <= 2 * fresh + s.growth_limit + 2 * per_edit, "%d facts after %d rebuilds", most, rebuilds)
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

@(private = "file")
Tiled_Counts :: struct {
	instrs, blocks:             int, // of discovery alone
	functions, claims, guesses: int, // of functions.update
	proposed, builds:           int, // the work functions.update did
	passes, discoveries:        int, // the same as for one copy, each handles all copies at once
}

// Copies media_unit_fw's flash SYNTH_TILES times into one segment of `f`, adds the shifted
// entry facts of every copy to `fs`, and returns what discovery and the function analysis must
// find: exactly SYNTH_TILES times what they find in the original, with SYNTH_TILES times the work.
// Relative branches stay inside their copy as they are; reached jmp and call instructions are
// moved to their own copy. Only reached ones, so data that happens to look like a jump is left
// alone.
@(private = "file")
tiled_firmware_init :: proc(t: ^testing.T, f: ^Fixture, fs: ^facts.Store) -> (want: Tiled_Counts, ok: bool) {
	x: Claim_Prog
	defer claim_prog_destroy(&x)
	orig, orig_fs := &x.f, &x.fs
	if !testing.expect(t, fixture_init_hex(orig, MEDIA_UNIT_FW), "media_unit_fw.hex does not load") do return
	facts.store_init(orig_fs)
	add_session_entries(t, orig, orig_fs)
	d := blocks.discover_facts(&orig.store, orig_fs)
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
	seeds := facts.peek_kind(orig_fs, .Function_Entry, context.temp_allocator)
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

	want.instrs = len(orig.store.instrs) * SYNTH_TILES
	want.blocks = len(d.blocks) * SYNTH_TILES
	functions.analysis_init(&x.a, orig_fs)
	testing.expect_value(t, functions.update(&x.a, &orig.store, orig_fs), functions.Update_Error{})
	want.functions = len(x.a.fns.list) * SYNTH_TILES
	want.claims = count_claims(&x) * SYNTH_TILES
	want.guesses = len(guess_facts(&x)) * SYNTH_TILES
	want.proposed = x.a.proposed * SYNTH_TILES
	want.builds = count_builds(&x) * SYNTH_TILES
	want.passes, want.discoveries = x.a.passes, x.a.discoveries
	return want, true
}

@(test)
tiled_firmware_lift_and_discover_time :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, HANG_LIMIT)
	f: Fixture
	defer fixture_destroy(&f)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	want, ok := tiled_firmware_init(t, &f, &fs)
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
			testing.expect_value(t, len(store.instrs), want.instrs)
			testing.expect_value(t, len(d.blocks), want.blocks)
		}
		if runs == 0 || took < fastest do fastest = took
		runs += 1
	}
	log.infof("%d copies of media_unit_fw.hex: %d instructions, lift+discover min %.2f ms over %d runs",
		SYNTH_TILES, want.instrs, time.duration_milliseconds(fastest), runs)
	testing.expectf(t, fastest <= SYNTH_TIME_LIMIT, "lift+discover took at least %.1f ms (limit %.0f ms)",
		time.duration_milliseconds(fastest), time.duration_milliseconds(SYNTH_TIME_LIMIT))
}

// The function analysis of ten copies takes 1.2 s alone in the default test build here, 12x as
// long as one copy, and up to 3.3 s in a full test run. So the bound leaves 3.6-10x for slower
// runners. A cost quadratic in the instructions is far over it (a linear scan of Program.members:
// over 60 s, HANG_LIMIT). One in the 1990 functions is not: running function_open for each of
// them took 3.1 s.
@(private = "file")
SYNTH_ANALYSIS_LIMIT :: 12000 * time.Millisecond

// The copies do not know of each other, so every result, build and search for guesses is there
// exactly ten times, in as many passes and discovery runs as for the original.
@(test)
tiled_firmware_analysis_time :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, HANG_LIMIT)
	x: Claim_Prog
	defer claim_prog_destroy(&x)
	facts.store_init(&x.fs)
	want, ok := tiled_firmware_init(t, &x.f, &x.fs)
	if !ok do return
	functions.analysis_init(&x.a, &x.fs)
	start := time.tick_now()
	err := functions.update(&x.a, &x.f.store, &x.fs)
	took := time.tick_since(start)
	testing.expect_value(t, err, functions.Update_Error{})
	testing.expect_value(t, len(x.a.fns.list), want.functions)
	testing.expect_value(t, count_claims(&x), want.claims)
	testing.expect_value(t, len(guess_facts(&x)), want.guesses)
	// More builds or searches than that show here on any machine, also where the time limit is too
	// wide for them.
	testing.expect_value(t, x.a.proposed, want.proposed)
	testing.expect_value(t, count_builds(&x), want.builds)
	testing.expect_value(t, x.a.passes, want.passes)
	testing.expect_value(t, x.a.discoveries, want.discoveries)
	log.infof("%d copies of media_unit_fw.hex: %d functions built %d times, %d proposals, %d passes with %d discovery runs, full analysis %.2f ms",
		SYNTH_TILES, len(x.a.fns.list), count_builds(&x), x.a.proposed, x.a.passes, x.a.discoveries, time.duration_milliseconds(took))
	testing.expectf(t, took <= SYNTH_ANALYSIS_LIMIT, "the function analysis took %.1f ms (limit %.0f ms)",
		time.duration_milliseconds(took), time.duration_milliseconds(SYNTH_ANALYSIS_LIMIT))
}
