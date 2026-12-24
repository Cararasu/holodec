// Differential single-step test against simavr (oracle plan, section 2, decisions
// 8, 10, 11, 12 and 13). Every state of a device run (oracle_state.odin) goes to the
// harness and through the lifted IR, and the results are compared field by field.
// Differences the allow-list (oracle_allow.odin) explains are counted, not reported.
package tests

import "core:fmt"
import "core:log"
import "core:mem/virtual"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"
import "../src/arch"
import "../src/avr"

// What is compared (decision 8). R0..R31 come first, so Oracle_Field(i) is ri, and
// the flags follow in SREG bit order.
Oracle_Field :: enum u8 {
	R0, R1, R2, R3, R4, R5, R6, R7, R8, R9, R10, R11, R12, R13, R14, R15,
	R16, R17, R18, R19, R20, R21, R22, R23, R24, R25, R26, R27, R28, R29, R30, R31,
	Flag_C, Flag_Z, Flag_N, Flag_V, Flag_S, Flag_H, Flag_T, Flag_I,
	Pc,
	Sp,
	Rampz,        // only on devices that have it
	Eind,         // only on devices that have it
	Data,         // a byte of a data window, after the step
	Other_Writes, // a data byte outside the windows that the harness watches
	Ir_Stray,     // an IR write outside the windows that the harness cannot report
	State,        // simavr's cpu state: running, or sleeping after sleep
	Log,          // a harness log entry (invalid opcode, bad address, ...)
}

Oracle_Fields :: bit_set[Oracle_Field; u64]

Oracle_Diff :: struct {
	field:       Oracle_Field,
	space:       arch.Space_Id, // Ir_Stray
	addr:        int,           // Data, Other_Writes, Ir_Stray
	oracle, ir:  int,           // -1: none
	oracle_text: string,        // State and Log
	ir_text:     string,
	allowed_by:  int,           // index into oracle_allow_list, -1 if not allowed
}

// The cpu state simavr must be in after the instruction.
@(private="file")
oracle_expected_run_state :: proc(s: ^Oracle_State) -> string {
	return "sleeping" if s.inst.mnemonic == .Sleep else "running"
}

// Compares the harness's answer with the IR's for one state and appends every
// difference to `out`. Both must have succeeded (no error, lifted, executed).
//
// other_writes: the harness reports the bytes outside the windows that *changed*,
// the IR every byte it *wrote* there. A byte simavr overwrote with its old value is
// therefore invisible to the harness, and its old value is what earlier states left
// in simavr's memory, which the IR does not know. So an IR write the harness did not
// report is a difference only in the sense "written by the IR, not seen changed by
// simavr". The generated states never write outside their windows (checked by
// oracle_states_stay_in_windows), so for them any such write is a real finding.
oracle_diff_state :: proc(g: ^Oracle_Gen, s: ^Oracle_State, o: ^Oracle_Step_Response, res: ^Oracle_Ir_Result, out: ^[dynamic]Oracle_Diff) {
	ir := &res.resp
	add :: proc(out: ^[dynamic]Oracle_Diff, f: Oracle_Field, oracle, ir: int, addr := 0) {
		append(out, Oracle_Diff{field = f, addr = addr, oracle = oracle, ir = ir, allowed_by = -1})
	}
	if o.pc != ir.pc do add(out, .Pc, o.pc, ir.pc)
	for i in 0 ..< 32 {
		if o.regs[i] != ir.regs[i] do add(out, Oracle_Field(i), int(o.regs[i]), int(ir.regs[i]))
	}
	for f in avr.Flag {
		ob, ib := int(o.sreg >> u8(f)) & 1, int(ir.sreg >> u8(f)) & 1
		if ob != ib do add(out, Oracle_Field(int(Oracle_Field.Flag_C) + int(f)), ob, ib)
	}
	if o.sp != ir.sp do add(out, .Sp, int(o.sp), int(ir.sp))
	if avr.has_rampz(g.cfg.profile) && o.rampz != ir.rampz do add(out, .Rampz, int(o.rampz), int(ir.rampz))
	if avr.has_eind(g.cfg.profile) && o.eind != ir.eind do add(out, .Eind, int(o.eind), int(ir.eind))

	// Both list the request's data windows in the same order (checked by the caller).
	for w, i in o.data {
		for b, j in w.bytes {
			ib := ir.data[i].bytes[j]
			if b != ib do add(out, .Data, int(b), int(ib), w.addr + j)
		}
	}

	// Both lists are sorted by address: merge them.
	ow, iw := o.other_writes, ir.other_writes
	for len(ow) > 0 || len(iw) > 0 {
		switch {
		case len(iw) == 0 || (len(ow) > 0 && ow[0].addr < iw[0].addr):
			add(out, .Other_Writes, ow[0].val, -1, ow[0].addr)
			ow = ow[1:]
		case len(ow) == 0 || iw[0].addr < ow[0].addr:
			add(out, .Other_Writes, -1, iw[0].val, iw[0].addr)
			iw = iw[1:]
		case:
			if ow[0].val != iw[0].val do add(out, .Other_Writes, ow[0].val, iw[0].val, ow[0].addr)
			ow = ow[1:]
			iw = iw[1:]
		}
	}
	for w in res.stray {
		if w.space == avr.DMEM && oracle_harness_watches(g, w.addr) do continue // in other_writes
		append(out, Oracle_Diff{field = .Ir_Stray, space = w.space, addr = w.addr, oracle = -1, ir = int(w.val), allowed_by = -1})
	}

	if want := oracle_expected_run_state(s); o.run_state != want {
		append(out, Oracle_Diff{field = .State, oracle_text = o.run_state, ir_text = want, oracle = -1, ir = -1, allowed_by = -1})
	}
	for e in o.log {
		append(out, Oracle_Diff{field = .Log, oracle_text = e, ir_text = "", oracle = -1, ir = -1, allowed_by = -1})
	}
}

@(private="file")
oracle_allow_applies :: proc(e: ^Oracle_Allow_Entry, g: ^Oracle_Gen, run: Oracle_Allow_Run, s: ^Oracle_State) -> bool {
	if e.run != run || s.inst.mnemonic not_in e.mnemonics do return false
	if e.only_mcu != "" && e.only_mcu != g.mcu do return false
	return e.match == nil || e.match(g, s)
}

// How often an allow-list entry applied to a state, and how often it absorbed a
// difference that really occurred.
Oracle_Allow_Use :: struct {
	applied: int,
	used:    int,
}

// Marks the differences the allow-list explains and counts the entries' use. Only
// the entries meant for `run` are considered. Call it for every state, also one
// without differences, so `applied` is complete. Returns the number of unexplained
// differences.
oracle_allow_apply :: proc(g: ^Oracle_Gen, run: Oracle_Allow_Run, s: ^Oracle_State, diffs: []Oracle_Diff, use: []Oracle_Allow_Use) -> (left: int) {
	for &e, i in oracle_allow_list {
		if !oracle_allow_applies(&e, g, run, s) do continue
		use[i].applied += 1
		absorbed := false
		for &d in diffs {
			if d.allowed_by < 0 && (e.skip || d.field in e.ignore) && (e.check == nil || e.check(g, s, d)) {
				d.allowed_by = i
				absorbed = true
			}
		}
		if absorbed do use[i].used += 1
	}
	for d in diffs {
		if d.allowed_by < 0 do left += 1
	}
	return
}

// The stale-entry check of decision 11, for the entries meant for this run and
// device. An entry that never absorbed a difference fails the test:
//   * if it applied to some states, only when `full` (enough states that chance
//     agreement cannot cover them all): the case came up and simavr and the IR
//     agreed, so the entry is stale (a fixed bug) or wrong. Most predicates are
//     written so that every state they apply to diverges while the explained
//     difference exists; the lpm ones are not, since the loaded byte can equal the
//     pointer byte by chance, so a small run may meet only such states;
//   * if it never applied, only in the default run (N at least the default, the
//     exit criterion, and the default seed), which is the one CI and the commits are
//     checked with. Another seed or a smaller N may simply not hit a rare case, so
//     there it is only logged.
oracle_allow_expect_used :: proc(t: ^testing.T, g: ^Oracle_Gen, run: Oracle_Allow_Run, use: []Oracle_Allow_Use, full, default_run: bool, loc := #caller_location) {
	list := strings.builder_make(context.temp_allocator)
	for &e, i in oracle_allow_list {
		if e.run != run || (e.only_mcu != "" && e.only_mcu != g.mcu) do continue
		u := use[i]
		fmt.sbprintf(&list, "\n  %v %q: applied to %d states, used by %d", e.kind, e.name, u.applied, u.used)
		switch {
		case u.used > 0:
		case u.applied > 0 && full:
			testing.expectf(t, false, "%s: allow-list entry %q (%v) applied to %d states but explained no difference: remove or fix it", g.mcu, e.name, e.kind, u.applied, loc = loc)
		case default_run:
			testing.expectf(t, false, "%s: allow-list entry %q (%v) never applied in the default run: remove it, or narrow it to the devices it applies to", g.mcu, e.name, e.kind, loc = loc)
		case:
			log.infof("%s: allow-list entry %q applied to %d states and explained no difference in this run (seed %d, N %d), not checked", g.mcu, e.name, u.applied, g.seed, g.n, location = loc)
		}
	}
	log.infof("%s: allow-list use (%v):%s", g.mcu, run, strings.to_string(list), location = loc)
}

// --- report ----------------------------------------------------------------------

@(private="file")
oracle_field_name :: proc(d: Oracle_Diff) -> string {
	flag_names := "CZNVSHTI"
	#partial switch d.field {
	case .R0 ..= .R31:
		return fmt.tprintf("r%d", int(d.field))
	case .Flag_C ..= .Flag_I:
		i := int(d.field) - int(Oracle_Field.Flag_C)
		return fmt.tprintf("flag %c", flag_names[i])
	case .Pc:           return "pc"
	case .Sp:           return "sp"
	case .Rampz:        return "rampz"
	case .Eind:         return "eind"
	case .Data:         return fmt.tprintf("data 0x%04x", d.addr)
	case .Other_Writes: return fmt.tprintf("write 0x%04x", d.addr)
	case .Ir_Stray:     return fmt.tprintf("ir write %s 0x%04x", d.space == avr.PMEM ? "pmem" : "dmem", d.addr)
	case .State:        return "state"
	case .Log:          return "log"
	}
	return "?"
}

@(private="file")
oracle_field_value :: proc(d: Oracle_Diff, v: int, text: string) -> string {
	#partial switch d.field {
	case .State, .Log:            return text if text != "" else "-"
	}
	if v < 0 do return "-"
	#partial switch d.field {
	case .Flag_C ..= .Flag_I:     return fmt.tprintf("%d", v)
	case .Pc:                     return fmt.tprintf("0x%x", v)
	case .Sp:                     return fmt.tprintf("0x%04x", v)
	}
	return fmt.tprintf("%02x", v)
}

// The registers an instruction reads or writes, for the report's "in" line.
@(private="file")
oracle_operand_regs :: proc(inst: avr.Instruction) -> (regs: bit_set[0 ..< 32; u32]) {
	#partial switch inst.mnemonic {
	case .Movw:
		regs = {int(inst.d), int(inst.d) + 1, int(inst.r), int(inst.r) + 1}
	case .Mul, .Muls, .Mulsu, .Fmul, .Fmuls, .Fmulsu:
		regs = {0, 1, int(inst.d), int(inst.r)}
	case .Cpc, .Sbc, .Add, .Cpse, .Cp, .Sub, .Adc, .And, .Eor, .Or, .Mov:
		regs = {int(inst.d), int(inst.r)}
	case .Adiw, .Sbiw:
		regs = {int(inst.d), int(inst.d) + 1}
	case .Cpi, .Sbci, .Subi, .Ori, .Andi, .Ldi, .Lds, .Pop, .Com, .Neg, .Swap, .Inc, .Asr, .Lsr, .Ror, .Dec, .In, .Bld, .Bst, .Sbrc, .Sbrs:
		regs = {int(inst.d)}
	case .Sts, .Push, .Out:
		regs = {int(inst.r)}
	case .Ld, .Ldd, .St, .Std:
		base := 30
		#partial switch inst.ptr {
		case .X: base = 26
		case .Y: base = 28
		}
		regs = {int(inst.d), base, base + 1}
	case .Lpm, .Elpm:
		regs = {int(inst.d), 30, 31}
	case .Ijmp, .Eijmp, .Icall, .Eicall:
		regs = {30, 31}
	}
	return
}

// One mismatch report (decision 12): the instruction, the inputs, a table of the
// unexplained differences and the replay line, which can be piped into the harness.
oracle_write_report :: proc(b: ^strings.Builder, g: ^Oracle_Gen, s: ^Oracle_State, req: Oracle_Step_Request, diffs: []Oracle_Diff) {
	strings.write_string(b, "mismatch ")
	avr.format(b, s.inst, u64(s.cpu.pc), avr.code_wrap(g.cfg.profile))
	if s.inst.size == 4 {
		fmt.sbprintf(b, " (0x%04X 0x%04X)", s.w0, s.w1)
	} else {
		fmt.sbprintf(b, " (0x%04X)", s.w0)
	}
	fmt.sbprintf(b, " on %s, seed %d, state %d\n  in :", g.mcu, g.seed, s.index)
	regs := oracle_operand_regs(s.inst)
	for d in diffs {
		if d.field <= .R31 do regs += {int(d.field)}
	}
	for i in 0 ..< 32 {
		if i in regs do fmt.sbprintf(b, " r%d=%02x", i, s.cpu.regs[i])
	}
	fmt.sbprintf(b, " sreg=0x%02x [", s.cpu.sreg)
	for f in avr.Flag {
		if s.cpu.sreg & (1 << u8(f)) != 0 do fmt.sbprintf(b, "%v", f)
	}
	fmt.sbprintf(b, "] sp=0x%04x pc=0x%x", s.cpu.sp, s.cpu.pc)
	if avr.has_rampz(g.cfg.profile) do fmt.sbprintf(b, " rampz=%02x", s.cpu.rampz)
	if avr.has_eind(g.cfg.profile) do fmt.sbprintf(b, " eind=%02x", s.cpu.eind)
	fmt.sbprintf(b, " next=%04x (%d bytes)", oracle_next_word(s), s.next_size)
	for &w in s.windows[1:s.n_windows] {
		fmt.sbprintf(b, " %s 0x%04x=", w.space == avr.PMEM ? "flash" : "data", w.addr)
		for x in w.bytes[:w.len] do fmt.sbprintf(b, "%02x", x)
	}
	fmt.sbprintf(b, "\n  %-18s %-10s %s\n", "field", "oracle", "ir")
	allowed := 0
	for d in diffs {
		if d.allowed_by >= 0 {
			allowed += 1
			continue
		}
		fmt.sbprintf(b, "  %-18s %-10s %s\n", oracle_field_name(d), oracle_field_value(d, d.oracle, d.oracle_text), oracle_field_value(d, d.ir, d.ir_text))
	}
	if allowed > 0 do fmt.sbprintf(b, "  (%d more differences explained by the allow-list)\n", allowed)
	oracle_write_replay(b, g.mcu, req)
}

// The replay lines: init, the step and flush, each on its own line prefixed with
// "replay: ". Without the prefix they can be piped into the harness as they are.
oracle_write_replay :: proc(b: ^strings.Builder, mcu: string, req: Oracle_Step_Request) {
	strings.write_string(b, "  replay (pipe these lines without \"replay: \" into the harness):\n  replay: ")
	oracle_encode_init(b, mcu)
	strings.write_string(b, "\n  replay: ")
	oracle_encode_step(b, req)
	strings.write_string(b, "\n  replay: {\"op\":\"flush\"}")
}

// --- the run -----------------------------------------------------------------------

// A state the comparison cannot even start on: the harness refused it (a generator
// bug, since the generator must only make states the harness takes), its answer has
// the wrong shape, or the IR could not run it. These are never allowable.
@(private="file")
oracle_hard_problem :: proc(s: ^Oracle_State, o: ^Oracle_Step_Response, res: ^Oracle_Ir_Result) -> string {
	switch {
	case o.error != "":       return fmt.tprintf("the harness answered with an error: %s", o.error)
	case !res.lifted:         return "not lifted"
	case res.err != .None:    return fmt.tprintf("IR execution error %v (a missing window?)", res.err)
	case len(o.data) != len(res.resp.data):
		return fmt.tprintf("%d data windows from the harness, %d from the IR", len(o.data), len(res.resp.data))
	}
	for w, i in o.data {
		if w.addr != res.resp.data[i].addr || len(w.bytes) != len(res.resp.data[i].bytes) {
			return fmt.tprintf("data window %d is at 0x%x (%d bytes) in the answer, expected 0x%x (%d bytes)", i, w.addr, len(w.bytes), res.resp.data[i].addr, len(res.resp.data[i].bytes))
		}
	}
	return ""
}

@(private="file")
oracle_init_field :: proc(b: ^strings.Builder, name: string, standin, live: $T) {
	if standin != live do fmt.sbprintf(b, "\n  %s: stand-in %v, live %v", name, standin, live)
}

// The tests that run without the harness use oracle_standin_init (oracle_devices.odin)
// in place of the init reply, so it must equal the live reply in every field. Returns
// one line per differing field, "" if they agree.
@(private="file")
oracle_standin_differences :: proc(mcu: string, live: Oracle_Init_Reply) -> string {
	s, known := oracle_standin_init(mcu)
	if !known do return "\n  there is no stand-in for this device"
	b := strings.builder_make(context.temp_allocator)
	oracle_init_field(&b, "ok", s.ok, live.ok)
	oracle_init_field(&b, "mcu", s.mcu, live.mcu)
	oracle_init_field(&b, "flashend", s.flashend, live.flashend)
	oracle_init_field(&b, "ramend", s.ramend, live.ramend)
	oracle_init_field(&b, "ioend", s.ioend, live.ioend)
	oracle_init_field(&b, "ramstart", s.ramstart, live.ramstart)
	oracle_init_field(&b, "pc_bytes", s.pc_bytes, live.pc_bytes)
	oracle_init_field(&b, "rampz_addr", s.rampz_addr, live.rampz_addr)
	oracle_init_field(&b, "eind_addr", s.eind_addr, live.eind_addr)
	if !slice.equal(s.hooked_io, live.hooked_io) do fmt.sbprintf(&b, "\n  hooked_io: stand-in %v, live %v", s.hooked_io, live.hooked_io)
	oracle_init_field(&b, "error", s.error, live.error)
	return strings.to_string(b)
}

@(private="file")
oracle_single_step :: proc(t: ^testing.T, mcu: string, loc := #caller_location) {
	c: Oracle_Client
	if !oracle_start(t, &c, loc) do return
	defer testing.expect(t, oracle_close(&c), "the harness did not exit cleanly")

	n, n_ok := oracle_n()
	seed, seed_ok := oracle_seed()
	max_report, mr_ok := oracle_max_report()
	if !testing.expectf(t, n_ok && seed_ok && mr_ok, "%s, %s or %s is malformed", ORACLE_ENV_N, ORACLE_ENV_SEED, ORACLE_ENV_MAX_REPORT) do return

	dev, ierr := oracle_init(&c, mcu)
	if !testing.expectf(t, ierr == .None, "%s: init: %v (%v) %s", mcu, ierr, c.err_os, c.err_line) do return
	if d := oracle_standin_differences(mcu, dev); d != "" {
		testing.expectf(t, false, "%s: the live init reply differs from oracle_standin_init in tests/oracle_devices.odin; update the stand-in:%s", mcu, d)
	}
	g: Oracle_Gen
	defer oracle_gen_destroy(&g)
	if gerr := oracle_gen_init(&g, dev, seed, n); !testing.expectf(t, gerr == .None, "%s: generator init from the live init reply: %v", mcu, gerr) do return
	// Decision 10: what the live reply excludes, before anything runs.
	log.infof("%s: live init reply, %s", mcu, oracle_exclusion_summary(&g))

	chunk := oracle_chunk_make()
	defer free(chunk)
	runner: Oracle_Ir_Runner
	oracle_ir_runner_init(&runner)
	defer oracle_ir_runner_destroy(&runner)
	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil, "arena") do return
	defer virtual.arena_destroy(&arena)
	alloc := virtual.arena_allocator(&arena)
	diffs := make([dynamic]Oracle_Diff)
	defer delete(diffs)
	report := strings.builder_make()
	defer strings.builder_destroy(&report)

	states := make([]int, ORACLE_CLASS_COUNT)
	defer delete(states)
	mismatches := make([]int, ORACLE_CLASS_COUNT)
	defer delete(mismatches)
	allowed := make([]int, ORACLE_CLASS_COUNT)
	defer delete(allowed)
	use := make([]Oracle_Allow_Use, len(oracle_allow_list))
	defer delete(use)
	total, total_mismatches, total_allowed, hard := 0, 0, 0, 0

	start := time.tick_now()
	for oracle_gen_next_chunk(&g, chunk) {
		resps, serr := oracle_step_batch(&c, chunk.reqs[:chunk.count])
		if !testing.expectf(t, serr == .None, "%s: step batch at state %d: %v (%v) %s", mcu, chunk.next - chunk.count, serr, c.err_os, c.err_line) do return
		for i in 0 ..< chunk.count {
			s := &chunk.states[i]
			o := &resps[i]
			res := oracle_ir_step(&runner, &g, s, alloc)
			total += 1
			states[s.class] += 1
			if problem := oracle_hard_problem(s, o, &res); problem != "" {
				hard += 1
				if hard <= 10 {
					strings.builder_reset(&report)
					oracle_write_replay(&report, mcu, chunk.reqs[i])
					testing.expectf(t, false, "%s seed %d state %d (%04x %v): %s\n%s", mcu, seed, s.index, s.w0, s.inst.mnemonic, problem, strings.to_string(report))
				}
				continue
			}
			clear(&diffs)
			oracle_diff_state(&g, s, o, &res, &diffs)
			left := oracle_allow_apply(&g, .Random_States, s, diffs[:], use)
			if len(diffs) == 0 do continue
			if left == 0 {
				allowed[s.class] += 1
				total_allowed += 1
				continue
			}
			mismatches[s.class] += 1
			total_mismatches += 1
			if mismatches[s.class] <= max_report {
				strings.builder_reset(&report)
				oracle_write_report(&report, &g, s, chunk.reqs[i], diffs[:])
				testing.expectf(t, false, "%s", strings.to_string(report))
			}
		}
		virtual.arena_free_all(&arena)
	}
	elapsed := time.tick_since(start)

	// Per-class summary in class order (decision 12).
	summary := strings.builder_make(context.temp_allocator)
	for cl in g.classes {
		fmt.sbprintf(&summary, "\n  %s: %d states, %d mismatches", oracle_class_name(cl), states[cl], mismatches[cl])
		if allowed[cl] > 0 do fmt.sbprintf(&summary, ", %d allowed", allowed[cl])
	}
	log.infof("%s: per class:%s", mcu, strings.to_string(summary))
	log.infof("%s: %d states, %d mismatches, %d allowed, %d refused or not run, %d classes, seed %d, N %d, %.1f s",
		mcu, total, total_mismatches, total_allowed, hard, len(g.classes), seed, n, time.duration_seconds(elapsed))
	testing.expectf(t, total == g.total, "%s: %d states run, the generator has %d", mcu, total, g.total)
	testing.expectf(t, hard == 0, "%s: %d states were refused by the harness or could not run through the IR", mcu, hard)
	testing.expectf(t, total_mismatches == 0, "%s: %d unexplained mismatches (at most %d reported per class)", mcu, total_mismatches, max_report)
	full := n >= ORACLE_DEFAULT_N
	oracle_allow_expect_used(t, &g, .Random_States, use, full, full && seed == ORACLE_DEFAULT_SEED)
}

// The stand-in comparison of oracle_single_step finds a change in any field, here
// without the harness.
@(test)
oracle_standin_differences_are_found :: proc(t: ^testing.T) {
	for mcu in oracle_step_devices {
		live, _ := oracle_standin_init(mcu)
		testing.expectf(t, oracle_standin_differences(mcu, live) == "", "%s: the stand-in differs from itself", mcu)
		changed := live
		changed.ramend += 1
		testing.expectf(t, strings.contains(oracle_standin_differences(mcu, changed), "\n  ramend: "), "%s: a changed ramend is not found", mcu)
		changed = live
		changed.hooked_io = live.hooked_io[1:]
		testing.expectf(t, strings.contains(oracle_standin_differences(mcu, changed), "\n  hooked_io: "), "%s: a changed hooked_io is not found", mcu)
	}
	testing.expect(t, oracle_standin_differences("attiny85", {}) != "", "attiny85 has a stand-in")
}

@(test)
oracle_single_step_atmega328p :: proc(t: ^testing.T) {
	oracle_single_step(t, "atmega328p")
}

@(test)
oracle_single_step_atmega2560 :: proc(t: ^testing.T) {
	oracle_single_step(t, "atmega2560")
}

// --- pointer accesses to registers -------------------------------------------------

// The location an address names in simavr (and in the hardware): a register, SPL,
// SPH, SREG, RAMPZ or EIND. `addr` must satisfy oracle_addr_is_register.
@(private="file")
oracle_probe_location :: proc(g: ^Oracle_Gen, cpu: Oracle_Cpu, addr: int) -> u8 {
	switch {
	case addr < 0x20:          return cpu.regs[addr]
	case addr == 0x5D:         return u8(cpu.sp)
	case addr == 0x5E:         return u8(cpu.sp >> 8)
	case addr == 0x5F:         return cpu.sreg
	case addr == g.rampz_addr: return cpu.rampz
	case addr == g.eind_addr:  return cpu.eind
	}
	return 0
}

// The fields in which a probe at register address `ea` differs. A load: only Rd
// (simavr loads the location, the IR the complemented memory byte). A store: the
// location in simavr (the register, the SREG bits that change, SP, RAMPZ or EIND),
// and the IR's write to memory there, which the harness cannot see.
@(private="file")
oracle_probe_expected_diffs :: proc(g: ^Oracle_Gen, s: ^Oracle_State, ea: int) -> (want: Oracle_Fields) {
	if s.inst.mnemonic == .Ld || s.inst.mnemonic == .Ldd do return {Oracle_Field(ORACLE_PROBE_REG)}
	before := oracle_probe_location(g, s.cpu, ea)
	changed := before ~ ORACLE_PROBE_STORED
	want = {.Ir_Stray}
	if changed == 0 do return
	switch {
	case ea < 0x20:                 want += {Oracle_Field(ea)}
	case ea == 0x5D || ea == 0x5E:  want += {.Sp}
	case ea == g.rampz_addr:        want += {.Rampz}
	case ea == g.eind_addr:         want += {.Eind}
	case ea == 0x5F:
		for f in avr.Flag {
			if changed >> u8(f) & 1 != 0 do want += {Oracle_Field(int(Oracle_Field.Flag_C) + int(f))}
		}
	}
	return
}

ORACLE_PROBE_REG     :: 17   // Rd of the loads, Rr of the stores
ORACLE_PROBE_STORED  :: 0x5A // its value
ORACLE_PROBE_IO_BYTE :: 0xC3 // the window byte at a plain I/O address

// ld/st r17 through X, X+, -X, Y, Y+, -Y, Z, Z+, -Z, Y+1, Z+1 at effective address
// `ea`. The IR's memory has a byte at ea in every load; for a register address it
// is the complement of the register, so the two models cannot agree by chance, and
// it is not sent to the harness, whose windows would overwrite the register.
@(private="file")
oracle_probe_state :: proc(g: ^Oracle_Gen, index: int, w0: u16, ea: int) -> (s: Oracle_State) {
	inst, ok := avr.decode(w0, 0)
	assert(ok && (inst.mnemonic == .Ld || inst.mnemonic == .Ldd || inst.mnemonic == .St || inst.mnemonic == .Std))
	s.index = index
	s.w0 = w0
	s.inst = inst
	s.class = oracle_class_of(inst)
	s.next_size = 2
	s.cpu.pc = 0x1000
	for i in 0 ..< 32 do s.cpu.regs[i] = u8(0x40 + 3 * i)
	s.cpu.regs[ORACLE_PROBE_REG] = ORACLE_PROBE_STORED
	s.cpu.sreg = 0x35
	s.cpu.sp = u16(g.ramend - 64)
	if avr.has_rampz(g.cfg.profile) do s.cpu.rampz = 0x01
	if avr.has_eind(g.cfg.profile) do s.cpu.eind = 0x02

	base := 30
	#partial switch inst.ptr {
	case .X: base = 26
	case .Y: base = 28
	}
	p := ea
	#partial switch inst.mode {
	case .Pre_Dec: p = ea + 1
	case .Disp:    p = ea - int(inst.k)
	}
	s.cpu.regs[base] = u8(p)
	s.cpu.regs[base + 1] = u8(p >> 8)

	s.windows[0] = {space = avr.PMEM, addr = s.cpu.pc, len = 4, bytes = {u8(w0), u8(w0 >> 8), 0, 0, 0, 0, 0, 0}}
	s.n_windows = 1
	is_load := inst.mnemonic == .Ld || inst.mnemonic == .Ldd
	if oracle_addr_is_register(g, ea) {
		if is_load {
			s.windows[1] = {space = avr.DMEM, addr = ea, len = 1}
			s.windows[1].bytes[0] = ~oracle_probe_location(g, s.cpu, ea)
			s.n_windows = 2
		}
	} else {
		s.windows[1] = {space = avr.DMEM, addr = ea, len = 1}
		s.windows[1].bytes[0] = ORACLE_PROBE_IO_BYTE
		s.n_windows = 2
	}
	return
}

// The harness's request for a probe state: the windows at register addresses are
// left out (see oracle_probe_state).
@(private="file")
oracle_probe_request :: proc(g: ^Oracle_Gen, s: ^Oracle_State, ws: ^[ORACLE_MAX_WINDOWS]Oracle_Window) -> Oracle_Step_Request {
	ws[0] = {addr = s.windows[0].addr, bytes = s.windows[0].bytes[:s.windows[0].len]}
	n := 1
	for &w in s.windows[1:s.n_windows] {
		if oracle_addr_is_register(g, w.addr) do continue
		ws[n] = {addr = w.addr, bytes = w.bytes[:w.len]}
		n += 1
	}
	return Oracle_Step_Request{id = s.index, cpu = s.cpu, flash = ws[:1], data = ws[1:n]}
}

// src/README.md, "AVR modelling assumptions": pointer-based accesses do not map to
// registers. simavr (like the hardware) reads and writes the register file, SPL,
// SPH, SREG and RAMPZ/EIND there. This runs such accesses on purpose (the random
// states keep pointers in SRAM), asserts the exact divergence, checks that the
// allow-list entry explains all of it, and that plain unhooked I/O addresses, which
// are memory in both models, agree. Pointer accesses to hooked I/O are refused by the
// harness and not tried.
@(test)
oracle_pointer_to_registers_diverges_as_documented :: proc(t: ^testing.T) {
	c: Oracle_Client
	if !oracle_start(t, &c) do return
	defer testing.expect(t, oracle_close(&c), "the harness did not exit cleanly")
	runner: Oracle_Ir_Runner
	oracle_ir_runner_init(&runner)
	defer oracle_ir_runner_destroy(&runner)
	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil, "arena") do return
	defer virtual.arena_destroy(&arena)
	alloc := virtual.arena_allocator(&arena)
	diffs := make([dynamic]Oracle_Diff)
	defer delete(diffs)
	report := strings.builder_make()
	defer strings.builder_destroy(&report)

	// r17 in bits 4..8; q = 1 for the two displacement forms.
	LOADS :: [?]u16{0x900C, 0x900D, 0x900E, 0x8008, 0x9009, 0x900A, 0x8000, 0x9001, 0x9002, 0x8009, 0x8001}
	words: [2 * len(LOADS)]u16
	for w, i in LOADS {
		words[2 * i] = w | ORACLE_PROBE_REG << 4
		words[2 * i + 1] = w | ORACLE_PROBE_REG << 4 | 0x0200 // the store
	}

	for mcu in oracle_step_devices {
		dev, ierr := oracle_init(&c, mcu)
		if !testing.expectf(t, ierr == .None, "%s: init: %v (%v) %s", mcu, ierr, c.err_os, c.err_line) do return
		g: Oracle_Gen
		defer oracle_gen_destroy(&g)
		if gerr := oracle_gen_init(&g, dev, ORACLE_DEFAULT_SEED, 1); !testing.expectf(t, gerr == .None, "%s: generator init: %v", mcu, gerr) do continue

		// Registers away from r17 and the pointers, SPL, SPH, SREG, 0x5B and 0x5C
		// (RAMPZ and EIND on the 2560, plain I/O on the 328p), and the first and last
		// other unhooked I/O addresses.
		addrs := make([dynamic]int, context.temp_allocator)
		append(&addrs, 0x01, 0x09, 0x14, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F)
		plain := make([dynamic]int, context.temp_allocator)
		for a in g.io_k {
			if !oracle_addr_is_register(&g, int(a)) && int(a) != 0x5B && int(a) != 0x5C do append(&plain, int(a))
		}
		if !testing.expectf(t, len(plain) >= 2, "%s: fewer than 2 unhooked I/O addresses", mcu) do continue
		append(&addrs, plain[0], plain[len(plain) - 1])

		states := make([]Oracle_State, len(words) * len(addrs), context.temp_allocator)
		wins := make([][ORACLE_MAX_WINDOWS]Oracle_Window, len(states), context.temp_allocator)
		reqs := make([]Oracle_Step_Request, len(states), context.temp_allocator)
		eas := make([]int, len(states), context.temp_allocator)
		for w, i in words {
			for ea, j in addrs {
				k := i * len(addrs) + j
				states[k] = oracle_probe_state(&g, k, w, ea)
				reqs[k] = oracle_probe_request(&g, &states[k], &wins[k])
				eas[k] = ea
			}
		}
		resps, serr := oracle_step_batch(&c, reqs)
		if !testing.expectf(t, serr == .None, "%s: step batch: %v (%v) %s", mcu, serr, c.err_os, c.err_line) do return

		use := make([]Oracle_Allow_Use, len(oracle_allow_list), context.temp_allocator)
		diverged, agreed, failed := 0, 0, 0
		for &s, k in states {
			o := &resps[k]
			ea := eas[k]
			res := oracle_ir_step(&runner, &g, &s, alloc)
			// The IR-only window at a register address is not in the harness's answer.
			kept := make([dynamic]Oracle_Window, alloc)
			for w in res.resp.data {
				if !oracle_addr_is_register(&g, w.addr) do append(&kept, w)
			}
			res.resp.data = kept[:]

			strings.builder_reset(&report)
			avr.format(&report, s.inst, u64(s.cpu.pc), avr.code_wrap(g.cfg.profile))
			fmt.sbprintf(&report, " at 0x%02x on %s", ea, mcu)
			what := strings.to_string(report)
			if problem := oracle_hard_problem(&s, o, &res); problem != "" {
				failed += 1
				testing.expectf(t, false, "%s: %s", what, problem)
				continue
			}
			clear(&diffs)
			oracle_diff_state(&g, &s, o, &res, &diffs)
			left := oracle_allow_apply(&g, .Pointer_Probe, &s, diffs[:], use)

			ok := true
			if oracle_addr_is_register(&g, ea) {
				before := oracle_probe_location(&g, s.cpu, ea)
				if s.inst.mnemonic == .Ld || s.inst.mnemonic == .Ldd {
					// simavr loads the register, the IR the memory byte.
					ok &= testing.expectf(t, o.regs[ORACLE_PROBE_REG] == before, "%s: simavr loaded %02x, the location holds %02x", what, o.regs[ORACLE_PROBE_REG], before)
					ok &= testing.expectf(t, res.resp.regs[ORACLE_PROBE_REG] == ~before, "%s: the IR loaded %02x, memory holds %02x", what, res.resp.regs[ORACLE_PROBE_REG], ~before)
				} else {
					// simavr stores into the register, the IR into memory.
					stray := Oracle_Stray_Write{space = avr.DMEM, addr = ea, val = ORACLE_PROBE_STORED}
					ok &= testing.expectf(t, oracle_probe_location(&g, o.cpu, ea) == ORACLE_PROBE_STORED, "%s: simavr left %02x there, want %02x", what, oracle_probe_location(&g, o.cpu, ea), ORACLE_PROBE_STORED)
					ok &= testing.expectf(t, oracle_probe_location(&g, res.resp.cpu, ea) == before, "%s: the IR changed the location to %02x", what, oracle_probe_location(&g, res.resp.cpu, ea))
					ok &= testing.expectf(t, len(res.stray) == 1 && res.stray[0] == stray, "%s: IR writes outside the windows %v, want %v", what, res.stray, stray)
				}
				// The pointer update is the same in both.
				base := oracle_operand_regs(s.inst) - {int(s.inst.d)}
				for r in base {
					ok &= testing.expectf(t, o.regs[r] == res.resp.regs[r], "%s: r%d is %02x in simavr, %02x in the IR", what, r, o.regs[r], res.resp.regs[r])
				}
				got: Oracle_Fields
				for d in diffs do got += {d.field}
				want := oracle_probe_expected_diffs(&g, &s, ea)
				ok &= testing.expectf(t, got == want && len(diffs) == card(want), "%s: differences in %v (%d), want exactly %v", what, got, len(diffs), want)
				ok &= testing.expectf(t, left == 0, "%s: %d differences not explained by the allow-list", what, left)
				if ok do diverged += 1
			} else {
				ok &= testing.expectf(t, len(diffs) == 0, "%s: plain I/O differs in %d fields", what, len(diffs))
				if ok do agreed += 1
			}
			if !ok {
				failed += 1
				strings.builder_reset(&report)
				oracle_write_report(&report, &g, &s, reqs[k], diffs[:])
				log.errorf("%s", strings.to_string(report))
			}
		}
		virtual.arena_free_all(&arena)
		log.infof("%s: %d pointer probe states, %d diverged as documented, %d agreed at plain I/O, %d failed", mcu, len(states), diverged, agreed, failed)
		// The probe states are fixed and every one must diverge, so both checks hold.
		oracle_allow_expect_used(t, &g, .Pointer_Probe, use, true, true)
	}
}

// --- the comparison itself (no oracle needed) --------------------------------------

// Fake harness answers, made from the IR's own result with known changes, must give
// exactly those differences, the allow-list must explain only what it lists, and the
// report must carry the table and the replay line.
@(test)
oracle_diff_finds_and_explains_differences :: proc(t: ^testing.T) {
	dev, _ := oracle_standin_init("atmega328p")
	g: Oracle_Gen
	if !testing.expect_value(t, oracle_gen_init(&g, dev, 1, 1), Oracle_Gen_Error.None) do return
	defer oracle_gen_destroy(&g)
	runner: Oracle_Ir_Runner
	oracle_ir_runner_init(&runner)
	defer oracle_ir_runner_destroy(&runner)
	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil, "arena") do return
	defer virtual.arena_destroy(&arena)
	alloc := virtual.arena_allocator(&arena)
	diffs := make([dynamic]Oracle_Diff)
	defer delete(diffs)
	use := make([]Oracle_Allow_Use, len(oracle_allow_list))
	defer delete(use)

	// The phase 1 state of a first word.
	state_of :: proc(g: ^Oracle_Gen, w0: u16) -> (s: Oracle_State, ok: bool) {
		for w, i in g.phase1 {
			if w == w0 {
				oracle_gen_state(g, i, &s)
				return s, true
			}
		}
		return {}, false
	}
	entry_index :: proc(name: string) -> int {
		for e, i in oracle_allow_list {
			if e.name == name do return i
		}
		return -1
	}

	// add r0, r0 with six changes; nothing in the allow-list applies.
	s, found := state_of(&g, 0x0C00)
	if !testing.expect(t, found, "add r0, r0 has no state") do return
	res := oracle_ir_step(&runner, &g, &s, alloc)
	if !testing.expect(t, res.lifted && res.err == .None, "add r0, r0 runs through the IR") do return
	o := res.resp
	o.pc += 2
	o.regs[5] ~= 0xFF
	o.sreg ~= 1 << u8(avr.Flag.H)
	o.other_writes = {{addr = 0x200, val = 7}}
	o.run_state = "sleeping"
	o.log = {"invalid opcode"}
	oracle_diff_state(&g, &s, &o, &res, &diffs)
	want := [?]Oracle_Field{.Pc, .R5, .Flag_H, .Other_Writes, .State, .Log}
	got := make([]Oracle_Field, len(diffs), alloc)
	for d, i in diffs do got[i] = d.field
	testing.expectf(t, slice.equal(got, want[:]), "differences %v, want %v", got, want)
	testing.expect_value(t, oracle_allow_apply(&g, .Random_States, &s, diffs[:], use), len(want))

	b := strings.builder_make(alloc)
	ws: [ORACLE_MAX_WINDOWS]Oracle_Window
	oracle_write_report(&b, &g, &s, oracle_state_request(&s, &ws), diffs[:])
	text := strings.to_string(b)
	for part in ([]string{"mismatch add r0, r0 (0x0C00) on atmega328p, seed 1, state ", "\n  r5 ", "\n  flag H ", "\n  write 0x0200 ", "\n  state ", "sleeping",
		"\n  replay: {\"op\":\"init\",\"mcu\":\"atmega328p\"}\n  replay: {\"op\":\"step\",", "}\n  replay: {\"op\":\"flush\"}"}) {
		testing.expectf(t, strings.contains(text, part), "the report lacks %q:\n%s", part, text)
	}

	// lpm r30/r31, Z+: a difference in Rd alone, with the IR holding the loaded byte
	// and simavr the incremented pointer's byte, is the documented choice. Any other
	// value on either side, or one more difference, is not.
	for w0 in ([]u16{0x91E5, 0x91F5}) {
		d := 30 if w0 == 0x91E5 else 31
		ei := entry_index("lpm/elpm r30, Z+" if d == 30 else "lpm/elpm r31, Z+")
		if !testing.expectf(t, ei >= 0, "no allow-list entry for lpm r%d, Z+", d) do return
		s, found = state_of(&g, w0)
		if !testing.expectf(t, found, "%04x has no state", w0) do return
		z := int(s.cpu.regs[30]) | int(s.cpu.regs[31]) << 8
		pointer := u8(z + 1) if d == 30 else u8((z + 1) >> 8)
		// A loaded byte unlike the pointer byte, so the two models must differ.
		for &w in s.windows[:s.n_windows] {
			if w.space == avr.PMEM && w.addr == z do w.bytes[0] = ~pointer
		}
		res = oracle_ir_step(&runner, &g, &s, alloc)
		if !testing.expectf(t, res.lifted && res.err == .None, "%04x runs through the IR", w0) do return
		if !testing.expectf(t, res.resp.regs[d] == ~pointer, "%04x: the IR loaded %02x, want %02x", w0, res.resp.regs[d], ~pointer) do return
		o = res.resp
		o.run_state = "running"
		apply :: proc(g: ^Oracle_Gen, s: ^Oracle_State, o: ^Oracle_Step_Response, res: ^Oracle_Ir_Result, diffs: ^[dynamic]Oracle_Diff, use: []Oracle_Allow_Use) -> int {
			clear(diffs)
			oracle_diff_state(g, s, o, res, diffs)
			return oracle_allow_apply(g, .Random_States, s, diffs[:], use)
		}
		use[ei] = {}
		o.regs[d] = pointer
		testing.expectf(t, apply(&g, &s, &o, &res, &diffs, use) == 0, "%04x: the pointer byte in simavr is explained", w0)
		testing.expect_value(t, use[ei], Oracle_Allow_Use{applied = 1, used = 1})
		// A wrong oracle value is not absorbed.
		o.regs[d] = pointer ~ 0x80
		testing.expectf(t, apply(&g, &s, &o, &res, &diffs, use) == 1, "%04x: a wrong simavr value is explained", w0)
		// Nor is a wrong IR value (a byte other than the loaded one).
		o.regs[d] = pointer
		res.resp.regs[d] ~= 0x01
		testing.expectf(t, apply(&g, &s, &o, &res, &diffs, use) == 1, "%04x: a wrong IR value is explained", w0)
		res.resp.regs[d] ~= 0x01
		// One more difference elsewhere stays.
		o.regs[29] ~= 0x01
		testing.expectf(t, apply(&g, &s, &o, &res, &diffs, use) == 1, "%04x: r29 is explained", w0)
		// Applied without a difference: counted, not used.
		o.regs = res.resp.regs
		testing.expectf(t, apply(&g, &s, &o, &res, &diffs, use) == 0, "%04x: no difference left", w0)
		testing.expect_value(t, use[ei], Oracle_Allow_Use{applied = 5, used = 2})
	}

	// A taken cpse over adiw r24, 0x0C: simavr's PC 4 bytes past the instruction, the
	// IR's 2 bytes is the oracle bug; any other PC difference is not.
	skip := entry_index("taken skip over adiw/sbiw with K low nibble C..F")
	if !testing.expect(t, skip >= 0, "no adiw/sbiw skip entry") do return
	s, found = state_of(&g, 0x1001) // cpse r0, r1
	if !testing.expect(t, found, "cpse r0, r1 has no state") do return
	s.cpu.regs[1] = s.cpu.regs[0]
	s.next_size = 2
	s.windows[0].len = 4
	s.windows[0].bytes[2], s.windows[0].bytes[3] = 0x0C, 0x96
	res = oracle_ir_step(&runner, &g, &s, alloc)
	if !testing.expect(t, res.lifted && res.err == .None, "cpse r0, r1 runs through the IR") do return
	testing.expect_value(t, res.resp.pc, s.cpu.pc + 4)
	o = res.resp
	o.run_state = "running"
	use[skip] = {}
	// simavr's PC past the instruction: the bug's +4, a wrong +6 and +0, and the
	// IR's own +2 (no difference, so applied but not used).
	for c in ([][2]int{{4, 0}, {6, 1}, {0, 1}, {2, 0}}) {
		o.pc = s.cpu.pc + 2 + c[0]
		clear(&diffs)
		oracle_diff_state(&g, &s, &o, &res, &diffs)
		testing.expectf(t, oracle_allow_apply(&g, .Random_States, &s, diffs[:], use) == c[1], "cpse: simavr PC %d bytes past the instruction", c[0])
	}
	testing.expect_value(t, use[skip], Oracle_Allow_Use{applied = 4, used = 1})

	// The pointer-probe entry is not active in the random runs: an ld r17, X at r1
	// with a difference in r17 is explained only in the probe run.
	probe := entry_index("pointer access to a register address")
	if !testing.expect(t, probe >= 0, "no pointer-probe entry") do return
	s, found = state_of(&g, 0x911C) // ld r17, X
	if !testing.expect(t, found, "ld r17, X has no state") do return
	s.cpu.regs[26], s.cpu.regs[27] = 0x01, 0x00
	for run in Oracle_Allow_Run {
		r17 := [?]Oracle_Diff{{field = .R17, oracle = 1, ir = 2, allowed_by = -1}}
		use[probe] = {}
		testing.expectf(t, oracle_allow_apply(&g, run, &s, r17[:], use) == (0 if run == .Pointer_Probe else 1), "ld r17, X at r1 in the %v run", run)
		testing.expect_value(t, use[probe].used, 1 if run == .Pointer_Probe else 0)
	}
}

