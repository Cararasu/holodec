// The corpus in SSA form (exit criterion of phase 3): the calls of the oracle test (oracle_call_test.odin),
// and every program from reset until main returns. From the same state as the flat IR the forms must end at the
// same address with the same registers and memory, after the same loads and stores in the same order. With
// simavr running, the oracle test compares the same runs with simavr, too.
//
// Every run is made twice, in the plain forms and in the simplified ones, and both are compared with the one flat run.
//
// The forms are built from the analysis that a session makes for the .elf, symbols included. What runs is the
// program of the .hex, as in the oracle test.
package tests

import "base:runtime"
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
import "../src/functions"
import "../src/ir"
import "../src/loader"
import "../src/session"
import "../src/ssa"
import "../src/tables"

// The only function that may leave code to the flat IR, in one build: there the switch pushes the address of the case and
// returns to it. That is a return, for all that a form says, and no jump whose targets package tables looks for. All
// others must run in SSA form alone.
@(private = "file")
SSA_FLAT_PROGRAM :: "switch_dense"
@(private = "file")
SSA_FLAT_FUNCTION :: "dense"
@(private = "file")
SSA_FLAT_DEVICE :: Corpus_Device.Attiny85
@(private = "file")
SSA_FLAT_LEVEL :: "O0"

// The limit for an SSA run, per instruction of the flat run: a step is a value there, and an instruction has several.
@(private = "file")
SSA_STEPS_PER_INSTRUCTION :: 40

Ssa_Call_Counts :: struct {
	programs:            int, // run from reset until main returned
	programs_flat_steps: int, // instructions that these runs left to the flat IR
	programs_fell_back:  int, // programs with such
	calls:               int,
	forms:               int, // built and validated, each because a run came to it
	accesses:            int, // loads and stores of the calls that were compared with the flat run
	instrs:              int, // that the flat runs of the calls did
	flat_steps:          int, // of these, those that the SSA runs left to the flat IR
	fell_back:           int, // calls with flat_steps
	with_simavr:         int, // calls compared with simavr as well
	failed:              int,
}

// The forms of one corpus binary, and a machine of its own to run them on.
Ssa_Calls :: struct {
	t:       ^testing.T,
	b:       ^Oracle_Call_Build,
	counts:  ^[Ssa_Version]Ssa_Call_Counts,
	version: Ssa_Version, // of the current run
	elf:     loader.Binary,
	fs:      facts.Store,
	a:       functions.Analysis,
	forms:   [Ssa_Version]map[u64]^ssa.Function,
	unknown: [dynamic]u64, // where the current run came to that is no function
	bad:     bool, // a form of the current run is not valid
	m:       ir.Machine,
	flat:    [dynamic]ir.Access, // of the flat run
	done:    int, // accesses of the SSA run
	differs: Maybe(ir.Access), // its first one that is not the one in `flat`; `done` counts up to it
	// The state when the C runtime calls main. It is the same for every call.
	regs:       []u64,
	written:    []Ssa_Byte,
	intrinsics: int,
}

@(private = "file")
Ssa_Byte :: struct {
	key: ir.Mem_Key,
	v:   u8,
}

@(private = "file")
ssa_calls_lookup :: proc(user: rawptr, entry: u64) -> ^ssa.Function {
	c := (^Ssa_Calls)(user)
	if f, ok := c.forms[c.version][entry]; ok do return f
	at, known := c.a.fns.index[entry]
	if !known {
		append(&c.unknown, entry)
		return nil
	}
	fn := &c.a.fns.list[at]
	f, err := ssa.build(&c.b.x.store, fn)
	c.forms[c.version][entry] = f
	c.counts[c.version].forms += 1
	if !testing.expectf(c.t, err.kind == .None, "%s, 0x%x: %v", c.b.elf_path, entry, err) {
		c.bad = true
		return nil
	}
	if c.version == .Simplified {
		if _, ok := simplify_form(c.t, f); !ok do c.bad = true
	}
	invalid := ssa.validate(f)
	if invalid.kind == .None do invalid = ssa.validate_places(f, &c.b.x.store, fn)
	if invalid.kind == .None && c.version == .Plain do invalid = ssa.validate_built(f)
	if !testing.expectf(c.t, invalid.kind == .None, "%s, 0x%x, %v: %v", c.b.elf_path, entry, c.version, invalid) do c.bad = true
	return f
}

@(private = "file")
ssa_calls_access :: proc(user: rawptr, access: ir.Access) {
	c := (^Ssa_Calls)(user)
	if c.differs != nil do return
	if c.done == len(c.flat) || c.flat[c.done] != access do c.differs = access
	else do c.done += 1
}

@(private = "file")
ssa_calls_record :: proc(user: rawptr, access: ir.Access) {
	append((^[dynamic]ir.Access)(user), access)
}

@(private = "file")
ssa_calls_run :: proc(c: ^Ssa_Calls, entry, stop: u64, flat_steps: int) -> ssa.Run_Result {
	clear(&c.unknown)
	c.bad = false
	c.done, c.differs = 0, nil
	return ssa.run(&c.b.x.store, &c.m, ssa_calls_lookup, c, entry, {addr = stop}, 1000 + SSA_STEPS_PER_INSTRUCTION * flat_steps)
}

// Writes how the SSA run that has just ended differs from the flat run, which ended at `stop` with its state
// in c.b.x.m and its accesses in c.flat.
@(private = "file")
ssa_calls_differences :: proc(c: ^Ssa_Calls, sb: ^strings.Builder, r: ssa.Run_Result, stop: u64) {
	flat := &c.b.x.m
	if c.bad do strings.write_string(sb, "  a form is not valid\n")
	if r.end != .Reached_Stop || r.pc != stop do fmt.sbprintf(sb, "  ended with %v, the flat run at 0x%x\n", r, stop)
	if access, differs := c.differs.?; differs {
		if c.done == len(c.flat) do fmt.sbprintf(sb, "  access %d is %v, the flat run has no more\n", c.done, access)
		else do fmt.sbprintf(sb, "  access %d is %v, in the flat run %v\n", c.done, access, c.flat[c.done])
	} else if c.done != len(c.flat) {
		fmt.sbprintf(sb, "  %d accesses, the flat run %d\n", c.done, len(c.flat))
	} else if c.done == 0 {
		// Every run has some: at least a return address.
		strings.write_string(sb, "  no loads and stores were recorded\n")
	}
	if c.m.intrinsics != flat.intrinsics do fmt.sbprintf(sb, "  %d intrinsics, the flat run %d\n", c.m.intrinsics, flat.intrinsics)
	for v, i in flat.regs do if c.m.regs[i] != v {
		fmt.sbprintf(sb, "  %s is %x, in the flat run %x\n", flat.arch.registers[i].name, c.m.regs[i], v)
	}
	if len(c.m.written) != len(flat.written) do fmt.sbprintf(sb, "  %d bytes written, by the flat run %d\n", len(c.m.written), len(flat.written))
	lowest: Maybe(ir.Mem_Key) // of the bytes that differ, as a map has no order
	for key, v in flat.written {
		if w, ok := c.m.written[key]; ok && w == v do continue
		low, any_yet := lowest.?
		if !any_yet || key.space < low.space || (key.space == low.space && key.addr < low.addr) do lowest = key
	}
	if key, any_differs := lowest.?; any_differs {
		w, ok := c.m.written[key]
		fmt.sbprintf(sb, "  %v is %x (written: %v), in the flat run %x\n", key, w, ok, flat.written[key])
	}
}

// Whether `function` of the program may leave the code at c.unknown to the flat IR.
@(private = "file")
ssa_calls_may_fall_back :: proc(c: ^Ssa_Calls, function: string) -> bool {
	if c.b.program != SSA_FLAT_PROGRAM || function != SSA_FLAT_FUNCTION do return false
	if c.b.level != SSA_FLAT_LEVEL || c.b.x.cfg.profile.name != corpus_device_names[SSA_FLAT_DEVICE] do return false
	if len(c.unknown) == 0 do return false // a form was left in some other way
	for addr in c.unknown {
		// The last code symbol up to `addr`; the list also has sizes and data.
		at: Corpus_Symbol
		for s in c.b.syms do if (s.kind == 'T' || s.kind == 't') && at.addr <= s.addr && s.addr <= addr do at = s
		if at.name != SSA_FLAT_FUNCTION do return false
	}
	return true
}

// Analyses the program and runs it from reset to main in both forms, and with `whole` also until main returns.
// Allocates with context.allocator, an arena, but needs ssa_calls_destroy, also on failure. `b` must stay where
// it is.
ssa_calls_init :: proc(t: ^testing.T, c: ^Ssa_Calls, b: ^Oracle_Call_Build, counts: ^[Ssa_Version]Ssa_Call_Counts, whole: bool) -> bool {
	c.t, c.b, c.counts = t, b, counts
	x := b.x
	data := corpus_read(t, b.elf_path) or_return
	elf_err: loader.Elf_Error
	c.elf, elf_err = loader.load_elf(transmute([]u8)data, avr.elf_config())
	testing.expectf(t, elf_err.kind == .None, "%s: %v", b.elf_path, elf_err) or_return
	facts.store_init(&c.fs)
	testing.expect_value(t, session.add_seeds(&c.fs, &c.elf, &x.cfg), facts.Error.None) or_return
	functions.analysis_init(&c.a, &c.fs)
	jump_tables: tables.Updater
	tables.updater_init(&jump_tables, &c.fs)
	err := tables.update(&jump_tables, &c.a, &x.store, &c.fs)
	testing.expectf(t, err.kind == .None, "%s: %v", b.elf_path, err) or_return

	ir.machine_init(&c.m, x.m.arch)
	c.m.backing, c.m.backing_user = x.m.backing, x.m.backing_user
	c.m.observer, c.m.observer_user = ssa_calls_access, c

	// First until the C runtime calls main, which is where the calls start from, then until main returns. After
	// that there is only an endless loop.
	stop := u64(b.main_addr)
	for part in 0 ..< 2 {
		clear(&c.flat)
		x.m.observer, x.m.observer_user = ssa_calls_record, &c.flat
		oracle_call_reset(x, &x.m)
		pc, steps, res := oracle_call_run(x, 0, stop, ORACLE_CALL_INIT_MAX_STEPS)
		x.m.observer, x.m.observer_user = nil, nil
		testing.expectf(t, res == .Reached_Stop, "%s: the flat run from reset ended with %v at 0x%x", b.elf_path, res, pc) or_return
		for version in Ssa_Version {
			c.version = version
			oracle_call_reset(x, &c.m)
			r := ssa_calls_run(c, 0, stop, steps)
			sb := strings.builder_make()
			ssa_calls_differences(c, &sb, r, stop)
			if r.flat_steps > 0 && !(part == 1 && ssa_calls_may_fall_back(c, SSA_FLAT_FUNCTION)) {
				fmt.sbprintf(&sb, "  %d instructions ran from the flat IR, from %x on\n", r.flat_steps, c.unknown[:min(len(c.unknown), 8)])
			}
			text := strings.to_string(sb)
			testing.expectf(t, text == "", "%s: from reset to 0x%x the SSA form (%v) differs from the flat IR:\n%s", b.elf_path, stop, version, text) or_return
			if part == 0 do continue
			n := &counts[version]
			n.programs += 1
			n.programs_flat_steps += r.flat_steps
			if r.flat_steps > 0 do n.programs_fell_back += 1
		}
		if part == 1 do break

		c.regs = slice.clone(c.m.regs)
		c.written = make([]Ssa_Byte, len(c.m.written))
		i := 0
		for key, v in c.m.written {
			c.written[i] = {key, v}
			i += 1
		}
		c.intrinsics = c.m.intrinsics
		if !whole do break
		sp := ir.read_reg(&x.m, avr.SP)
		stop = 0
		for k in 1 ..= u64(x.cfg.profile.pc_bytes) {
			byte, _ := ir.read_byte(&x.m, avr.DMEM, sp + k)
			stop = stop << 8 | u64(byte)
		}
		stop *= 2
	}
	return true
}

ssa_calls_destroy :: proc(c: ^Ssa_Calls) {
	for forms in c.forms {
		for _, f in forms do ssa.destroy(f)
		delete(forms)
	}
	delete(c.unknown)
	delete(c.flat)
	delete(c.regs)
	delete(c.written)
	ir.machine_destroy(&c.m)
	functions.analysis_destroy(&c.a)
	facts.store_destroy(&c.fs)
	loader.binary_destroy(&c.elf)
}

// Makes the request `i` in both SSA forms and compares each with the flat run `r`, which must be the last thing that
// has run on c.b.x.m, with its accesses in c.flat; and with the answer of simavr, if given.
ssa_calls_check :: proc(c: ^Ssa_Calls, p: ^Oracle_Call_Plan, i: int, r: ^Oracle_Call_Response, simavr: ^Oracle_Call_Response = nil) {
	if r.result != "returned" do return // the caller reports it, and the count of calls is too low
	for version in Ssa_Version {
		c.version = version
		ssa_calls_check_version(c, p, i, r, simavr)
	}
}

@(private = "file")
ssa_calls_check_version :: proc(c: ^Ssa_Calls, p: ^Oracle_Call_Plan, i: int, r: ^Oracle_Call_Response, simavr: ^Oracle_Call_Response) {
	counts := &c.counts[c.version]
	req := c.b.reqs[i]
	copy(c.m.regs, c.regs)
	clear(&c.m.written)
	for byte in c.written do c.m.written[byte.key] = byte.v
	c.m.intrinsics = c.intrinsics
	oracle_call_enter(c.b.x, &c.m, req)
	end := ssa_calls_run(c, u64(req.entry), u64(req.sentinel), r.steps)

	sb := strings.builder_make()
	ssa_calls_differences(c, &sb, end, u64(req.sentinel))
	if end.flat_steps > 0 {
		counts.fell_back += 1
		if !ssa_calls_may_fall_back(c, p.fns[c.b.owner[i]].name) {
			fmt.sbprintf(&sb, "  %d instructions ran from the flat IR, from %x on\n", end.flat_steps, c.unknown[:min(len(c.unknown), 8)])
		}
	}
	if simavr != nil && simavr.result == "returned" {
		// What an SSA run does not have comes from the flat run: its steps are values, and it does not know
		// the lowest stack pointer, which bounds the stack window. The oracle test compares both.
		s := r^
		s.pc = int(end.pc)
		oracle_call_collect(c.b.x, &c.m, req, r.data[1].addr, &s)
		table := strings.builder_make()
		if oracle_call_diffs(&table, c.b.x.cfg, simavr, &s, true) > 0 {
			fmt.sbprintf(&sb, "  %-14s %-16s %s\n%s", "field", "oracle", "ssa", strings.to_string(table))
		}
		counts.with_simavr += 1
	}
	counts.calls += 1
	counts.accesses += c.done
	counts.instrs += r.steps
	counts.flat_steps += end.flat_steps
	if text := strings.to_string(sb); text != "" {
		counts.failed += 1
		if counts.failed > p.max_report do return
		title := strings.builder_make()
		oracle_call_title(&title, p, c.b, i)
		testing.expectf(c.t, false, "in SSA form (%v) %s\n%s", c.version, strings.to_string(title), text)
	}
}

// For the end of a device: that everything in the plan was run in SSA form, the programs as a whole only with
// `whole`, and a line about it.
ssa_calls_expect :: proc(t: ^testing.T, p: ^Oracle_Call_Plan, dev: Corpus_Device, all: ^[Ssa_Version]Ssa_Call_Counts, whole: bool) {
	for &n, version in all do ssa_calls_expect_version(t, p, dev, version, &n, whole)
}

@(private = "file")
ssa_calls_expect_version :: proc(t: ^testing.T, p: ^Oracle_Call_Plan, dev: Corpus_Device, version: Ssa_Version, n: ^Ssa_Call_Counts, whole: bool) {
	mcu := corpus_device_names[dev]
	log.infof("%s in SSA form: %v: %d programs from reset to the return of main (%d instructions in %d of them ran from the flat IR), " +
		"%d calls compared with the flat IR, %d with simavr, %d differ; %d loads and stores compared; " +
		"%d functions built and validated; %d of %d instructions (%.3f%%) in %d calls ran from the flat IR",
		mcu, version, n.programs, n.programs_flat_steps, n.programs_fell_back, n.calls, n.with_simavr, n.failed, n.accesses, n.forms,
		n.flat_steps, n.instrs, 100 * f64(n.flat_steps) / f64(max(n.instrs, 1)), n.fell_back)
	programs, calls := 0, 0
	if whole do for program in p.programs do if !corpus_is_skipped(p.skips, dev, program) do programs += len(corpus_levels)
	for f in p.fns do if dev in f.devices && !corpus_is_skipped(p.skips, dev, f.program) do calls += len(corpus_levels) * p.calls
	testing.expectf(t, n.failed == 0, "%s: %d calls differ in SSA form (%v)", mcu, n.failed, version)
	testing.expectf(t, n.programs == programs, "%s: %d of %d programs were run in SSA form (%v)", mcu, n.programs, programs, version)
	testing.expectf(t, calls > 0 && n.calls == calls, "%s: %d of %d calls were made in SSA form (%v)", mcu, n.calls, calls, version)
	// An exception that explains nothing must go.
	if dev == SSA_FLAT_DEVICE && oracle_call_is_default(p) && !corpus_is_skipped(p.skips, dev, SSA_FLAT_PROGRAM) do testing.expectf(t, n.fell_back > 0, "%s: no call needed the flat IR: SSA_FLAT_FUNCTION is out of date", mcu)
}

// --- without simavr -----------------------------------------------------------------------------

// One test per device, so that they run beside each other.
@(test)
ssa_calls_agree_atmega328p :: proc(t: ^testing.T) { ssa_corpus_calls(t, .Atmega328p) }
@(test)
ssa_calls_agree_atmega2560 :: proc(t: ^testing.T) { ssa_corpus_calls(t, .Atmega2560) }
@(test)
ssa_calls_agree_attiny85 :: proc(t: ^testing.T) { ssa_corpus_calls(t, .Attiny85) }

@(private = "file")
ssa_corpus_calls :: proc(t: ^testing.T, dev: Corpus_Device) {
	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	start := time.tick_now()
	keep, batch: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&keep) == nil && virtual.arena_init_growing(&batch) == nil, "arena") do return
	defer virtual.arena_destroy(&keep)
	defer virtual.arena_destroy(&batch)
	plan, ok := oracle_call_plan(t, virtual.arena_allocator(&keep))
	if !ok do return

	mcu := corpus_device_names[dev]
	cfg, known := oracle_device_config(mcu)
	if !testing.expectf(t, known, "%s: no avr.Config", mcu) do return
	counts: [Ssa_Version]Ssa_Call_Counts
	for program in plan.programs {
		if corpus_is_skipped(plan.skips, dev, program) do continue
		for level in corpus_levels {
			virtual.arena_free_all(&batch)
			ssa_corpus_build(t, &plan, dev, cfg, program, level, &counts, virtual.arena_allocator(&batch))
		}
	}
	ssa_calls_expect(t, &plan, dev, &counts, true)
	log.infof("%s in SSA form: %.1f s", mcu, time.duration_seconds(time.tick_since(start)))
}

@(private = "file")
ssa_corpus_build :: proc(t: ^testing.T, p: ^Oracle_Call_Plan, dev: Corpus_Device, cfg: avr.Config, program, level: string, counts: ^[Ssa_Version]Ssa_Call_Counts, allocator: runtime.Allocator) {
	context.allocator = allocator
	// The oracle test checks that simavr has the same bounds.
	profile := cfg.profile
	b, ok := oracle_call_load(t, p, dev, cfg, int(profile.flash_bytes) - 1, int(profile.ram_start), int(profile.ram_end), program, level, allocator)
	defer oracle_call_ir_destroy(b.x)
	if !ok do return
	c: Ssa_Calls
	defer ssa_calls_destroy(&c)
	if !ssa_calls_init(t, &c, &b, counts, true) do return
	for req, i in b.reqs {
		r := oracle_ir_call(b.x, req, allocator, &c.flat)
		testing.expectf(t, r.result == "returned", "%s: the flat run of call %d: %s %s %s", b.elf_path, i, r.result, r.reason, r.error)
		ssa_calls_check(&c, p, i, &r)
	}
}
