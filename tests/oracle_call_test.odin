// Whole-function differential test against simavr (oracle plan, section 2,
// decisions 3, 9 and 16, step 9). Every function of corpus/manifest.txt is
// called with random inputs at every level on every device, once in the harness
// (its `call` op) and once through the lifted IR, from reset: the C runtime runs
// to main, then the arguments are set as the avr-gcc ABI passes them, r1 = 0, a
// sentinel return address is pushed, and the function runs until it returns to
// the sentinel. Result kind, step count, registers, SREG, SP (RAMPZ and EIND on
// devices that have them), the bytes from __data_start to __bss_end and the stack
// from the lowest SP of the call to ramend are compared. A step that crashes (the
// IR cannot lift or execute it, or simavr refuses it or crashes in it) is not
// counted, and the PC is its address, on both sides.
//
// Every call then runs a third time, in SSA form (ssa_call_test.odin), and must agree with
// both. That file makes the same calls without simavr, too.
//
// The IR side loads the .hex and takes symbol addresses from the .sym file
// (avr-nm). Follow-up: switch to the ELF loader once the elf stream has landed.
package tests

import "base:runtime"
import "core:fmt"
import "core:log"
import "core:math/rand"
import "core:mem/virtual"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"
import "../src/arch"
import "../src/avr"
import "../src/blocks"
import "../src/ir"
import "../src/loader"

ORACLE_ENV_CALLS :: "HOLODEC_ORACLE_CALLS"

// Random inputs per (function, level, device).
ORACLE_DEFAULT_CALLS :: 20

// A corpus function returns within a few hundred thousand steps (manifest ranges).
ORACLE_CALL_MAX_STEPS :: 2_000_000

// Reset to main on the IR side; the harness has its own limit (CALL_INIT_MAX_STEPS).
ORACLE_CALL_INIT_MAX_STEPS :: 10_000_000

// avr-gcc's offset of data addresses in symbols.
ORACLE_DATA_OFFSET :: 0x800000

oracle_calls :: proc() -> (n: int, ok: bool) {
	n, ok = oracle_env_int(ORACLE_ENV_CALLS, ORACLE_DEFAULT_CALLS)
	return n, ok && n > 0
}

// --- the IR side -------------------------------------------------------------------

// One corpus binary on the IR side: the .hex in PMEM behind a blocks.Store, and a
// machine whose memory starts as simavr's does: data memory reads as zero up to
// ramend, unprogrammed flash as 0xFF up to flashend. Must not move after init (the
// frontend and the machine point into it).
Oracle_Call_Ir :: struct {
	bin:      loader.Binary,
	cfg:      avr.Config,
	fe:       blocks.Frontend,
	store:    blocks.Store,
	m:        ir.Machine,
	flashend: int,
	ramstart: int,
	ramend:   int,
}

// Needs oracle_call_ir_destroy also on error.
oracle_call_ir_init :: proc(x: ^Oracle_Call_Ir, hex: string, cfg: avr.Config,
	flashend, ramstart, ramend: int) -> loader.Ihex_Error {
	err: loader.Ihex_Error
	x.bin, err = loader.load_ihex(hex, avr.PMEM, {.Read, .Exec})
	x.cfg = cfg
	x.flashend = flashend
	x.ramstart = ramstart
	x.ramend = ramend
	x.fe = avr.make_frontend(&x.cfg, &x.bin.memory)
	blocks.store_init(&x.store, &x.fe)
	ir.machine_init(&x.m, avr.architecture())
	x.m.backing = oracle_call_backing
	x.m.backing_user = x
	return err
}

oracle_call_ir_destroy :: proc(x: ^Oracle_Call_Ir) {
	ir.machine_destroy(&x.m)
	blocks.store_destroy(&x.store)
	loader.binary_destroy(&x.bin)
}

@(private="file")
oracle_call_backing :: proc(user: rawptr, space: arch.Space_Id, addr: u64) -> (u8, bool) {
	x := (^Oracle_Call_Ir)(user)
	switch space {
	case avr.PMEM:
		if v, ok := loader.read_u8(&x.bin.memory, space, addr); ok do return v, true
		return 0xFF, addr <= u64(x.flashend)
	case avr.DMEM:
		return 0, addr <= u64(x.ramend)
	}
	return 0, false
}

// blocks.run with the harness's order (the PC is checked before the step limit, so
// reaching `stop` in exactly max_steps steps counts as reaching it) and, if
// `min_sp` is given, the lowest SP after a step. A step that cannot be lifted or
// executed is not counted and leaves `end_pc` at its address, as a crash in the
// harness does.
oracle_call_run :: proc(x: ^Oracle_Call_Ir, pc, stop: u64, max_steps: int,
	min_sp: ^u64 = nil) -> (end_pc: u64, steps: int, res: blocks.Run_Result) {
	end_pc = pc
	for {
		if end_pc == stop do return end_pc, steps, .Reached_Stop
		if steps == max_steps do return end_pc, steps, .Step_Limit
		idx, ok := blocks.get(&x.store, end_pc)
		if !ok do return end_pc, steps, .Lift_Failed
		i := blocks.instr(&x.store, idx)
		next, err := ir.execute(&x.m, blocks.instr_ops(&x.store, idx), i.addr + u64(i.size))
		if err != .None do return end_pc, steps, .Exec_Error
		end_pc = next
		steps += 1
		if min_sp != nil do min_sp^ = min(min_sp^, ir.read_reg(&x.m, avr.SP))
	}
}

// simavr's reset: registers, RAM and SREG zero, SP = ramend. The PC is 0 then.
oracle_call_reset :: proc(x: ^Oracle_Call_Ir, m: ^ir.Machine) {
	for &v in m.regs do v = 0
	clear(&m.written)
	m.intrinsics = 0
	ir.write_reg(m, avr.SP, u64(x.ramend))
}

// Sets the arguments, r1 and the return address for the call. Returns SP at the entry.
oracle_call_enter :: proc(x: ^Oracle_Call_Ir, m: ^ir.Machine, req: Oracle_Call_Request) -> (sp: u64) {
	for w in req.args {
		for b, j in w.bytes do ir.write_reg(m, arch.Reg_Id(w.addr + j), u64(b))
	}
	ir.write_reg(m, arch.Reg_Id(1), 0) // avr-gcc's zero register
	sp = ir.read_reg(m, avr.SP)
	for b, i in req.stack {
		ir.write_byte(m, avr.DMEM, (sp - u64(len(req.stack)) + 1 + u64(i)) & 0xFFFF, b)
	}
	sp -= u64(len(req.stack))
	ret := u64(req.sentinel) >> 1
	for i in 0 ..< int(x.cfg.profile.pc_bytes) {
		ir.write_byte(m, avr.DMEM, (sp - u64(i)) & 0xFFFF, u8(ret >> (8 * uint(i))))
	}
	sp = (sp - u64(x.cfg.profile.pc_bytes)) & 0xFFFF
	ir.write_reg(m, avr.SP, sp)
	return
}

// The registers of the machine, the dump range, and the stack from `stack_lo` to ramend.
oracle_call_collect :: proc(x: ^Oracle_Call_Ir, m: ^ir.Machine, req: Oracle_Call_Request, stack_lo: int,
	r: ^Oracle_Call_Response, allocator := context.allocator) {
	for i in 0 ..< 32 do r.regs[i] = u8(ir.read_reg(m, arch.Reg_Id(i)))
	r.sp = u16(ir.read_reg(m, avr.SP))
	r.rampz = u8(ir.read_reg(m, avr.RAMPZ))
	r.eind = u8(ir.read_reg(m, avr.EIND))
	r.sreg = 0
	for f in avr.Flag do r.sreg |= u8(ir.read_reg(m, avr.flag_reg(f)) & 1) << u8(f)
	r.data = make([]Oracle_Window, 2, allocator)
	r.data[0] = oracle_call_ir_window(m, req.dump_lo, req.dump_hi, allocator)
	r.data[1] = oracle_call_ir_window(m, stack_lo, x.ramend + 1, allocator)
}

// Runs a call request through the IR exactly as the harness does (see the `call`
// op in tools/oracle/avr_oracle.c) and answers in the harness's shape. Strings and
// slices are allocated with `allocator`. The loads and stores of the call itself go to
// `accesses`, if given.
oracle_ir_call :: proc(x: ^Oracle_Call_Ir, req: Oracle_Call_Request,
	allocator := context.allocator, accesses: ^[dynamic]ir.Access = nil) -> (r: Oracle_Call_Response) {
	m := &x.m
	r.id = req.id
	oracle_call_reset(x, m)
	pc, steps, res := oracle_call_run(x, 0, u64(req.init_until), ORACLE_CALL_INIT_MAX_STEPS)
	r.init_steps = steps
	if res != .Reached_Stop {
		r.error = fmt.aprintf("IR init stopped with %v at 0x%x after %d steps", res, pc, steps,
			allocator = allocator)
		return
	}

	min_sp := oracle_call_enter(x, m, req)
	if accesses != nil {
		clear(accesses)
		m.observer, m.observer_user = oracle_call_record, accesses
	}
	defer m.observer, m.observer_user = nil, nil
	pc, steps, res = oracle_call_run(x, u64(req.entry), u64(req.sentinel), req.max_steps, &min_sp)
	r.steps = steps
	r.pc = int(pc)
	switch res {
	case .Reached_Stop: r.result = "returned"
	case .Step_Limit:   r.result = "step_limit"
	case .Lift_Failed:
		r.result = "crashed"
		r.reason = fmt.aprintf("not lifted at 0x%x", pc, allocator = allocator)
	case .Exec_Error:
		r.result = "crashed"
		r.reason = fmt.aprintf("IR execution error at 0x%x", pc, allocator = allocator)
	}
	// The harness bounds the stack so: from the lowest byte a push or call can have
	// written, not below RAM, to ramend.
	oracle_call_collect(x, m, req, max(int(min_sp) + 1, x.ramstart), &r, allocator)
	return
}

@(private="file")
oracle_call_record :: proc(user: rawptr, access: ir.Access) {
	append((^[dynamic]ir.Access)(user), access)
}

@(private="file")
oracle_call_ir_window :: proc(m: ^ir.Machine, lo, hi: int,
	allocator: runtime.Allocator) -> Oracle_Window {
	bytes := make([]u8, max(hi - lo, 0), allocator)
	for &v, i in bytes {
		v, _ = ir.read_byte(m, avr.DMEM, u64(lo + i))
	}
	return {addr = lo, bytes = bytes}
}

// --- inputs ---------------------------------------------------------------------

// FNV-1a and the splitmix64 finaliser (oracle_state.odin): a seed per (program,
// function), so every function gets its own inputs, the same at every level and on
// every device.
@(private="file")
oracle_call_seed :: proc(seed: u64, program, function: string) -> u64 {
	h := u64(0xCBF29CE484222325)
	for s in ([]string{program, "/", function}) do h = oracle_fnv(h, s)
	return oracle_mix(seed ~ h)
}

// The bounds and 0 (if in range) with probability 1/8 each, otherwise uniform.
@(private="file")
oracle_call_value :: proc(a: Corpus_Arg, gen: rand.Generator) -> i128 {
	switch rand.int_max(8, gen) {
	case 0: return a.lo
	case 1: return a.hi
	case 2: if a.lo <= 0 && 0 <= a.hi do return 0
	}
	span := a.hi - a.lo + 1 // at most 2^64
	r := i128(rand.uint64(gen))
	if span > i128(max(u64)) do return a.lo + r
	return a.lo + r % span
}

// The avr-gcc calling convention: arguments from r25 down, each starting at an even
// register (a 1-byte argument in the low register of its pair), the low byte in the
// lowest register. The first argument that would go below r8, and every one after
// it, goes on the stack, low byte at the lowest address, without padding.
oracle_call_abi :: proc(f: Corpus_Function, values: []i128,
	allocator := context.allocator) -> (args: []Oracle_Window, stack: []u8) {
	wins := make([dynamic]Oracle_Window, allocator)
	st := make([dynamic]u8, allocator)
	reg := 26
	on_stack := false
	for a, i in f.args {
		n := corpus_type_size(a.type)
		bytes := make([]u8, n, allocator)
		for j in 0 ..< n do bytes[j] = u8(u128(values[i]) >> uint(8 * j))
		even := n + (n & 1)
		if !on_stack && reg - even >= 8 {
			reg -= even
			append(&wins, Oracle_Window{addr = reg, bytes = bytes})
		} else {
			on_stack = true
			append(&st, ..bytes)
		}
	}
	return wins[:], st[:]
}

// What is called: the manifest's functions with their inputs.
Oracle_Call_Plan :: struct {
	fns:        []Corpus_Function,
	programs:   []string,   // in manifest order
	inputs:     [][][]i128, // per function, per call: the argument values
	skips:      []Corpus_Skip,
	calls:      int, // per function, level and device
	seed:       u64,
	max_report: int,
}

// The number of calls and the seed can be changed by the environment.
oracle_call_is_default :: proc(p: ^Oracle_Call_Plan) -> bool {
	return p.calls >= ORACLE_DEFAULT_CALLS && p.seed == ORACLE_DEFAULT_SEED
}

// Everything is allocated in `keep`, an arena. Needs corpus/out.
oracle_call_plan :: proc(t: ^testing.T, keep: runtime.Allocator) -> (p: Oracle_Call_Plan, ok: bool) {
	calls_ok, seed_ok, mr_ok: bool
	p.calls, calls_ok = oracle_calls()
	p.seed, seed_ok = oracle_seed()
	p.max_report, mr_ok = oracle_max_report()
	testing.expectf(t, calls_ok && seed_ok && mr_ok, "%s, %s or %s is malformed",
		ORACLE_ENV_CALLS, ORACLE_ENV_SEED, ORACLE_ENV_MAX_REPORT) or_return

	manifest_text := corpus_read(t, CORPUS_MANIFEST, keep) or_return
	merr: Corpus_Manifest_Error
	p.fns, merr = corpus_parse_manifest(manifest_text, keep)
	testing.expectf(t, merr.kind == .None, "%s:%d: %v", CORPUS_MANIFEST, merr.line, merr.kind) or_return
	toolchain_text := corpus_read(t, CORPUS_TOOLCHAIN, keep) or_return
	sok: bool
	p.skips, sok = corpus_parse_skips(toolchain_text, keep)
	testing.expectf(t, sok, "%s: malformed skip line", CORPUS_TOOLCHAIN) or_return

	// A function's inputs are the same everywhere.
	programs := make([dynamic]string, keep)
	p.inputs = make([][][]i128, len(p.fns), keep)
	for f, fi in p.fns {
		found := false
		for name in programs do found ||= name == f.program
		if !found do append(&programs, f.program)
		rs: rand.Xoshiro256_Random_State
		gen := rand.xoshiro256_random_generator(&rs)
		rand.reset_u64(oracle_call_seed(p.seed, f.program, f.name), gen)
		p.inputs[fi] = make([][]i128, p.calls, keep)
		for k in 0 ..< p.calls {
			p.inputs[fi][k] = make([]i128, len(f.args), keep)
			for a, ai in f.args do p.inputs[fi][k][ai] = oracle_call_value(a, gen)
		}
	}
	p.programs = programs[:]
	return p, true
}

// A symbol's address; data symbols without avr-gcc's offset.
oracle_call_symbol :: proc(t: ^testing.T, syms: []Corpus_Symbol,
	name, path: string) -> (addr: int, ok: bool) {
	s, found := corpus_symbol_lookup(syms, name)
	if !testing.expectf(t, found, "%s: no symbol %s", path, name) do return 0, false
	return int(s.addr - ORACLE_DATA_OFFSET) if s.addr >= ORACLE_DATA_OFFSET else int(s.addr), true
}

// One corpus binary with the calls to make in it.
Oracle_Call_Build :: struct {
	program, level: string,
	elf_path:       string,
	x:              ^Oracle_Call_Ir,
	syms:           []Corpus_Symbol,
	main_addr:      int,
	reqs:           []Oracle_Call_Request,
	owner:          []int, // the function of each request, in Oracle_Call_Plan.fns
}

// Everything is allocated in `allocator`, an arena the caller resets, but b.x needs
// oracle_call_ir_destroy, also if ok is false. Without requests there is nothing to call.
oracle_call_load :: proc(t: ^testing.T, p: ^Oracle_Call_Plan, dev: Corpus_Device, cfg: avr.Config,
	flashend, ramstart, ramend: int, program, level: string,
	allocator: runtime.Allocator) -> (b: Oracle_Call_Build, ok: bool) {
	context.allocator = allocator
	b = {program = program, level = level, x = new(Oracle_Call_Ir)}
	sym_path := corpus_output_path(dev, program, level, "sym")
	hex_path := corpus_output_path(dev, program, level, "hex")
	b.elf_path = corpus_output_path(dev, program, level, "elf")
	sym_text := corpus_read(t, sym_path) or_return
	line: int
	sok: bool
	b.syms, line, sok = corpus_parse_sym(sym_text)
	testing.expectf(t, sok, "%s:%d: malformed line", sym_path, line) or_return
	hex_text := corpus_read(t, hex_path) or_return
	b.main_addr = oracle_call_symbol(t, b.syms, "main", sym_path) or_return
	data_start := oracle_call_symbol(t, b.syms, "__data_start", sym_path) or_return
	bss_end := oracle_call_symbol(t, b.syms, "__bss_end", sym_path) or_return
	ierr := oracle_call_ir_init(b.x, hex_text, cfg, flashend, ramstart, ramend)
	testing.expectf(t, ierr.kind == .None, "%s:%d: %v", hex_path, ierr.line, ierr.kind) or_return

	reqs := make([dynamic]Oracle_Call_Request)
	owner := make([dynamic]int)
	for f, fi in p.fns {
		if f.program != program || dev not_in f.devices do continue
		entry := oracle_call_symbol(t, b.syms, f.name, sym_path) or_continue
		for values in p.inputs[fi] {
			args, stack := oracle_call_abi(f, values)
			append(&reqs, Oracle_Call_Request {
				id = len(reqs), elf = b.elf_path, mcu = corpus_device_names[dev],
				// The last flash word: inside flash on both sides, never code in the corpus.
				init_until = b.main_addr, entry = entry, sentinel = flashend + 1 - 2,
				max_steps = ORACLE_CALL_MAX_STEPS,
				args = args, stack = stack, dump_lo = data_start, dump_hi = bss_end,
			})
			append(&owner, fi)
		}
	}
	b.reqs, b.owner = reqs[:], owner[:]
	return b, true
}

// "prog/f-O2 on atmega328p, seed 42, input 3: f(1, 2)" for the request `i`.
oracle_call_title :: proc(b: ^strings.Builder, p: ^Oracle_Call_Plan, x: ^Oracle_Call_Build, i: int) {
	fi := x.owner[i]
	k := i
	for k > 0 && x.owner[k - 1] == fi do k -= 1
	f := p.fns[fi]
	fmt.sbprintf(b, "%s/%s-%s on %s, seed %d, input %d: %s(", x.program, f.name, x.level,
		x.reqs[i].mcu, p.seed, i - k, f.name)
	for v, j in p.inputs[fi][i - k] {
		if j > 0 do strings.write_string(b, ", ")
		fmt.sbprintf(b, "%v", v)
	}
	strings.write_string(b, ")")
}

// --- comparison and report ---------------------------------------------------------

@(private="file")
oracle_call_row :: proc(b: ^strings.Builder, field, oracle, ir: string) {
	fmt.sbprintf(b, "  %-14s %-16s %s\n", field, oracle, ir)
}

@(private="file")
oracle_call_result_text :: proc(r: ^Oracle_Call_Response) -> string {
	if r.error != "" do return fmt.tprintf("error (%s)", r.error)
	if r.reason != "" do return fmt.tprintf("%s (%s)", r.result, r.reason)
	return r.result
}

// Writes a table row for every compared field that differs and returns their
// number. With `outcome`, the result kind, step counts and the harness log count
// too; without, only the machine state (for the bisection).
oracle_call_diffs :: proc(b: ^strings.Builder, cfg: avr.Config, o, r: ^Oracle_Call_Response,
	outcome: bool) -> (n: int) {
	if outcome {
		if o.result != r.result || o.error != "" || r.error != "" {
			oracle_call_row(b, "result", oracle_call_result_text(o), oracle_call_result_text(r))
			n += 1
		}
		if o.error != "" || r.error != "" do return
		if o.init_steps != r.init_steps {
			oracle_call_row(b, "init steps", fmt.tprint(o.init_steps), fmt.tprint(r.init_steps))
			n += 1
		}
		if o.steps != r.steps {
			oracle_call_row(b, "steps", fmt.tprint(o.steps), fmt.tprint(r.steps))
			n += 1
		}
		for e in o.log {
			oracle_call_row(b, "log", e, "-")
			n += 1
		}
	}
	if o.pc != r.pc {
		oracle_call_row(b, "pc", fmt.tprintf("0x%x", o.pc), fmt.tprintf("0x%x", r.pc))
		n += 1
	}
	for i in 0 ..< 32 {
		if o.regs[i] == r.regs[i] do continue
		oracle_call_row(b, fmt.tprintf("r%d", i), fmt.tprintf("%02x", o.regs[i]),
			fmt.tprintf("%02x", r.regs[i]))
		n += 1
	}
	flag_names := "CZNVSHTI"
	for f in avr.Flag {
		ob, ib := o.sreg >> u8(f) & 1, r.sreg >> u8(f) & 1
		if ob == ib do continue
		oracle_call_row(b, fmt.tprintf("flag %c", flag_names[int(f)]), fmt.tprint(ob),
			fmt.tprint(ib))
		n += 1
	}
	if o.sp != r.sp {
		oracle_call_row(b, "sp", fmt.tprintf("0x%04x", o.sp), fmt.tprintf("0x%04x", r.sp))
		n += 1
	}
	if avr.has_rampz(cfg.profile) && o.rampz != r.rampz {
		oracle_call_row(b, "rampz", fmt.tprintf("%02x", o.rampz), fmt.tprintf("%02x", r.rampz))
		n += 1
	}
	if avr.has_eind(cfg.profile) && o.eind != r.eind {
		oracle_call_row(b, "eind", fmt.tprintf("%02x", o.eind), fmt.tprintf("%02x", r.eind))
		n += 1
	}
	if len(o.data) != 2 || len(r.data) != 2 {
		oracle_call_row(b, "data", fmt.tprintf("%d windows", len(o.data)),
			fmt.tprintf("%d windows", len(r.data)))
		return n + 1
	}
	n += oracle_call_window_diffs(b, "data window", o.data[0], r.data[0])
	n += oracle_call_window_diffs(b, "stack window", o.data[1], r.data[1])
	return
}

// A row for different bounds (the stack window starts at the lowest SP + 1, which
// can differ), and one for every byte that differs where both windows have it.
@(private="file")
oracle_call_window_diffs :: proc(b: ^strings.Builder, name: string,
	o, r: Oracle_Window) -> (n: int) {
	if o.addr != r.addr || len(o.bytes) != len(r.bytes) {
		oracle_call_row(b, name, fmt.tprintf("0x%04x+%d", o.addr, len(o.bytes)),
			fmt.tprintf("0x%04x+%d", r.addr, len(r.bytes)))
		n += 1
	}
	for a in max(o.addr, r.addr) ..< min(o.addr + len(o.bytes), r.addr + len(r.bytes)) {
		ov, iv := o.bytes[a - o.addr], r.bytes[a - r.addr]
		if ov == iv do continue
		oracle_call_row(b, fmt.tprintf("data 0x%04x", a), fmt.tprintf("%02x", ov),
			fmt.tprintf("%02x", iv))
		n += 1
	}
	return
}

@(private="file")
oracle_call_write_replay :: proc(b: ^strings.Builder, req: Oracle_Call_Request) {
	strings.write_string(b, "  replay (pipe these lines without \"replay: \" into the harness):\n")
	strings.write_string(b, "  replay: ")
	oracle_encode_init(b, req.mcu)
	strings.write_string(b, "\n  replay: ")
	oracle_encode_call(b, req)
	strings.write_string(b, "\n  replay: {\"op\":\"flush\"}")
}

@(private="file")
oracle_call_response_clone :: proc(o: Oracle_Call_Response,
	allocator: runtime.Allocator) -> (r: Oracle_Call_Response) {
	r = o
	r.result = strings.clone(o.result, allocator)
	r.reason = strings.clone(o.reason, allocator)
	r.error = strings.clone(o.error, allocator)
	r.data = make([]Oracle_Window, len(o.data), allocator)
	for w, i in o.data do r.data[i] = {addr = w.addr, bytes = slice.clone(w.bytes, allocator)}
	r.log = make([]string, len(o.log), allocator)
	for s, i in o.log do r.log[i] = strings.clone(s, allocator)
	return
}

// Both sides of a call stopped after k steps of the call (max_steps = k).
@(private="file")
oracle_call_probe :: proc(c: ^Oracle_Client, x: ^Oracle_Call_Ir, req: Oracle_Call_Request, k: int,
	allocator: runtime.Allocator) -> (o, r: Oracle_Call_Response, err: Oracle_Error) {
	q := req
	q.max_steps = k
	resps := oracle_call_batch(c, {q}) or_return
	// The client's answers last only until its next batch.
	o = oracle_call_response_clone(resps[0], allocator)
	r = oracle_ir_call(x, q, allocator)
	return
}

// Finds the first step of the call after which the machine states differ, by
// bisecting on max_steps; after `limit` steps they must differ. Writes the step,
// the instruction and the differences then to `b`, and returns them.
@(private="file")
oracle_call_bisect :: proc(b: ^strings.Builder, c: ^Oracle_Client, x: ^Oracle_Call_Ir,
	req: Oracle_Call_Request, limit: int,
	allocator: runtime.Allocator) -> (d: Oracle_Call_Divergence, err: Oracle_Error) {
	scratch := strings.builder_make(allocator)
	differ :: proc(scratch: ^strings.Builder, cfg: avr.Config,
		o, r: ^Oracle_Call_Response) -> bool {
		strings.builder_reset(scratch)
		return o.error != "" || r.error != "" || oracle_call_diffs(scratch, cfg, o, r, false) > 0
	}
	o, r := oracle_call_probe(c, x, req, 0, allocator) or_return
	if differ(&scratch, x.cfg, &o, &r) {
		fmt.sbprintf(b, "  the states differ already before the first step of the call:\n%s",
			strings.to_string(scratch))
		return
	}
	o, r = oracle_call_probe(c, x, req, limit, allocator) or_return
	if !differ(&scratch, x.cfg, &o, &r) {
		fmt.sbprintf(b, "  the machine states agree after %d steps of the call (oracle %s, ir %s)\n",
			limit, oracle_call_result_text(&o), oracle_call_result_text(&r))
		return
	}
	lo, hi := 0, limit // the states agree after lo steps and differ after hi
	for hi - lo > 1 {
		mid := lo + (hi - lo) / 2
		o, r = oracle_call_probe(c, x, req, mid, allocator) or_return
		if differ(&scratch, x.cfg, &o, &r) {
			hi = mid
		} else {
			lo = mid
		}
	}
	before, _ := oracle_call_probe(c, x, req, lo, allocator) or_return
	o, r = oracle_call_probe(c, x, req, hi, allocator) or_return
	idx, _ := blocks.get(&x.store, u64(before.pc))
	fmt.sbprintf(b, "  first difference after step %d of the call, by the instruction at 0x%x: %s\n",
		hi, before.pc, blocks.instr(&x.store, idx).text)
	d = {
		found = true, step = hi, pc = before.pc, oracle_pc = o.pc, ir_pc = r.pc,
	}
	d.inst, d.decoded = avr.decode_at(&x.bin.memory, u64(before.pc))
	if o.error != "" || r.error != "" {
		fmt.sbprintf(b, "  oracle %s, ir %s\n", oracle_call_result_text(&o),
			oracle_call_result_text(&r))
	} else {
		d.only_pc = oracle_call_diffs(b, x.cfg, &o, &r, false) == 1 && o.pc != r.pc
	}
	return
}

// --- the test ---------------------------------------------------------------------

// What one device's run needs and counts.
@(private="file")
Oracle_Call_Run :: struct {
	t:          ^testing.T,
	c:          ^Oracle_Client,
	dev:        Corpus_Device,
	mcu:        string,
	cfg:        avr.Config,
	flashend:   int,
	ramstart:   int,
	ramend:     int,
	plan:       ^Oracle_Call_Plan,
	reported:   []int,      // failures per function on this device
	use:        []Oracle_Call_Allow_Use, // per oracle_call_allow_list entry

	binaries, calls, steps, init_steps, mismatches, not_returned, allowed: int,
	ssa:        [Ssa_Version]Ssa_Call_Counts,
}

// A failed call: its report so far, finished with a bisection after its batch.
@(private="file")
Oracle_Call_Failure :: struct {
	req:          int,
	report:       string,
	limit:        int, // > 0: bisect, the states differ after this many steps
	allow:        int, // the oracle_call_allow_list entry for the call, -1 if none
	not_returned: bool,
}

// Runs every manifest function of `program` at `level` on the run's device: all
// its calls in one batch, then the IR, then the bisections of the failures that
// are reported or that an allow-list entry may explain. Everything is allocated in
// `allocator`, an arena the caller resets. Returns false if the harness protocol
// failed and the test cannot go on.
@(private="file")
oracle_call_binary :: proc(run: ^Oracle_Call_Run, program, level: string,
	allocator: runtime.Allocator) -> bool {
	context.allocator = allocator
	t := run.t
	build, ok := oracle_call_load(t, run.plan, run.dev, run.cfg, run.flashend, run.ramstart, run.ramend,
		program, level, allocator)
	defer oracle_call_ir_destroy(build.x)
	if !ok || len(build.reqs) == 0 do return true
	x, reqs, owner, elf_path := build.x, build.reqs, build.owner, build.elf_path
	run.binaries += 1

	resps, err := oracle_call_batch(run.c, reqs)
	if !testing.expectf(t, err == .None, "%s: call batch: %v (%v) %s", elf_path, err, run.c.err_os,
		run.c.err_line) {
		return false
	}
	forms: Ssa_Calls
	defer ssa_calls_destroy(&forms)
	forms_ok := ssa_calls_init(t, &forms, &build, &run.ssa, false)
	failures := make([dynamic]Oracle_Call_Failure)
	b := strings.builder_make()
	table := strings.builder_make()
	for &o, i in resps {
		req := reqs[i]
		r := oracle_ir_call(x, req, allocator, &forms.flat)
		if forms_ok do ssa_calls_check(&forms, run.plan, i, &r, &o)
		run.calls += 1
		run.steps += o.steps
		run.init_steps += o.init_steps
		fi := owner[i]
		f := run.plan.fns[fi]
		allow := oracle_call_allow_find(run.mcu, program, level, f.name)
		if allow >= 0 do run.use[allow].applied += 1
		strings.builder_reset(&table)
		n := oracle_call_diffs(&table, run.cfg, &o, &r, true)
		if n == 0 && o.result == "returned" do continue

		strings.builder_reset(&b)
		strings.write_string(&b, "mismatch ")
		oracle_call_title(&b, run.plan, &build, i)
		strings.write_string(&b, "\n")
		if n == 0 {
			fmt.sbprintf(&b, "  both sides: %s after %d steps (a corpus function must return)\n",
				oracle_call_result_text(&o), o.steps)
		} else {
			oracle_call_row(&b, "field", "oracle", "ir")
			strings.write_string(&b, strings.to_string(table))
		}
		limit := 0
		if n > 0 && o.error == "" && r.error == "" do limit = min(o.steps, r.steps)
		append(&failures, Oracle_Call_Failure {
			req = i, report = strings.clone(strings.to_string(b)), limit = limit, allow = allow,
			not_returned = n == 0,
		})
	}
	// After the batch: a bisection talks to the harness, which ends the batch's answers.
	for fl in failures {
		fi := owner[fl.req]
		shown := run.reported[fi] < run.plan.max_report
		strings.builder_reset(&b)
		strings.write_string(&b, fl.report)
		d: Oracle_Call_Divergence
		if fl.limit > 0 && (shown || fl.allow >= 0) {
			e: Oracle_Error
			d, e = oracle_call_bisect(&b, run.c, x, reqs[fl.req], fl.limit, allocator)
			if e != .None {
				testing.expectf(t, false, "%s: bisection: %v (%v) %s", elf_path, e, run.c.err_os,
					run.c.err_line)
				return false
			}
		}
		if fl.allow >= 0 && oracle_call_allow_list[fl.allow].check(d) {
			run.use[fl.allow].used += 1
			run.allowed += 1
			continue
		}
		run.mismatches += 1
		if fl.not_returned do run.not_returned += 1
		run.reported[fi] += 1
		if !shown do continue
		if fl.allow >= 0 {
			fmt.sbprintf(&b, "  (allow-list entry %q applies, but its check rejects this " +
				"divergence)\n", oracle_call_allow_list[fl.allow].name)
		}
		oracle_call_write_replay(&b, reqs[fl.req])
		testing.expectf(t, false, "%s", strings.to_string(b))
	}
	return true
}

@(test)
oracle_corpus_functions_agree :: proc(t: ^testing.T) {
	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	c: Oracle_Client
	if !oracle_start(t, &c) do return
	defer testing.expect(t, oracle_close(&c), "the harness did not exit cleanly")

	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil, "arena") do return
	defer virtual.arena_destroy(&arena)
	keep := virtual.arena_allocator(&arena) // for the whole test
	batch_arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&batch_arena) == nil, "batch arena") do return
	defer virtual.arena_destroy(&batch_arena)

	plan, plan_ok := oracle_call_plan(t, keep)
	if !plan_ok do return

	total_calls, total_mismatches := 0, 0
	start := time.tick_now()
	for dev in Corpus_Device {
		mcu := corpus_device_names[dev]
		cfg, known := oracle_device_config(mcu)
		if !testing.expectf(t, known, "%s: no avr.Config", mcu) do continue
		info, ierr := oracle_init(&c, mcu)
		if !testing.expectf(t, ierr == .None, "%s: init: %v (%v) %s", mcu, ierr, c.err_os,
			c.err_line) {
			return
		}
		if !testing.expectf(t, info.pc_bytes == int(cfg.profile.pc_bytes),
			"%s: the harness has a %d-byte PC, the Config %d", mcu, info.pc_bytes, cfg.profile.pc_bytes) {
			continue
		}
		// So the calls without simavr are the same.
		p := cfg.profile
		testing.expectf(t, info.flashend + 1 == int(p.flash_bytes) && info.ramstart == int(p.ram_start) &&
			info.ramend == int(p.ram_end), "%s: the harness has other bounds than the profile: %v", mcu, info)
		run := Oracle_Call_Run {
			t = t, c = &c, dev = dev, mcu = mcu, cfg = cfg,
			flashend = info.flashend, ramstart = info.ramstart, ramend = info.ramend,
			plan = &plan,
			reported = make([]int, len(plan.fns), keep),
			use = make([]Oracle_Call_Allow_Use, len(oracle_call_allow_list), keep),
		}
		n_functions, n_skipped := 0, 0
		for f in plan.fns {
			if dev in f.devices do n_functions += 1
		}
		dev_start := time.tick_now()
		for program in plan.programs {
			if corpus_is_skipped(plan.skips, dev, program) {
				n_skipped += 1
				continue
			}
			for level in corpus_levels {
				virtual.arena_free_all(&batch_arena)
				batch := virtual.arena_allocator(&batch_arena)
				if !oracle_call_binary(&run, program, level, batch) do return
			}
		}
		log.infof("%s: %d functions in %d binaries (%d programs skipped by the build), " +
			"%d calls compared (final states), %d steps in the calls and %d in init, " +
			"%d failed calls (%d did not return), %d allowed, %d inputs per function, " +
			"seed %d, %.1f s",
			mcu, n_functions, run.binaries, n_skipped, run.calls, run.steps, run.init_steps,
			run.mismatches, run.not_returned, run.allowed, plan.calls, plan.seed,
			time.duration_seconds(time.tick_since(dev_start)))
		ssa_calls_expect(t, &plan, dev, &run.ssa, false)
		for n, version in run.ssa do testing.expectf(t, n.with_simavr == run.calls, "%s: %d of %d calls in SSA form (%v) were compared with simavr",
			mcu, n.with_simavr, run.calls, version)
		default_run := oracle_call_is_default(&plan)
		if use := oracle_call_allow_expect_used(t, mcu, run.use, default_run); use != "" {
			log.infof("%s: call allow-list use (checked: %v):%s", mcu, default_run, use)
		}
		total_calls += run.calls
		total_mismatches += run.mismatches
	}
	log.infof("%d calls on %d devices in %.1f s", total_calls, len(Corpus_Device),
		time.duration_seconds(time.tick_since(start)))
	testing.expectf(t, total_mismatches == 0, "%d calls differ between simavr and the IR or " +
		"did not return (at most %d reported per function and device)", total_mismatches,
		plan.max_report)
	testing.expectf(t, total_calls > 0, "no calls were made")
}

// --- no oracle needed ---------------------------------------------------------------

// The register assignment of the avr-gcc ABI for the manifest's argument shapes.
@(test)
oracle_call_abi_assigns_registers :: proc(t: ^testing.T) {
	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil, "arena") do return
	defer virtual.arena_destroy(&arena)
	context.allocator = virtual.arena_allocator(&arena)

	Case :: struct {
		types:  []Corpus_Type,
		values: []i128,
		regs:   []int, // first register of each register argument
		stack:  string,
	}
	cases := []Case {
		{{.U8, .U8}, {0x12, 0xFF}, {24, 22}, ""},
		{{.U32}, {0x0A0B0C0D}, {22}, ""},
		{{.U8, .I16, .I16}, {1, -2, 0x1234}, {24, 22, 20}, ""},
		{{.I16, .I16, .I16, .I16, .I16}, {1, 2, 3, 4, 5}, {24, 22, 20, 18, 16}, ""},
		// a64_minmax: the third i64 does not fit above r8 and goes on the stack.
		{{.I64, .I64, .I64}, {-1, 2, 0x0102030405060708}, {18, 10}, "0807060504030201"},
		// After a stack argument, the rest goes on the stack too, unpadded.
		{{.U64, .U64, .U64, .U8}, {0, 0, 0, 0xAB}, {18, 10}, "0000000000000000ab"},
	}
	for cs in cases {
		f := Corpus_Function{name = "f", args = make([]Corpus_Arg, len(cs.types))}
		for ty, i in cs.types do f.args[i] = {type = ty}
		args, stack := oracle_call_abi(f, cs.values)
		if !testing.expectf(t, len(args) == len(cs.regs), "%v: %d register arguments, want %d",
			cs.types, len(args), len(cs.regs)) {
			continue
		}
		for w, i in args {
			testing.expectf(t, w.addr == cs.regs[i], "%v: argument %d in r%d, want r%d", cs.types, i,
				w.addr, cs.regs[i])
			n := corpus_type_size(cs.types[i])
			testing.expectf(t, len(w.bytes) == n, "%v: argument %d has %d bytes", cs.types, i,
				len(w.bytes))
			for j in 0 ..< n {
				want := u8(u128(cs.values[i]) >> uint(8 * j))
				testing.expectf(t, w.bytes[j] == want, "%v: argument %d byte %d is %02x, want %02x",
					cs.types, i, j, w.bytes[j], want)
			}
		}
		b := strings.builder_make()
		oracle_write_hex(&b, stack)
		testing.expectf(t, strings.to_string(b) == cs.stack, "%v: stack %s, want %s", cs.types,
			strings.to_string(b), cs.stack)
	}
}

@(test)
oracle_call_codec_round_trip :: proc(t: ^testing.T) {
	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil, "arena") do return
	defer virtual.arena_destroy(&arena)
	alloc := virtual.arena_allocator(&arena)
	scratch_arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&scratch_arena) == nil, "scratch arena") {
		return
	}
	defer virtual.arena_destroy(&scratch_arena)
	scratch := virtual.arena_allocator(&scratch_arena)

	args := [2]u8{0x0A, 0x00}
	stack := [2]u8{0x08, 0xFF}
	req := Oracle_Call_Request {
		id = 3, elf = "corpus/out/atmega328p/fibrec-O2.elf", mcu = "atmega328p",
		init_until = 318, entry = 166, sentinel = 32766, max_steps = 1000,
		args = {{addr = 24, bytes = args[:]}}, stack = stack[:], dump_lo = 256, dump_hi = 264,
	}
	b := strings.builder_make(alloc)
	oracle_encode_call(&b, req)
	want := `{"op":"call","id":3,"elf":"corpus/out/atmega328p/fibrec-O2.elf","mcu":"atmega328p",` +
		`"init_until":318,"entry":166,"sentinel":32766,"max_steps":1000,` +
		`"args":[{"addr":24,"hex":"0a00"}],"stack":"08ff","dump_lo":256,"dump_hi":264}`
	testing.expectf(t, strings.to_string(b) == want, "call encoding:\ngot  %s\nwant %s",
		strings.to_string(b), want)

	line := `{"id":3,"result":"returned","init_steps":60,"steps":5829,"pc":32766,` +
		`"regs":"00000000000000000000000000000000000102000000370000000801ff087001",` +
		`"sreg":2,"sp":2301,"rampz":0,"eind":0,` +
		`"data":[{"addr":256,"hex":"1400000000000000"},{"addr":2300,"hex":"3fff0011"}],"log":[]}`
	r, err := oracle_decode_call(line, alloc, scratch)
	virtual.arena_free_all(&scratch_arena)
	clobber := make([]u8, 4096, scratch)
	for &x in clobber do x = 0xAA
	testing.expect_value(t, err, Oracle_Error.None)
	testing.expect_value(t, r.id, 3)
	testing.expect_value(t, r.result, "returned")
	testing.expect_value(t, r.reason, "")
	testing.expect_value(t, r.init_steps, 60)
	testing.expect_value(t, r.steps, 5829)
	testing.expect_value(t, r.pc, 32766)
	testing.expect_value(t, r.regs[22], 0x37)
	testing.expect_value(t, r.regs[30], 0x70)
	testing.expect_value(t, r.sreg, 2)
	testing.expect_value(t, r.sp, 2301)
	if testing.expect_value(t, len(r.data), 2) {
		testing.expect_value(t, r.data[0].addr, 256)
		d := r.data[0].bytes
		testing.expect(t, len(d) == 8 && d[0] == 0x14 && d[7] == 0, "data window")
		testing.expect_value(t, r.data[1].addr, 2300)
		s := r.data[1].bytes
		testing.expect(t, len(s) == 4 && s[0] == 0x3F && s[1] == 0xFF && s[3] == 0x11,
			"stack window")
	}
	testing.expect_value(t, len(r.log), 0)

	crashed, cerr := oracle_decode_call(`{"id":4,"result":"crashed",` +
		`"reason":"constant-address access to hooked i/o 0xc6","init_steps":1,"steps":2,"pc":4,` +
		`"regs":"0000000000000000000000000000000000000000000000000000000000000000",` +
		`"sreg":0,"sp":0,"rampz":0,"eind":0,"data":[],"log":["x"]}`, alloc, scratch)
	testing.expect_value(t, cerr, Oracle_Error.None)
	testing.expect_value(t, crashed.result, "crashed")
	testing.expect_value(t, crashed.reason, "constant-address access to hooked i/o 0xc6")
	testing.expect(t, len(crashed.log) == 1 && crashed.log[0] == "x", "log")

	e, eerr := oracle_decode_call(`{"id":5,"error":"cannot read x.elf"}`, alloc, scratch)
	testing.expect_value(t, eerr, Oracle_Error.None)
	testing.expect_value(t, e.error, "cannot read x.elf")

	_, bad := oracle_decode_call(`{"id":6,"result":"exploded","regs":"00","sreg":0,"sp":0}`, alloc,
		scratch)
	testing.expect_value(t, bad, Oracle_Error.Bad_Response)
}
