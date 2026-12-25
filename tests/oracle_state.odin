// Random single-step states for the simavr oracle (oracle plan, section 2,
// decisions 8, 10, 13 and 16), and the IR side of a step.
//
// A device run is a fixed sequence of states, numbered from 0:
//   1. every eligible first word once, in ascending order;
//   2. then, for every class with eligible words in ascending class order, N states
//      whose first word is drawn from that class.
// "Eligible" means decoded by avr.decode, lifted by avr.lift and not excluded by
// decision 10. State k draws all its randomness from its own generator, seeded
// from (seed, k), so any state can be rebuilt from the printed seed and number
// without generating the ones before it, and chunks can be generated in any order.
package tests

import "base:intrinsics"
import "base:runtime"
import "core:fmt"
import "core:log"
import "core:math/rand"
import "core:mem/virtual"
import "core:slice"
import "core:strings"
import "core:testing"
import "../src/arch"
import "../src/avr"
import "../src/ir"

// Opcode class: Mnemonic, split by Ptr and Ptr_Mode (zero for the instructions
// without a pointer), as the lifter branches. Ids order by mnemonic first.
ORACLE_CLASS_COUNT :: len(avr.Mnemonic) * 16

oracle_class_of :: proc(inst: avr.Instruction) -> int {
	return int(inst.mnemonic) * 16 + int(inst.ptr) * 4 + int(inst.mode)
}

// "ld -X", "ldd Y+q", "lpm Z+", "add".
oracle_class_name :: proc(class: int, allocator := context.temp_allocator) -> string {
	m := avr.Mnemonic(class / 16)
	ptr := avr.Ptr((class / 4) % 4)
	mode := avr.Ptr_Mode(class % 4)
	name := strings.to_lower(fmt.tprint(m), allocator)
	if ptr == .None do return name
	names := [avr.Ptr]string{.None = "?", .X = "X", .Y = "Y", .Z = "Z"}
	p := names[ptr]
	switch mode {
	case .Plain:    return fmt.aprintf("%s %s", name, p, allocator = allocator)
	case .Post_Inc: return fmt.aprintf("%s %s+", name, p, allocator = allocator)
	case .Pre_Dec:  return fmt.aprintf("%s -%s", name, p, allocator = allocator)
	case .Disp:     return fmt.aprintf("%s %s+q", name, p, allocator = allocator)
	}
	return name
}

// Why a decodable first word gets no state (decision 10). These are generator
// rules, not allow-list entries.
Oracle_Exclusion :: enum u8 {
	Not_Lifted,    // avr.lift refuses it (today only des)
	Hooked_Io,     // in/out/sbi/cbi/sbic/sbis on an address with an I/O callback
	No_Rampz_Eind, // elpm/eijmp/eicall on a device without RAMPZ/EIND
}
// lds/sts are never excluded and not counted here: their address k is the second
// word, which the generator draws so that it is never a hooked address.

Oracle_Gen_Error :: enum u8 {
	None,
	Unknown_Device, // no avr.Config for the mcu name
	Pc_Bytes,       // the init reply's pc_bytes differs from the Config
	Rampz,          // RAMPZ presence differs between the init reply and the Config
	Eind,           // EIND presence differs
	Bounds,         // flash or RAM too small for the placement rules, or inconsistent
	Bad_N,          // N < 1
}

// Up to 8 bytes of flash or data memory. The same bytes are written by the harness
// and serve as the IR machine's backing memory.
Oracle_State_Window :: struct {
	space: arch.Space_Id, // avr.PMEM or avr.DMEM
	addr:  int,
	len:   u8,
	bytes: [8]u8,
}

ORACLE_MAX_WINDOWS :: 3

Oracle_State :: struct {
	index:     int, // the state's number in the device run; also the request id
	class:     int,
	w0, w1:    u16, // w1 only for two-word instructions
	inst:      avr.Instruction,
	next_size: u8, // size of the word(s) placed after the instruction
	cpu:       Oracle_Cpu,
	windows:   [ORACLE_MAX_WINDOWS]Oracle_State_Window,
	n_windows: u8,
}

// Everything the generator needs about a device, read once from the init reply.
Oracle_Gen :: struct {
	mcu:         string, // owned clone
	cfg:         avr.Config,
	flash_bytes: int,
	ramstart:    int,
	ramend:      int,
	ioend:       int,
	rampz_addr:  int, // data addresses of RAMPZ and EIND, 0 if absent
	eind_addr:   int,
	seed:        u64,
	n:           int,

	hooked:      []bool, // by data address
	phase1:      []u16,  // eligible first words, ascending
	class_words: []u16,  // eligible first words grouped by class, ascending in each
	class_start: []int,  // class c owns class_words[class_start[c]:class_start[c+1]]
	classes:     []int,  // classes with eligible words, ascending: phase 2 order
	total:       int,

	// Second-word candidates for lds/sts (decision 8): never a hooked address.
	special_k:   []u16, // RAMPZ, EIND, SPL, SPH, SREG
	io_k:        []u16, // unhooked I/O addresses
	hooked_k:    int,   // hooked data addresses, never drawn as k

	excluded:    [][Oracle_Exclusion]int, // first words per class and reason
	allocator:   runtime.Allocator,
}

// `g` must be zero or destroyed: init overwrites it without freeing what it holds.
oracle_gen_init :: proc(g: ^Oracle_Gen, dev: Oracle_Init_Reply, seed: u64, n: int, allocator := context.allocator) -> Oracle_Gen_Error {
	context.allocator = allocator
	g^ = {}
	cfg, known := oracle_device_config(dev.mcu)
	if !known do return .Unknown_Device
	if int(cfg.profile.pc_bytes) != dev.pc_bytes do return .Pc_Bytes
	if avr.has_rampz(cfg.profile) != (dev.rampz_addr != 0) do return .Rampz
	if avr.has_eind(cfg.profile) != (dev.eind_addr != 0) do return .Eind
	// PC keeps 4 KiB from both ends; pointers keep 64 bytes inside RAM.
	if dev.flashend + 1 < 16 * 1024 || (dev.flashend + 1) % 2 != 0 || dev.flashend + 1 > 1 << 23 do return .Bounds
	if dev.ramstart != dev.ioend + 1 || dev.ramstart < 0x60 || dev.ramend > 0xFFFF || dev.ramend - dev.ramstart < 256 do return .Bounds
	if n < 1 do return .Bad_N

	g.allocator = allocator
	g.mcu = strings.clone(dev.mcu)
	g.cfg = cfg
	g.flash_bytes = dev.flashend + 1
	g.ramstart = dev.ramstart
	g.ramend = dev.ramend
	g.ioend = dev.ioend
	g.rampz_addr = dev.rampz_addr
	g.eind_addr = dev.eind_addr
	g.seed = seed
	g.n = n

	g.hooked = make([]bool, 0x10000)
	for a in dev.hooked_io {
		if 0 <= a && a < 0x10000 && !g.hooked[a] {
			g.hooked[a] = true
			g.hooked_k += 1
		}
	}

	// Eligibility of every first word, then a counting sort by class.
	g.excluded = make([][Oracle_Exclusion]int, ORACLE_CLASS_COUNT)
	word_class := make([]u16, 0x10000)
	defer delete(word_class)
	NOT_ELIGIBLE :: 0xFFFF
	counts := make([]int, ORACLE_CLASS_COUNT)
	defer delete(counts)
	ops := make([dynamic]ir.Op)
	defer delete(ops)
	phase1 := make([dynamic]u16)
	for w in 0 ..= 0xFFFF {
		word_class[w] = NOT_ELIGIBLE
		inst, ok := avr.decode(u16(w), 0)
		if !ok do continue
		c := oracle_class_of(inst)
		clear(&ops)
		b := ir.Builder{ops = &ops}
		if !avr.lift(&g.cfg, inst, 0x1000, 2, &b) {
			g.excluded[c][.Not_Lifted] += 1
			continue
		}
		if reason, out := oracle_excluded(g, inst); out {
			g.excluded[c][reason] += 1
			continue
		}
		word_class[w] = u16(c)
		counts[c] += 1
		append(&phase1, u16(w))
	}
	g.phase1 = phase1[:]

	g.class_start = make([]int, ORACLE_CLASS_COUNT + 1)
	n_classes := 0
	for c in 0 ..< ORACLE_CLASS_COUNT {
		g.class_start[c + 1] = g.class_start[c] + counts[c]
		if counts[c] > 0 do n_classes += 1
	}
	g.class_words = make([]u16, len(g.phase1))
	fill := make([]int, ORACLE_CLASS_COUNT)
	defer delete(fill)
	copy(fill, g.class_start[:ORACLE_CLASS_COUNT])
	for w in g.phase1 {
		c := int(word_class[w])
		g.class_words[fill[c]] = w
		fill[c] += 1
	}
	g.classes = make([]int, n_classes)
	i := 0
	for c in 0 ..< ORACLE_CLASS_COUNT {
		if counts[c] == 0 do continue
		g.classes[i] = c
		i += 1
	}
	g.total = len(g.phase1) + n * n_classes

	special := make([dynamic]u16)
	for a in ([]u16{0x5B, 0x5C, 0x5D, 0x5E, 0x5F}) {
		if !g.hooked[a] do append(&special, a)
	}
	g.special_k = special[:]
	io := make([dynamic]u16)
	for a in 0x20 ..= g.ioend {
		if !g.hooked[a] do append(&io, u16(a))
	}
	g.io_k = io[:]
	return .None
}

oracle_gen_destroy :: proc(g: ^Oracle_Gen) {
	if g.allocator.procedure == nil do return // never initialised, or init failed
	context.allocator = g.allocator
	delete(g.mcu)
	delete(g.hooked)
	delete(g.phase1)
	delete(g.class_words)
	delete(g.class_start)
	delete(g.classes)
	delete(g.special_k)
	delete(g.io_k)
	delete(g.excluded)
	g^ = {}
}

// Decision 10 for a first word that lifts.
@(private="file")
oracle_excluded :: proc(g: ^Oracle_Gen, inst: avr.Instruction) -> (reason: Oracle_Exclusion, out: bool) {
	#partial switch inst.mnemonic {
	case .In, .Out, .Sbi, .Cbi, .Sbic, .Sbis:
		if g.hooked[int(inst.io) + 0x20] do return .Hooked_Io, true
	case .Elpm:
		if !avr.has_rampz(g.cfg.profile) do return .No_Rampz_Eind, true
	case .Eijmp, .Eicall:
		if !avr.has_eind(g.cfg.profile) do return .No_Rampz_Eind, true
	}
	return {}, false
}

// The exclusions of decision 10 for the test log, one line: the first words per
// reason, then per class in class order, then the hooked addresses lds/sts never
// get as k.
oracle_exclusion_summary :: proc(g: ^Oracle_Gen, allocator := context.temp_allocator) -> string {
	total: [Oracle_Exclusion]int
	for e in g.excluded {
		for r in Oracle_Exclusion do total[r] += e[r]
	}
	names := [Oracle_Exclusion]string{.Not_Lifted = "not lifted", .Hooked_Io = "hooked I/O", .No_Rampz_Eind = "no RAMPZ/EIND"}
	b := strings.builder_make(allocator)
	fmt.sbprintf(&b, "excluded first words: not lifted %d, hooked I/O %d, no RAMPZ/EIND %d:", total[.Not_Lifted], total[.Hooked_Io], total[.No_Rampz_Eind])
	sep := " "
	for e, c in g.excluded {
		for r in Oracle_Exclusion {
			if e[r] == 0 do continue
			fmt.sbprintf(&b, "%s%s %d (%s)", sep, oracle_class_name(c), e[r], names[r])
			sep = ", "
		}
	}
	fmt.sbprintf(&b, "; lds/sts: %d hooked addresses never drawn as k", g.hooked_k)
	return strings.to_string(b)
}

// The lifter maps these constant data addresses to registers (lift.odin data_read
// and data_write), so they need no memory window.
@(private="file")
oracle_maps_to_register :: proc(cfg: avr.Config, addr: int) -> bool {
	switch {
	case addr < 0x20:                   return true
	case addr == 0x5D || addr == 0x5E:  return true
	case addr == 0x5F:                  return true
	case addr == 0x5B && avr.has_rampz(cfg.profile): return true
	case addr == 0x5C && avr.has_eind(cfg.profile):  return true
	}
	return false
}

// A bijective 64-bit mix (the splitmix64 finaliser), so (seed, index) pairs give
// unrelated generator seeds.
oracle_mix :: proc(x: u64) -> u64 {
	z := x
	z = (z ~ (z >> 30)) * 0xBF58476D1CE4E5B9
	z = (z ~ (z >> 27)) * 0x94D049BB133111EB
	return z ~ (z >> 31)
}

// Register and memory values: an edge value with probability 1/2, otherwise uniform.
@(private="file")
oracle_value :: proc(gen: rand.Generator) -> u8 {
	EDGES :: [7]u8{0x00, 0x01, 0x7F, 0x80, 0xFF, 0x0F, 0x10}
	if rand.uint64(gen) & 1 == 0 {
		edges := EDGES
		return edges[rand.int_max(len(edges), gen)]
	}
	return u8(rand.uint64(gen))
}

@(private="file")
oracle_range :: proc(lo, hi: int, gen: rand.Generator) -> int {
	return lo + rand.int_max(hi - lo + 1, gen)
}

// SP or an X/Y/Z pointer in [ramstart+64, ramend-64]. A quarter of them get a low
// byte of 0x00, 0x01, 0xFE or 0xFF, so the 16-bit carry and borrow of push/pop,
// call/ret, -X and X+ are exercised (uniform values hit them about 0.4% of the time).
// A small RAM that init accepts can have no such address in the range at all, so the
// edge draw gives up after a fixed number of tries and falls back to a uniform value.
@(private="file")
oracle_pointer :: proc(g: ^Oracle_Gen, gen: rand.Generator) -> int {
	lo, hi := g.ramstart + 64, g.ramend - 64
	if rand.int_max(4, gen) == 0 {
		EDGES :: [4]int{0x00, 0x01, 0xFE, 0xFF}
		edges := EDGES
		for _ in 0 ..< 16 {
			p := (oracle_range(lo, hi, gen) &~ 0xFF) | edges[rand.int_max(len(edges), gen)]
			if lo <= p && p <= hi do return p
		}
	}
	return oracle_range(lo, hi, gen)
}

// The bits 16..23 of a word target that can reach 2^24 bytes: EIND for eijmp/eicall,
// the top popped byte of a 3-byte return address for ret/reti. See the generator
// rule at the PC placement in oracle_gen_state.
@(private="file")
oracle_target_high :: proc(g: ^Oracle_Gen, gen: rand.Generator) -> u8 {
	// 7/8 inside flash (all of it when flash is a multiple of 128 KiB, as on the
	// 2560), the rest anywhere below 2^24 bytes.
	if rand.int_max(8, gen) != 0 do return u8(rand.int_max((g.flash_bytes / 2 + 0xFFFF) >> 16, gen))
	return oracle_value(gen) & 0x7F
}

@(private="file")
oracle_add_window :: proc(s: ^Oracle_State, space: arch.Space_Id, addr: int, n: int, gen: rand.Generator) -> ^Oracle_State_Window {
	assert(int(s.n_windows) < ORACLE_MAX_WINDOWS && 0 < n && n <= 8)
	w := &s.windows[s.n_windows]
	s.n_windows += 1
	w.space = space
	w.addr = addr
	w.len = u8(n)
	for i in 0 ..< n do w.bytes[i] = oracle_value(gen)
	return w
}

// A data window at a constant address, unless the lifter maps it to a register.
@(private="file")
oracle_const_access :: proc(g: ^Oracle_Gen, s: ^Oracle_State, addr: int, gen: rand.Generator) {
	if !oracle_maps_to_register(g.cfg, addr) do oracle_add_window(s, avr.DMEM, addr, 1, gen)
}

// lds/sts address (decision 8): registers, SP/SREG/RAMPZ/EIND, unhooked I/O, SRAM.
@(private="file")
oracle_data_k :: proc(g: ^Oracle_Gen, gen: rand.Generator) -> u16 {
	for {
		switch rand.int_max(4, gen) {
		case 0: return u16(rand.int_max(0x20, gen))
		case 1: if len(g.special_k) > 0 do return g.special_k[rand.int_max(len(g.special_k), gen)]
		case 2: if len(g.io_k) > 0 do return g.io_k[rand.int_max(len(g.io_k), gen)]
		case 3: return u16(oracle_range(g.ramstart, g.ramend, gen))
		}
	}
}

// A jmp/call target word address: near the instruction, at the flash edges, or
// anywhere in flash. Its low 16 bits are the second word, bits 16..21 are in the
// first word.
@(private="file")
oracle_jump_target :: proc(g: ^Oracle_Gen, pc: int, gen: rand.Generator) -> int {
	flash_words := g.flash_bytes / 2
	switch rand.int_max(4, gen) {
	case 0:
		return pc / 2 + oracle_range(-8, 8, gen)
	case 1:
		edges := [4]int{0, 1, flash_words - 2, flash_words - 1}
		return edges[rand.int_max(4, gen)]
	}
	return rand.int_max(flash_words, gen)
}

// The first word of a jmp/call with bits 16..21 of the target word address `k`
// (decode.odin: hi = (w0 >> 3) & 0x3E | w0 & 1).
@(private="file")
oracle_jump_with_high :: proc(w0: u16, k: int) -> u16 {
	hi := u16(k >> 16) & 0x3F
	return (w0 &~ 0x01F1) | (hi & 0x3E) << 3 | (hi & 1)
}

// A flash byte address in [0, limit) outside [lo, hi).
@(private="file")
oracle_flash_away :: proc(limit, lo, hi: int, gen: rand.Generator) -> int {
	for {
		a := rand.int_max(limit, gen)
		if a < lo || a >= hi do return a
	}
}

// Builds state `index` of the device run into `s`.
oracle_gen_state :: proc(g: ^Oracle_Gen, index: int, s: ^Oracle_State) {
	assert(0 <= index && index < g.total)
	s^ = {}
	s.index = index
	rs: rand.Xoshiro256_Random_State
	gen := rand.xoshiro256_random_generator(&rs)
	rand.reset_u64(oracle_mix(oracle_mix(g.seed + 0x9E3779B97F4A7C15) ~ u64(index)), gen)

	if index < len(g.phase1) {
		s.w0 = g.phase1[index]
	} else {
		c := g.classes[(index - len(g.phase1)) / g.n]
		words := g.class_words[g.class_start[c]:g.class_start[c + 1]]
		s.w0 = words[rand.int_max(len(words), gen)]
	}

	// PC: even, at least 4 KiB from both ends of flash, so no relative jump wraps.
	// Generator rule of the same kind: a code target of 2^24 bytes or more is not
	// comparable either. The lifter keeps CODE_BITS = 24 bits of it, simavr computes
	// (EIND:Z) << 1 or the popped address << 1 in 32 bits, and the hardware wraps at
	// the flash size. So EIND for eijmp/eicall and the top byte of a 3-byte return
	// address for ret/reti come from oracle_target_high: below 2^24 bytes, mostly
	// inside flash. (16-bit Z of ijmp/icall and 2-byte returns can't reach 2^24.)
	pc := 2 * oracle_range(4096 / 2, (g.flash_bytes - 4096 - 8) / 2, gen)
	s.cpu.pc = pc

	if avr.is_two_word(s.w0) {
		if s.w0 & 0xFC0F == 0x9000 {
			s.w1 = oracle_data_k(g, gen)
		} else {
			// jmp/call: the second word holds only the low 16 bits of the target. In
			// phase 1 the first word, and so the high bits, is the word under test, and
			// the target lands where it was aimed only if those bits allow it. In
			// phase 2 half of the states take the high bits from the target, so the
			// near, edge (the real end of flash included, beyond 64 Ki words on the
			// 2560) and in-flash targets are reached; the other half keep the drawn
			// first word, which mostly points beyond flash.
			// Absolute code targets at or beyond the flash size but below 2^24 bytes
			// (these, ijmp/icall, eijmp/eicall, ret/reti) are generated and compared,
			// but the comparison does not check them against the hardware: the lifter
			// and simavr both leave them unwrapped, while the hardware wraps at the
			// flash size.
			k := oracle_jump_target(g, pc, gen)
			if index >= len(g.phase1) && rand.uint64(gen) & 1 == 0 do s.w0 = oracle_jump_with_high(s.w0, k)
			s.w1 = u16(k)
		}
	}
	inst, ok := avr.decode(s.w0, s.w1)
	assert(ok)
	s.inst = inst
	s.class = oracle_class_of(inst)

	// The following instruction is always in flash, half of the time a two-word one,
	// so the skips see both sizes.
	next0, next1: u16
	if rand.uint64(gen) & 1 == 0 {
		r := u16(rand.uint64(gen))
		switch rand.int_max(4, gen) {
		case 0: next0 = 0x940C | (r & 0x01F1) // jmp
		case 1: next0 = 0x940E | (r & 0x01F1) // call
		case 2: next0 = 0x9000 | (r & 0x01F0) // lds
		case 3: next0 = 0x9200 | (r & 0x01F0) // sts
		}
		next1 = u16(rand.uint64(gen))
		s.next_size = 4
	} else {
		for {
			next0 = u16(rand.uint64(gen))
			if !avr.is_two_word(next0) do break
		}
		s.next_size = 2
	}
	code := oracle_add_window(s, avr.PMEM, pc, int(inst.size) + int(s.next_size), gen)
	stream := [4]u16{s.w0, s.w1, next0, next1}
	if inst.size == 2 do stream = {s.w0, next0, next1, 0}
	for i in 0 ..< int(code.len) / 2 {
		code.bytes[2 * i] = u8(stream[i])
		code.bytes[2 * i + 1] = u8(stream[i] >> 8)
	}
	code_end := pc + int(code.len)

	for i in 0 ..< 32 do s.cpu.regs[i] = oracle_value(gen)
	// Every flag set with probability 1/2 (C and Z included).
	s.cpu.sreg = u8(rand.uint64(gen))
	s.cpu.sp = u16(oracle_pointer(g, gen))
	if avr.has_rampz(g.cfg.profile) do s.cpu.rampz = oracle_value(gen)
	if avr.has_eind(g.cfg.profile) do s.cpu.eind = oracle_value(gen)

	sp := int(s.cpu.sp)
	n_ret := int(g.cfg.profile.pc_bytes)
	#partial switch inst.mnemonic {
	case .Ld, .Ldd, .St, .Std:
		base := 30
		#partial switch inst.ptr {
		case .X: base = 26
		case .Y: base = 28
		}
		p := oracle_pointer(g, gen)
		s.cpu.regs[base] = u8(p)
		s.cpu.regs[base + 1] = u8(p >> 8)
		ea := p
		#partial switch inst.mode {
		case .Pre_Dec: ea -= 1
		case .Disp:    ea += int(inst.k)
		}
		oracle_add_window(s, avr.DMEM, ea, 1, gen)
	case .Lpm:
		z := oracle_flash_away(min(g.flash_bytes, 0x10000), pc, code_end, gen)
		s.cpu.regs[30] = u8(z)
		s.cpu.regs[31] = u8(z >> 8)
		oracle_add_window(s, avr.PMEM, z, 1, gen)
	case .Elpm:
		a := oracle_flash_away(g.flash_bytes, pc, code_end, gen)
		s.cpu.regs[30] = u8(a)
		s.cpu.regs[31] = u8(a >> 8)
		s.cpu.rampz = u8(a >> 16)
		oracle_add_window(s, avr.PMEM, a, 1, gen)
	case .Push:
		oracle_add_window(s, avr.DMEM, sp, 1, gen)
	case .Pop:
		oracle_add_window(s, avr.DMEM, sp + 1, 1, gen)
	case .Eijmp:
		s.cpu.eind = oracle_target_high(g, gen)
	case .Call, .Rcall, .Icall, .Eicall:
		if inst.mnemonic == .Eicall do s.cpu.eind = oracle_target_high(g, gen)
		oracle_add_window(s, avr.DMEM, sp - n_ret + 1, n_ret, gen)
	case .Ret, .Reti:
		w := oracle_add_window(s, avr.DMEM, sp + 1, n_ret, gen)
		// The byte at SP+1 is the most significant byte (popped first).
		if n_ret == 3 do w.bytes[0] = oracle_target_high(g, gen)
	case .Spm:
		// See ORACLE_SPMCSR. The harness writes data windows straight into data[]
		// without I/O callbacks, so this sets SPMCSR without starting simavr's
		// SPM-enable timer; with SPMEN clear, spm changes nothing on either side. The
		// IR leaves the byte alone.
		w := oracle_add_window(s, avr.DMEM, ORACLE_SPMCSR, 1, gen)
		w.bytes[0] &~= ORACLE_SPMCSR_SPMEN
	case .Lds, .Sts:
		oracle_const_access(g, s, int(inst.k), gen)
	case .In, .Out, .Sbi, .Cbi, .Sbic, .Sbis:
		oracle_const_access(g, s, int(inst.io) + 0x20, gen)
	}
}

// The request for a state. Its window slices point into `s` and `ws`, which must
// stay where they are while the request is used.
oracle_state_request :: proc(s: ^Oracle_State, ws: ^[ORACLE_MAX_WINDOWS]Oracle_Window) -> Oracle_Step_Request {
	// Flash windows first, then data windows, each in generation order.
	n, n_flash := 0, 0
	for space in ([]arch.Space_Id{avr.PMEM, avr.DMEM}) {
		for &w in s.windows[:s.n_windows] {
			if w.space != space do continue
			ws[n] = Oracle_Window{addr = w.addr, bytes = w.bytes[:w.len]}
			n += 1
		}
		if space == avr.PMEM do n_flash = n
	}
	return Oracle_Step_Request{id = s.index, cpu = s.cpu, flash = ws[:n_flash], data = ws[n_flash:n]}
}

// --- chunks ----------------------------------------------------------------------

// ORACLE_BATCH states with their requests, refilled in place: memory stays bounded
// however long the run is. The requests point into the chunk, so allocate it with
// oracle_chunk_make and do not copy it.
Oracle_Chunk :: struct {
	states: [ORACLE_BATCH]Oracle_State,
	wins:   [ORACLE_BATCH][ORACLE_MAX_WINDOWS]Oracle_Window,
	reqs:   [ORACLE_BATCH]Oracle_Step_Request,
	count:  int, // states[:count] and reqs[:count] are valid
	next:   int, // number of the next state to generate
}

oracle_chunk_make :: proc(allocator := context.allocator) -> ^Oracle_Chunk {
	return new(Oracle_Chunk, allocator)
}

// Generates the next ORACLE_BATCH (or fewer, at the end) states of the run.
// Returns false when the run is complete.
oracle_gen_next_chunk :: proc(g: ^Oracle_Gen, c: ^Oracle_Chunk) -> bool {
	c.count = 0
	if c.next >= g.total do return false
	c.count = min(ORACLE_BATCH, g.total - c.next)
	for i in 0 ..< c.count {
		oracle_gen_state(g, c.next + i, &c.states[i])
		c.reqs[i] = oracle_state_request(&c.states[i], &c.wins[i])
	}
	c.next += c.count
	return true
}

// --- the IR side of a step ---------------------------------------------------------

// A write the IR made outside the state's windows.
Oracle_Stray_Write :: struct {
	space: arch.Space_Id,
	addr:  int,
	val:   u8,
}

Oracle_Ir_Result :: struct {
	// Shaped like the harness's answer: next PC, registers, SREG, SP, RAMPZ, EIND,
	// the data windows after the step, and in other_writes the DMEM writes outside
	// the windows that the harness would report (oracle_harness_watches), sorted by
	// address, so it compares directly with the harness's other_writes.
	resp:   Oracle_Step_Response,
	// Every write outside the windows, in any space and at any address, sorted by
	// space and address: a superset of other_writes.
	stray:  []Oracle_Stray_Write,
	lifted: bool,
	err:    ir.Exec_Error, // .Unreadable_Memory means the generator missed a window
}

// Reused between states, so a run does not allocate a machine per state.
Oracle_Ir_Runner :: struct {
	m:   ir.Machine,
	ops: [dynamic]ir.Op,
}

oracle_ir_runner_init :: proc(r: ^Oracle_Ir_Runner, allocator := context.allocator) {
	ir.machine_init(&r.m, avr.architecture(), allocator)
	r.ops = make([dynamic]ir.Op, allocator)
}

oracle_ir_runner_destroy :: proc(r: ^Oracle_Ir_Runner) {
	ir.machine_destroy(&r.m)
	delete(r.ops)
}

// The byte a state's window holds at `addr` in `space`.
oracle_window_byte :: proc(s: ^Oracle_State, space: arch.Space_Id, addr: int) -> (u8, bool) {
	for &w in s.windows[:s.n_windows] {
		if w.space == space && w.addr <= addr && addr < w.addr + int(w.len) do return w.bytes[addr - w.addr], true
	}
	return 0, false
}

// The windows as the IR machine's backing memory (an ir.Memory_Reader).
@(private="file")
oracle_window_reader :: proc(user: rawptr, space: arch.Space_Id, addr: u64) -> (u8, bool) {
	if addr > u64(max(int)) do return 0, false
	return oracle_window_byte((^Oracle_State)(user), space, int(addr))
}

@(private="file")
oracle_in_window :: proc(s: ^Oracle_State, space: arch.Space_Id, addr: u64) -> bool {
	_, inside := oracle_window_reader(s, space, addr)
	return inside
}

// Lifts the state's instruction (addr = pc, the device Config, the generated
// next_size) and executes it on a reset machine whose only memory is the windows.
// The result's slices are allocated with `allocator`.
oracle_ir_step :: proc(r: ^Oracle_Ir_Runner, g: ^Oracle_Gen, s: ^Oracle_State, allocator := context.allocator) -> (res: Oracle_Ir_Result) {
	cfg := g.cfg
	clear(&r.ops)
	b := ir.Builder{ops = &r.ops}
	res.resp.id = s.index
	res.lifted = avr.lift(&cfg, s.inst, u64(s.cpu.pc), s.next_size, &b)
	if !res.lifted do return

	m := &r.m
	for &x in m.regs do x = 0
	clear(&m.written)
	m.intrinsics = 0
	m.backing = oracle_window_reader
	m.backing_user = s
	for i in 0 ..< 32 do ir.write_reg(m, arch.Reg_Id(i), u64(s.cpu.regs[i]))
	ir.write_reg(m, avr.SP, u64(s.cpu.sp))
	ir.write_reg(m, avr.RAMPZ, u64(s.cpu.rampz))
	ir.write_reg(m, avr.EIND, u64(s.cpu.eind))
	for f in avr.Flag do ir.write_reg(m, avr.flag_reg(f), u64(s.cpu.sreg >> u8(f)) & 1)

	next, err := ir.execute(m, r.ops[:], u64(s.cpu.pc) + u64(s.inst.size))
	res.err = err
	if err != .None do return

	res.resp.pc = int(next)
	for i in 0 ..< 32 do res.resp.regs[i] = u8(ir.read_reg(m, arch.Reg_Id(i)))
	res.resp.sp = u16(ir.read_reg(m, avr.SP))
	res.resp.rampz = u8(ir.read_reg(m, avr.RAMPZ))
	res.resp.eind = u8(ir.read_reg(m, avr.EIND))
	for f in avr.Flag do res.resp.sreg |= u8(ir.read_reg(m, avr.flag_reg(f)) & 1) << u8(f)

	n_data := 0
	for w in s.windows[:s.n_windows] {
		if w.space == avr.DMEM do n_data += 1
	}
	res.resp.data = make([]Oracle_Window, n_data, allocator)
	n_data = 0
	for w in s.windows[:s.n_windows] {
		if w.space != avr.DMEM do continue
		bytes := make([]u8, w.len, allocator)
		for i in 0 ..< int(w.len) {
			bytes[i], _ = ir.read_byte(m, avr.DMEM, u64(w.addr + i))
		}
		res.resp.data[n_data] = {addr = w.addr, bytes = bytes}
		n_data += 1
	}

	stray := make([dynamic]Oracle_Stray_Write, allocator)
	for key, v in m.written {
		if !oracle_in_window(s, key.space, key.addr) {
			append(&stray, Oracle_Stray_Write{space = key.space, addr = int(key.addr), val = v})
		}
	}
	// The map's order is not deterministic.
	slice.sort_by(stray[:], proc(a, b: Oracle_Stray_Write) -> bool {
		return a.space < b.space || (a.space == b.space && a.addr < b.addr)
	})
	res.stray = stray[:]
	n_other := 0
	for w in res.stray {
		if w.space == avr.DMEM && oracle_harness_watches(g, w.addr) do n_other += 1
	}
	res.resp.other_writes = make([]Oracle_Write, n_other, allocator)
	n_other = 0
	for w in res.stray {
		if w.space != avr.DMEM || !oracle_harness_watches(g, w.addr) do continue
		res.resp.other_writes[n_other] = {addr = w.addr, val = int(w.val)}
		n_other += 1
	}
	return
}

// The data addresses whose writes outside the windows the harness reports in
// other_writes: 0x20..ramend, except SPL, SPH and SREG (0x5D..0x5F) and RAMPZ and
// EIND, which the response carries as fields.
oracle_harness_watches :: proc(g: ^Oracle_Gen, addr: int) -> bool {
	switch {
	case addr < 0x20 || addr > g.ramend:            return false
	case 0x5D <= addr && addr <= 0x5F:              return false
	case g.rampz_addr != 0 && addr == g.rampz_addr: return false
	case g.eind_addr != 0 && addr == g.eind_addr:   return false
	}
	return true
}

// --- tests (no oracle needed) ------------------------------------------------------

// The generator tests below use N = min(HOLODEC_ORACLE_N, this), so a deep oracle
// run (HOLODEC_ORACLE_N=20000) does not make them 20 times slower too. The default
// N is the same, and the coverage test checks "at least N" for the N it uses.
ORACLE_GEN_TEST_MAX_N :: 1000

@(private="file")
oracle_test_gen :: proc(t: ^testing.T, g: ^Oracle_Gen, mcu: string, seed: u64, loc := #caller_location) -> bool {
	dev, known := oracle_standin_init(mcu)
	if !testing.expectf(t, known, "no stand-in init reply for %s", mcu, loc = loc) do return false
	n, n_ok := oracle_n()
	if !testing.expectf(t, n_ok, "%s is malformed", ORACLE_ENV_N, loc = loc) do return false
	n = min(n, ORACLE_GEN_TEST_MAX_N)
	err := oracle_gen_init(g, dev, seed, n)
	if !testing.expectf(t, err == .None, "%s: generator init: %v", mcu, err, loc = loc) {
		oracle_gen_destroy(g)
		return false
	}
	return true
}

@(private="file")
oracle_test_seed :: proc(t: ^testing.T, loc := #caller_location) -> (seed: u64, ok: bool) {
	seed, ok = oracle_seed()
	testing.expectf(t, ok, "%s is malformed", ORACLE_ENV_SEED, loc = loc)
	return
}

// FNV-1a, to print one fingerprint per run (compare CI and local logs by eye) and
// to seed the call mode's inputs.
oracle_fnv :: proc(h: u64, s: string) -> u64 {
	h := h
	for i in 0 ..< len(s) {
		h ~= u64(s[i])
		h *= 0x100000001B3
	}
	return h
}

// Whether two requests are certainly the same, which is much faster than comparing their texts.
@(private="file")
oracle_same_request :: proc(a, b: ^Oracle_Step_Request) -> bool {
	same_windows :: proc(a, b: []Oracle_Window) -> bool {
		if len(a) != len(b) do return false
		for w, i in a do if w.addr != b[i].addr || !slice.equal(w.bytes, b[i].bytes) do return false
		return true
	}
	return a.id == b.id && a.cpu == b.cpu && same_windows(a.flash, b.flash) && same_windows(a.data, b.data)
}

// The determinism test would not notice a field that oracle_same_request or the text leaves out.
@(test)
oracle_same_request_sees_every_field :: proc(t: ^testing.T) {
	// A new field needs a case below.
	#assert(intrinsics.type_struct_field_count(Oracle_Step_Request) == 4)
	#assert(intrinsics.type_struct_field_count(Oracle_Cpu) == 6)
	#assert(intrinsics.type_struct_field_count(Oracle_Window) == 2)

	Change :: enum {
		None, Id, Pc, Regs, Sreg, Sp, Rampz, Eind,
		Flash_Count, Flash_Addr, Flash_Bytes, Flash_Length,
		Data_Count, Data_Addr, Data_Bytes, Data_Length,
	}
	// Own memory for every request, so that equal slices are not the same slices.
	make_request :: proc() -> (r: Oracle_Step_Request) {
		windows :: proc(addr: int) -> []Oracle_Window {
			ws := make([]Oracle_Window, 2, context.temp_allocator)
			for &w, i in ws {
				w = {addr = addr + 16 * i, bytes = make([]u8, 2, context.temp_allocator)}
				for &x, j in w.bytes do x = u8(addr + 2 * i + j)
			}
			return ws
		}
		r = {id = 7, cpu = {pc = 0x1000, sreg = 0x83, sp = 0x08F0, rampz = 1, eind = 1}, flash = windows(0x1000), data = windows(0x200)}
		for &x, i in r.regs do x = u8(i)
		return
	}

	a := make_request()
	sa := strings.builder_make(context.temp_allocator)
	oracle_encode_step(&sa, a)
	for change in Change {
		b := make_request()
		switch change {
		case .None:
		case .Id:           b.id += 1
		case .Pc:           b.pc += 2
		case .Regs:         b.regs[31] ~= 1
		case .Sreg:         b.sreg ~= 1
		case .Sp:           b.sp += 1
		case .Rampz:        b.rampz ~= 1
		case .Eind:         b.eind ~= 1
		case .Flash_Count:  b.flash = b.flash[:1]
		case .Flash_Addr:   b.flash[1].addr += 2
		case .Flash_Bytes:  b.flash[1].bytes[1] ~= 1
		case .Flash_Length: b.flash[1].bytes = b.flash[1].bytes[:1]
		case .Data_Count:   b.data = b.data[:1]
		case .Data_Addr:    b.data[1].addr += 2
		case .Data_Bytes:   b.data[1].bytes[1] ~= 1
		case .Data_Length:  b.data[1].bytes = b.data[1].bytes[:1]
		}
		sb := strings.builder_make(context.temp_allocator)
		oracle_encode_step(&sb, b)
		same := change == .None
		testing.expectf(t, oracle_same_request(&a, &b) == same, "%v: oracle_same_request should be %v", change, same)
		testing.expectf(t, oracle_same_request(&b, &a) == same, "%v: oracle_same_request the other way round should be %v", change, same)
		testing.expectf(t, (strings.to_string(sa) == strings.to_string(sb)) == same, "%v: the same text should be %v", change, same)
	}
}

@(test)
oracle_states_are_deterministic :: proc(t: ^testing.T) {
	seed := oracle_test_seed(t) or_else 0
	sa := strings.builder_make()
	defer strings.builder_destroy(&sa)
	sb := strings.builder_make()
	defer strings.builder_destroy(&sb)
	ca := oracle_chunk_make()
	defer free(ca)
	cb := oracle_chunk_make()
	defer free(cb)

	for mcu in oracle_step_devices {
		a, b: Oracle_Gen
		if !oracle_test_gen(t, &a, mcu, seed) do continue
		defer oracle_gen_destroy(&a)
		if !oracle_test_gen(t, &b, mcu, seed) do continue
		defer oracle_gen_destroy(&b)
		ca^ = {}
		cb^ = {}

		// States rebuilt alone must equal these states of the sequential run.
		picks := [5]int{0, 1, len(a.phase1) - 1, len(a.phase1), a.total - 1}
		picked: [5]string
		defer for p in picked do delete(p)

		hash := u64(0xCBF29CE484222325)
		differ := 0
		for oracle_gen_next_chunk(&a, ca) {
			if !testing.expect(t, oracle_gen_next_chunk(&b, cb) && cb.count == ca.count, "chunk counts differ") do break
			for i in 0 ..< ca.count {
				strings.builder_reset(&sa)
				oracle_encode_step(&sa, ca.reqs[i])
				// The text carries everything else. It is made only if the requests seem to differ, as
				// struct == could compare padding.
				same_text := oracle_same_request(&ca.reqs[i], &cb.reqs[i])
				strings.builder_reset(&sb)
				if !same_text {
					oracle_encode_step(&sb, cb.reqs[i])
					same_text = strings.to_string(sa) == strings.to_string(sb)
				}
				x, y := &ca.states[i], &cb.states[i]
				same := same_text && x.w0 == y.w0 && x.w1 == y.w1 && x.next_size == y.next_size && x.class == y.class
				if !same {
					differ += 1
					if differ <= 5 {
						testing.expectf(t, false, "%s state %d differs:\n%s\n%s\nw0 %04x w1 %04x next_size %d class %d\nw0 %04x w1 %04x next_size %d class %d", mcu, x.index,
							strings.to_string(sa), same_text ? "(the same text)" : strings.to_string(sb),
							x.w0, x.w1, x.next_size, x.class, y.w0, y.w1, y.next_size, y.class)
					}
				}
				hash = oracle_fnv(hash, strings.to_string(sa))
				for k, j in picks {
					if k == x.index && picked[j] == "" do picked[j] = strings.clone(strings.to_string(sa))
				}
			}
		}
		testing.expectf(t, differ == 0, "%s: %d states differ between two runs with seed %d", mcu, differ, seed)
		testing.expect(t, !oracle_gen_next_chunk(&b, cb), "the second run is longer")
		testing.expect_value(t, ca.next, a.total)

		for k, j in picks {
			s: Oracle_State
			ws: [ORACLE_MAX_WINDOWS]Oracle_Window
			oracle_gen_state(&a, k, &s)
			strings.builder_reset(&sa)
			oracle_encode_step(&sa, oracle_state_request(&s, &ws))
			testing.expectf(t, picked[j] != "" && strings.to_string(sa) == picked[j], "%s state %d rebuilt alone differs", mcu, k)
		}

		// A chunk can start anywhere: the first chunk again, for the seed comparison.
		cb^ = {}
		oracle_gen_next_chunk(&b, cb)

		// Another seed gives other states.
		other: Oracle_Gen
		if !oracle_test_gen(t, &other, mcu, seed + 1) do continue
		defer oracle_gen_destroy(&other)
		ca^ = {}
		oracle_gen_next_chunk(&other, ca)
		changed := 0
		for i in 0 ..< ca.count {
			strings.builder_reset(&sa)
			strings.builder_reset(&sb)
			oracle_encode_step(&sa, ca.reqs[i])
			oracle_encode_step(&sb, cb.reqs[i])
			if strings.to_string(sa) != strings.to_string(sb) do changed += 1
		}
		testing.expectf(t, changed == ca.count, "%s: seed %d and %d share %d of %d states", mcu, seed, seed + 1, ca.count - changed, ca.count)

		log.infof("%s: %d states, seed %d, fingerprint %016x", mcu, a.total, seed, hash)
	}
}

@(test)
oracle_states_stay_in_windows :: proc(t: ^testing.T) {
	seed := oracle_test_seed(t) or_else 0
	chunk := oracle_chunk_make()
	defer free(chunk)
	runner: Oracle_Ir_Runner
	oracle_ir_runner_init(&runner)
	defer oracle_ir_runner_destroy(&runner)
	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil, "arena") do return
	defer virtual.arena_destroy(&arena)
	alloc := virtual.arena_allocator(&arena)
	replay := strings.builder_make()
	defer strings.builder_destroy(&replay)

	for mcu in oracle_step_devices {
		g: Oracle_Gen
		if !oracle_test_gen(t, &g, mcu, seed) do continue
		defer oracle_gen_destroy(&g)
		chunk^ = {}
		failures, executed := 0, 0
		wide, wide_in_flash, spm, jmp_end := 0, 0, 0, 0
		for oracle_gen_next_chunk(&g, chunk) {
			for i in 0 ..< chunk.count {
				s := &chunk.states[i]
				problem := oracle_check_placement(&g, s)
				res: Oracle_Ir_Result
				if problem == "" {
					res = oracle_ir_step(&runner, &g, s, alloc)
					executed += 1
					switch {
					case !res.lifted:         problem = "not lifted"
					case res.err != .None:    problem = fmt.tprintf("execution error %v", res.err)
					case len(res.stray) > 0:  problem = fmt.tprintf("writes outside the windows: %v", res.stray)
					}
				}
				// The 2^24 target rule: the IR (CODE_BITS = 24) must reach the target
				// computed here in full width, so nothing was truncated.
				if target, is_wide := oracle_wide_target(&g, s); problem == "" && is_wide {
					wide += 1
					if target < g.flash_bytes do wide_in_flash += 1
					if res.resp.pc != target do problem = fmt.tprintf("IR target %x, expected %x", res.resp.pc, target)
				}
				if problem == "" && (s.inst.mnemonic == .Jmp || s.inst.mnemonic == .Call) && int(s.inst.k) * 2 >= g.flash_bytes - 4 && int(s.inst.k) * 2 < g.flash_bytes {
					jmp_end += 1
				}
				// The SPMCSR window: SPMEN clear, unchanged by the IR.
				if problem == "" && s.inst.mnemonic == .Spm {
					spm += 1
					problem = "no SPMCSR window with SPMEN clear, unchanged by the IR"
					before, _ := oracle_window_byte(s, avr.DMEM, ORACLE_SPMCSR)
					for w in res.resp.data {
						if w.addr == ORACLE_SPMCSR && len(w.bytes) == 1 && w.bytes[0] == before && before & ORACLE_SPMCSR_SPMEN == 0 do problem = ""
					}
				}
				if problem == "" do continue
				failures += 1
				if failures <= 10 {
					strings.builder_reset(&replay)
					oracle_encode_step(&replay, chunk.reqs[i])
					testing.expectf(t, false, "%s seed %d state %d (%04x %v): %s\n  replay: %s", mcu, seed, s.index, s.w0, s.inst.mnemonic, problem, strings.to_string(replay))
				}
			}
			virtual.arena_free_all(&arena)
		}
		testing.expectf(t, failures == 0, "%s: %d of %d states left their windows", mcu, failures, g.total)
		testing.expectf(t, spm > 0, "%s: no spm state", mcu)
		if avr.has_eind(g.cfg.profile) {
			testing.expectf(t, wide > 0, "%s: no eijmp/eicall/ret/reti state", mcu)
			// The generator aims at 7/8 inside flash. A small sample (small
			// HOLODEC_ORACLE_N) can fall below 3/4 by chance, so only a large one is
			// held to it.
			if wide >= 200 do testing.expectf(t, 4 * wide_in_flash >= 3 * wide, "%s: %d of %d eijmp/eicall/ret/reti targets inside flash", mcu, wide_in_flash, wide)
		}
		// About 1/16 of the phase 2 jmp/call states aim at the last two words of
		// flash; expect some once the classes are large enough.
		if g.n >= 200 do testing.expectf(t, jmp_end > 0, "%s: no jmp/call target at the end of flash", mcu)
		log.infof("%s: %d states executed through the IR, %d failures", mcu, executed, failures)
		if g.cfg.profile.pc_bytes == 3 {
			log.infof("%s: %d eijmp/eicall/ret/reti targets kept below 2^24 bytes, %d of them inside flash", mcu, wide, wide_in_flash)
		}
		log.infof("%s: %d jmp/call targets at the end of flash; %d spm states with an SPMCSR window", mcu, jmp_end, spm)
	}
}

// other_writes holds exactly the stray DMEM writes the harness would report; stray
// keeps all of them. `st X, r0` with no data window writes one stray byte at X.
@(test)
oracle_ir_other_writes_match_harness_range :: proc(t: ^testing.T) {
	runner: Oracle_Ir_Runner
	oracle_ir_runner_init(&runner)
	defer oracle_ir_runner_destroy(&runner)
	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil, "arena") do return
	defer virtual.arena_destroy(&arena)
	alloc := virtual.arena_allocator(&arena)

	Case :: struct {
		addr:         int,
		watched_328p: bool,
		watched_2560: bool,
	}
	for mcu in oracle_step_devices {
		g: Oracle_Gen
		dev, _ := oracle_standin_init(mcu)
		if !testing.expect_value(t, oracle_gen_init(&g, dev, 1, 1), Oracle_Gen_Error.None) do continue
		defer oracle_gen_destroy(&g)
		cases := [?]Case{
			{0x10, false, false}, {0x1F, false, false}, {0x20, true, true},
			{0x5B, true, false}, {0x5C, true, false}, {0x5D, false, false},
			{0x5E, false, false}, {0x5F, false, false}, {0x60, true, true},
			{g.ramstart, true, true}, {g.ramend, true, true}, {g.ramend + 1, false, false},
		}
		for c in cases {
			s: Oracle_State
			s.w0 = 0x920C // st X, r0
			inst, ok := avr.decode(s.w0, 0)
			if !testing.expect(t, ok, "st X, r0 does not decode") do return
			s.inst = inst
			s.class = oracle_class_of(inst)
			s.next_size = 2
			s.cpu.pc = 0x1000
			s.cpu.sp = u16(g.ramend - 64)
			s.cpu.regs[0] = 0xAB
			s.cpu.regs[26] = u8(c.addr)
			s.cpu.regs[27] = u8(c.addr >> 8)
			s.windows[0] = {space = avr.PMEM, addr = 0x1000, len = 4, bytes = {0x0C, 0x92, 0x00, 0x00, 0, 0, 0, 0}}
			s.n_windows = 1
			res := oracle_ir_step(&runner, &g, &s, alloc)
			if !testing.expectf(t, res.lifted && res.err == .None, "%s %04x: %v", mcu, c.addr, res.err) do continue
			stray_ok := len(res.stray) == 1 && res.stray[0] == Oracle_Stray_Write{space = avr.DMEM, addr = c.addr, val = 0xAB}
			testing.expectf(t, stray_ok, "%s %04x: stray %v", mcu, c.addr, res.stray)
			watched := c.watched_2560 if avr.has_rampz(g.cfg.profile) else c.watched_328p
			want := []Oracle_Write{{addr = c.addr, val = 0xAB}} if watched else nil
			testing.expectf(t, slice.equal(res.resp.other_writes, want), "%s %04x: other_writes %v, want %v", mcu, c.addr, res.resp.other_writes, want)
			virtual.arena_free_all(&arena)
		}
	}
}

// The smallest RAM init accepts: [ramstart+64, ramend-64] = [0x140, 0x1C0] holds no
// address with a low byte of 00, 01, FE or FF, so the edge pointer draw must give up
// instead of looping. Every 7th state of the run (all classes, every pointer kind)
// must be generated and well placed.
@(test)
oracle_pointer_on_small_ram_terminates :: proc(t: ^testing.T) {
	dev, _ := oracle_standin_init("atmega328p")
	dev.ramend = dev.ramstart + 256
	g: Oracle_Gen
	if !testing.expect_value(t, oracle_gen_init(&g, dev, 1, 4), Oracle_Gen_Error.None) do return
	defer oracle_gen_destroy(&g)
	generated, bad := 0, 0
	for k := 0; k < g.total; k += 7 {
		s: Oracle_State
		oracle_gen_state(&g, k, &s)
		generated += 1
		if problem := oracle_check_placement(&g, &s); problem != "" {
			bad += 1
			if bad <= 5 do testing.expectf(t, false, "state %d (%04x %v): %s", k, s.w0, s.inst.mnemonic, problem)
		}
	}
	testing.expectf(t, bad == 0, "%d of %d states badly placed", bad, generated)
}

// The placement rules of decision 8, checked from the outside. Returns a problem
// description, or "" if the state is well placed.
@(private="file")
oracle_check_placement :: proc(g: ^Oracle_Gen, s: ^Oracle_State) -> string {
	pc := s.cpu.pc
	if pc % 2 != 0 || pc < 4096 || pc + 4096 > g.flash_bytes do return "pc too close to the ends of flash"
	sp := int(s.cpu.sp)
	if sp < g.ramstart + 64 || sp > g.ramend - 64 do return "sp outside [ramstart+64, ramend-64]"
	if s.n_windows == 0 || s.windows[0].space != avr.PMEM || s.windows[0].addr != pc || int(s.windows[0].len) != int(s.inst.size) + int(s.next_size) {
		return "the first window is not the instruction and its successor"
	}
	for i in 0 ..< int(s.n_windows) {
		w := s.windows[i]
		limit := w.space == avr.PMEM ? g.flash_bytes : g.ramend + 1
		if w.len == 0 || w.addr < 0 || w.addr + int(w.len) > limit do return "window outside memory"
		for j in 0 ..< i {
			v := s.windows[j]
			if v.space == w.space && w.addr < v.addr + int(v.len) && v.addr < w.addr + int(w.len) do return "windows overlap"
		}
	}
	if target, is_wide := oracle_wide_target(g, s); is_wide && (target < 0 || target >= 1 << 24) do return "code target outside [0, 2^24) bytes"
	// Pointer accesses stay at or above ramstart (decision 11, first entry).
	#partial switch s.inst.mnemonic {
	case .Ld, .Ldd, .St, .Std, .Push, .Pop, .Call, .Rcall, .Icall, .Eicall, .Ret, .Reti:
		for w in s.windows[1:s.n_windows] {
			if w.space == avr.DMEM && w.addr < g.ramstart do return "pointer access below ramstart"
		}
	}
	return ""
}

// The byte target of the instructions whose target can reach 2^24 bytes, computed
// from the state in full width: eijmp/eicall (EIND:Z) and ret/reti popping a 3-byte
// return address. -1 if the return window is missing.
@(private="file")
oracle_wide_target :: proc(g: ^Oracle_Gen, s: ^Oracle_State) -> (target: int, wide: bool) {
	#partial switch s.inst.mnemonic {
	case .Eijmp, .Eicall:
		return (int(s.cpu.eind) << 16 | int(s.cpu.regs[31]) << 8 | int(s.cpu.regs[30])) << 1, true
	case .Ret, .Reti:
		if g.cfg.profile.pc_bytes != 3 do return 0, false
		sp := int(s.cpu.sp)
		for w in s.windows[:s.n_windows] {
			if w.space == avr.DMEM && w.addr == sp + 1 && w.len == 3 {
				return (int(w.bytes[0]) << 16 | int(w.bytes[1]) << 8 | int(w.bytes[2])) << 1, true
			}
		}
		return -1, true
	}
	return 0, false
}

@(test)
oracle_every_class_covered :: proc(t: ^testing.T) {
	seed := oracle_test_seed(t) or_else 0
	chunk := oracle_chunk_make()
	defer free(chunk)
	ops := make([dynamic]ir.Op)
	defer delete(ops)
	per_word := make([]int, 0x10000)
	defer delete(per_word)
	per_class := make([]int, ORACLE_CLASS_COUNT)
	defer delete(per_class)

	for mcu in oracle_step_devices {
		g: Oracle_Gen
		if !oracle_test_gen(t, &g, mcu, seed) do continue
		defer oracle_gen_destroy(&g)
		dev, _ := oracle_standin_init(mcu)
		slice.zero(per_word)
		slice.zero(per_class)
		chunk^ = {}
		bad_k := 0
		for oracle_gen_next_chunk(&g, chunk) {
			for &s in chunk.states[:chunk.count] {
				per_word[s.w0] += 1
				per_class[s.class] += 1
				if (s.inst.mnemonic == .Lds || s.inst.mnemonic == .Sts) && slice.contains(dev.hooked_io, int(s.inst.k)) do bad_k += 1
			}
		}
		testing.expectf(t, bad_k == 0, "%s: %d lds/sts states use a hooked address", mcu, bad_k)

		// Expectations computed here, independently of the generator's tables.
		eligible_words, missing, wrongly_generated := 0, 0, 0
		has_words := make([]bool, ORACLE_CLASS_COUNT, context.temp_allocator)
		expected_excluded: [Oracle_Exclusion]int
		for w in 0 ..= 0xFFFF {
			inst, ok := avr.decode(u16(w), 0)
			if !ok {
				if per_word[w] > 0 do wrongly_generated += 1
				continue
			}
			clear(&ops)
			b := ir.Builder{ops = &ops}
			reason: Maybe(Oracle_Exclusion)
			#partial switch inst.mnemonic {
			case .In, .Out, .Sbi, .Cbi, .Sbic, .Sbis:
				if slice.contains(dev.hooked_io, int(inst.io) + 0x20) do reason = Oracle_Exclusion.Hooked_Io
			case .Elpm:
				if dev.rampz_addr == 0 do reason = Oracle_Exclusion.No_Rampz_Eind
			case .Eijmp, .Eicall:
				if dev.eind_addr == 0 do reason = Oracle_Exclusion.No_Rampz_Eind
			}
			if !avr.lift(&g.cfg, inst, 0x1000, 2, &b) do reason = Oracle_Exclusion.Not_Lifted
			if r, excluded := reason.?; excluded {
				expected_excluded[r] += 1
				if per_word[w] > 0 do wrongly_generated += 1
				continue
			}
			eligible_words += 1
			has_words[oracle_class_of(inst)] = true
			if per_word[w] == 0 {
				missing += 1
				if missing <= 5 do testing.expectf(t, false, "%s: word %04x (%v) has no state", mcu, w, inst.mnemonic)
			}
		}
		testing.expectf(t, missing == 0, "%s: %d eligible words have no state", mcu, missing)
		testing.expectf(t, wrongly_generated == 0, "%s: %d undecodable or excluded words have states", mcu, wrongly_generated)

		got_excluded: [Oracle_Exclusion]int
		for e in g.excluded {
			for r in Oracle_Exclusion do got_excluded[r] += e[r]
		}
		testing.expectf(t, got_excluded == expected_excluded, "%s: exclusions %v, expected %v", mcu, got_excluded, expected_excluded)

		n_classes, min_class := 0, max(int)
		for c in 0 ..< ORACLE_CLASS_COUNT {
			if !has_words[c] {
				testing.expectf(t, per_class[c] == 0, "%s: class %s has states but no eligible words", mcu, oracle_class_name(c))
				continue
			}
			n_classes += 1
			min_class = min(min_class, per_class[c])
			testing.expectf(t, per_class[c] >= g.n, "%s: class %s has %d states, want at least %d", mcu, oracle_class_name(c), per_class[c], g.n)
		}

		log.infof("%s: %d classes, %d states (%d words once + %d per class), smallest class %d", mcu, n_classes, g.total, eligible_words, g.n, min_class)
		// The live run (oracle_step_test.odin) logs the same line from the live reply.
		log.infof("%s: stand-in init reply, %s", mcu, oracle_exclusion_summary(&g))
	}
}
