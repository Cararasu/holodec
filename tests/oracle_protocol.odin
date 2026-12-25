// Types and JSON codec of the simavr oracle protocol (oracle plan, section 2,
// decisions 2 and 3). This file is pure: no processes, no files.
//
// Requests are written by hand into a strings.Builder: they are flat and the
// harness parses only that subset. Responses are decoded with
// core:encoding/json into wire structs (hex as strings) and then checked and
// converted into the typed structs below. Decoding allocates with the allocators
// it is given; callers pass arenas, because unmarshal can stop half-way and leave
// partial allocations behind. Step responses unmarshal into `scratch` and copy only
// the decoded result into `allocator`, so the scratch arena can be reset after
// each chunk.
package tests

import "base:runtime"
import "core:encoding/json"
import "core:slice"
import "core:strings"

// A run of bytes at a flash byte address or a data address.
Oracle_Window :: struct {
	addr:  int,
	bytes: []u8,
}

// A data byte the harness saw change outside the requested windows.
Oracle_Write :: struct {
	addr: int,
	val:  int,
}

// The CPU state the protocol carries in both directions. `pc` is a byte address,
// as in simavr and in our PMEM space.
Oracle_Cpu :: struct {
	pc:    int,
	regs:  [32]u8,
	sreg:  u8,
	sp:    u16,
	rampz: u8,
	eind:  u8,
}

// One single-step request. The `call` request has its own struct, encoder and
// decoder below. A new field, also in Oracle_Cpu and Oracle_Window, must go into
// oracle_encode_step, oracle_same_request and the test
// oracle_same_request_sees_every_field.
Oracle_Step_Request :: struct {
	id:        int,
	using cpu: Oracle_Cpu,
	flash:     []Oracle_Window,
	data:      []Oracle_Window,
}

// The answer to a step. If `error` is set (an `{id, error}` response), only `id`
// is meaningful.
Oracle_Step_Response :: struct {
	id:           int,
	using cpu:    Oracle_Cpu,
	data:         []Oracle_Window, // the request's data windows, after the step
	other_writes: []Oracle_Write,
	run_state:    string, // simavr's cpu state after the step ("state" on the wire)
	log:          []string,
	error:        string,
}

// One whole-function call (call mode, decision 9): load `elf` (a path relative to
// the current directory) on `mcu`, run from reset to `init_until`, set the `args`
// windows over the register file (addr = register number) and r1 = 0, put `stack`
// below SP (stack[0] at the lowest address), push `sentinel` as the return
// address, and run from `entry` until PC == sentinel or `max_steps`. The answer
// carries data[dump_lo:dump_hi].
Oracle_Call_Request :: struct {
	id:         int,
	elf:        string,
	mcu:        string,
	init_until: int,
	entry:      int,
	sentinel:   int,
	max_steps:  int,
	args:       []Oracle_Window,
	stack:      []u8,
	dump_lo:    int,
	dump_hi:    int,
}

// The answer to a call. `result` is "returned", "step_limit" or "crashed" (with
// `reason`). `pc` is where the run stopped, `steps` counts the instructions of the
// call, `init_steps` those from reset to init_until; a crashed step is not counted,
// and `pc` is its address. If `error` is set, only `id` is meaningful.
Oracle_Call_Response :: struct {
	id:         int,
	result:     string,
	reason:     string,
	init_steps: int,
	steps:      int,
	using cpu:  Oracle_Cpu,
	data:       []Oracle_Window, // the dump range, then the stack (lowest SP + 1 to ramend)
	log:        []string,
	error:      string,
}

// The answer to `init`. Bounds are data/flash addresses as simavr reports them;
// `ramstart` is `ioend + 1`. `hooked_io` lists data addresses with I/O callbacks.
Oracle_Init_Reply :: struct {
	ok:         bool,
	mcu:        string,
	flashend:   int,
	ramend:     int,
	ioend:      int,
	ramstart:   int,
	pc_bytes:   int,
	rampz_addr: int,
	eind_addr:  int,
	hooked_io:  []int,
	error:      string,
}

Oracle_Error :: enum {
	None,
	Spawn,          // the log file, the pipes or the process could not be created
	Not_Running,    // the client is closed or failed earlier
	Write,          // writing requests failed (harness gone?)
	Read,           // reading responses failed
	Closed,         // the harness closed stdout before `flushed`
	Bad_Json,       // a line does not parse into the expected shape
	Bad_Response,   // it parses, but a field is malformed (hex length, range)
	Count_Mismatch, // `flushed` came early, late, or with the wrong count
	Id_Mismatch,    // a response id differs from its request's id
	Init_Failed,    // init answered with an error or without ok
}

// --- encoding --------------------------------------------------------------------

oracle_encode_init :: proc(b: ^strings.Builder, mcu: string) {
	strings.write_string(b, `{"op":"init","mcu":`)
	oracle_write_json_string(b, mcu)
	strings.write_byte(b, '}')
}

// Writes one step request as a compact JSON object, without a newline, so the same
// text can serve as the replay line of a mismatch report.
oracle_encode_step :: proc(b: ^strings.Builder, r: Oracle_Step_Request) {
	strings.write_string(b, `{"op":"step","id":`)
	strings.write_int(b, r.id)
	strings.write_string(b, `,"pc":`)
	strings.write_int(b, r.pc)
	strings.write_string(b, `,"regs":"`)
	regs := r.regs
	oracle_write_hex(b, regs[:])
	strings.write_string(b, `","sreg":`)
	strings.write_int(b, int(r.sreg))
	strings.write_string(b, `,"sp":`)
	strings.write_int(b, int(r.sp))
	strings.write_string(b, `,"rampz":`)
	strings.write_int(b, int(r.rampz))
	strings.write_string(b, `,"eind":`)
	strings.write_int(b, int(r.eind))
	strings.write_string(b, `,"flash":`)
	oracle_write_windows(b, r.flash)
	strings.write_string(b, `,"data":`)
	oracle_write_windows(b, r.data)
	strings.write_byte(b, '}')
}

// Writes one call request like oracle_encode_step, without a newline.
oracle_encode_call :: proc(b: ^strings.Builder, r: Oracle_Call_Request) {
	strings.write_string(b, `{"op":"call","id":`)
	strings.write_int(b, r.id)
	strings.write_string(b, `,"elf":`)
	oracle_write_json_string(b, r.elf)
	strings.write_string(b, `,"mcu":`)
	oracle_write_json_string(b, r.mcu)
	strings.write_string(b, `,"init_until":`)
	strings.write_int(b, r.init_until)
	strings.write_string(b, `,"entry":`)
	strings.write_int(b, r.entry)
	strings.write_string(b, `,"sentinel":`)
	strings.write_int(b, r.sentinel)
	strings.write_string(b, `,"max_steps":`)
	strings.write_int(b, r.max_steps)
	strings.write_string(b, `,"args":`)
	oracle_write_windows(b, r.args)
	strings.write_string(b, `,"stack":"`)
	oracle_write_hex(b, r.stack)
	strings.write_string(b, `","dump_lo":`)
	strings.write_int(b, r.dump_lo)
	strings.write_string(b, `,"dump_hi":`)
	strings.write_int(b, r.dump_hi)
	strings.write_byte(b, '}')
}

@(private="file")
oracle_write_windows :: proc(b: ^strings.Builder, ws: []Oracle_Window) {
	strings.write_byte(b, '[')
	for w, i in ws {
		if i > 0 do strings.write_byte(b, ',')
		strings.write_string(b, `{"addr":`)
		strings.write_int(b, w.addr)
		strings.write_string(b, `,"hex":"`)
		oracle_write_hex(b, w.bytes)
		strings.write_string(b, `"}`)
	}
	strings.write_byte(b, ']')
}

oracle_write_hex :: proc(b: ^strings.Builder, bytes: []u8) {
	digits := "0123456789abcdef"
	// Many at once: the generator tests encode hundreds of thousands of states.
	buf: [64]u8
	for rest := bytes; len(rest) > 0; {
		n := min(len(rest), len(buf) / 2)
		for x, i in rest[:n] {
			buf[2 * i] = digits[x >> 4]
			buf[2 * i + 1] = digits[x & 0xF]
		}
		strings.write_bytes(b, buf[:2 * n])
		rest = rest[n:]
	}
}

// JSON string with the escapes JSON requires; Odin's quoting uses \x, which JSON lacks.
oracle_write_json_string :: proc(b: ^strings.Builder, s: string) {
	digits := "0123456789abcdef"
	strings.write_byte(b, '"')
	for i in 0 ..< len(s) {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			strings.write_byte(b, '\\')
			strings.write_byte(b, c)
		case c < 0x20:
			strings.write_string(b, `\u00`)
			strings.write_byte(b, digits[c >> 4])
			strings.write_byte(b, digits[c & 0xF])
		case:
			strings.write_byte(b, c)
		}
	}
	strings.write_byte(b, '"')
}

// --- decoding --------------------------------------------------------------------

@(private="file")
Wire_Window :: struct {
	addr: int,
	hex:  string,
}

// The harness also sends `cycles`; it is left out on purpose, since timing is out
// of scope (oracle plan, section 5).
@(private="file")
Wire_Step_Response :: struct {
	id:           int,
	pc:           int,
	regs:         string,
	sreg:         int,
	sp:           int,
	rampz:        int,
	eind:         int,
	data:         []Wire_Window,
	other_writes: []Oracle_Write,
	state:        string,
	log:          []string,
	error:        string,
}

@(private="file")
Wire_Call_Response :: struct {
	id:         int,
	result:     string,
	reason:     string,
	init_steps: int,
	steps:      int,
	pc:         int,
	regs:       string,
	sreg:       int,
	sp:         int,
	rampz:      int,
	eind:       int,
	data:       []Wire_Window,
	log:        []string,
	error:      string,
}

@(private="file")
Wire_Marker :: struct {
	op: string,
	n:  int,
}

// A successful reply must carry a PC width the lifter knows and RAM right after
// the I/O space; an error reply carries no bounds, so it is not checked.
oracle_decode_init :: proc(line: string, allocator: runtime.Allocator) -> (r: Oracle_Init_Reply, err: Oracle_Error) {
	if json.unmarshal_string(line, &r, .JSON, allocator) != nil do return {}, .Bad_Json
	if r.ok && r.error == "" {
		if r.pc_bytes != 2 && r.pc_bytes != 3 do return {}, .Bad_Response
		if r.ramstart != r.ioend + 1 do return {}, .Bad_Response
	}
	return r, .None
}

// The result never points into `scratch`.
oracle_decode_step :: proc(line: string, allocator, scratch: runtime.Allocator) -> (r: Oracle_Step_Response, err: Oracle_Error) {
	w: Wire_Step_Response
	if json.unmarshal_string(line, &w, .JSON, scratch) != nil do return {}, .Bad_Json
	r.id = w.id
	if w.error != "" {
		r.error = strings.clone(w.error, allocator)
		return
	}
	if !oracle_parse_hex(w.regs, r.regs[:]) do return {}, .Bad_Response
	if !(0 <= w.pc && 0 <= w.sreg && w.sreg <= 0xFF && 0 <= w.sp && w.sp <= 0xFFFF && 0 <= w.rampz && w.rampz <= 0xFF && 0 <= w.eind && w.eind <= 0xFF) {
		return {}, .Bad_Response
	}
	r.pc = w.pc
	r.sreg = u8(w.sreg)
	r.sp = u16(w.sp)
	r.rampz = u8(w.rampz)
	r.eind = u8(w.eind)
	r.data = make([]Oracle_Window, len(w.data), allocator)
	for ww, i in w.data {
		if ww.addr < 0 || len(ww.hex) % 2 != 0 do return {}, .Bad_Response
		bytes := make([]u8, len(ww.hex) / 2, allocator)
		if !oracle_parse_hex(ww.hex, bytes) do return {}, .Bad_Response
		r.data[i] = {addr = ww.addr, bytes = bytes}
	}
	for ow in w.other_writes {
		if ow.addr < 0 || ow.val < 0 || ow.val > 0xFF do return {}, .Bad_Response
	}
	r.other_writes = slice.clone(w.other_writes, allocator)
	r.run_state = strings.clone(w.state, allocator)
	r.log = make([]string, len(w.log), allocator)
	for s, i in w.log do r.log[i] = strings.clone(s, allocator)
	return
}

// Like oracle_decode_step: the result never points into `scratch`.
oracle_decode_call :: proc(line: string,
	allocator, scratch: runtime.Allocator) -> (r: Oracle_Call_Response, err: Oracle_Error) {
	w: Wire_Call_Response
	if json.unmarshal_string(line, &w, .JSON, scratch) != nil do return {}, .Bad_Json
	r.id = w.id
	if w.error != "" {
		r.error = strings.clone(w.error, allocator)
		return
	}
	switch w.result {
	case "returned", "step_limit", "crashed":
	case:
		return {}, .Bad_Response
	}
	if !oracle_parse_hex(w.regs, r.regs[:]) do return {}, .Bad_Response
	if !(0 <= w.pc && 0 <= w.steps && 0 <= w.init_steps && 0 <= w.sreg && w.sreg <= 0xFF &&
			0 <= w.sp && w.sp <= 0xFFFF && 0 <= w.rampz && w.rampz <= 0xFF &&
			0 <= w.eind && w.eind <= 0xFF) {
		return {}, .Bad_Response
	}
	r.result = strings.clone(w.result, allocator)
	r.reason = strings.clone(w.reason, allocator)
	r.init_steps = w.init_steps
	r.steps = w.steps
	r.pc = w.pc
	r.sreg = u8(w.sreg)
	r.sp = u16(w.sp)
	r.rampz = u8(w.rampz)
	r.eind = u8(w.eind)
	r.data = make([]Oracle_Window, len(w.data), allocator)
	for ww, i in w.data {
		if ww.addr < 0 || len(ww.hex) % 2 != 0 do return {}, .Bad_Response
		bytes := make([]u8, len(ww.hex) / 2, allocator)
		if !oracle_parse_hex(ww.hex, bytes) do return {}, .Bad_Response
		r.data[i] = {addr = ww.addr, bytes = bytes}
	}
	r.log = make([]string, len(w.log), allocator)
	for s, i in w.log do r.log[i] = strings.clone(s, allocator)
	return
}

// Reports whether `line` is the `{"op":"flushed","n":K}` marker, and K. The
// substring test only spares most step responses a second parse: it also matches a
// string value "op" (a log entry, say), and then the parse decides, since only the
// marker has a top-level "op":"flushed".
oracle_decode_flushed :: proc(line: string, allocator: runtime.Allocator) -> (n: int, is_marker: bool) {
	if !strings.contains(line, `"op"`) do return 0, false
	m: Wire_Marker
	if json.unmarshal_string(line, &m, .JSON, allocator) != nil do return 0, false
	return m.n, m.op == "flushed"
}

// Parses exactly len(out) bytes from 2*len(out) hex digits (either case).
oracle_parse_hex :: proc(s: string, out: []u8) -> bool {
	if len(s) != 2 * len(out) do return false
	for i in 0 ..< len(out) {
		hi, ok_hi := oracle_hex_digit(s[2 * i])
		lo, ok_lo := oracle_hex_digit(s[2 * i + 1])
		if !ok_hi || !ok_lo do return false
		out[i] = hi << 4 | lo
	}
	return true
}

@(private="file")
oracle_hex_digit :: proc(c: u8) -> (u8, bool) {
	switch c {
	case '0' ..= '9': return c - '0', true
	case 'a' ..= 'f': return c - 'a' + 10, true
	case 'A' ..= 'F': return c - 'A' + 10, true
	}
	return 0, false
}
