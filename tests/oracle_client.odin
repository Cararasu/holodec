// Client for the simavr single-step harness (oracle plan, section 2, decisions 2,
// 5, 6 and 7): finds the harness through HOLODEC_ORACLE, runs it as a child
// process with stdin/stdout pipes, and exchanges batches of JSON lines.
//
// A batch is written completely, followed by {"op":"flush"}, before anything is
// read; the harness writes only after it has read the flush. So neither side can
// block on a full pipe, whatever the pipe buffer size.
package tests

import "core:io"
import "core:log"
import "core:mem/virtual"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"

ORACLE_ENV            :: "HOLODEC_ORACLE"
ORACLE_ENV_N          :: "HOLODEC_ORACLE_N"
ORACLE_ENV_SEED       :: "HOLODEC_ORACLE_SEED"
ORACLE_ENV_MAX_REPORT :: "HOLODEC_ORACLE_MAX_REPORT"

ORACLE_DEFAULT_N          :: 1000
ORACLE_DEFAULT_SEED       :: u64(42)
ORACLE_DEFAULT_MAX_REPORT :: 5

ORACLE_BATCH :: 512

ORACLE_LOG_DIR    :: "build/oracle"
ORACLE_STDERR_LOG :: "build/oracle/stderr.log"

// How long a harness gets to exit after `quit` before it is killed.
ORACLE_QUIT_TIMEOUT :: 10 * time.Second

// process_start is not thread-safe, and the test runner uses several threads.
// The child's pipe ends and the log handle are inheritable on Windows; they are
// created and closed again under this lock, so no other child spawned here gets
// them. Our own ends are made private before the spawn (oracle_keep_private), so
// no child holds them and a harness sees EOF on stdin once we close it.
@(private="file")
oracle_spawn_mutex: sync.Mutex

// The first spawn of a test run truncates the shared stderr log; later ones append.
@(private="file")
oracle_log_truncated: bool

Oracle_Client :: struct {
	process: os.Process,
	stdin:   ^os.File, // our write end of the harness's stdin
	stdout:  ^os.File, // our read end of the harness's stdout
	running: bool,
	failed:  bool, // the protocol state is unknown; close kills instead of quitting

	// Decoded responses live in `arena` until the next init or batch. Raw lines and
	// the wire structs live in `scratch`, which is reset for every 512-chunk, so a
	// big batch costs only its decoded responses (175 bytes per state measured with
	// one 3-byte data window), not its JSON text.
	arena:    virtual.Arena,
	scratch:  virtual.Arena,
	arena_ok: bool, // both arenas are initialised
	out:      strings.Builder,
	rbuf:     [dynamic]u8,
	rpos:     int,

	// Copy of the init reply, owned by the client until close.
	device: Oracle_Init_Reply,

	// Details of the last error: the OS error and the offending response line (in
	// an arena, valid until the next request).
	err_os:   os.Error,
	err_line: string,
}

// --- environment -----------------------------------------------------------------

// Reads an integer knob; an unset variable gives `default`, a malformed one ok = false.
oracle_env_int :: proc(key: string, default: int) -> (value: int, ok: bool) {
	s, found := os.lookup_env(key, context.allocator)
	defer delete(s)
	if !found do return default, true
	return strconv.parse_int(strings.trim_space(s))
}

// States per opcode class.
oracle_n :: proc() -> (n: int, ok: bool) {
	n, ok = oracle_env_int(ORACLE_ENV_N, ORACLE_DEFAULT_N)
	return n, ok && n > 0
}

oracle_seed :: proc() -> (seed: u64, ok: bool) {
	s, found := os.lookup_env(ORACLE_ENV_SEED, context.allocator)
	defer delete(s)
	if !found do return ORACLE_DEFAULT_SEED, true
	return strconv.parse_u64(strings.trim_space(s))
}

// Mismatch reports printed per class.
oracle_max_report :: proc() -> (n: int, ok: bool) {
	n, ok = oracle_env_int(ORACLE_ENV_MAX_REPORT, ORACLE_DEFAULT_MAX_REPORT)
	return n, ok && n >= 0
}

// Starts the harness named by HOLODEC_ORACLE. Returns false when the test should
// stop: the variable is unset (logged as skipped), or it is set and the harness
// cannot be started (the test fails, since setting it means "required").
oracle_start :: proc(t: ^testing.T, c: ^Oracle_Client, loc := #caller_location) -> bool {
	value, found := os.lookup_env(ORACLE_ENV, context.allocator)
	defer delete(value)
	if !found {
		log.infof("skipped: %s is unset", ORACLE_ENV, location = loc)
		return false
	}
	command := strings.fields(value)
	defer delete(command)
	if len(command) == 0 {
		testing.expectf(t, false, "%s is set but empty", ORACLE_ENV, loc = loc)
		return false
	}
	if err := oracle_open(c, command); err != .None {
		testing.expectf(t, false, "cannot start the oracle %q: %v (%v)", value, err, c.err_os, loc = loc)
		oracle_close(c)
		return false
	}
	return true
}

// --- process ---------------------------------------------------------------------

// Spawns `command` in the current directory (the repository root when tests run),
// with the harness's stderr appended to build/oracle/stderr.log. On error the
// client still needs oracle_close to free what it holds.
oracle_open :: proc(c: ^Oracle_Client, command: []string) -> Oracle_Error {
	assert(!c.running && !c.arena_ok, "oracle client opened twice")
	if virtual.arena_init_growing(&c.arena) != nil do return .Spawn
	if virtual.arena_init_growing(&c.scratch) != nil {
		virtual.arena_destroy(&c.arena)
		return .Spawn
	}
	c.arena_ok = true
	strings.builder_init(&c.out)
	c.rbuf = make([dynamic]u8)

	if e := oracle_make_log_dir(); e != nil {
		c.err_os = e
		return .Spawn
	}

	sync.guard(&oracle_spawn_mutex)
	oracle_ignore_sigpipe() // idempotent; before the first write to any harness

	if !oracle_log_truncated {
		f, e := os.open(ORACLE_STDERR_LOG, {.Write, .Create, .Trunc})
		if e != nil {
			c.err_os = e
			return .Spawn
		}
		os.close(f)
		oracle_log_truncated = true
	}
	// Inheritable: Windows passes only inheritable handles to the child.
	log_f, lerr := os.open(ORACLE_STDERR_LOG, {.Write, .Create, .Append, .Inheritable})
	if lerr != nil {
		c.err_os = lerr
		return .Spawn
	}
	defer os.close(log_f)

	in_r, in_w, ierr := os.pipe()
	if ierr != nil {
		c.err_os = ierr
		return .Spawn
	}
	out_r, out_w, oerr := os.pipe()
	if oerr != nil {
		os.close(in_r)
		os.close(in_w)
		c.err_os = oerr
		return .Spawn
	}

	serr := oracle_keep_private(in_w)
	if serr == nil do serr = oracle_keep_private(out_r)
	p: os.Process
	if serr == nil do p, serr = os.process_start({command = command, stdin = in_r, stdout = out_w, stderr = log_f})
	// The child has its own copies now; ours would keep the pipes open forever.
	os.close(in_r)
	os.close(out_w)
	if serr != nil {
		os.close(in_w)
		os.close(out_r)
		c.err_os = serr
		return .Spawn
	}
	c.process = p
	c.stdin = in_w
	c.stdout = out_r
	c.running = true
	return .None
}

// Creates build/oracle if needed. .Exist alone is not success: on Windows it means
// a file is in the way, and on Linux make_directory_all returns it as soon as any
// mkdir on the path hits EEXIST, also when another test created build/ between its
// check and its mkdir, so build/oracle may still be missing. That race needs one
// retry, since the parents exist by then; after it, only a directory counts.
oracle_make_log_dir :: proc() -> os.Error {
	e := os.make_directory_all(ORACLE_LOG_DIR)
	if e == os.General_Error.Exist && !os.is_dir(ORACLE_LOG_DIR) {
		e = os.make_directory_all(ORACLE_LOG_DIR)
	}
	if e == os.General_Error.Exist && os.is_dir(ORACLE_LOG_DIR) do return nil
	return e
}

// Asks the harness to quit and waits for it; kills it if the protocol failed or it
// does not exit in time. Frees everything and leaves the client zeroed, so a second
// close is a no-op and the client can be opened again. Returns whether the harness
// exited cleanly with status 0.
oracle_close :: proc(c: ^Oracle_Client) -> (clean: bool) {
	if c.running {
		clean = !c.failed
		if clean {
			_, werr := os.write_string(c.stdin, `{"op":"quit"}` + "\n")
			clean = werr == nil
		}
		os.close(c.stdin)
		os.close(c.stdout)
		if !clean do _ = os.process_kill(c.process)
		state, err := os.process_wait(c.process, ORACLE_QUIT_TIMEOUT)
		if err == os.General_Error.Timeout {
			clean = false
			_ = os.process_kill(c.process)
			state, err = os.process_wait(c.process)
		}
		clean = clean && err == nil && state.exited && state.exit_code == 0
		c.running = false
	}
	delete(c.device.mcu)
	delete(c.device.hooked_io)
	delete(c.rbuf)
	strings.builder_destroy(&c.out)
	if c.arena_ok {
		virtual.arena_destroy(&c.arena)
		virtual.arena_destroy(&c.scratch)
	}
	c^ = {}
	return
}

// --- requests --------------------------------------------------------------------

// Selects the device. The reply is copied into the client and stays valid until
// the next successful init or close. An `{"error":...}` reply gives .Init_Failed
// with the line in err_line; the exchange itself was well-formed, so the client
// stays usable (another init, quit).
oracle_init :: proc(c: ^Oracle_Client, mcu: string) -> (reply: Oracle_Init_Reply, err: Oracle_Error) {
	oracle_begin(c) or_return
	strings.builder_reset(&c.out)
	oracle_encode_init(&c.out, mcu)
	strings.write_byte(&c.out, '\n')
	lines := oracle_exchange(c, 1) or_return
	r, derr := oracle_decode_init(lines[0], virtual.arena_allocator(&c.arena))
	if derr != .None do return {}, oracle_fail(c, derr, lines[0])
	if !r.ok || r.error != "" {
		c.err_line = lines[0]
		return {}, .Init_Failed
	}

	delete(c.device.mcu)
	delete(c.device.hooked_io)
	c.device = r
	c.device.mcu = strings.clone(r.mcu)
	c.device.error = ""
	c.device.hooked_io = make([]int, len(r.hooked_io))
	copy(c.device.hooked_io, r.hooked_io)
	return c.device, .None
}

// Runs every request, ORACLE_BATCH per round trip. The responses are in request
// order (ids checked) and stay valid until the next init or batch. A response with
// `error` set is a per-state answer, not a client error.
oracle_step_batch :: proc(c: ^Oracle_Client, reqs: []Oracle_Step_Request) -> (resps: []Oracle_Step_Response, err: Oracle_Error) {
	oracle_begin(c) or_return
	alloc := virtual.arena_allocator(&c.arena)
	scratch := virtual.arena_allocator(&c.scratch)
	resps = make([]Oracle_Step_Response, len(reqs), alloc)
	for start := 0; start < len(reqs); start += ORACLE_BATCH {
		chunk := reqs[start:min(start + ORACLE_BATCH, len(reqs))]
		virtual.arena_free_all(&c.scratch) // the previous chunk's lines
		strings.builder_reset(&c.out)
		for r in chunk {
			oracle_encode_step(&c.out, r)
			strings.write_byte(&c.out, '\n')
		}
		lines := oracle_exchange(c, len(chunk)) or_return
		for line, i in lines {
			r, derr := oracle_decode_step(line, alloc, scratch)
			if derr != .None do return nil, oracle_fail(c, derr, line)
			if r.id != chunk[i].id do return nil, oracle_fail(c, .Id_Mismatch, line)
			resps[start + i] = r
		}
	}
	return resps, .None
}

// Runs every call request like oracle_step_batch, ORACLE_BATCH per round trip.
// The responses stay valid until the next init or batch.
oracle_call_batch :: proc(c: ^Oracle_Client,
	reqs: []Oracle_Call_Request) -> (resps: []Oracle_Call_Response, err: Oracle_Error) {
	oracle_begin(c) or_return
	alloc := virtual.arena_allocator(&c.arena)
	scratch := virtual.arena_allocator(&c.scratch)
	resps = make([]Oracle_Call_Response, len(reqs), alloc)
	for start := 0; start < len(reqs); start += ORACLE_BATCH {
		chunk := reqs[start:min(start + ORACLE_BATCH, len(reqs))]
		virtual.arena_free_all(&c.scratch)
		strings.builder_reset(&c.out)
		for r in chunk {
			oracle_encode_call(&c.out, r)
			strings.write_byte(&c.out, '\n')
		}
		lines := oracle_exchange(c, len(chunk)) or_return
		for line, i in lines {
			r, derr := oracle_decode_call(line, alloc, scratch)
			if derr != .None do return nil, oracle_fail(c, derr, line)
			if r.id != chunk[i].id do return nil, oracle_fail(c, .Id_Mismatch, line)
			resps[start + i] = r
		}
	}
	return resps, .None
}

// Checks the client can talk and drops the previous responses.
@(private="file")
oracle_begin :: proc(c: ^Oracle_Client) -> Oracle_Error {
	if !c.running || c.failed do return .Not_Running
	virtual.arena_free_all(&c.arena)
	virtual.arena_free_all(&c.scratch)
	c.err_os = nil
	c.err_line = ""
	return .None
}

@(private="file")
oracle_fail :: proc(c: ^Oracle_Client, err: Oracle_Error, line := "", os_err: os.Error = nil) -> Oracle_Error {
	c.failed = true
	c.err_line = line
	c.err_os = os_err
	return err
}

// Sends the `count` request lines in c.out plus a flush, then reads exactly
// `count` response lines and the `flushed` marker. The lines are in the scratch
// arena.
@(private="file")
oracle_exchange :: proc(c: ^Oracle_Client, count: int) -> (lines: []string, err: Oracle_Error) {
	strings.write_string(&c.out, `{"op":"flush"}` + "\n")
	buf := c.out.buf[:]
	for len(buf) > 0 {
		n, werr := os.write(c.stdin, buf)
		if werr != nil do return nil, oracle_fail(c, .Write, os_err = werr)
		buf = buf[n:]
	}

	alloc := virtual.arena_allocator(&c.scratch)
	lines = make([]string, count, alloc)
	for i := 0; ; i += 1 {
		line := oracle_read_line(c) or_return
		if n, is_marker := oracle_decode_flushed(line, alloc); is_marker {
			if i != count || n != count do return nil, oracle_fail(c, .Count_Mismatch, line)
			return lines, .None
		}
		if i == count do return nil, oracle_fail(c, .Count_Mismatch, line)
		lines[i] = line
	}
}

// Reads one line (without the newline) into the scratch arena.
@(private="file")
oracle_read_line :: proc(c: ^Oracle_Client) -> (line: string, err: Oracle_Error) {
	CHUNK :: 64 * 1024
	for {
		if i := strings.index_byte(string(c.rbuf[c.rpos:]), '\n'); i >= 0 {
			raw := string(c.rbuf[c.rpos:][:i])
			c.rpos += i + 1
			raw = strings.trim_suffix(raw, "\r")
			return strings.clone(raw, virtual.arena_allocator(&c.scratch)), .None
		}
		if c.rpos > 0 {
			rest := len(c.rbuf) - c.rpos
			copy(c.rbuf[:], c.rbuf[c.rpos:])
			resize(&c.rbuf, rest)
			c.rpos = 0
		}
		old := len(c.rbuf)
		// Not zeroed: os.read overwrites what it returns, and the rest is cut off.
		if aerr := non_zero_resize(&c.rbuf, old + CHUNK); aerr != nil {
			return "", oracle_fail(c, .Read, os_err = aerr)
		}
		n, rerr := os.read(c.stdout, c.rbuf[old:])
		resize(&c.rbuf, old + max(n, 0))
		if n > 0 do continue
		if rerr == io.Error.EOF || rerr == os.General_Error.Broken_Pipe {
			partial := strings.clone(string(c.rbuf[:]), virtual.arena_allocator(&c.scratch))
			return "", oracle_fail(c, .Closed, partial, rerr)
		}
		return "", oracle_fail(c, .Read, os_err = rerr)
	}
}

// --- tests -----------------------------------------------------------------------

@(test)
oracle_codec_round_trip :: proc(t: ^testing.T) {
	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil, "arena") do return
	defer virtual.arena_destroy(&arena)
	alloc := virtual.arena_allocator(&arena)
	scratch_arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&scratch_arena) == nil, "scratch arena") do return
	defer virtual.arena_destroy(&scratch_arena)
	scratch := virtual.arena_allocator(&scratch_arena)

	// Encoding.
	code := [4]u8{0x86, 0x0F, 0x00, 0x00}
	stack := [1]u8{0xFF}
	req := Oracle_Step_Request {
		id = 7,
		cpu = {pc = 0x1000, sreg = 0x83, sp = 0x08F0, rampz = 1},
		flash = {{addr = 0x1000, bytes = code[:]}},
		data = {{addr = 0x08F1, bytes = stack[:]}},
	}
	for i in 0 ..< 32 do req.regs[i] = u8(i)
	b := strings.builder_make()
	defer strings.builder_destroy(&b)
	oracle_encode_step(&b, req)
	want := `{"op":"step","id":7,"pc":4096,"regs":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",` +
		`"sreg":131,"sp":2288,"rampz":1,"eind":0,"flash":[{"addr":4096,"hex":"860f0000"}],"data":[{"addr":2289,"hex":"ff"}]}`
	testing.expectf(t, strings.to_string(b) == want, "step encoding:\ngot  %s\nwant %s", strings.to_string(b), want)

	strings.builder_reset(&b)
	empty := Oracle_Step_Request{id = 1}
	oracle_encode_step(&b, empty)
	testing.expectf(t, strings.has_suffix(strings.to_string(b), `"flash":[],"data":[]}`), "empty windows: %s", strings.to_string(b))

	strings.builder_reset(&b)
	oracle_encode_init(&b, "a\"b\\c\n")
	testing.expectf(t, strings.to_string(b) == `{"op":"init","mcu":"a\"b\\c\u000a"}`, "init encoding: %s", strings.to_string(b))

	// Init reply (atmega2560 values: RAMPZ at 0x5B, EIND at 0x5C).
	init_line := `{"ok":true,"mcu":"atmega2560","flashend":262143,"ramend":8703,"ioend":511,"ramstart":512,` +
		`"pc_bytes":3,"rampz_addr":91,"eind_addr":92,"hooked_io":[192,193,198]}`
	ini, ierr := oracle_decode_init(init_line, alloc)
	testing.expect_value(t, ierr, Oracle_Error.None)
	testing.expect(t, ini.ok)
	testing.expect_value(t, ini.mcu, "atmega2560")
	testing.expect_value(t, ini.flashend, 0x3FFFF)
	testing.expect_value(t, ini.ramend, 0x21FF)
	testing.expect_value(t, ini.ioend, 0x1FF)
	testing.expect_value(t, ini.ramstart, 0x200)
	testing.expect_value(t, ini.pc_bytes, 3)
	testing.expect_value(t, ini.rampz_addr, 0x5B)
	testing.expect_value(t, ini.eind_addr, 0x5C)
	if testing.expect_value(t, len(ini.hooked_io), 3) {
		testing.expect(t, ini.hooked_io[0] == 192 && ini.hooked_io[1] == 193 && ini.hooked_io[2] == 198)
	}
	testing.expect_value(t, ini.error, "")

	init_err, ieerr := oracle_decode_init(`{"error":"unknown mcu atmega9"}`, alloc)
	testing.expect_value(t, ieerr, Oracle_Error.None)
	testing.expect(t, !init_err.ok)
	testing.expect_value(t, init_err.error, "unknown mcu atmega9")

	// Step response; "cycles" is not ours and must be skipped. The result must not
	// point into the scratch arena: it is reset (and zeroed) before the checks.
	step_line := `{"id":7,"pc":4098,"regs":"000102030405060708090A0B0C0D0E0F101112131415161718191a1b1c1d1e1f",` +
		`"sreg":44,"sp":2288,"rampz":1,"eind":0,"data":[{"addr":2289,"hex":"7f"}],` +
		`"other_writes":[{"addr":300,"val":5}],"state":"running","cycles":1,"log":["invalid opcode \"x\""]}`
	sr, serr := oracle_decode_step(step_line, alloc, scratch)
	virtual.arena_free_all(&scratch_arena)
	clobber := make([]u8, 4096, scratch)
	for &x in clobber do x = 0xAA
	testing.expect_value(t, serr, Oracle_Error.None)
	testing.expect_value(t, sr.id, 7)
	testing.expect_value(t, sr.pc, 0x1002)
	testing.expect(t, sr.regs == req.regs, "regs")
	testing.expect_value(t, sr.sreg, 0x2C)
	testing.expect_value(t, sr.sp, 0x08F0)
	testing.expect_value(t, sr.rampz, 1)
	testing.expect_value(t, sr.eind, 0)
	if testing.expect_value(t, len(sr.data), 1) {
		testing.expect_value(t, sr.data[0].addr, 0x08F1)
		testing.expect(t, len(sr.data[0].bytes) == 1 && sr.data[0].bytes[0] == 0x7F, "data window")
	}
	if testing.expect_value(t, len(sr.other_writes), 1) {
		testing.expect_value(t, sr.other_writes[0], Oracle_Write{addr = 300, val = 5})
	}
	testing.expect_value(t, sr.run_state, "running")
	if testing.expect_value(t, len(sr.log), 1) {
		testing.expect_value(t, sr.log[0], `invalid opcode "x"`)
	}
	testing.expect_value(t, sr.error, "")

	// Error response.
	er, eerr := oracle_decode_step(`{"id":9,"error":"pc outside flash"}`, alloc, scratch)
	virtual.arena_free_all(&scratch_arena)
	testing.expect_value(t, eerr, Oracle_Error.None)
	testing.expect_value(t, er.id, 9)
	testing.expect_value(t, er.error, "pc outside flash")

	// Malformed responses.
	bad_inits := [?]string {
		// pc_bytes outside {2, 3}
		`{"ok":true,"mcu":"x","flashend":32767,"ramend":2303,"ioend":255,"ramstart":256,"pc_bytes":4}`,
		// ramstart != ioend + 1
		`{"ok":true,"mcu":"x","flashend":32767,"ramend":2303,"ioend":255,"ramstart":512,"pc_bytes":2}`,
	}
	for line in bad_inits {
		_, e := oracle_decode_init(line, alloc)
		testing.expectf(t, e == .Bad_Response, "%s: got %v, want Bad_Response", line, e)
	}
	_, bad_regs := oracle_decode_step(`{"id":1,"pc":0,"regs":"00","sreg":0,"sp":0,"rampz":0,"eind":0,"data":[]}`, alloc, scratch)
	testing.expect_value(t, bad_regs, Oracle_Error.Bad_Response)
	regs_hex := strings.repeat("00", 32, scratch)
	bad_steps := [?]string {
		`"data":[{"addr":-1,"hex":"00"}],"other_writes":[]`,
		`"data":[],"other_writes":[{"addr":300,"val":256}]`,
		`"data":[],"other_writes":[{"addr":300,"val":-1}]`,
		`"data":[],"other_writes":[{"addr":-1,"val":5}]`,
	}
	for tail in bad_steps {
		line := strings.concatenate({`{"id":1,"pc":0,"regs":"`, regs_hex, `","sreg":0,"sp":0,"rampz":0,"eind":0,`, tail, `}`}, scratch)
		_, e := oracle_decode_step(line, alloc, scratch)
		testing.expectf(t, e == .Bad_Response, "%s: got %v, want Bad_Response", line, e)
	}
	_, bad_json := oracle_decode_step(`{"id":1,`, alloc, scratch)
	testing.expect_value(t, bad_json, Oracle_Error.Bad_Json)

	// The flush marker.
	n, is_marker := oracle_decode_flushed(`{"op":"flushed","n":512}`, alloc)
	testing.expect(t, is_marker && n == 512, "flushed marker")
	_, is_marker = oracle_decode_flushed(step_line, alloc)
	testing.expect(t, !is_marker, "a step response is not the marker")
}

// Needs no oracle. Before the fix, the second call failed on Linux, so every
// oracle_open after build/oracle existed failed. The directory is left in place:
// it is git-ignored and holds the harness build.
@(test)
oracle_log_dir_can_be_made_twice :: proc(t: ^testing.T) {
	e1 := oracle_make_log_dir()
	testing.expectf(t, e1 == nil, "first call: %v", e1)
	e2 := oracle_make_log_dir()
	testing.expectf(t, e2 == nil, "second call, directory exists: %v", e2)
	testing.expect(t, os.is_dir(ORACLE_LOG_DIR), "build/oracle is a directory")
}

// Needs the harness (HOLODEC_ORACLE); skips without it. Hand values from the
// manual: 0x7F + 0x01 = 0x80 sets H (bit 3 carry), V (signed overflow) and N, and
// clears S (N xor V), Z and C.
@(test)
oracle_client_init_and_step :: proc(t: ^testing.T) {
	c: Oracle_Client
	if !oracle_start(t, &c) do return
	defer testing.expect(t, oracle_close(&c), "the harness did not exit cleanly")

	dev, err := oracle_init(&c, "atmega328p")
	if !testing.expectf(t, err == .None, "init: %v (%v) %s", err, c.err_os, c.err_line) do return
	testing.expect_value(t, dev.mcu, "atmega328p")
	testing.expect_value(t, dev.pc_bytes, 2)
	testing.expect_value(t, dev.flashend, 0x7FFF)
	testing.expect_value(t, dev.ramend, 0x08FF)
	testing.expect_value(t, dev.ramstart, 0x100)
	testing.expect_value(t, dev.rampz_addr, 0)
	testing.expect_value(t, dev.eind_addr, 0)

	w := enc_rr(ADD, 24, 22)
	code := [4]u8{u8(w), u8(w >> 8), 0, 0} // add r24, r22; nop
	req := Oracle_Step_Request {
		id = 1,
		cpu = {pc = 0x1000, sp = 0x08F0},
		flash = {{addr = 0x1000, bytes = code[:]}},
	}
	req.regs[24] = 0x7F
	req.regs[22] = 0x01
	resps, serr := oracle_step_batch(&c, {req})
	if !testing.expectf(t, serr == .None, "step: %v (%v) %s", serr, c.err_os, c.err_line) do return
	if !testing.expect_value(t, len(resps), 1) do return
	r := resps[0]
	if !testing.expectf(t, r.error == "", "step answered with an error: %s", r.error) do return
	testing.expect_value(t, r.id, 1)
	testing.expect_value(t, r.pc, 0x1002)
	testing.expect_value(t, r.regs[24], 0x80)
	testing.expect_value(t, r.regs[22], 0x01)
	// SREG = I T H S V N Z C
	testing.expectf(t, r.sreg == 0b0010_1100, "sreg = %08b, want H V N only", r.sreg)
	testing.expect_value(t, r.sp, 0x08F0)
	testing.expect_value(t, len(r.other_writes), 0)
	testing.expectf(t, len(r.log) == 0, "unexpected log: %v", r.log)
}
