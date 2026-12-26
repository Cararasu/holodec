// The text of a function as data (ssa.function_text): that its lines and pieces are what write_function
// writes, that they name the right things, and that nothing is named without being defined.
package tests

import "core:fmt"
import "core:log"
import "core:mem/virtual"
import "core:os"
import "core:strings"
import "core:testing"
import "core:time"
import "../src/session"
import "../src/ssa"

@(private = "file")
INETSEC :: #load("../workingdir/inetsec-challenge.ino.hex")

// Everything that has to hold for the text of any function. What it allocates is gone afterwards.
expect_sound_text :: proc(t: ^testing.T, f: ^ssa.Function, detail: ssa.Detail, loc := #caller_location) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.temp_allocator = virtual.arena_allocator(&scratch)
	text, err := ssa.function_text(f, detail)
	defer ssa.destroy_text(&text)
	if !testing.expect_value(t, err, nil, loc = loc) do return
	written := strings.builder_make(context.temp_allocator)
	strings.write_string(&written, "before\n") // the text goes behind what is there
	ssa.write_function(&written, f, detail)
	testing.expect(t, strings.to_string(written)[len("before\n"):] == text.text, "write_function writes something else", loc = loc)
	if !testing.expect_value(t, len(text.blocks), len(f.blocks), loc = loc) do return
	testing.expect_value(t, len(text.numbers), len(f.values), loc = loc)

	// The lines and pieces follow each other without a gap, and put together they are the text.
	lines := strings.split_lines(strings.trim_suffix(text.text, "\n"), context.temp_allocator)
	if !testing.expect_value(t, len(text.lines), len(lines), loc = loc) do return
	at, piece, line: u32
	joined := strings.builder_make(context.temp_allocator)
	for b in text.blocks {
		testing.expect(t, b.first == line && b.end >= b.first + 2, "a block without a head and a terminator", loc = loc)
		line = b.end
	}
	testing.expect_value(t, int(line), len(lines), loc = loc)
	for l, i in text.lines {
		testing.expect_value(t, l.first, piece, loc = loc)
		strings.builder_reset(&joined)
		for p in text.pieces[l.first:l.end] {
			testing.expect(t, p.start == at && p.end > p.start, "a gap or an empty piece", loc = loc)
			strings.write_string(&joined, text.text[p.start:p.end])
			at = p.end
		}
		testing.expect_value(t, strings.to_string(joined), lines[i], loc = loc)
		at += 1 // the line end
		piece = l.end
	}
	testing.expect_value(t, int(piece), len(text.pieces), loc = loc)
	testing.expect_value(t, int(at), len(text.text), loc = loc)

	// Every value is defined in one line at most, which names it first.
	defined := make([]bool, len(f.values), context.temp_allocator)
	for l in text.lines {
		if l.value == ssa.NO_VALUE do continue
		testing.expectf(t, !defined[l.value], "value %d is defined twice", l.value, loc = loc)
		defined[l.value] = true
		first := ssa.NO_VALUE
		for p in text.pieces[l.first:l.end] {
			if p.kind != .Value do continue
			first = ssa.Value_Id(p.ref)
			break
		}
		testing.expect_value(t, first, l.value, loc = loc)
	}

	// What a piece says about the arguments is so.
	for b, i in text.blocks do for l, k in text.lines[b.first:b.end] {
		list := ssa.args(f, l.of)
		if int(b.first) + k == int(b.end) - 1 do list = f.blocks[i].term.args
		for p in text.pieces[l.first:l.end] {
			if p.arg == 0 do continue
			if !testing.expect(t, p.kind == .Value && int(p.arg) <= len(list), "no such argument", loc = loc) do return
			want := list[p.arg - 1]
			if l.in_place && p.arg == 1 do want = ssa.args(f, want)[0]
			testing.expect_value(t, ssa.Value_Id(p.ref), want, loc = loc)
		}
	}

	names := make(map[string]ssa.Value_Id, context.temp_allocator)
	name := strings.builder_make(context.temp_allocator)
	for p in text.pieces {
		got := text.text[p.start:p.end]
		strings.builder_reset(&name)
		switch p.kind {
		case .Plain:
			testing.expect_value(t, p.ref, 0, loc = loc)
		case .Block:
			testing.expect(t, int(p.ref) < len(f.blocks), "no such block", loc = loc)
			fmt.sbprintf(&name, "b%d", p.ref)
			testing.expect_value(t, got, strings.to_string(name), loc = loc)
		case .Value:
			id := ssa.Value_Id(p.ref)
			v := &f.values[id]
			testing.expectf(t, v.type != .None && v.kind != .Removed, "%s is no value", got, loc = loc)
			ssa.write_value_name(&name, f, text.numbers, id)
			if v.kind == .Const {
				short := got == strings.to_string(name)
				strings.builder_reset(&name)
				fmt.sbprintf(&name, "0x%04x", v.imm)
				testing.expectf(t, short || got == strings.to_string(name), "0x%x is written as %s", v.imm, got, loc = loc)
				continue
			}
			testing.expect_value(t, got, strings.to_string(name), loc = loc)
			testing.expectf(t, defined[id] || v.kind == .Entry, "%s is named but not defined", got, loc = loc)
			other, known := names[got]
			testing.expectf(t, !known || other == id, "two values are called %s", got, loc = loc)
			names[got] = id
		}
	}

	// The head of a block names it and the blocks before it, the terminator the next ones.
	for b, i in text.blocks {
		want := make([dynamic]u32, context.temp_allocator)
		append(&want, u32(i))
		for pred in f.blocks[i].preds do append(&want, u32(pred.block))
		expect_block_names(t, &text, text.lines[b.first], want[:], loc)
		clear(&want)
		for to in f.blocks[i].term.succs do append(&want, u32(to))
		expect_block_names(t, &text, text.lines[b.end - 1], want[:], loc)
	}
}

@(private = "file")
expect_block_names :: proc(t: ^testing.T, text: ^ssa.Text, l: ssa.Text_Line, want: []u32, loc := #caller_location) {
	n := 0
	for p in text.pieces[l.first:l.end] {
		if p.kind != .Block do continue
		testing.expect(t, n < len(want) && want[n] == p.ref, "a line names another block", loc = loc)
		n += 1
	}
	testing.expect_value(t, n, len(want), loc = loc)
}

@(private = "file")
open_program :: proc(t: ^testing.T, name: string, binary: []u8, loc := #caller_location) -> ^session.Session {
	s, err := session.open({binary = binary})
	defer session.error_destroy(&err)
	if !testing.expectf(t, s != nil, "%s: %s", name, err.text, loc = loc) do return nil
	outcome := session.update(s)
	testing.expectf(t, outcome.kind == .None, "%s: %v", name, outcome.kind, loc = loc)
	return s
}

// Checks the texts of all functions.
@(private = "file")
expect_sound_texts :: proc(t: ^testing.T, name: string, binary: []u8) -> (count: int) {
	s := open_program(t, name, binary)
	if s == nil do return
	defer session.close(s)
	for fn in s.analysis.fns.list {
		f, err := session.function_ssa(s, fn.entry)
		defer session.error_destroy(&err)
		if !testing.expectf(t, f != nil, "%s: %s", name, err.text) do continue
		for detail in ssa.Detail {
			expect_sound_text(t, f, detail)
		}
		count += 1
	}
	return
}

@(test)
ssa_text_of_real_programs :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	media := MEDIA_UNIT_FW
	testing.expect_value(t, expect_sound_texts(t, "media_unit_fw.hex", transmute([]u8)media), 199)
	testing.expect(t, expect_sound_texts(t, "inetsec-challenge.ino.hex", INETSEC) > 10)
	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped the corpus: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	// Loops, stack frames with interrupts off, and jump tables.
	for program in ([?]string{"loops", "structs", "switch_dense"}) {
		path := corpus_output_path(.Atmega328p, program, "Os", "elf")
		defer delete(path)
		data := corpus_read(t, path) or_continue
		defer delete(data)
		testing.expect(t, expect_sound_texts(t, path, transmute([]u8)data) > 5)
	}
}

// One line per line: its address, the value it defines, and its text with <values> and {blocks} marked.
@(private = "file")
marked :: proc(f: ^ssa.Function, detail: ssa.Detail) -> string {
	text, _ := ssa.function_text(f, detail, context.temp_allocator)
	sb := strings.builder_make(context.temp_allocator)
	for l in text.lines {
		if addr, has := l.addr.?; has do fmt.sbprintf(&sb, "0x%04x ", addr)
		else do strings.write_string(&sb, "none   ")
		if l.value == ssa.NO_VALUE do strings.write_string(&sb, "-")
		else do ssa.write_value_name(&sb, f, text.numbers, l.value)
		strings.write_string(&sb, " |")
		for p in text.pieces[l.first:l.end] {
			open, close: string
			switch p.kind {
			case .Plain:
			case .Value: open, close = "<", ">"
			case .Block: open, close = "{", "}"
			}
			fmt.sbprintf(&sb, "%s%s%s", open, text.text[p.start:p.end], close)
		}
		strings.write_byte(&sb, '\n')
	}
	return strings.to_string(sb)
}

@(private = "file")
expect_marked :: proc(t: ^testing.T, s: ^session.Session, entry: u64, detail: ssa.Detail, want: string, loc := #caller_location) {
	f, err := session.function_ssa(s, entry)
	defer session.error_destroy(&err)
	if !testing.expectf(t, f != nil, "%s", err.text, loc = loc) do return
	got := marked(f, detail)
	lines, _ := strings.replace_all(want, "\r\n", "\n", context.temp_allocator) // a checkout can have CRLF
	testing.expectf(t, got == strings.trim_left(lines, "\n"), "got:\n%s", got, loc = loc)
}

// Checked by hand. The instruction at address 0 has an address, a phi and a block that is not code have none.
@(test)
ssa_text_pieces :: proc(t: ^testing.T) {
	s := open_program(t, "words", make_hex({
		0x94F8, // 0x00: cli
		0xD001, // 0x02: rcall 0x06
		0x9508, // 0x04: ret
		0xBF8F, // 0x06: out SREG, r24
		0x958A, // 0x08: dec r24
		0xF7E9, // 0x0a: brne 0x06
		0x9508, // 0x0c: ret
	}))
	if s == nil do return
	defer session.close(s)
	expect_marked(t, s, 0x0, .Short, CALLER)
	expect_marked(t, s, 0x6, .Short, LOOP)
	free_all(context.temp_allocator)
}

@(private = "file")
CALLER :: `
none   - |{b0}:  0x0000
0x0000 if.1 |  set <if.1> = <0x0>
0x0002 - |  store dmem[<sp.0>] = <0x2>
0x0002 t1 |  <t1>:16 = sub <sp.0>, <0x1>
0x0002 - |  store dmem[<t1>] = <0x0>
0x0002 sp.1 |  <sp.1>  = sub <sp.0>, <0x2>
0x0002 - |  call <0x0006>  sp = <sp.1>, ...
0x0002 - |  goto {b1}
none   - |{b1}:  0x0004  from {b0}
0x0004 - |  return  ...
`

@(private = "file")
LOOP :: `
none   - |{b0}:  0x0006
none   - |  goto {b1}
none   - |{b1}:  0x0006  from {b0}, {b1}
none   r24.1 |  <r24.1> = phi  {b0}: <r24.0>, {b1}: <r24.2>
0x0006 if.1 |  set <if.1> = <r24.1>[7:1]
0x0008 r24.2 |  <r24.2> = sub <r24.1>, <0x1>
0x0008 zf.1 |  <zf.1>  = eq <r24.2>, <0x0>
0x000a t1 |  <t1>    = not <zf.1>
0x000a - |  if <t1> goto {b1} else {b2}
none   - |{b2}:  0x000c  from {b1}
0x000c - |  return  r24 = <r24.2>, ...
`

@(test)
ssa_text_out_of_memory :: proc(t: ^testing.T) {
	s := open_program(t, "words", make_hex({0x94F8, 0x9508})) // cli; ret
	if s == nil do return
	defer session.close(s)
	f, ssa_err := session.function_ssa(s, 0)
	defer session.error_destroy(&ssa_err)
	if !testing.expect(t, f != nil) do return

	full := Failing_Allocator{backing = context.allocator}
	whole, err := ssa.function_text(f, .Complete, {failing_allocator_proc, &full})
	testing.expect_value(t, err, nil)
	testing.expect_value(t, full.alive, full.calls)
	ssa.destroy_text(&whole, {failing_allocator_proc, &full})
	testing.expect_value(t, full.alive, 0)
	for n in 1 ..= full.calls {
		few := Failing_Allocator{backing = context.allocator, fail_at = n}
		text: ssa.Text
		text, err = ssa.function_text(f, .Complete, {failing_allocator_proc, &few})
		testing.expectf(t, err == .Out_Of_Memory, "call %d fails: %v", n, err)
		testing.expectf(t, text.text == "" && text.pieces == nil && few.alive == 0, "call %d fails: %d allocations are left", n, few.alive)
	}
}
