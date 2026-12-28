// The texts of src/session/print.odin. The programs are small and made by hand, so that every
// line of the expected text can be checked against the code it is about.
package tests

import "core:encoding/endian"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:strings"
import "core:testing"
import "../src/avr"
import "../src/facts"
import "../src/functions"
import "../src/loader"
import "../src/project"
import "../src/session"

@(private = "file")
rcall :: proc(at, to: u64) -> u16 { return 0xD000 | u16((i64(to) - i64(at) - 2) / 2) & 0xFFF }
@(private = "file")
rjmp :: proc(at, to: u64) -> u16 { return 0xC000 | u16((i64(to) - i64(at) - 2) / 2) & 0xFFF }
@(private = "file")
brne :: proc(at, to: u64) -> u16 { return 0xF401 | (u16((i64(to) - i64(at) - 2) / 2) & 0x7F) << 3 }

Elf_Symbol :: struct {
	name:  string,
	value: u32,
	type:  u8,
}

// An avr5 ELF that starts at BASE with `words` there, 2 bytes of data in RAM whose load copy has
// no place, a segment that has none at all, and `symbols`. Allocated with context.temp_allocator.
make_elf :: proc(words: []u16, symbols: []Elf_Symbol) -> []u8 {
	context.allocator = context.temp_allocator
	EHDR, PHDR, SHDR, SYM :: 52, 32, 40, 16
	code := u32(EHDR + 3 * PHDR)
	symtab := code + u32(len(words) * 2)
	strtab := symtab + u32(len(symbols) * SYM)
	names := strings.builder_make()
	strings.write_byte(&names, 0)

	d := make([dynamic]u8, strtab)
	copy(d[:], []u8{0x7F, 'E', 'L', 'F', 1, 1, 1})
	put16 :: proc(d: []u8, at: u32, v: u16) { endian.unchecked_put_u16le(d[at:], v) }
	put32 :: proc(d: []u8, at: u32, values: ..u32) {
		for v, i in values do endian.unchecked_put_u32le(d[at + u32(i) * 4:], v)
	}
	put16(d[:], 16, loader.ET_EXEC)
	put16(d[:], 18, avr.EM_AVR)
	put32(d[:], 20, 1, u32(BASE), EHDR) // version, entry, program headers
	put32(d[:], 36, 5)                  // e_flags: avr5
	put16(d[:], 42, PHDR)
	put16(d[:], 44, 3)
	put16(d[:], 46, SHDR)
	put16(d[:], 48, 4)
	// type, file offset, virtual and physical address, size in the file and in memory, flags
	n := u32(len(words) * 2)
	put32(d[:], EHDR, loader.PT_LOAD, code, u32(BASE), u32(BASE), n, n, 5)
	put32(d[:], EHDR + PHDR, loader.PT_LOAD, code, 0x800100, 0x820000, 2, 2, 6)
	put32(d[:], EHDR + 2 * PHDR, loader.PT_LOAD, 0, 0x810000, 0x810000, 0, 3, 4)
	for w, i in words do put16(d[:], code + u32(i) * 2, w)
	for sym, i in symbols {
		at := symtab + u32(i) * SYM
		put32(d[:], at, u32(len(names.buf)), sym.value)
		d[at + 12] = 1 << 4 | sym.type // global
		put16(d[:], at + 14, 1)
		strings.write_string(&names, sym.name)
		strings.write_byte(&names, 0)
	}
	append(&d, ..names.buf[:])
	// The sections: none, one for the symbols to be in, the symbols, their names.
	shdrs := u32(len(d))
	resize(&d, int(shdrs) + 4 * SHDR)
	put32(d[:], 32, shdrs)
	put32(d[:], shdrs + 2 * SHDR + 4, loader.SHT_SYMTAB)
	put32(d[:], shdrs + 2 * SHDR + 16, symtab, strtab - symtab, 3)
	put32(d[:], shdrs + 2 * SHDR + 36, SYM)
	put32(d[:], shdrs + 3 * SHDR + 4, loader.SHT_STRTAB)
	put32(d[:], shdrs + 3 * SHDR + 16, strtab, shdrs - strtab)
	return d[:]
}

// An Intel HEX file with `words` at 0. Allocated with context.temp_allocator.
make_hex :: proc(words: []u16) -> []u8 {
	sb := strings.builder_make(context.temp_allocator)
	sum := u8(len(words) * 2)
	fmt.sbprintf(&sb, ":%02X000000", sum)
	for w in words {
		fmt.sbprintf(&sb, "%02X%02X", u8(w), u8(w >> 8))
		sum += u8(w) + u8(w >> 8)
	}
	fmt.sbprintf(&sb, "%02X\n:00000001FF\n", -sum)
	return sb.buf[:]
}

//   0x100  main: rcall 0x110; brne 0x11a; rjmp 0x110
//   0x106  broken: nop; 0x108: no instruction
//   0x10a  icall; 0x10c: ret; 0x10e: ret
//   0x110  helper: brne 0x11a; brne 0x116; 0x114: lds r24, 0x9508; 0x118: ret
//          with a ret at 0x116, inside the lds
//   0x11a  done: nop; ret
@(private = "file")
print_elf :: proc() -> []u8 {
	RET :: u16(0x9508)
	words := [?]u16{
		rcall(0x100, 0x110), brne(0x102, 0x11a), rjmp(0x104, 0x110),
		0x0000, 0xFFFF,
		0x9509, RET, RET,
		brne(0x110, 0x11a), brne(0x112, 0x116), 0x9180, RET, RET,
		0x0000, RET,
	}
	FUNC, NOTYPE, OBJECT :: 2, 0, 1
	return make_elf(words[:], {
		{"main", 0x100, FUNC},
		{"broken", 0x106, FUNC},
		{"old", 0x10e, FUNC},
		{"helper", 0x110, FUNC},
		{"done", 0x11a, NOTYPE},
		{"counter", 0x800100, OBJECT},
		{"ram_code", 0x800100, FUNC}, // not in program memory: not counted
	})
}

// The user says that `old` is no function, that there is one at 0x10a, what its icall calls, and
// that `broken` does not return.
@(private = "file")
PRINT_STATE :: `{"holodec_project": 1, "facts": [
	{"kind": "Function_Entry", "subject": "code", "addr": "0x010e", "entry": false, "note": "never called"},
	{"kind": "Function_Entry", "subject": "code", "addr": "0x010a", "entry": true},
	{"kind": "Call_Target", "subject": "call_site", "addr": "0x010a", "targets": ["0x0100", "0x0110"], "complete": false},
	{"kind": "No_Return", "subject": "function", "addr": "0x0106", "no_return": true}
]}`

@(private = "file")
open_updated :: proc(t: ^testing.T, o: session.Open_Options, loc := #caller_location) -> ^session.Session {
	s, err := session.open(o)
	defer session.error_destroy(&err)
	if !testing.expectf(t, s != nil, "open failed: %s", err.text, loc = loc) do return nil
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None, loc = loc)
	return s
}

@(private = "file")
listing :: proc(s: ^session.Session, show_ir := false) -> string {
	sb := strings.builder_make(context.temp_allocator)
	session.write_listing(&sb, s, show_ir)
	return strings.to_string(sb)
}

@(private = "file")
facts_listing :: proc(s: ^session.Session) -> string {
	sb := strings.builder_make(context.temp_allocator)
	session.write_facts(&sb, s)
	return strings.to_string(sb)
}

// One ret at address 0.
@(private = "file")
RET_HEX :: ":02000000089561\n:00000001FF\n"

// With the IR; RET_IR stands where <ret> is.
@(private = "file")
LISTING :: `; 11 blocks, 4 function entries, 14 instructions lifted
; device avr5 (avr5, from ELF)
; 4 functions, 1 does not return, 1 shared block, 0 recursive SCCs
; could not lift 0x0108: (invalid)
; project: build/session_print_listing.json (4 user facts)
; ELF e_machine 83, e_flags 0x5
; skipped load copy at physical 0x820000 (2 bytes): no memory space there
; skipped segment at 0x810000 (3 bytes): no memory space there
; symbols: 4 functions, 3 found as entries
; overlapping instructions at 0x0114 (4 bytes) and 0x0116

main:    ; function entry 0x0100 (Binary_Metadata: symbol) (Call_Target)
block_0100:
  0100  rcall 0x110
            store dmem[sp] = 0x81:8
            t0:16 = sub sp, 0x1:16
            store dmem[t0] = 0x0:8
            sp = sub sp, 0x2:16
            goto 0x110:24  (call)
  -> Call_Return 0x0102, call 0x0110

block_0102:
  0102  brne 0x11a
            t0:1 = not zf
            if t0 goto 0x11a:24
  -> Branch 0x011a, Not_Taken 0x0104

block_0104:
  0104  rjmp 0x110
            goto 0x110:24
  -> Jump 0x0110 (tail call)

broken:    ; function entry 0x0106 (Binary_Metadata: symbol) (User: No_Return fact) (no return: User)
block_0106:
  0106  nop
  ->  (runs into unliftable code)

function_010a:    ; entry (User: project file)
block_010a:
  010a  icall
            t0:16 = concat r30, r31
            t1:24 = zext t0
            t2:24 = shl t1, 0x1:24
            store dmem[sp] = 0x86:8
            t3:16 = sub sp, 0x1:16
            store dmem[t3] = 0x0:8
            sp = sub sp, 0x2:16
            goto t2  (call)
  -> Call_Return 0x010c, call 0x0100, call 0x0110 (indirect target unresolved)

block_010c:
  010c  ret
            <ret>
  -> return

helper:    ; function entry 0x0110 (Binary_Metadata: symbol) (Call_Target)
block_0110:
  0110  brne 0x11a
            t0:1 = not zf
            if t0 goto 0x11a:24
  -> Branch 0x011a, Not_Taken 0x0112

block_0112:
  0112  brne 0x116
            t0:1 = not zf
            if t0 goto 0x116:24
  -> Branch 0x0116, Not_Taken 0x0114

block_0114:
  0114  lds r24, 0x9508
            r24 = load dmem[0x9508:16]
  0118  ret
            <ret>
  -> return

block_0116:
  0116  ret
            <ret>
  -> return

done:
block_011a:    ; shared by 0x0100, 0x0110
  011a  nop
  011c  ret
            <ret>
  -> return
`

@(private = "file")
RET_IR :: `            t0:16 = add sp, 0x1:16
            t1:8 = load dmem[t0]
            sp = add sp, 0x2:16
            t2:8 = load dmem[sp]
            t3:16 = concat t2, t1
            t4:24 = zext t3
            t5:24 = shl t4, 0x1:24
            goto t5  (return)
`

@(test)
session_print_listing :: proc(t: ^testing.T) {
	state := "build/session_print_listing.json"
	testing.expect_value(t, os.write_entire_file(state, PRINT_STATE), nil)
	defer os.remove(state)
	s := open_updated(t, {binary = print_elf(), state_path = state})
	if s == nil do return
	defer session.close(s)

	with_ir, _ := strings.replace_all(LISTING, "            <ret>\n", RET_IR, context.temp_allocator)
	testing.expect_value(t, listing(s, show_ir = true), with_ir)
	// Only the lines with the IR are indented that far.
	without := strings.builder_make(context.temp_allocator)
	for line in strings.split_lines_after(with_ir, context.temp_allocator) {
		if !strings.has_prefix(line, "            ") do strings.write_string(&without, line)
	}
	testing.expect_value(t, listing(s), strings.to_string(without))
}

// The last line of a block: a call is the first thing on it if the block has no edges, and the
// tail call is found by the block's last instruction. The function at 0x0c never returns.
@(test)
session_print_block_ends :: proc(t: ^testing.T) {
	words := [?]u16{
		brne(0x0, 0x8), brne(0x2, 0x6),
		rcall(0x4, 0xc), // 0x04
		0x9509,          // 0x06: icall
		0x0000,          // 0x08: nop
		rjmp(0xa, 0xc),  // 0x0a
		rjmp(0xc, 0xc),  // 0x0c
	}
	s, err := session.open({binary = make_hex(words[:])})
	testing.expect_value(t, err.kind, session.Error_Kind.None)
	if s == nil do return
	defer session.close(s)
	targets := facts.Targets{addrs = {0xc}, complete = true}
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Call_Target, facts.call_site(0x6)), targets), facts.Error.None)
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	testing.expect_value(t, listing(s), `; 6 blocks, 2 function entries, 7 instructions lifted
; 2 functions, 2 do not return, 0 shared blocks, 0 recursive SCCs

function_0000:    ; entry (Binary_Metadata: reset vector) (no return: Proven)
block_0000:
  0000  brne 0x8
  -> Branch 0x0008, Not_Taken 0x0002

block_0002:
  0002  brne 0x6
  -> Branch 0x0006, Not_Taken 0x0004

block_0004:
  0004  rcall 0xc
  -> call 0x000c

block_0006:
  0006  icall
  -> call 0x000c

block_0008:
  0008  nop
  000a  rjmp 0xc
  -> Jump 0x000c (tail call)

function_000c:    ; entry (Call_Target) (no return: Proven)
block_000c:
  000c  rjmp 0xc
  -> Jump 0x000c
`)
}

// Two jumps with targets of their own through the code at 0x08. The block with that code says what its jump means.
@(test)
session_print_jumps_through_shared_code :: proc(t: ^testing.T) {
	words := [?]u16{brne(0x0, 0x4), rjmp(0x2, 0x8), rjmp(0x4, 0x8), 0x9508, 0x0000, 0x9409} // 0x06: ret, 0x0a: ijmp
	s, err := session.open({binary = make_hex(words[:])})
	testing.expect_value(t, err.kind, session.Error_Kind.None)
	if s == nil do return
	defer session.close(s)
	add :: proc(t: ^testing.T, s: ^session.Session, jump: u64, targets: facts.Targets) {
		testing.expect_value(t, session.set_fact(s, facts.make_key(.Jump_Targets, facts.code(jump)), targets), facts.Error.None)
		testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	}
	add(t, s, 0x2, {addrs = {0x4, 0x6}, complete = false})
	text := listing(s)
	testing.expect(t, strings.contains(text, "\n  0002  rjmp 0x8\n  -> through 0x0008: Jump 0x0004, Jump 0x0006 (indirect target unresolved)\n"), text)
	testing.expect(t, strings.contains(text, "\nblock_0008:\n  0008  nop\n  000a  ijmp\n  ->  (indirect target unresolved)\n"), text)
	add(t, s, 0x4, {addrs = {0x6}, complete = true})
	add(t, s, 0x2, {addrs = {0x4, 0x6}, complete = true})
	testing.expect_value(t, listing(s), `; 5 blocks, 1 function entries, 6 instructions lifted
; 1 function, 0 do not return, 0 shared blocks, 0 recursive SCCs

function_0000:    ; entry (Binary_Metadata: reset vector)
block_0000:
  0000  brne 0x4
  -> Branch 0x0004, Not_Taken 0x0002

block_0002:
  0002  rjmp 0x8
  -> through 0x0008: Jump 0x0004, Jump 0x0006

block_0004:
  0004  rjmp 0x8
  -> through 0x0008: Jump 0x0006

block_0006:
  0006  ret
  -> return

block_0008:    ; in no function
  0008  nop
  000a  ijmp
  ->  (indirect, each jump through here has its own targets)
`)
}

// Code in no function that is more than a way of others: what it does not say about its jump is unknown.
@(test)
session_print_code_in_no_function :: proc(t: ^testing.T) {
	for back in ([]bool{false, true}) {
		// 0x08 is the shared code. Only a fact on its jump leads to 0x0c and what follows.
		words := [?]u16{brne(0x0, 0x4), rjmp(0x2, 0x8), rjmp(0x4, 0x8), 0x9508, 0x0000, 0x9409, brne(0xc, 0x10), 0x9409, back ? rjmp(0x10, 0x8) : 0x9508}
		s, err := session.open({binary = make_hex(words[:])})
		testing.expect_value(t, err.kind, session.Error_Kind.None)
		if s == nil do return
		defer session.close(s)
		for jump in ([]u64{0x2, 0x4, 0xa}) {
			targets := facts.Targets{addrs = {jump == 0xa ? 0xc : 0x6}, complete = jump != 0xa}
			testing.expect_value(t, session.set_fact(s, facts.make_key(.Jump_Targets, facts.code(jump)), targets), facts.Error.None)
		}
		testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
		text := listing(s)
		testing.expect(t, strings.contains(text, "\nblock_000e:    ; in no function\n  000e  ijmp\n  ->  (indirect target unresolved)\n"), text)
		// The jump at 0x10 has no targets of its own, so it needs those of the shared code.
		want := back ? "  -> Jump 0x000c (indirect target unresolved)\n" : "  -> Jump 0x000c (indirect, each jump through here has its own targets)\n"
		testing.expect(t, strings.contains(text, fmt.tprintf("\nblock_0008:    ; in no function\n  0008  nop\n  000a  ijmp\n%s", want)), text)
	}
}

// Shared code in several blocks. Each is only run through as long as all who come to it have targets of their own.
@(test)
session_print_shared_code_in_two_blocks :: proc(t: ^testing.T) {
	OWN :: "  ->  (indirect, each jump through here has its own targets)\n"
	UNKNOWN :: "  ->  (indirect target unresolved)\n"
	// 0x00: brne 0x4; 0x02: rjmp 0x8; 0x04: rjmp 0xe; 0x06: ret; 0x08: nop, rjmp 0xe; 0x0c: ret; 0x0e: ijmp
	words := [?]u16{brne(0x0, 0x4), rjmp(0x2, 0x8), rjmp(0x4, 0xe), 0x9508, 0x0000, rjmp(0xa, 0xe), 0x9508, 0x9409}
	s, err := session.open({binary = make_hex(words[:])})
	testing.expect_value(t, err.kind, session.Error_Kind.None)
	if s == nil do return
	defer session.close(s)
	add :: proc(t: ^testing.T, s: ^session.Session, jump: u64) {
		testing.expect_value(t, session.set_fact(s, facts.make_key(.Jump_Targets, facts.code(jump)), facts.Targets{addrs = {0x6}, complete = true}), facts.Error.None)
	}
	expect :: proc(t: ^testing.T, s: ^session.Session, first, second: bool, end: string, loc := #caller_location) {
		testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None, loc = loc)
		for b in s.analysis.discovery.blocks {
			b := b
			testing.expect_value(t, functions.only_run_through(&s.analysis, &b), (b.start == 0x8 && first) || (b.start == 0xe && second), loc = loc)
		}
		text := listing(s)
		testing.expect(t, strings.contains(text, fmt.tprintf("  000e  ijmp\n%s", end)), text, loc = loc)
	}
	add(t, s, 0x2)
	expect(t, s, true, false, UNKNOWN) // for the jump at 0x04
	add(t, s, 0x4)
	expect(t, s, true, true, OWN)
	// The second block is a function: for that one its jump is unknown.
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Function_Entry, facts.code(0xe)), facts.Entry_Info{is_entry = true}), facts.Error.None)
	expect(t, s, true, false, UNKNOWN)
	// So is the first one, which leads to the second.
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Function_Entry, facts.code(0x8)), facts.Entry_Info{is_entry = true}), facts.Error.None)
	expect(t, s, false, false, UNKNOWN)
}

// The way of the jump at 0x02 begins in code of the function itself: the branch at 0x04 goes there, too, and then through
// the jump at 0x0a, which has targets of its own. So nobody needs those of the shared code at 0x0e.
@(test)
session_print_way_through_own_code :: proc(t: ^testing.T) {
	words := [?]u16{brne(0x0, 0x4), rjmp(0x2, 0x8), brne(0x4, 0x8), 0x9508, 0x0000, rjmp(0xa, 0xe), 0x9508, 0x0000, 0x9409}
	s, err := session.open({binary = make_hex(words[:])})
	testing.expect_value(t, err.kind, session.Error_Kind.None)
	if s == nil do return
	defer session.close(s)
	for jump in ([]u64{0x2, 0xa}) {
		testing.expect_value(t, session.set_fact(s, facts.make_key(.Jump_Targets, facts.code(jump)), facts.Targets{addrs = {0x6}, complete = true}), facts.Error.None)
		testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
		text := listing(s)
		// Until the second one is known, it needs them.
		want := jump == 0x2 ? "(indirect target unresolved)" : "(indirect, each jump through here has its own targets)"
		testing.expect(t, strings.contains(text, fmt.tprintf("  0010  ijmp\n  ->  %s\n", want)), text)
		testing.expect(t, strings.contains(text, "  0002  rjmp 0x8\n  -> through 0x0008: Jump 0x0006\n"), text)
	}
}

// A complete list without an entry: nothing is unknown, and there is nowhere to go.
@(test)
session_print_no_targets :: proc(t: ^testing.T) {
	words := [?]u16{brne(0x0, 0x4), rjmp(0x2, 0x6), 0x9409, 0x0000, 0x9409} // 0x04 and 0x08: ijmp
	s, err := session.open({binary = make_hex(words[:])})
	testing.expect_value(t, err.kind, session.Error_Kind.None)
	if s == nil do return
	defer session.close(s)
	for jump in ([]u64{0x2, 0x4}) {
		testing.expect_value(t, session.set_fact(s, facts.make_key(.Jump_Targets, facts.code(jump)), facts.Targets{complete = true}), facts.Error.None)
	}
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	text := listing(s)
	testing.expect(t, strings.contains(text, "\n  0002  rjmp 0x6\n  -> through 0x0006: no targets\n"), text)
	testing.expect(t, strings.contains(text, "\n  0004  ijmp\n  -> no targets\n"), text)
}

// The lines before the first block that depend on how the session was opened.
@(test)
session_print_summary_lines :: proc(t: ^testing.T) {
	state := "build/session_print_summary_lines.json"
	defer os.remove(state)
	FUNCTIONS :: "; 1 function, 0 do not return, 0 shared blocks, 0 recursive SCCs\n"
	Case :: struct {
		o:     session.Open_Options,
		state: string, // "": no file
		want:  string, // after the first line
	}
	hex := transmute([]u8)string(RET_HEX)
	elf := make_elf({0x9508}, {})
	SKIPPED :: "; ELF e_machine 83, e_flags 0x5\n" +
		"; skipped load copy at physical 0x820000 (2 bytes): no memory space there\n" +
		"; skipped segment at 0x810000 (3 bytes): no memory space there\n"
	cases := [?]Case{
		{{binary = hex}, "", FUNCTIONS},
		// Without a device there is nothing to say about one, whatever the overrides are.
		{{binary = hex, overrides = {pc3 = true}}, "", FUNCTIONS},
		// It is called by its own name, not by the one that was given.
		{{binary = hex, device = "ATtiny85"}, "", "; device attiny85 (avr25, from -device)\n" + FUNCTIONS},
		{{binary = hex, device = "avr5", overrides = {eind = true}}, "",
			"; device avr5 (avr5, from -device; overrides -eind)\n" + FUNCTIONS},
		{{binary = elf, overrides = {pc3 = true, rampz = true, eind = true, no_isa_check = true}}, "",
			"; device avr5 (avr5, from ELF; overrides -pc3 -rampz -eind -no-isa-check)\n" + FUNCTIONS + SKIPPED},
		// The state file, as soon as there is one. The user facts are the ones it had.
		{{binary = hex}, `{"holodec_project": 1, "facts": []}`,
			FUNCTIONS + "; project: build/session_print_summary_lines.json (0 user facts)\n"},
		{{binary = elf}, `{"holodec_project": 1, "facts": [{"kind": "Function_Entry", "subject": "code", "addr": "0x0100", "entry": true}]}`,
			"; device avr5 (avr5, from ELF)\n" + FUNCTIONS +
			"; project: build/session_print_summary_lines.json (1 user fact)\n" + SKIPPED},
	}
	for &c, i in cases {
		os.remove(state)
		if c.state != "" do testing.expect_value(t, os.write_entire_file(state, c.state), nil)
		c.o.state_path = state
		s := open_updated(t, c.o)
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, session.set_fact(s, facts.make_key(.No_Return, facts.function(0x40)), facts.No_Return_Info{}), facts.Error.None)
		text := listing(s)
		FIRST :: "; 1 blocks, 1 function entries, 1 instructions lifted\n"
		want := strings.concatenate({FIRST, c.want, "\n"}, context.temp_allocator)
		testing.expectf(t, strings.has_prefix(text, want), "case %d: got\n%swant first\n%s", i, text, want)
	}
}

// The device line and the project line show what only the project says, and tell it from what was given.
@(test)
session_print_saved_options :: proc(t: ^testing.T) {
	PROJECT :: "build/session_print_saved_options.holodec"
	defer os.remove(PROJECT)
	hex := transmute([]u8)string(RET_HEX)
	elf := make_elf({0x9508}, {})
	Case :: struct {
		binary:    []u8,
		device:    string, // these three in the project
		overrides: []string,
		options:   []string,
		o:         session.Open_Options,
		line:      string, // about the device, "" for none
		project:   string, // behind the number of facts
	}
	cases := [?]Case{
		{hex, "", {}, {}, {}, "", ""},
		{hex, "", {}, {}, {overrides = {pc3 = true}}, "", ""},
		{hex, "atmega2560", {}, {}, {}, "; device atmega2560 (avr6, from project file)", ""},
		{hex, "atmega328p", {"pc3", "no_isa_check"}, {}, {}, "; device atmega328p (avr5, from project file; overrides -pc3 -no-isa-check)", ""},
		// What is in both counts as saved.
		{hex, "atmega328p", {"eind"}, {}, {overrides = {pc3 = true, eind = true}},
			"; device atmega328p (avr5, from project file; overrides -eind; overrides from command line -pc3)", ""},
		{hex, "atmega328p", {}, {}, {overrides = {pc3 = true}}, "; device atmega328p (avr5, from project file; overrides from command line -pc3)", ""},
		{hex, "", {"pc3"}, {}, {}, "; device unknown (no device data, from project file; overrides -pc3)", ""},
		{hex, "", {"pc3"}, {}, {overrides = {rampz = true}},
			"; device unknown (no device data, from project file; overrides -pc3; overrides from command line -rampz)", ""},
		{elf, "", {"pc3"}, {}, {}, "; device avr5 (avr5, from ELF; overrides from project file -pc3)", ""},
		{elf, "", {"pc3"}, {}, {overrides = {eind = true}}, "; device avr5 (avr5, from ELF; overrides -eind; overrides from project file -pc3)", ""},
		{hex, "atmega2560", {"pc3"}, {}, {device = "atmega328p"}, "; device atmega328p (avr5, from -device)", ""},
		{hex, "atmega2560", {"pc3"}, {}, {device = "atmega328p", overrides = {eind = true}}, "; device atmega328p (avr5, from -device; overrides -eind)", ""},

		{elf, "", {}, {"no_guess", "no_default_entry"}, {}, "; device avr5 (avr5, from ELF)", ", no default entry, no guesses"},
		// Only the saved ones: the others are on the command line.
		{hex, "", {}, {"no_guess"}, {}, "", ", no guesses"},
		{elf, "", {}, {"no_guess"}, {options = {.No_Default_Entry, .No_Guesses}}, "; device avr5 (avr5, from ELF)", ", no guesses"},
		{elf, "", {}, {}, {options = {.No_Default_Entry}}, "; device avr5 (avr5, from ELF)", ""},
	}
	for &c, i in cases {
		make_project(t, PROJECT, project.Contents{
			binary_name = "a", binary = c.binary, decisions = transmute([]u8)string(`{"holodec_project": 1, "facts": []}`),
			device = c.device, overrides = c.overrides, options = c.options,
		})
		c.o.state_path = PROJECT
		s := open_updated(t, c.o)
		if s == nil do return
		defer session.close(s)
		device_line, project_line: string
		for line in strings.split_lines(listing(s), context.temp_allocator) {
			if strings.has_prefix(line, "; device ") do device_line = line
			if strings.has_prefix(line, "; project: ") do project_line = line
		}
		testing.expectf(t, device_line == c.line, "case %d: got\n%s\nwant\n%s", i, device_line, c.line)
		want := fmt.tprintf("; project: %s (0 user facts%s)", PROJECT, c.project)
		testing.expectf(t, project_line == want, "case %d: got\n%s\nwant\n%s", i, project_line, want)
	}
}

@(test)
session_print_facts :: proc(t: ^testing.T) {
	entry :: proc(addr: u64) -> facts.Key { return facts.make_key(.Function_Entry, facts.code(addr)) }
	is_entry, no_entry :: facts.Entry_Info{is_entry = true}, facts.Entry_Info{}
	{
		s := open_updated(t, {binary = print_elf()})
		if s == nil do return
		defer session.close(s)
		value := facts.make_key(.Location_Value, facts.code(0x11a, facts.register_loc(24)))
		ok := facts.Error.None
		testing.expect_value(t, session.set_fact(s, entry(0x10e), no_entry, "never called"), ok)
		testing.expect_value(t, session.set_fact(s, entry(0x10a), facts.Entry_Info{is_entry = true, name = "caller", size = 4}), ok)
		testing.expect_value(t, session.set_fact_enabled(s, entry(0x10a), .User, false), ok)
		testing.expect_value(t, session.set_fact(s, entry(0x116), is_entry), ok)
		testing.expect_value(t, session.remove_fact(s, entry(0x116)), ok)
		testing.expect_value(t, session.set_fact(s, value, facts.Const_Value{0x2a}, "by hand"), ok)
		testing.expect_value(t, facts_listing(s), `
; facts: 7 keys
; Function_Entry 0x0100: Binary_Metadata says entry main (symbol); overrides Binary_Metadata entry (entry point)
; Function_Entry 0x0106: Binary_Metadata says entry broken (symbol)
; Function_Entry 0x010a: no active fact; disabled User entry caller (4 bytes)
; Function_Entry 0x010e: User says not an entry (never called); overrides Binary_Metadata entry old (symbol)
; Function_Entry 0x0110: Binary_Metadata says entry helper (symbol)
; Function_Entry 0x0116: no active fact; retracted User entry
; Location_Value 0x011a r24: User says value 0x2a (by hand)
`)
		testing.expect_value(t, session.set_fact_enabled(s, entry(0x106), .Binary_Metadata, false), ok)
		testing.expect_value(t, session.set_fact_enabled(s, value, .Heuristic, false), ok)
		session.set_source_enabled(s, .Heuristic, false)
		session.set_source_enabled(s, .Proven, false)
		testing.expect_value(t, facts_listing(s), `
; facts: 7 keys
; Function_Entry 0x0100: Binary_Metadata says entry main (symbol); overrides Binary_Metadata entry (entry point)
; Function_Entry 0x0106: no active fact; disabled Binary_Metadata entry broken (symbol)
; Function_Entry 0x010a: no active fact; disabled User entry caller (4 bytes)
; Function_Entry 0x010e: User says not an entry (never called); overrides Binary_Metadata entry old (symbol)
; Function_Entry 0x0110: Binary_Metadata says entry helper (symbol)
; Function_Entry 0x0116: no active fact; retracted User entry
; Location_Value 0x011a r24: User says value 0x2a (by hand)
; suppressed: Function_Entry 0x0106 from Binary_Metadata
; suppressed: Location_Value 0x011a r24 from Heuristic
; disabled sources: Heuristic, Proven
`)
	}
	// A claim that the analysis has taken back is not shown, nor counted.
	{
		s := open_updated(t, {binary = make_elf({rjmp(0x100, 0x100)}, {})})
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, facts_listing(s), `
; facts: 2 keys
; Function_Entry 0x0100: Binary_Metadata says entry (entry point)
; No_Return function 0x0100: Proven says does not return (no reachable return)
`)
		testing.expect_value(t, session.set_fact(s, entry(0x100), no_entry), facts.Error.None)
		testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
		testing.expect(t, len(facts.facts_of(&s.fs, facts.make_key(.No_Return, facts.function(0x100)))) > 0, "the claim is not in the store")
		testing.expect_value(t, facts_listing(s), `
; facts: 1 key
; Function_Entry 0x0100: User says not an entry; overrides Binary_Metadata entry (entry point)
`)
	}
}

// There are no results before the first update, and there may be none after it.
@(test)
session_print_without_results :: proc(t: ^testing.T) {
	NOTHING :: "; 0 blocks, 0 function entries, 0 instructions lifted\n"
	NO_FUNCTIONS :: "; 0 functions, 0 do not return, 0 shared blocks, 0 recursive SCCs\n"
	{
		s, err := session.open({binary = transmute([]u8)string(RET_HEX), options = {.No_Default_Entry}})
		testing.expect_value(t, err.kind, session.Error_Kind.None)
		if s == nil do return
		defer session.close(s)
		for _ in 0 ..< 2 {
			testing.expect_value(t, listing(s, show_ir = true), NOTHING + NO_FUNCTIONS)
			testing.expect_value(t, facts_listing(s), "\n; facts: 0 keys\n")
			testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
		}
	}
	{
		s, err := session.open({binary = print_elf()})
		testing.expect_value(t, err.kind, session.Error_Kind.None)
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, listing(s), NOTHING + "; device avr5 (avr5, from ELF)\n" + NO_FUNCTIONS + `; ELF e_machine 83, e_flags 0x5
; skipped load copy at physical 0x820000 (2 bytes): no memory space there
; skipped segment at 0x810000 (3 bytes): no memory space there
; symbols: 4 functions, 0 found as entries
`)
	}
}

// The text goes behind what the builder already holds, in the builder's memory; nothing else is
// kept, neither in the session nor in the caller's temporary memory.
@(test)
session_print_memory :: proc(t: ^testing.T) {
	kept, temp, caller: mem.Tracking_Allocator
	mem.tracking_allocator_init(&kept, context.allocator)
	mem.tracking_allocator_init(&temp, context.allocator)
	mem.tracking_allocator_init(&caller, context.allocator)
	defer mem.tracking_allocator_destroy(&kept)
	defer mem.tracking_allocator_destroy(&temp)
	defer mem.tracking_allocator_destroy(&caller)

	s, err := session.open({binary = print_elf()}, mem.tracking_allocator(&kept))
	testing.expect_value(t, err.kind, session.Error_Kind.None)
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	want := strings.concatenate({"before\n", listing(s, show_ir = true), facts_listing(s)}, context.temp_allocator)
	before := kept.total_allocation_count

	sb: strings.Builder // no allocator yet: it takes the one of the caller's context
	{
		context.allocator = mem.tracking_allocator(&caller)
		context.temp_allocator = mem.tracking_allocator(&temp)
		session.write_facts(&sb, s)
		strings.builder_destroy(&sb)
		sb = {}
		session.write_listing(&sb, s)
		strings.builder_reset(&sb)
		strings.write_string(&sb, "before\n")
		session.write_listing(&sb, s, show_ir = true)
		session.write_facts(&sb, s)
	}
	testing.expect_value(t, strings.to_string(sb), want)
	testing.expect_value(t, len(caller.allocation_map), 1)
	strings.builder_destroy(&sb)
	testing.expect_value(t, len(caller.allocation_map), 0)
	testing.expect_value(t, len(caller.bad_free_array), 0)
	testing.expect_value(t, temp.total_allocation_count, 0)
	testing.expect_value(t, kept.total_allocation_count, before)
}
