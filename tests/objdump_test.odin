// Disassembly cross-check against avr-objdump (oracle plan, decision 17). Every
// corpus/out/<mcu>/*.lst (`avr-objdump -d -z`) is swept line by line: the bytes
// must match the .hex, and `avr.decode_at` + `avr.format` at the same address
// must give the same instruction after the normalisation rules below. Any other
// difference is a mismatch. Skips when corpus/out is absent (it is git-ignored;
// corpus/build.sh builds it in Linux or WSL).
package tests

import "core:fmt"
import "core:log"
import "core:mem/virtual"
import "core:os"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:testing"
import "../src/avr"
import "../src/loader"

Objdump_Rule_Id :: enum u8 {
	Whitespace,
	Comment,
	Relative,
	Hex_Case,
	Invalid_Word,
	Zero_Target,
	Data_Dump,
}

Objdump_Rule :: struct {
	rule:    string,
	example: string, // a line of real avr-objdump 2.26 output the rule applies to
}

// All normalisation rules. They describe spelling only: what the rules change
// would print the same instruction either way. Every rule must apply somewhere
// in a full run, so a rule the output no longer needs fails the test.
objdump_rules := [Objdump_Rule_Id]Objdump_Rule {
	.Whitespace = {
		"Tabs and runs of spaces become one space; the text is trimmed.",
		"  7e:\t02 c0       \trjmp\t.+4      \t; 0x84 <__do_copy_data+0x10>",
	},
	.Comment = {
		"The `; comment` is dropped (decimal values, data addresses with 0x800000, symbols).",
		"  6c:\tcf ef       \tldi\tr28, 0xFF\t; 255",
	},
	.Relative = {
		"A relative operand `.+N`/`.-N` of rjmp/rcall/br* becomes the absolute address " +
		"addr+2+N modulo the flash size (__TEXT_REGION_LENGTH__ in the .sym), as avr-ld and " +
		"the hardware wrap at the end of flash. objdump's comment (32 bits, unwrapped) must give " +
		"the same address modulo the flash size; a different one is a mismatch.",
		"  88:\td9 f7       \tbrne\t.-10     \t; 0x80 <__do_copy_data+0xc>",
	},
	.Hex_Case = {
		"Hex digits after 0x compare in lower case (avr-dis prints the immediates of ldi, cpi, " +
		"subi, sbci, andi, ori and the lds/sts addresses in upper case, in/out in lower case).",
		"  6c:\tcf ef       \tldi\tr28, 0xFF\t; 255",
	},
	.Invalid_Word = {
		"`.word 0xXXXX ; ????` (no instruction) equals our \"(invalid)\"; the word must " +
		"equal the bytes.",
		"  6e:\t63 00       \t.word\t0x0063\t; ????",
	},
	.Zero_Target = {
		"The target 0 of jmp/call is printed `0`; ours is `0x0`.",
		" 126:\t0c 94 00 00 \tjmp\t0\t; 0x0 <__vectors>",
	},
	.Data_Dump = {
		"Object symbols in .text (PROGMEM data) are dumped as up to 16 bytes with an ASCII " +
		"column and not disassembled. A dump line has no tab after the address, its ASCII " +
		"column must match its bytes, and it must follow a label or another dump line. Only " +
		"the bytes are checked; the sweep goes on after them.",
		"  70:\t02 00 03 00 05 00 07 00 0b 00 0d 00 fd 03 f1 ff     ................",
	},
}

// Lines where we knowingly print something else than avr-objdump: each is a
// Known_Bug of src/README.md "Known bugs" (`readme` is text of that section). An
// entry matches one listing line exactly (file, address, objdump's code with the
// whitespace collapsed, our text). An entry no line matched in a full run fails the
// test, so a fixed bug cannot leave a stale entry; any other difference stays a
// mismatch.
Objdump_Expected_Mismatch :: struct {
	file:    string, // "<mcu>/<program>-O<level>", as under corpus/out
	addr:    u64,
	objdump: string,
	ours:    string,
	readme:  string,
	reason:  string,
}

OBJDUMP_WRAP_REASON :: "avr.jump_target keeps 24 bits of a relative target; avr-ld wraps rjmp/rcall at " +
	"the flash size. Needs the flash size in avr.Config (device profiles)."
OBJDUMP_WRAP_DATA_REASON :: "PROGMEM data: `squares` shares its address with `__trampolines_end`, which " +
	"objdump takes as the label and disassembles; a word of it decodes as rcall, whose target wraps. " +
	OBJDUMP_WRAP_REASON

objdump_expected_mismatches := [?]Objdump_Expected_Mismatch {
	{file = "attiny85/arith64-O0", addr = 0x52, objdump = "rjmp .-3150", ours = "rjmp 0xfff406", readme = ORACLE_CALL_WRAP_README, reason = OBJDUMP_WRAP_REASON}, // _exit at 0x1406
	{file = "attiny85/arith64-O0", addr = 0xca, objdump = "rcall .-3372", ours = "rcall 0xfff3a0", readme = ORACLE_CALL_WRAP_README, reason = OBJDUMP_WRAP_REASON}, // __adddi3 at 0x13a0
	{file = "attiny85/arith64-O0", addr = 0xfc, objdump = "rcall .-3380", ours = "rcall 0xfff3ca", readme = ORACLE_CALL_WRAP_README, reason = OBJDUMP_WRAP_REASON}, // __subdi3 at 0x13ca
	{file = "attiny85/arith64-O0", addr = 0x1e4, objdump = "rcall .-3854", ours = "rcall 0xfff2d8", readme = ORACLE_CALL_WRAP_README, reason = OBJDUMP_WRAP_REASON}, // __muldi3 at 0x12d8
	{file = "attiny85/arith64-O0", addr = 0x2be, objdump = "rcall .-3980", ours = "rcall 0xfff334", readme = ORACLE_CALL_WRAP_README, reason = OBJDUMP_WRAP_REASON}, // __ashldi3 at 0x1334
	{file = "attiny85/arith64-O0", addr = 0x300, objdump = "rcall .-3938", ours = "rcall 0xfff3a0", readme = ORACLE_CALL_WRAP_README, reason = OBJDUMP_WRAP_REASON}, // __adddi3 at 0x13a0
	{file = "attiny85/arith64-O0", addr = 0x324, objdump = "rcall .-4082", ours = "rcall 0xfff334", readme = ORACLE_CALL_WRAP_README, reason = OBJDUMP_WRAP_REASON}, // __ashldi3 at 0x1334
	{file = "attiny85/arith64-O0", addr = 0x368, objdump = "rcall .-4024", ours = "rcall 0xfff3b2", readme = ORACLE_CALL_WRAP_README, reason = OBJDUMP_WRAP_REASON}, // __adddi3_s8 at 0x13b2
	{file = "atmega328p/globals-O0", addr = 0x82, objdump = "rcall .-3256", ours = "rcall 0xfff3cc", readme = ORACLE_CALL_WRAP_README, reason = OBJDUMP_WRAP_DATA_REASON}, // in squares, wraps to 0x73cc
	{file = "atmega2560/globals-O0", addr = 0xfe, objdump = "rcall .-3256", ours = "rcall 0xfff448", readme = ORACLE_CALL_WRAP_README, reason = OBJDUMP_WRAP_DATA_REASON}, // in squares, wraps to 0x3f448
	{file = "attiny85/globals-O0", addr = 0x38, objdump = "rcall .-3256", ours = "rcall 0xfff382", readme = ORACLE_CALL_WRAP_README, reason = OBJDUMP_WRAP_DATA_REASON}, // in squares, wraps to 0x1382
}

@(private = "file")
Lst_Line :: struct {
	line_no:  int,
	addr:     u64,
	bytes:    [16]u8,
	n:        int,
	data:     bool,   // a data dump, not an instruction
	code:     string, // mnemonic and operands as printed, before normalisation
	comment:  string, // after ';', trimmed; "" if none
	ascii:    string, // data dump: the ASCII column, one character per byte
}

@(private = "file")
Lst_Stats :: struct {
	files:         int,
	instructions:  int,
	data_bytes:    int,
	mismatches:    int,
	expected:      int,
	rule_uses:     [Objdump_Rule_Id]int,
	expected_uses: []int, // per objdump_expected_mismatches entry
}

@(test)
disassembly_matches_objdump :: proc(t: ^testing.T) {
	// The expected mismatches are checked without the corpus too.
	known := oracle_readme_section("Known bugs")
	testing.expect(t, strings.contains(known, "objdump_expected_mismatches"),
		"src/README.md \"Known bugs\" does not mention objdump_expected_mismatches")
	for e, i in objdump_expected_mismatches {
		testing.expectf(t, e.file != "" && e.objdump != "" && e.ours != "" && e.reason != "", "expected mismatch %d is incomplete", i)
		testing.expectf(t, e.readme != "" && strings.contains(known, e.readme),
			"expected mismatch %s 0x%x: src/README.md \"Known bugs\" does not mention %q", e.file, e.addr, e.readme)
		for j in 0 ..< i {
			o := objdump_expected_mismatches[j]
			testing.expectf(t, o.file != e.file || o.addr != e.addr, "expected mismatch %s 0x%x is listed twice", e.file, e.addr)
		}
	}
	free_all(context.temp_allocator)

	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	arena: virtual.Arena
	if !testing.expect(t, virtual.arena_init_growing(&arena) == nil) do return
	defer virtual.arena_destroy(&arena)
	context.allocator = virtual.arena_allocator(&arena)

	stats := Lst_Stats{expected_uses = make([]int, len(objdump_expected_mismatches))}
	for dev in Corpus_Device {
		mcu := corpus_device_names[dev]
		cfg, cfg_ok := oracle_device_config(mcu)
		if !testing.expectf(t, cfg_ok, "no avr.Config for %s", mcu) do continue
		dir := strings.concatenate({CORPUS_OUT, "/", mcu})
		infos, err := os.read_all_directory_by_path(dir, context.allocator)
		if !testing.expectf(t, err == nil, "cannot list %s: %v", dir, err) do continue
		names := make([dynamic]string)
		for fi in infos {
			if fi.type == .Regular && strings.has_suffix(fi.name, ".lst") do append(&names, fi.name)
		}
		slice.sort(names[:])
		testing.expectf(t, len(names) > 0, "%s has no .lst files", dir)
		for name in names {
			objdump_check_file(t, &stats, cfg, mcu, dir, strings.trim_suffix(name, ".lst"))
			free_all(context.temp_allocator)
		}
	}

	log.infof("objdump: %d listings, %d instructions, %d data bytes, %d expected mismatches, %d mismatches",
		stats.files, stats.instructions, stats.data_bytes, stats.expected, stats.mismatches)
	for rule, id in objdump_rules {
		log.infof("objdump rule %v: %d uses", id, stats.rule_uses[id])
		// Whitespace and Comment are counted on every instruction line and every
		// comment, whether or not the rule changes anything, so their count cannot
		// show that the rule is no longer needed.
		if id == .Whitespace || id == .Comment do continue
		testing.expectf(t, stats.rule_uses[id] > 0, "normalisation rule %v never applied: %s", id, rule.rule)
	}
	for e, i in objdump_expected_mismatches {
		testing.expectf(t, stats.expected_uses[i] == 1, "expected mismatch %s 0x%x (%q, ours %q) matched %d lines, not 1",
			e.file, e.addr, e.objdump, e.ours, stats.expected_uses[i])
	}
	testing.expectf(t, stats.mismatches == 0, "%d lines differ from avr-objdump", stats.mismatches)
}

@(private = "file")
objdump_check_file :: proc(t: ^testing.T, stats: ^Lst_Stats, cfg: avr.Config, mcu, dir, stem: string) {
	lst_path := fmt.aprintf("%s/%s.lst", dir, stem)
	hex_path := fmt.aprintf("%s/%s.hex", dir, stem)
	lst_data, lerr := os.read_entire_file(lst_path, context.allocator)
	if !testing.expectf(t, lerr == nil, "cannot read %s: %v", lst_path, lerr) do return
	hex_data, herr := os.read_entire_file(hex_path, context.allocator)
	if !testing.expectf(t, herr == nil, "cannot read %s: %v", hex_path, herr) do return
	bin, ierr := loader.load_ihex(string(hex_data), avr.PMEM, {.Read, .Exec})
	defer loader.binary_destroy(&bin)
	if !testing.expectf(t, ierr.kind == .None, "%s:%d: %v", hex_path, ierr.line, ierr.kind) do return
	// _etext is where .text ends, so a truncated listing shows.
	sym_path := fmt.aprintf("%s/%s.sym", dir, stem)
	sym_data, serr := os.read_entire_file(sym_path, context.allocator)
	if !testing.expectf(t, serr == nil, "cannot read %s: %v", sym_path, serr) do return
	syms, bad_line, sym_ok := corpus_parse_sym(string(sym_data))
	if !testing.expectf(t, sym_ok, "%s:%d: malformed line", sym_path, bad_line) do return
	etext, etext_ok := corpus_symbol_lookup(syms, "_etext")
	if !testing.expectf(t, etext_ok, "%s has no _etext", sym_path) do return
	// avr-ld's flash size, the modulus of relative jumps.
	flash_sym, flash_ok := corpus_symbol_lookup(syms, "__TEXT_REGION_LENGTH__")
	if !testing.expectf(t, flash_ok && flash_sym.addr > 0, "%s has no __TEXT_REGION_LENGTH__", sym_path) do return
	flash := flash_sym.addr
	file := fmt.aprintf("%s/%s", mcu, stem)
	stats.files += 1

	mismatches := 0
	first: string
	report :: proc(mismatches: ^int, first: ^string, path: string, l: Lst_Line, msg: string) {
		mismatches^ += 1
		if mismatches^ == 1 do first^ = fmt.aprintf("%s:%d: 0x%x: %s", path, l.line_no, l.addr, msg)
	}

	next: u64 // where the sweep is: each line must start where the previous ended
	in_text := false
	stopped := false // the listing has a section we do not check
	dump_may_follow := false // the previous line was a label or a data dump
	rest := string(lst_data)
	line_no := 0
	lines: for raw in strings.split_lines_iterator(&rest) {
		line_no += 1
		l, kind := objdump_parse_line(raw, line_no)
		after_label_or_dump := dump_may_follow
		dump_may_follow = kind == .Label || (kind == .Line && l.data)
		switch kind {
		case .Skip, .Label:
			if strings.has_prefix(raw, "Disassembly of section ") {
				if raw != "Disassembly of section .text:" {
					report(&mismatches, &first, lst_path, l, fmt.aprintf("unexpected section: %s", raw))
					stopped = true
					break lines
				}
				in_text = true
			}
			continue
		case .Bad:
			report(&mismatches, &first, lst_path, l, fmt.aprintf("cannot parse %q", raw))
			continue
		case .Line:
		}
		if !in_text {
			report(&mismatches, &first, lst_path, l, "listing line before the .text section")
			continue
		}
		if l.addr != next {
			report(&mismatches, &first, lst_path, l, fmt.aprintf("sweep drift: objdump is at 0x%x, the sweep at 0x%x", l.addr, next))
		}
		next = l.addr + u64(l.n)

		bytes_ok := true
		for i in 0 ..< l.n {
			b, ok := loader.read_u8(&bin.memory, avr.PMEM, l.addr + u64(i))
			bytes_ok &&= ok && b == l.bytes[i]
		}
		if !bytes_ok {
			listed, in_hex := strings.builder_make(context.temp_allocator), strings.builder_make(context.temp_allocator)
			for i in 0 ..< l.n {
				fmt.sbprintf(&listed, " %02x", l.bytes[i])
				b, ok := loader.read_u8(&bin.memory, avr.PMEM, l.addr + u64(i))
				if ok do fmt.sbprintf(&in_hex, " %02x", b)
				else do strings.write_string(&in_hex, " --")
			}
			report(&mismatches, &first, lst_path, l, fmt.aprintf("bytes%s, but%s in %s", strings.to_string(listed), strings.to_string(in_hex), hex_path))
			continue
		}

		if l.data {
			if !after_label_or_dump {
				report(&mismatches, &first, lst_path, l, "data dump that follows neither a label nor a data dump")
				continue
			}
			ascii_ok := len(l.ascii) == l.n
			for i in 0 ..< l.n {
				b := l.bytes[i]
				ascii_ok &&= l.ascii[i] == (0x20 <= b && b <= 0x7E ? b : '.')
			}
			if !ascii_ok {
				report(&mismatches, &first, lst_path, l, fmt.aprintf("data dump whose ASCII column %q does not match its bytes", l.ascii))
				continue
			}
			stats.rule_uses[.Data_Dump] += 1
			stats.data_bytes += l.n
			continue
		}
		stats.instructions += 1
		want, why := objdump_normalise(l, flash, &stats.rule_uses)
		if why != "" {
			report(&mismatches, &first, lst_path, l, why)
			continue
		}
		got, size := objdump_ours(&bin.memory, l.addr)
		if got != want || size != l.n {
			code := strings.join(strings.fields(l.code, context.temp_allocator), " ", context.temp_allocator)
			if i, ok := objdump_expected_lookup(file, l.addr, code, got); ok && size == l.n {
				stats.expected_uses[i] += 1
				stats.expected += 1
				continue
			}
			report(&mismatches, &first, lst_path, l, fmt.aprintf("objdump %q (%d bytes) -> %q, ours %q (%d bytes)", l.code, l.n, want, got, size))
			continue
		}
		// Instructions the device lacks would mean the listing or the device mapping is
		// wrong. This also runs on PROGMEM data that objdump disassembles (see
		// OBJDUMP_WRAP_DATA_REASON), where such a word would be data, not a device error.
		// No corpus listing has one; if one appears it fails here, it does not pass unseen.
		mnemonic, _, _ := strings.partition(got, " ")
		if ((mnemonic == "eijmp" || mnemonic == "eicall") && !avr.has_eind(cfg.profile)) || (mnemonic == "elpm" && !avr.has_rampz(cfg.profile)) {
			report(&mismatches, &first, lst_path, l, fmt.aprintf("%s on a device whose avr.Config has no EIND/RAMPZ", mnemonic))
		}
	}
	testing.expectf(t, in_text, "%s has no .text section", lst_path)
	if !stopped && next != etext.addr {
		mismatches += 1
		if mismatches == 1 do first = fmt.aprintf("%s: the listing ends at 0x%x, .text at _etext = 0x%x", lst_path, next, etext.addr)
	}
	if mismatches > 0 {
		testing.expectf(t, false, "%s (%d mismatches in this file)", first, mismatches)
		stats.mismatches += mismatches
	}
}

@(private = "file")
Lst_Kind :: enum u8 {
	Skip,  // blank, file header or section header
	Label, // "<addr8> <symbol>:"
	Line,
	Bad,
}

// One line of `avr-objdump -d -z`:
//   instruction: "<addr>:\t<bytes> \t<mnemonic>[\t<operands>][\t; <comment>]"
//   data dump:   "<addr>:\t<up to 16 bytes>  <ASCII column>"
// Everything else must be blank, the file header, the section header or a
// "<addr8> <symbol>:" label.
@(private = "file")
objdump_parse_line :: proc(raw: string, line_no: int) -> (l: Lst_Line, kind: Lst_Kind) {
	l.line_no = line_no
	s := strings.trim_left_space(raw)
	colon := strings.index(s, ":\t")
	if colon <= 0 {
		if strings.has_suffix(raw, ">:") do return l, .Label
		known := len(strings.trim_space(raw)) == 0 || strings.has_prefix(raw, "Disassembly of section ") ||
			strings.contains(raw, ":     file format ")
		return l, known ? .Skip : .Bad
	}
	addr, addr_ok := strconv.parse_u64_of_base(s[:colon], 16)
	if !addr_ok do return l, .Bad
	l.addr = addr
	body := s[colon + 2:]

	tab := strings.index_byte(body, '\t')
	byte_text: string
	if tab < 0 {
		// Data dump: the bytes end at the first double space; spaces pad them to 16
		// and the ASCII column, one character per byte, ends the line.
		l.data = true
		end := strings.index(body, "  ")
		if end < 0 do return l, .Bad
		byte_text = body[:end]
		n := len(strings.fields(byte_text, context.temp_allocator))
		if len(body) - n < end + 2 || strings.trim_left(body[end:len(body) - n], " ") != "" do return l, .Bad
		l.ascii = body[len(body) - n:]
	} else {
		byte_text = strings.trim_space(body[:tab])
		code, _, comment := strings.partition(body[tab + 1:], ";")
		l.code = code
		l.comment = strings.trim_space(comment)
	}
	parts := strings.fields(byte_text, context.temp_allocator)
	if len(parts) == 0 || len(parts) > len(l.bytes) || !l.data && len(parts) > 4 do return l, .Bad
	for p, i in parts {
		v, ok := strconv.parse_u64_of_base(p, 16)
		if !ok || len(p) != 2 do return l, .Bad
		l.bytes[i] = u8(v)
	}
	l.n = len(parts)
	if !l.data && len(strings.trim_space(l.code)) == 0 do return l, .Bad
	return l, .Line
}

// objdump's text of an instruction line in our spelling, by the rules above. A
// non-empty `why` is a mismatch found while normalising.
@(private = "file")
objdump_normalise :: proc(l: Lst_Line, flash: u64, uses: ^[Objdump_Rule_Id]int) -> (text: string, why: string) {
	fields := strings.fields(l.code, context.temp_allocator)
	uses[.Whitespace] += 1
	if l.comment != "" do uses[.Comment] += 1
	mnemonic := fields[0]
	operands := strings.join(fields[1:], " ", context.temp_allocator)

	switch {
	case mnemonic == ".word" && l.comment == "????":
		uses[.Invalid_Word] += 1
		w, ok := objdump_parse_hex(operands)
		if !ok || l.n != 2 || w != u64(l.bytes[0]) | u64(l.bytes[1]) << 8 {
			return "", fmt.tprintf(".word %s does not match its bytes", operands)
		}
		return "(invalid)", ""

	case (mnemonic == "jmp" || mnemonic == "call") && operands == "0":
		uses[.Zero_Target] += 1
		operands = "0x0"

	case mnemonic == "rjmp" || mnemonic == "rcall" || strings.has_prefix(mnemonic, "br"):
		// The relative operand is the last one (brbs/brbc have a bit number first).
		comma := strings.last_index(operands, ", ")
		head := comma < 0 ? "" : operands[:comma + 2]
		rel := comma < 0 ? operands : operands[comma + 2:]
		if !strings.has_prefix(rel, ".+") && !strings.has_prefix(rel, ".-") do break
		n, ok := strconv.parse_i64_of_base(rel[1:], 10)
		if !ok do return "", fmt.tprintf("bad relative operand %q", rel)
		uses[.Relative] += 1
		// Not avr.jump_target's arithmetic (24 bits), which is what is being checked.
		target := u64((i64(l.addr) + 2 + n) %% i64(flash))
		comment_target, _, _ := strings.partition(l.comment, " ")
		c, c_ok := objdump_parse_hex(comment_target)
		if !c_ok || c % flash != target {
			return "", fmt.tprintf("%s: the comment %q is not addr+2+N = 0x%x modulo the flash size 0x%x", rel, l.comment, target, flash)
		}
		operands = fmt.tprintf("%s0x%x", head, target)
	}

	text = len(operands) == 0 ? mnemonic : fmt.tprintf("%s %s", mnemonic, operands)
	lower := objdump_lower_hex(text)
	if lower != text do uses[.Hex_Case] += 1
	return lower, ""
}

// Lower-cases the digits of every 0x literal and nothing else.
@(private = "file")
objdump_lower_hex :: proc(s: string) -> string {
	out := transmute([]u8)strings.clone(s, context.temp_allocator)
	in_hex := false
	for i in 0 ..< len(out) {
		c := out[i]
		switch {
		case i >= 1 && out[i - 1] == '0' && c == 'x' && (i < 2 || out[i - 2] == ' '):
			in_hex = true
		case in_hex && 'A' <= c && c <= 'F':
			out[i] = c + ('a' - 'A')
		case in_hex && !('0' <= c && c <= '9' || 'a' <= c && c <= 'f'):
			in_hex = false
		}
	}
	return string(out)
}

// Our disassembly at addr, as avr.format prints it (or "(invalid)", as the CLI).
@(private = "file")
objdump_ours :: proc(mem: ^loader.Memory_Map, addr: u64) -> (text: string, size: int) {
	inst, ok := avr.decode_at(mem, addr)
	if !ok do return "(invalid)", 2
	sb := strings.builder_make(context.temp_allocator)
	avr.format(&sb, inst, addr)
	return strings.to_string(sb), int(inst.size)
}

@(private = "file")
objdump_expected_lookup :: proc(file: string, addr: u64, objdump, ours: string) -> (index: int, ok: bool) {
	for e, i in objdump_expected_mismatches {
		if e.file == file && e.addr == addr && e.objdump == objdump && e.ours == ours do return i, true
	}
	return 0, false
}

// "0x" followed by hex digits.
@(private = "file")
objdump_parse_hex :: proc(s: string) -> (v: u64, ok: bool) {
	if !strings.has_prefix(s, "0x") || len(s) == 2 do return 0, false
	return strconv.parse_u64_of_base(s[2:], 16)
}
