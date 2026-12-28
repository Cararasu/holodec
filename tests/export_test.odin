// Package export (src/export): the JSON of a session.
package tests

import "core:encoding/json"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:reflect"
import "core:slice"
import "core:strings"
import win32 "core:sys/windows"
import "core:testing"
import "../src/arch"
import "../src/avr"
import "../src/blocks"
import "../src/export"
import "../src/facts"
import "../src/functions"
import "../src/ir"
import "../src/loader"
import "../src/project"
import "../src/session"
import "../src/ssa"

_ :: win32 // used on Windows only

@(private = "file")
rcall :: proc(at, to: u64) -> u16 { return 0xD000 | u16((i64(to) - i64(at) - 2) / 2) & 0xFFF }
@(private = "file")
rjmp :: proc(at, to: u64) -> u16 { return 0xC000 | u16((i64(to) - i64(at) - 2) / 2) & 0xFFF }
@(private = "file")
brne :: proc(at, to: u64) -> u16 { return 0xF401 | (u16((i64(to) - i64(at) - 2) / 2) & 0x7F) << 3 }
@(private = "file")
RET :: u16(0x9508)

@(private = "file")
entry_at :: proc(addr: u64) -> facts.Key { return facts.make_key(.Function_Entry, facts.code(addr)) }
@(private = "file")
no_return_at :: proc(addr: u64) -> facts.Key { return facts.make_key(.No_Return, facts.function(addr)) }

@(private = "file")
open_updated :: proc(t: ^testing.T, o: session.Open_Options, loc := #caller_location) -> ^session.Session {
	s, err := session.open(o)
	defer session.error_destroy(&err)
	if !testing.expectf(t, s != nil, "open failed: %s", err.text, loc = loc) do return nil
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None, loc = loc)
	return s
}

// The whole document, also as text.
@(private = "file")
exported :: proc(t: ^testing.T, s: ^session.Session, o := export.Options{}, loc := #caller_location) -> (doc: json.Value, text: string) {
	data, err := export.to_json(s, o, context.temp_allocator)
	testing.expectf(t, err == nil, "to_json: %v", err, loc = loc)
	return read_json(t, data, loc), string(data)
}

@(private = "file")
written :: proc(t: ^testing.T, value: any, loc := #caller_location) -> string {
	sb := strings.builder_make(context.temp_allocator)
	err := export.write(&sb, value)
	testing.expectf(t, err == nil, "write: %v", err, loc = loc)
	return strings.to_string(sb)
}

// `text` without the line ends and tabs that make it readable here.
@(private = "file")
on_one_line :: proc(text: string) -> string {
	sb := strings.builder_make(context.temp_allocator)
	for c in transmute([]u8)text do if c != '\n' && c != '\r' && c != '\t' do strings.write_byte(&sb, c)
	strings.write_byte(&sb, '\n')
	return strings.to_string(sb)
}

// The documents are one long line: shows only where they start to differ.
@(private = "file")
expect_same_line :: proc(t: ^testing.T, got, want, what: string, loc := #caller_location) {
	if got == want do return
	n := strings.prefix_length(got, want)
	near :: proc(s: string, n: int) -> string { return s[max(n - 60, 0):min(n + 100, len(s))] }
	testing.expectf(t, false, "%s differs at byte %d:\n  got  %s\n  want %s", what, n, near(got, n), near(want, n), loc = loc)
}

//   0x100  main: rcall helper
//   0x102        rjmp helper
//   0x104  broken: no instruction
//   0x106  helper: brne helper
//   0x108        ret
@(private = "file")
small_elf :: proc() -> []u8 {
	return make_elf({rcall(0x100, 0x106), rjmp(0x102, 0x106), 0xFFFF, brne(0x106, 0x106), RET}, {
		{"counter", 0x800100, 1},
		{"helper", 0x106, 2},
		{"main", 0x100, 2},
		{"broken", 0x104, 2},
	})
}

@(private = "file")
SMALL_DOCUMENT :: `{"holodec_export":1,
"program":{
	"binary":{"name":"small.elf","format":"Elf","sha256":"<sha256>"},
	"device":{"name":"avr5","core":"avr5","from":"elf","overrides":[]},
	"options":[],
	"memory":[
		{"space":"pmem","start":"0x0100","end":"0x010a","perms":["Read","Exec"]},
		{"space":"dmem","start":"0x0100","end":"0x0102","perms":["Read","Write"]}
	],
	"regions":[
		{"space":"dmem","start":"0x0000","end":"0x0020","kind":"Register_Alias"},
		{"space":"dmem","start":"0x0020","end":"0x0060","kind":"Io"},
		{"space":"dmem","start":"0x0060","end":"<ram>","kind":"Ext_Io"},
		{"space":"dmem","start":"<ram>","end":"<ram_end>","kind":"Ram"}
	],
	"elf":{"machine":83,"flags":"0x5","skipped":[
		{"addr":"0x820000","size":"0x2","physical":true},
		{"addr":"0x810000","size":"0x3","physical":false}
	]},
	"counts":{"functions":3,"guessed":0,"listing_blocks":4,"instructions":4,"recursive_sccs":0},
	"converged":true
},
"warnings":[
	{"kind":"Lift_Failed","addr":"0x0104","text":"could not lift 0x0104: (invalid)"},
	{"kind":"Skipped_Segment","addr":null,"text":"skipped load copy at physical 0x820000 (2 bytes): no memory space there"},
	{"kind":"Skipped_Segment","addr":null,"text":"skipped segment at 0x810000 (3 bytes): no memory space there"}
],
"functions":[
	{"entry":"0x0100","name":"main",
		"reasons":[{"kind":"Fact","source":"Binary_Metadata","note":"symbol"}],
		"guessed":false,"ranges":[["0x0100","0x0104"]],"returns":false,"no_return":null,"unknown_exit":false,
		"calls":[{"site":"0x0100","target":"0x0106","tail":false},{"site":"0x0102","target":"0x0106","tail":true}],
		"callers":[],"scc":1,"block_count":2,
		"blocks":[
			{"start":"0x0100","end":"0x0102","instructions":1,
				"edges":[{"kind":"Call_Return","target":"0x0102","tail_call":false}],
				"calls":["0x0106"],"is_return":false,"indirect":false,"lift_failed":false},
			{"start":"0x0102","end":"0x0104","instructions":1,
				"edges":[{"kind":"Jump","target":"0x0106","tail_call":true}],
				"calls":[],"is_return":false,"indirect":false,"lift_failed":false}
		]},
	{"entry":"0x0104","name":"broken",
		"reasons":[{"kind":"Fact","source":"Binary_Metadata","note":"symbol"}],
		"guessed":false,"ranges":[],"returns":false,"no_return":null,"unknown_exit":true,
		"calls":[],"callers":[],"scc":2,"block_count":0,"blocks":[]},
	{"entry":"0x0106","name":"helper",
		"reasons":[
			{"kind":"Fact","source":"Binary_Metadata","note":"symbol"},
			{"kind":"No_Return_Fact","source":"User","note":"seen"},
			{"kind":"Call_Target"}
		],
		"guessed":false,"ranges":[["0x0106","0x010a"]],"returns":true,
		"no_return":{"value":false,"source":"User","note":"seen"},"unknown_exit":false,
		"calls":[],
		"callers":[{"site":"0x0100","function":"0x0100","tail":false},{"site":"0x0102","function":"0x0100","tail":true}],
		"scc":0,"block_count":2,
		"blocks":[
			{"start":"0x0106","end":"0x0108","instructions":1,
				"edges":[{"kind":"Branch","target":"0x0106","tail_call":false},{"kind":"Not_Taken","target":"0x0108","tail_call":false}],
				"calls":[],"is_return":false,"indirect":false,"lift_failed":false},
			{"start":"0x0108","end":"0x010a","instructions":1,
				"edges":[],"calls":[],"is_return":true,"indirect":false,"lift_failed":false}
		]}
],
"call_graph":{"sccs":[
	{"functions":["0x0106"],"recursive":false},
	{"functions":["0x0100"],"recursive":false},
	{"functions":["0x0104"],"recursive":false}
]},
"listing":{"blocks":[
	{"start":"0x0100","end":"0x0102","instructions":1,
		"edges":[{"kind":"Call_Return","target":"0x0102","tail_call_in_listing":"no"}],
		"calls":["0x0106"],"is_return":false,"indirect":false,"lift_failed":false,"functions":["0x0100"]},
	{"start":"0x0102","end":"0x0104","instructions":1,
		"edges":[{"kind":"Jump","target":"0x0106","tail_call_in_listing":"yes"}],
		"calls":[],"is_return":false,"indirect":false,"lift_failed":false,"functions":["0x0100"]},
	{"start":"0x0106","end":"0x0108","instructions":1,
		"edges":[{"kind":"Branch","target":"0x0106","tail_call_in_listing":"no"},{"kind":"Not_Taken","target":"0x0108","tail_call_in_listing":"no"}],
		"calls":[],"is_return":false,"indirect":false,"lift_failed":false,"functions":["0x0106"]},
	{"start":"0x0108","end":"0x010a","instructions":1,
		"edges":[],"calls":[],"is_return":true,"indirect":false,"lift_failed":false,"functions":["0x0106"]}
]},
"instructions":[
	{"addr":"0x0100","size":2,"text":"rcall 0x106"},
	{"addr":"0x0102","size":2,"text":"rjmp 0x106"},
	{"addr":"0x0106","size":2,"text":"brne 0x106"},
	{"addr":"0x0108","size":2,"text":"ret"}
],
"facts":[
	{"kind":"Function_Entry","subject":"code","addr":"0x0100","facts":[
		{"source":"Binary_Metadata","state":"active","wins":true,"note":"symbol","value":{"entry":true,"name":"main"},"text":"entry main"},
		{"source":"Binary_Metadata","state":"active","wins":false,"note":"entry point","value":{"entry":true},"text":"entry"}
	]},
	{"kind":"Function_Entry","subject":"code","addr":"0x0104","facts":[
		{"source":"Binary_Metadata","state":"active","wins":true,"note":"symbol","value":{"entry":true,"name":"broken"},"text":"entry broken"}
	]},
	{"kind":"Function_Entry","subject":"code","addr":"0x0106","facts":[
		{"source":"Binary_Metadata","state":"active","wins":true,"note":"symbol","value":{"entry":true,"name":"helper"},"text":"entry helper"}
	]},
	{"kind":"No_Return","subject":"function","addr":"0x0106","facts":[
		{"source":"User","state":"active","wins":true,"note":"seen","value":{"no_return":false},"text":"returns"}
	]}
],
"suppressed":[],
"disabled_sources":[],
"symbols":[
	{"name":"main","space":"pmem","addr":"0x0100","size":"0x0","kind":"Function","global":true},
	{"name":"broken","space":"pmem","addr":"0x0104","size":"0x0","kind":"Function","global":true},
	{"name":"helper","space":"pmem","addr":"0x0106","size":"0x0","kind":"Function","global":true},
	{"name":"counter","space":"dmem","addr":"0x0100","size":"0x0","kind":"Object","global":true}
]}`

@(test)
export_document :: proc(t: ^testing.T) {
	s, err := session.open({binary = small_elf(), binary_path = "some/folder/small.elf"})
	testing.expect_value(t, err.kind, session.Error_Kind.None)
	if s == nil do return
	defer session.close(s)
	testing.expect_value(t, session.set_fact(s, no_return_at(0x106), facts.No_Return_Info{}, "seen"), facts.Error.None)
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)

	doc, text := exported(t, s)
	p := s.cfg.profile
	want := on_one_line(SMALL_DOCUMENT)
	want, _ = strings.replace_all(want, "<sha256>", json_text(json_field(json_field(doc, "program"), "binary"), "sha256"), context.temp_allocator)
	want, _ = strings.replace_all(want, "<ram>", fmt.tprintf("0x%04x", int(p.io_end) + 1), context.temp_allocator)
	want, _ = strings.replace_all(want, "<ram_end>", fmt.tprintf("0x%04x", int(p.ram_end) + 1), context.temp_allocator)
	expect_same_line(t, text, want, "the document")

	// Every part has the same in it, and the operations come only when they are asked for.
	expect_same_parts(t, s, doc)
	doc, _ = exported(t, s, {ir = true})
	expect_same_parts(t, s, doc, {ir = true})
	ret := json_list(json_field(doc, "instructions"))[3]
	testing.expect_value(t, len(json_list(json_field(ret, "ir"))), 8)
	testing.expect_value(t, json_texts(json_field(ret, "ir"))[7], "goto t5  (return)")
}

// What the parts say is what the document says at the same place.
@(private = "file")
expect_same_parts :: proc(t: ^testing.T, s: ^session.Session, doc: json.Value, o := export.Options{}, loc := #caller_location) {
	context.allocator = context.temp_allocator
	same :: proc(t: ^testing.T, part, whole: json.Value, what: string, loc := #caller_location) {
		testing.expectf(t, fmt.tprint(canonical(part)) == fmt.tprint(canonical(whole)), "%s: a part differs from the document", what, loc = loc)
	}
	part := read_json(t, transmute([]u8)written(t, export.program_part(s)), loc)
	for name in ([?]string{"program", "warnings", "call_graph", "symbols"}) {
		same(t, json_field(part, name), json_field(doc, name), name, loc)
	}
	all := json_list(json_field(doc, "functions"))
	short := json_list(json_field(part, "functions"))
	testing.expect_value(t, len(short), len(all), loc = loc)
	by_addr := make(map[string]json.Value)
	for i in json_list(json_field(doc, "instructions")) do by_addr[json_text(i, "addr")] = i
	for f, i in all {
		one, found := export.function_part(s, json_address(f, "entry"), o)
		testing.expect(t, found, loc = loc)
		answer := read_json(t, transmute([]u8)written(t, one), loc)
		same(t, json_field(answer, "function"), f, json_text(f, "entry"), loc)
		// Exactly the instructions of its blocks, by address.
		n := 0
		last := -1
		for instr in json_list(json_field(answer, "instructions")) {
			same(t, instr, by_addr[json_text(instr, "addr")], "an instruction", loc)
			testing.expect(t, int(json_address(instr, "addr")) > last, "instructions are not in order", loc = loc)
			last = int(json_address(instr, "addr"))
		}
		for b in json_list(json_field(f, "blocks")) do n += json_count(b, "instructions")
		testing.expect_value(t, len(json_list(json_field(answer, "instructions"))), n, loc = loc)

		// Without the blocks in the list of all functions.
		_, has_blocks := short[i].(json.Object)["blocks"]
		testing.expect(t, !has_blocks, "the list of functions has blocks", loc = loc)
		without := make(map[string]json.Value)
		for name, v in f.(json.Object) do if name != "blocks" do without[name] = v
		same(t, short[i], json.Object(without), "a function without its blocks", loc)
	}
	part = read_json(t, transmute([]u8)written(t, export.facts_part(s)), loc)
	for name in ([?]string{"facts", "suppressed", "disabled_sources"}) {
		same(t, json_field(part, name), json_field(doc, name), name, loc)
	}
	part = read_json(t, transmute([]u8)written(t, export.listing_part(s, 0, max(int), o)), loc)
	for name in ([?]string{"listing", "instructions"}) do same(t, json_field(part, name), json_field(doc, name), name, loc)
}

// A value whose text does not depend on the order in a map.
canonical :: proc(v: json.Value) -> string {
	sb := strings.builder_make(context.temp_allocator)
	err := json.marshal_to_builder(&sb, v, {spec = .JSON, sort_maps_by_key = true})
	assert(err == nil)
	return strings.to_string(sb)
}

// Every enum whose names are in the format, and the names that are none of an enum. A name that has
// changed breaks the programs that read the format: export.VERSION must go up then.
@(test)
export_enum_names :: proc(t: ^testing.T) {
	expect :: proc(t: ^testing.T, $E: typeid, want: string, loc := #caller_location) {
		names := strings.join(reflect.enum_field_names(E), " ", context.temp_allocator)
		testing.expect_value(t, names, want, loc = loc)
	}
	expect_table :: proc(t: ^testing.T, table: [$E]string, want: string, loc := #caller_location) {
		names := make([dynamic]string, context.temp_allocator)
		for name in table do append(&names, name)
		testing.expect_value(t, strings.join(names[:], " ", context.temp_allocator), want, loc = loc)
	}
	testing.expect_value(t, export.VERSION, 1)
	expect(t, blocks.Edge_Kind, "Fallthrough Branch Not_Taken Jump Call_Return")
	expect(t, facts.Kind, "Function_Entry No_Return Jump_Targets Call_Target Location_Value Stack_Delta Call_Contract")
	expect(t, facts.Source, "Heuristic Calling_Convention Binary_Metadata Proven User")
	expect(t, loader.Format, "Unknown Ihex Elf")
	expect(t, loader.Perm, "Read Write Exec")
	expect(t, loader.Symbol_Kind, "Other Function Object")
	expect(t, arch.Region_Kind, "Register_Alias Io Ext_Io Ram")
	expect(t, export.Warning_Kind, "Not_Converged No_Entries Shared_Jumps Lift_Failed Overlap Skipped_Segment Device Project_Note")
	expect(t, export.Reason_Kind, "Fact No_Return_Fact Call_Target")
	expect(t, ssa.Kind, "None Removed Const Entry Phi Op Call Intrinsic Ordered_Write Result")
	expect(t, ssa.Block_Kind, "Code Entry Rest Exit")
	expect(t, ssa.Terminator_Kind, "None Goto Branch Switch Exit No_Return")
	expect(t, ssa.Exit_Kind, "None Return Tail_Call Unknown_Jump Not_Lifted")
	expect(t, ir.Op_Code, "Invalid Copy Add Sub Mul UDiv URem SDiv SRem And Or Xor Shl LShr AShr Not Neg " +
		"Eq Ne ULt ULe SLt SLe Carry Overflow ZExt SExt Extract Concat Load Store Branch Jump Intrinsic Undefined")
	expect_table(t, export.origin_names, "given project elf")
	expect_table(t, export.tail_call_names, "no yes except_target")
	expect_table(t, export.subject_names, "global code function call_site")
	expect_table(t, export.state_names, "active disabled retracted source_disabled")

	options, flags, cores: [dynamic]string
	options.allocator, flags.allocator, cores.allocator = context.temp_allocator, context.temp_allocator, context.temp_allocator
	for row in session.option_names do append(&options, row.name)
	for row in avr.override_names do append(&flags, row.flag)
	for core in avr.Core do append(&cores, avr.core_name(core))
	testing.expect_value(t, strings.join(options[:], " ", context.temp_allocator), "no_default_entry no_guess")
	testing.expect_value(t, strings.join(flags[:], " ", context.temp_allocator), "-pc3 -rampz -eind -no-isa-check")
	testing.expect_value(t, strings.join(cores[:], " ", context.temp_allocator),
		"unknown avr1 avr2 avr25 avr3 avr31 avr35 avr4 avr5 avr51 avr6 xmega2 xmega3 xmega4 xmega5 xmega6 xmega7")
	names := make([dynamic]string, context.temp_allocator)
	for space in avr.architecture().spaces do append(&names, space.name)
	testing.expect_value(t, strings.join(names[:], " ", context.temp_allocator), "pmem dmem")
}

// The part of the exit criterion of 2.4 that needs no server: the export shows the functions and
// blocks that the command line shows. The listing is compared with the blocks of the discovery, the
// lines of -functions with the functions' own blocks: mixing the two up nearly passes, see vfprintf.
@(test)
export_shows_what_the_cli_shows :: proc(t: ^testing.T) {
	Case :: struct {
		name:                 string,
		binary:               []u8,
		listing_blocks, own:  int,
		functions:            int,
	}
	cases := [?]Case{
		{"fibrec.elf", #load("../workingdir/fibrec.elf"), 65, 75, 12},
		{"media_unit_fw.hex", #load("../workingdir/media_unit_fw.hex"), 882, 1008, 199},
		{"two switches through shared code", two_switches(t, TWO_SWITCHES_328), 81, 104, 31},
	}
	for c in cases {
		s := open_updated(t, {binary = c.binary})
		if s == nil do return
		defer session.close(s)
		listing, lines: strings.Builder
		listing.buf.allocator, lines.buf.allocator = context.temp_allocator, context.temp_allocator
		session.write_listing(&listing, s)
		functions.write_functions(&lines, &s.analysis, &s.code, &s.fs, s.names)

		doc, _ := exported(t, s)
		all, sccs := json_field(doc, "functions"), json_field(json_field(doc, "call_graph"), "sccs")
		instructions := json_field(doc, "instructions")
		shown := json_listing_blocks(t, json_field(json_field(doc, "listing"), "blocks"), instructions, all)
		testing.expect_value(t, len(shown), c.listing_blocks)
		expect_same_shown(t, shown, cli_listing_blocks(strings.to_string(listing)), fmt.tprintf("%s: blocks", c.name))
		own := json_function_lines(all, sccs)
		testing.expect_value(t, len(own), c.functions)
		expect_same_shown(t, own, cli_function_lines(strings.to_string(lines)), fmt.tprintf("%s: functions", c.name))
		n := 0
		for f in own do n += f.blocks
		for f in json_list(all) do testing.expect_value(t, json_count(f, "block_count"), len(json_list(json_field(f, "blocks"))))
		testing.expect_value(t, n, c.own)

		counts := json_field(json_field(doc, "program"), "counts")
		testing.expect_value(t, json_count(counts, "functions"), c.functions)
		testing.expect_value(t, json_count(counts, "listing_blocks"), c.listing_blocks)
		testing.expect_value(t, json_count(counts, "instructions"), len(json_list(instructions)))
		summary := strings.builder_make(context.temp_allocator)
		functions.write_summary(&summary, &s.analysis, &s.fs)
		guessed, recursive := json_count(counts, "guessed"), json_count(counts, "recursive_sccs")
		if guessed > 0 do testing.expect(t, strings.contains(strings.to_string(summary), fmt.tprintf(" (%d from ", guessed)))
		else do testing.expect(t, !strings.contains(strings.to_string(summary), " from "))
		testing.expect(t, strings.contains(strings.to_string(summary), fmt.tprintf(", %d recursive ", recursive)))

		expect_plain_runs(t, doc)
		expect_calls_and_callers(t, doc)
		expect_same_parts(t, s, doc)

		if c.name != "fibrec.elf" do continue
		for f in json_list(all) {
			if json_text(f, "name") != "vfprintf" do continue
			testing.expect_value(t, len(json_list(json_field(f, "blocks"))), 2)
			in_listing := 0
			for b in json_list(json_field(json_field(doc, "listing"), "blocks")) {
				if slice.contains(json_texts(json_field(b, "functions")), json_text(f, "entry")) do in_listing += 1
			}
			testing.expect_value(t, in_listing, 3)
			n = -1
		}
		testing.expect(t, n == -1, "there is no vfprintf")
	}
}

// In both sets of blocks an instruction is where the one before it ends, so that a block needs only
// its start and their number.
@(private = "file")
expect_plain_runs :: proc(t: ^testing.T, doc: json.Value, loc := #caller_location) {
	sizes := make(map[u64]int, context.temp_allocator)
	last := -1
	for i in json_list(json_field(doc, "instructions")) {
		addr := json_address(i, "addr")
		testing.expect(t, int(addr) > last, "instructions are not sorted, or one is there twice", loc = loc)
		last = int(addr)
		sizes[addr] = json_count(i, "size")
	}
	used := make(map[u64]bool, context.temp_allocator)
	check :: proc(t: ^testing.T, blocks: json.Value, sizes: map[u64]int, used: ^map[u64]bool, loc := #caller_location) {
		last := -1
		for b in json_list(blocks) {
			addr := json_address(b, "start")
			testing.expect(t, int(addr) > last, "blocks are not sorted", loc = loc)
			last = int(addr)
			testing.expect(t, json_count(b, "instructions") > 0, "a block without instructions", loc = loc)
			for _ in 0 ..< json_count(b, "instructions") {
				size, found := sizes[addr]
				if !testing.expectf(t, found, "no instruction at 0x%04x", addr, loc = loc) do return
				used[addr] = true
				addr += u64(size)
			}
			testing.expect_value(t, addr, json_address(b, "end"), loc = loc)
		}
	}
	check(t, json_field(json_field(doc, "listing"), "blocks"), sizes, &used, loc)
	testing.expect_value(t, len(used), len(sizes), loc = loc) // nothing that is in no block
	for f in json_list(json_field(doc, "functions")) do check(t, json_field(f, "blocks"), sizes, &used, loc)
	testing.expect_value(t, len(used), len(sizes), loc = loc)
}

@(private = "file")
expect_calls_and_callers :: proc(t: ^testing.T, doc: json.Value, loc := #caller_location) {
	context.allocator = context.temp_allocator
	calls, callers: [dynamic]string
	for f in json_list(json_field(doc, "functions")) {
		entry := json_text(f, "entry")
		for c in json_list(json_field(f, "calls")) {
			append(&calls, fmt.tprint(entry, json_text(c, "site"), json_text(c, "target"), json_flag(c, "tail")))
		}
		last: u64
		for c in json_list(json_field(f, "callers")) {
			append(&callers, fmt.tprint(json_text(c, "function"), json_text(c, "site"), entry, json_flag(c, "tail")))
			testing.expect(t, json_address(c, "site") >= last, "callers are not sorted", loc = loc)
			last = json_address(c, "site")
		}
	}
	slice.sort(calls[:])
	slice.sort(callers[:])
	testing.expect(t, len(calls) > 0, "no calls, so this tests nothing", loc = loc)
	testing.expect(t, slice.equal(calls[:], callers[:]), "calls and callers do not say the same", loc = loc)
}

// The same results give the same bytes, whatever the session has been through. What was lifted for an
// earlier state of the facts stays in the store, but must not get into the export.
@(test)
export_is_deterministic :: proc(t: ^testing.T) {
	ok :: facts.Error.None
	update :: proc(t: ^testing.T, s: ^session.Session, loc := #caller_location) {
		testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None, loc = loc)
	}
	binary := transmute([]u8)string(MEDIA_UNIT_FW)
	s := open_updated(t, {binary = binary})
	if s == nil do return
	defer session.close(s)
	_, first := exported(t, s, {ir = true})
	_, again := exported(t, s, {ir = true})
	expect_same_line(t, again, first, "the second export")

	// Edits that leave nothing behind when they are taken back. The analysis makes its facts anew.
	for source in ([?]facts.Source{.Heuristic, .Proven, .Binary_Metadata}) {
		session.set_source_enabled(s, source, false)
		update(t, s)
		_, other := exported(t, s, {ir = true})
		testing.expectf(t, other != first, "%v does not matter, so this tests nothing", source)
		session.set_source_enabled(s, source, true)
		update(t, s)
		_, again = exported(t, s, {ir = true})
		expect_same_line(t, again, first, fmt.tprint(source, "off and on"))
	}
	reset := entry_at(0)
	testing.expect_value(t, session.set_fact_enabled(s, reset, .Binary_Metadata, false), ok)
	update(t, s)
	testing.expect_value(t, session.set_fact_enabled(s, reset, .Binary_Metadata, true), ok)
	update(t, s)
	_, again = exported(t, s, {ir = true})
	expect_same_line(t, again, first, "suppressed and back")

	// It does not matter whether the user or the analysis was first to say something about a key.
	texts: [2]string
	for &text, i in texts {
		loop, err := session.open({binary = make_hex({rjmp(0, 0)})})
		testing.expect_value(t, err.kind, session.Error_Kind.None)
		if loop == nil do return
		defer session.close(loop)
		if i == 1 do update(t, loop)
		testing.expect_value(t, session.set_fact(loop, no_return_at(0), facts.No_Return_Info{no_return = true}), ok)
		update(t, loop)
		testing.expect_value(t, len(facts.facts_of(&loop.fs, no_return_at(0))), 2)
		_, text = exported(t, loop)
	}
	expect_same_line(t, texts[1], texts[0], "a user fact after the first update")

	// A user fact that is taken back stays visible as such, here as with -facts. Nothing else differs,
	// although the store has more instructions now: 0x1 is in the middle of the first one.
	doc, _ := exported(t, s)
	lifted := len(s.code.instrs)
	testing.expect_value(t, session.set_fact(s, entry_at(1), facts.Entry_Info{is_entry = true}), ok)
	update(t, s)
	testing.expect(t, len(s.code.instrs) > lifted, "nothing new was lifted, so this tests nothing")
	testing.expect_value(t, session.remove_fact(s, entry_at(1)), ok)
	update(t, s)
	after, _ := exported(t, s)
	for name in ([?]string{"program", "warnings", "functions", "call_graph", "listing", "instructions", "suppressed", "disabled_sources", "symbols"}) {
		testing.expectf(t, canonical(json_field(after, name)) == canonical(json_field(doc, name)), "%s has changed", name)
	}
	testing.expect_value(t, len(json_list(json_field(after, "facts"))), len(json_list(json_field(doc, "facts"))) + 1)
	expect_plain_runs(t, after)
}

// Names and notes can have anything in them. They come back as they were, except that bytes which are
// not UTF-8 become U+FFFD, in every part that has them.
@(test)
export_hostile_names :: proc(t: ^testing.T) {
	LONG :: 60000
	long := strings.repeat("x", LONG, context.temp_allocator)
	names := [?][2]string{ // as given, as read back
		{`</script><script>alert(1)</script><img src=x onerror=alert(1)>`, ""},
		{`"quotes" 'and' \backslashes\ \u0041 \"`, ""},
		{"line\nend\r\n\ttab \b\f\v\x1b[31m \x7f", ""},
		{"\u202etxt.exe \u2066\u2069 \u200f \u2028 \u2029 \ufeff \u0085 \U0001F600 \U000E0001 \uffff", ""},
		{"nul \x00 inside", ""},
		{"bad \xff\xfe \xc3( \xed\xa0\x80 end \xe2\x82", "bad \ufffd\ufffd \ufffd( \ufffd\ufffd\ufffd end \ufffd\ufffd"},
		{long, ""},
	}
	for pair, n in names {
		name := pair[0]
		want := pair[1] != "" ? pair[1] : name
		// Not all of them can be symbols: those of an ELF end at a NUL.
		symbol, _ := strings.replace_all(name, "\x00", "0", context.temp_allocator)
		want_symbol, _ := strings.replace_all(want, "\x00", "0", context.temp_allocator)
		s := open_updated(t, {binary = make_elf({0x0000, RET, RET}, {{symbol, 0x100, 2}, {symbol, 0x102, 0}})})
		if s == nil do return
		defer session.close(s)
		ok := facts.Error.None
		testing.expect_value(t, session.set_fact(s, entry_at(0x104), facts.Entry_Info{is_entry = true, name = name}, name), ok)
		testing.expect_value(t, session.set_fact(s, no_return_at(0x104), facts.No_Return_Info{no_return = true}, name), ok)
		testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)

		check_functions :: proc(t: ^testing.T, list: []json.Value, symbol, note: string, n: int) {
			testing.expect_value(t, len(list), 2)
			if len(list) != 2 do return
			testing.expectf(t, json_text(list[0], "name") == symbol, "case %d: name of a function", n)
			testing.expectf(t, json_text(json_list(json_field(list[1], "reasons"))[0], "note") == note, "case %d: note of a reason", n)
			testing.expectf(t, json_text(json_field(list[1], "no_return"), "note") == note, "case %d: note of no_return", n)
		}
		check_facts :: proc(t: ^testing.T, part: json.Value, note: string, n: int) {
			found := false
			for group in json_list(json_field(part, "facts")) {
				if json_text(group, "addr") != "0x0104" || json_text(group, "kind") != "Function_Entry" do continue
				f := json_list(json_field(group, "facts"))[0]
				testing.expectf(t, json_text(f, "note") == note, "case %d: note of a fact", n)
				testing.expectf(t, json_text(json_field(f, "value"), "name") == note, "case %d: name in a fact", n)
				testing.expectf(t, json_text(f, "text") == fmt.tprintf("entry %s", note), "case %d: text of a fact", n)
				found = true
			}
			testing.expectf(t, found, "case %d: the fact is missing", n)
		}
		check_symbols :: proc(t: ^testing.T, part: json.Value, symbol: string, n: int) {
			list := json_list(json_field(part, "symbols"))
			testing.expect_value(t, len(list), 2)
			for sym in list do testing.expectf(t, json_text(sym, "name") == symbol, "case %d: name of a symbol", n)
		}
		a := context.temp_allocator
		doc, text := exported(t, s)
		check_functions(t, json_list(json_field(doc, "functions")), want_symbol, want, n)
		check_facts(t, doc, want, n)
		check_symbols(t, doc, want_symbol, n)
		// One line, whatever is in the names.
		testing.expect_value(t, strings.index_byte(text, '\n'), len(text) - 1)

		part := read_json(t, transmute([]u8)written(t, export.program_part(s, a)))
		check_functions(t, json_list(json_field(part, "functions")), want_symbol, want, n)
		check_symbols(t, part, want_symbol, n)
		check_facts(t, read_json(t, transmute([]u8)written(t, export.facts_part(s, a))), want, n)
		answers: [2]json.Value
		for &answer, i in answers {
			one, found := export.function_part(s, 0x100 + 4 * u64(i), {}, a)
			testing.expect(t, found)
			answer = json_field(read_json(t, transmute([]u8)written(t, one)), "function")
		}
		check_functions(t, answers[:], want_symbol, want, n)
		// The names in an SSA form are only those of registers and spaces.
		form, _ := export.ssa_part(s, 0x100, .Complete, a)
		form_text := written(t, form)
		read_json(t, transmute([]u8)form_text)
		testing.expectf(t, !strings.contains(form_text, want_symbol) && strings.index_byte(form_text, '\n') == len(form_text) - 1, "case %d: a name in the SSA form", n)
	}
	{
		// The name of the file is made harmless when it is opened, but one in a project is as it is.
		s := open_updated(t, {binary = small_elf(), binary_path = "a\u202eb.elf"})
		if s == nil do return
		defer session.close(s)
		doc, _ := exported(t, s)
		testing.expect_value(t, json_text(json_field(json_field(doc, "program"), "binary"), "name"), s.binary_name)
	}
	// Every other character, many at a time.
	for first := rune(0); first <= 0x10FFFF; first += 0x1000 {
		if first >= 0x4000 && first < 0xD000 || first >= 0x20000 && first < 0xE0000 || first > 0xE1000 && first < 0x10F000 do continue // all alike
		sb := strings.builder_make(context.temp_allocator)
		for c in first ..< first + 0x1000 {
			if c < 0xD800 || c > 0xDFFF do strings.write_rune(&sb, c)
		}
		Named :: struct {
			name: string,
		}
		v := read_json(t, transmute([]u8)written(t, Named{strings.to_string(sb)}))
		testing.expectf(t, json_text(v, "name") == strings.to_string(sb), "a character from U+%04X on does not come back", int(first))
	}
}

// What is null, what is empty and what is left out.
@(test)
export_missing_values :: proc(t: ^testing.T) {
	NOTHING :: `,"functions":[],"call_graph":{"sccs":[]},"listing":{"blocks":[]},"instructions":[],"facts":[],"suppressed":[],"disabled_sources":[],"symbols":[]}` + "\n"
	{
		// No results, before the first update and after it.
		s, err := session.open({binary = make_hex({RET}), options = {.No_Default_Entry}})
		testing.expect_value(t, err.kind, session.Error_Kind.None)
		if s == nil do return
		defer session.close(s)
		for _ in 0 ..< 2 {
			doc, text := exported(t, s)
			testing.expect(t, strings.has_suffix(text, `,"warnings":[{"kind":"No_Entries","addr":null,"text":"no entry points"}]` + NOTHING), text)
			program := json_field(doc, "program")
			testing.expect_value(t, canonical(json_field(program, "device")), `{"core":"unknown","from":null,"name":"unknown","overrides":[]}`)
			testing.expect_value(t, canonical(json_field(program, "options")), `["no_default_entry"]`)
			testing.expect(t, json_is_null(program, "elf"), "elf is not null")
			testing.expect_value(t, canonical(json_field(program, "counts")), `{"functions":0,"guessed":0,"instructions":0,"listing_blocks":0,"recursive_sccs":0}`)
			testing.expect_value(t, json_text(json_field(program, "binary"), "format"), "Ihex")
			_, found := export.function_part(s, 0, {}, context.temp_allocator)
			testing.expect(t, !found, "there is a function")
			testing.expect_value(t, written(t, export.listing_part(s, 0, 10, {}, context.temp_allocator)),
				`{"listing":{"blocks":[]},"instructions":[],"next":null}` + "\n")
			testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
		}
	}
	{
		s := open_updated(t, {binary = make_hex({0x0000, RET})})
		if s == nil do return
		defer session.close(s)
		// A user No_Return fact names an entry, and a note can be empty.
		testing.expect_value(t, session.set_fact(s, no_return_at(2), facts.No_Return_Info{}), facts.Error.None)
		testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
		doc, _ := exported(t, s, {ir = true})
		list := json_list(json_field(doc, "functions"))
		testing.expect_value(t, len(list), 2)
		if len(list) != 2 do return
		testing.expect(t, json_is_null(list[0], "name"), "the name is not null")
		testing.expect_value(t, canonical(json_field(list[1], "reasons")), `[{"kind":"No_Return_Fact","note":"","source":"User"}]`)
		testing.expect_value(t, canonical(json_field(list[1], "no_return")), `{"note":"","source":"User","value":false}`)
		// A nop has no operations, which is not the same as nobody having asked for them.
		testing.expect_value(t, canonical(json_list(json_field(doc, "instructions"))[0]), `{"addr":"0x0000","ir":[],"size":2,"text":"nop"}`)
	}
}

// The digest is the one that sha256sum gives for the file.
@(test)
export_digest :: proc(t: ^testing.T) {
	s := open_updated(t, {binary = transmute([]u8)string(":02000000089561\n:00000001FF\n")})
	if s == nil do return
	defer session.close(s)
	doc, _ := exported(t, s)
	testing.expect_value(t, json_text(json_field(json_field(doc, "program"), "binary"), "sha256"), "abc88cc72e3d4bbe2a34fb41c96a7a9ddf094a17c7e924632f888865f2a440b8")
}

// Where the device, the overrides and the options come from, and the notes for the user.
@(test)
export_device_and_notes :: proc(t: ^testing.T) {
	PROJECT :: "build/export_device_and_notes.holodec"
	defer os.remove(PROJECT)
	defer os.remove(PROJECT + ".json")
	hex, elf := make_hex({RET}), make_elf({RET}, {})
	NO_FACTS :: `{"holodec_project": 1, "facts": []}`
	Case :: struct {
		binary:    []u8,
		device:    string, // these two in the project
		overrides: []string,
		o:         session.Open_Options,
		want:      string,
	}
	cases := [?]Case{
		{hex, "", {}, {overrides = {pc3 = true}}, `"name":"unknown","overrides":[{"flag":"-pc3","from":"given"}]`},
		{hex, "", {"pc3"}, {overrides = {rampz = true}}, `"name":"unknown","overrides":[{"flag":"-pc3","from":"project"},{"flag":"-rampz","from":"given"}]`},
		{hex, "", {}, {device = "ATmega328P"}, `"name":"atmega328p","overrides":[]`},
		{hex, "atmega2560", {"eind"}, {}, `"name":"atmega2560","overrides":[{"flag":"-eind","from":"project"}]`},
		{elf, "", {"no_isa_check"}, {overrides = {eind = true}}, `"name":"avr5","overrides":[{"flag":"-eind","from":"given"},{"flag":"-no-isa-check","from":"project"}]`},
	}
	from := [?]string{`"core":"unknown","from":null`, `"core":"unknown","from":null`, `"core":"avr5","from":"given"`, `"core":"avr6","from":"project"`, `"core":"avr5","from":"elf"`}
	for &c, i in cases {
		make_project(t, PROJECT, project.Contents{
			binary_name = "a", binary = c.binary, decisions = transmute([]u8)string(NO_FACTS),
			device = c.device, overrides = c.overrides, options = {"no_guess"},
		})
		c.o.binary_path = PROJECT
		s := open_updated(t, c.o)
		if s == nil do return
		defer session.close(s)
		doc, _ := exported(t, s)
		program := json_field(doc, "program")
		got, want := canonical(json_field(program, "device")), fmt.tprintf("{{%s,%s}}", from[i], c.want)
		testing.expectf(t, got == want, "case %d: got %s, want %s", i, got, want)
		testing.expect_value(t, canonical(json_field(program, "options")), `["no_guess"]`)
		testing.expect_value(t, json_text(json_field(program, "binary"), "name"), "a")
	}

	// The notes, without the folder of the project.
	testing.expect_value(t, os.write_entire_file(PROJECT + ".json", NO_FACTS), nil)
	folder, folder_err := os.get_absolute_path("build", context.temp_allocator)
	testing.expect_value(t, folder_err, nil)
	path := strings.concatenate({folder, "/export_device_and_notes.holodec"}, context.temp_allocator)
	s := open_updated(t, {binary_path = path, device = "atmega2560"})
	if s == nil do return
	defer session.close(s)
	doc, text := exported(t, s)
	testing.expect(t, s.device_note != "" && s.state_note != "", "no notes, so this tests nothing")
	warnings := json_list(json_field(doc, "warnings"))
	n := len(warnings)
	testing.expect_value(t, json_text(warnings[n - 2], "kind"), "Device")
	testing.expect_value(t, json_text(warnings[n - 2], "text"), s.device_note)
	testing.expect_value(t, json_text(warnings[n - 1], "kind"), "Project_Note")
	testing.expect_value(t, json_text(warnings[n - 1], "text"), "export_device_and_notes.holodec.json is no longer used, export_device_and_notes.holodec is")
	testing.expect(t, !strings.contains(text, "build"), "the export names a folder")
}

// Every kind of warning about the code says what the command line says.
@(test)
export_warnings :: proc(t: ^testing.T) {
	texts :: proc(t: ^testing.T, s: ^session.Session) -> string {
		doc, _ := exported(t, s)
		sb := strings.builder_make(context.temp_allocator)
		for w in json_list(json_field(doc, "warnings")) {
			fmt.sbprintfln(&sb, "%s %s: %s", json_text(w, "kind"), json_text(w, "addr"), json_text(w, "text"))
		}
		return strings.to_string(sb)
	}
	{
		// 0x100: brne into the middle of the lds behind it; 0x106: no instruction.
		s := open_updated(t, {binary = make_elf({brne(0x100, 0x104), 0x9180, RET, 0xFFFF}, {{"a", 0x100, 2}, {"b", 0x106, 2}})})
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, texts(t, s), `Lift_Failed 0x0106: could not lift 0x0106: (invalid)
Overlap 0x0102: overlapping instructions at 0x0102 (4 bytes) and 0x0104
Skipped_Segment : skipped load copy at physical 0x820000 (2 bytes): no memory space there
Skipped_Segment : skipped segment at 0x810000 (3 bytes): no memory space there
`)
		listing := strings.builder_make(context.temp_allocator)
		session.write_listing(&listing, s)
		doc, _ := exported(t, s)
		for w in json_list(json_field(doc, "warnings")) {
			testing.expectf(t, strings.contains(strings.to_string(listing), fmt.tprintf("; %s\n", json_text(w, "text"))), "not in the listing: %s", json_text(w, "text"))
		}
	}
	{
		// As in session_long_contradiction_stays_small.
		s, err := session.open({binary = make_hex({0xD002, 0xD003, RET, 0xC000, 0xC000, RET})})
		testing.expect_value(t, err.kind, session.Error_Kind.None)
		if s == nil do return
		defer session.close(s)
		testing.expect_value(t, session.set_fact(s, no_return_at(0xa), facts.No_Return_Info{no_return = true}), facts.Error.None)
		testing.expect_value(t, session.set_fact(s, entry_at(0xa), facts.Entry_Info{}), facts.Error.None)
		testing.expect_value(t, session.set_fact(s, entry_at(0x8), facts.Entry_Info{is_entry = true}), facts.Error.None)
		testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.Not_Converged)
		testing.expect(t, strings.has_prefix(texts(t, s), "Not_Converged : the user facts contradict each other"))
		doc, _ := exported(t, s)
		converged, is_bool := json_field(json_field(doc, "program"), "converged").(json.Boolean)
		testing.expect(t, is_bool && !converged)
	}
}

// Facts of every kind, on every kind of subject, in every state. The keys and values are the ones of
// decisions.json, with one exception: a stack delta is a string here.
@(test)
export_facts :: proc(t: ^testing.T) {
	s := open_updated(t, {binary = small_elf()})
	if s == nil do return
	defer session.close(s)
	ok := facts.Error.None
	r24, ram := facts.register_loc(24), facts.memory_loc(avr.DMEM, 0x60, 2)
	set := [?]struct{key: facts.Key, value: facts.Value}{
		{entry_at(0x100), facts.Entry_Info{is_entry = true, name = "start", size = 0x20}},
		{entry_at(0x108), facts.Entry_Info{}},
		{no_return_at(0x106), facts.No_Return_Info{no_return = true}},
		{facts.make_key(.Jump_Targets, facts.code(0x102)), facts.Targets{}},
		{facts.make_key(.Call_Target, facts.call_site(0x100)), facts.Targets{addrs = {0x106, 0x8}, complete = true}},
		{facts.make_key(.Location_Value, facts.global(r24)), facts.Const_Value{0}},
		{facts.make_key(.Location_Value, facts.code(0x106, ram)), facts.Const_Value{max(u64)}},
		{facts.make_key(.Stack_Delta, facts.function(0x106)), facts.Stack_Delta_Info{min(i64)}},
	}
	for f in set do testing.expect_value(t, session.set_fact(s, f.key, f.value, "by hand"), ok)
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)

	decisions, err := session.decisions_to_json(s, context.temp_allocator)
	testing.expect_value(t, err.kind, session.Error_Kind.None)
	saved := json_list(json_field(read_json(t, decisions), "facts"))
	testing.expect_value(t, len(saved), len(set))
	doc, _ := exported(t, s)
	n := 0
	for group in json_list(json_field(doc, "facts")) {
		f := json_list(json_field(group, "facts"))[0]
		if json_text(f, "source") != "User" do continue
		// The same as one flat object.
		flat := make(json.Object, context.temp_allocator)
		for name, v in group.(json.Object) do if name != "facts" do flat[name] = v
		for name, v in json_field(f, "value").(json.Object) do flat[name] = v
		flat["note"] = json_field(f, "note")
		want := saved[n].(json.Object)
		if delta, has := want["delta"]; has {
			testing.expect_value(t, delta.(json.Integer), min(i64))
			testing.expect_value(t, json_text(flat, "delta"), "-9223372036854775808")
			flat["delta"] = delta
		}
		testing.expect_value(t, canonical(flat), canonical(want))
		n += 1
	}
	testing.expect_value(t, n, len(set))

	// The states. The user's facts come first, as the strongest, whether they count or not.
	group_at :: proc(t: ^testing.T, s: ^session.Session, addr: string) -> string {
		doc, _ := exported(t, s)
		sb := strings.builder_make(context.temp_allocator)
		for group in json_list(json_field(doc, "facts")) {
			if json_text(group, "addr") != addr || json_text(group, "kind") != "Function_Entry" do continue
			for f in json_list(json_field(group, "facts")) {
				fmt.sbprintf(&sb, "%s %s%s: %s; ", json_text(f, "source"), json_text(f, "state"), json_flag(f, "wins") ? " wins" : "", json_text(f, "text"))
			}
		}
		return strings.to_string(sb)
	}
	REST :: "Binary_Metadata active%s: entry main; Binary_Metadata active: entry; "
	testing.expect_value(t, group_at(t, s, "0x0100"), fmt.tprintf("User active wins: entry start (32 bytes); " + REST, ""))
	testing.expect_value(t, session.set_fact_enabled(s, entry_at(0x100), .User, false), ok)
	testing.expect_value(t, group_at(t, s, "0x0100"), fmt.tprintf("User disabled: entry start (32 bytes); " + REST, " wins"))
	testing.expect_value(t, session.set_fact_enabled(s, entry_at(0x100), .User, true), ok)
	session.set_source_enabled(s, .User, false)
	testing.expect_value(t, group_at(t, s, "0x0100"), fmt.tprintf("User source_disabled: entry start (32 bytes); " + REST, " wins"))
	session.set_source_enabled(s, .User, true)
	testing.expect_value(t, session.remove_fact(s, entry_at(0x100)), ok)
	testing.expect_value(t, group_at(t, s, "0x0100"), fmt.tprintf("User retracted: entry start (32 bytes); " + REST, " wins"))

	// What is switched off, also where there is no fact, and a register and a space that do not exist.
	odd_reg, odd_space := facts.register_loc(200), facts.memory_loc(9, 0x10, 1)
	for key in ([?]facts.Key{entry_at(0x104), facts.make_key(.Location_Value, facts.global(odd_reg)), facts.make_key(.Location_Value, facts.call_site(0x100, odd_space))}) {
		testing.expect_value(t, session.set_fact_enabled(s, key, .Binary_Metadata, false), ok)
	}
	session.set_source_enabled(s, .Heuristic, false)
	session.set_source_enabled(s, .Proven, false)
	doc, _ = exported(t, s)
	testing.expect_value(t, canonical(json_field(doc, "suppressed")), strings.trim_space(on_one_line(`[
		{"kind":"Location_Value","reg":"reg 200","source":"Binary_Metadata","subject":"global"},
		{"addr":"0x0104","kind":"Function_Entry","source":"Binary_Metadata","subject":"code"},
		{"addr":"0x0100","kind":"Location_Value","loc_addr":"0x0010","loc_size":1,"source":"Binary_Metadata","space":"space 9","subject":"call_site"}
	]`)))
	testing.expect_value(t, canonical(json_field(doc, "disabled_sources")), `["Heuristic","Proven"]`)
	testing.expect_value(t, group_at(t, s, "0x0104"), "Binary_Metadata disabled: entry broken; ")
}

// What an analysis has added and taken back itself is not shown.
@(test)
export_leaves_out_discarded_facts :: proc(t: ^testing.T) {
	s := open_updated(t, {binary = make_elf({rjmp(0x100, 0x100)}, {})})
	if s == nil do return
	defer session.close(s)
	doc, _ := exported(t, s)
	testing.expect_value(t, len(json_list(json_field(doc, "facts"))), 2)
	testing.expect_value(t, session.set_fact(s, entry_at(0x100), facts.Entry_Info{}), facts.Error.None)
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	testing.expect(t, len(facts.facts_of(&s.fs, no_return_at(0x100))) > 0, "the claim is not in the store")
	doc, _ = exported(t, s)
	testing.expect_value(t, len(json_list(json_field(doc, "facts"))), 1)
}

// 0x0  rcall 0x4; 0x2: rcall 0x6; 0x4: nop; 0x6: brne 0xa; 0x8: rjmp 0x4; 0xa: ret
// The rjmp belongs to the function at 0x4, for which it is a loop, and to the one at 0x6.
@(test)
export_tail_calls_in_shared_code :: proc(t: ^testing.T) {
	s := open_updated(t, {binary = make_hex({rcall(0, 4), rcall(2, 6), 0x0000, brne(6, 0xa), rjmp(8, 4), RET})})
	if s == nil do return
	defer session.close(s)
	doc, _ := exported(t, s)
	shown := 0
	for b in json_list(json_field(json_field(doc, "listing"), "blocks")) {
		for e in json_list(json_field(b, "edges")) {
			if json_text(e, "kind") != "Jump" do continue
			testing.expect_value(t, json_text(e, "tail_call_in_listing"), "except_target")
			testing.expect_value(t, len(json_list(json_field(b, "functions"))), 3)
			shown += 1
		}
	}
	testing.expect_value(t, shown, 1)
	for f in json_list(json_field(doc, "functions")) {
		for b in json_list(json_field(f, "blocks")) do for e in json_list(json_field(b, "edges")) {
			if json_text(e, "kind") != "Jump" do continue
			tail, has := json_field(e, "tail_call").(json.Boolean)
			testing.expectf(t, has && tail == (json_text(f, "entry") != "0x0004"), "function %s: tail_call is %v", json_text(f, "entry"), tail)
		}
	}
	expect_calls_and_callers(t, doc)
	expect_same_parts(t, s, doc)
}

// 0x0  brne 0x4; 0x2: rjmp 0x8; 0x4: rjmp 0x8; 0x6: ret; 0x8: nop; 0xa: ijmp. Both rjmp have targets of their own.
@(test)
export_jumps_through_shared_code :: proc(t: ^testing.T) {
	s := open_updated(t, {binary = make_hex({brne(0, 4), rjmp(2, 8), rjmp(4, 8), RET, 0x0000, 0x9409})})
	if s == nil do return
	defer session.close(s)
	for jump in ([]u64{2, 4}) {
		targets := facts.Targets{addrs = {jump + 2}, complete = true}
		testing.expect_value(t, session.set_fact(s, facts.make_key(.Jump_Targets, facts.code(jump)), targets), facts.Error.None)
	}
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	doc, _ := exported(t, s)
	listed := json_list(json_field(json_field(doc, "listing"), "blocks"))
	own := json_list(json_field(json_list(json_field(doc, "functions"))[0], "blocks"))
	if !testing.expect(t, len(listed) == 5 && len(own) == 4) do return
	for i in 1 ..= 2 {
		for b in ([]json.Value{listed[i], own[i]}) {
			testing.expect_value(t, json_text(b, "through"), "0x0008")
			testing.expect(t, !json_flag(b, "indirect"))
			edges := json_list(json_field(b, "edges"))
			testing.expect(t, len(edges) == 1 && json_address(edges[0], "target") == u64(2 * i + 2) && json_text(edges[0], "kind") == "Jump")
		}
	}
	for b, i in listed {
		_, has := b.(json.Object)["through"]
		testing.expect_value(t, has, i == 1 || i == 2)
	}
	// The shared code is only in the listing, with an empty list and not without one.
	owners, is_list := json_field(listed[4], "functions").(json.Array)
	testing.expect(t, is_list && len(owners) == 0 && json_flag(listed[4], "indirect") && json_flag(listed[4], "run_through"))
	for b in listed[:4] do testing.expect(t, "run_through" not_in b.(json.Object))
	for b in own do testing.expect(t, "run_through" not_in b.(json.Object))
	expect_same_parts(t, s, doc)
	expect_plain_runs(t, doc)

	form, err := export.ssa_part(s, 0, .Complete, context.temp_allocator)
	testing.expect_value(t, err, export.Ssa_Part_Error.None)
	ends := 0
	for b in form.ssa.blocks.? {
		last := b.lines[len(b.lines) - 1]
		through, any := last.op.?.through.?
		if !any do continue
		ends += 1
		testing.expect_value(t, through, "0x0008")
		testing.expect(t, last.site == nil && last.op.?.kind == ssa.Terminator_Kind.Switch)
		// The target is computed there, for this jump.
		n := 0
		for l in b.lines do if site, has := l.site.?; has {
			n += 1
			testing.expect(t, l.addr.? == "0x000a" && site == last.addr.?)
		}
		testing.expect(t, n > 0)
	}
	testing.expect_value(t, ends, 2)
}

// The way of the jump at 0x2 begins in code of the function, which has another jump through the shared code at its end.
//   0x0  brne 0x4; 0x2: rjmp 0x8; 0x4: brne 0x8; 0x6: ret; 0x8: nop; 0xa: rjmp 0xe; 0xc: ret; 0xe: nop; 0x10: ijmp
@(test)
export_way_through_own_code :: proc(t: ^testing.T) {
	s := open_updated(t, {binary = make_hex({brne(0, 4), rjmp(2, 8), brne(4, 8), RET, 0x0000, rjmp(0xa, 0xe), RET, 0x0000, 0x9409})})
	if s == nil do return
	defer session.close(s)
	for jump in ([]u64{0x2, 0xa}) {
		testing.expect_value(t, session.set_fact(s, facts.make_key(.Jump_Targets, facts.code(jump)), facts.Targets{addrs = {0x6}, complete = true}), facts.Error.None)
	}
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	doc, _ := exported(t, s)
	through, run_through := 0, 0
	for b in json_list(json_field(json_field(doc, "listing"), "blocks")) {
		start := json_text(b, "start")
		if "through" in b.(json.Object) {
			through += 1
			testing.expect_value(t, json_text(b, "through"), start == "0x0002" ? "0x0008" : "0x000e")
		}
		if "run_through" in b.(json.Object) {
			run_through += 1
			testing.expect(t, start == "0x000e" && json_flag(b, "run_through") && json_flag(b, "indirect"), start)
		}
	}
	testing.expect_value(t, through, 2)
	testing.expect_value(t, run_through, 1)
	expect_same_parts(t, s, doc)
}

// The listing says the same of shared code, of code that only its jump leads to, and of jumps without targets.
//   0x0  brne 0x4; 0x2: rjmp 0x8, to nowhere; 0x4: rjmp 0x8, to 0x6
//   0x6  ijmp, to nowhere
//   0x8  nop; 0xa: ijmp, to 0xc and maybe others
//   0xc  brne 0x10; 0xe: ijmp; 0x10: ret
@(test)
export_code_in_no_function :: proc(t: ^testing.T) {
	s := open_updated(t, {binary = make_hex({brne(0, 4), rjmp(2, 8), rjmp(4, 8), 0x9409, 0x0000, 0x9409, brne(0xc, 0x10), 0x9409, RET})})
	if s == nil do return
	defer session.close(s)
	lists := [?]struct { jump: u64, targets: facts.Targets }{{0x2, {complete = true}}, {0x4, {addrs = {0x6}, complete = true}}, {0x6, {complete = true}}, {0xa, {addrs = {0xc}}}}
	for l in lists do testing.expect_value(t, session.set_fact(s, facts.make_key(.Jump_Targets, facts.code(l.jump)), l.targets), facts.Error.None)
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	doc, _ := exported(t, s)
	listing: strings.Builder
	listing.buf.allocator = context.temp_allocator
	session.write_listing(&listing, s)
	shown := json_listing_blocks(t, json_field(json_field(doc, "listing"), "blocks"), json_field(doc, "instructions"), json_field(doc, "functions"))
	expect_same_shown(t, shown, cli_listing_blocks(strings.to_string(listing)), "blocks")
	got := make([dynamic]string, context.temp_allocator)
	for b in shown do append(&got, fmt.tprintf("%s %s", b.start, strings.join(b.ends, ", ", context.temp_allocator)))
	want := [?]string{
		"0x0000 Branch 0x0004, Not_Taken 0x0002",
		"0x0002 through 0x0008, no targets",
		"0x0004 through 0x0008, Jump 0x0006",
		"0x0006 no targets",
		"0x0008 Jump 0x000c, indirect for others",
		"0x000c Branch 0x0010, Not_Taken 0x000e",
		"0x000e indirect",
		"0x0010 return",
	}
	testing.expectf(t, slice.equal(got[:], want[:]), "%#v", got[:])
}

//   0x100  main: icall, to `one` and `two` and maybe others; 0x102: ret
//   0x104  one: nop; 0x106: no instruction
//   0x108  two: ret
// Neither of the two firmwares has such blocks.
@(test)
export_call_targets_and_failed_lifts :: proc(t: ^testing.T) {
	s := open_updated(t, {binary = make_elf({0x9509, RET, 0x0000, 0xFFFF, RET}, {{"main", 0x100, 2}})})
	if s == nil do return
	defer session.close(s)
	targets := facts.Targets{addrs = {0x104, 0x108}}
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Call_Target, facts.call_site(0x100)), targets), facts.Error.None)
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)

	doc, _ := exported(t, s)
	all := json_field(doc, "functions")
	listing, lines: strings.Builder
	listing.buf.allocator, lines.buf.allocator = context.temp_allocator, context.temp_allocator
	session.write_listing(&listing, s)
	functions.write_functions(&lines, &s.analysis, &s.code, &s.fs, s.names)
	shown := json_listing_blocks(t, json_field(json_field(doc, "listing"), "blocks"), json_field(doc, "instructions"), all)
	expect_same_shown(t, shown, cli_listing_blocks(strings.to_string(listing)), "blocks")
	expect_same_shown(t, json_function_lines(all, json_field(json_field(doc, "call_graph"), "sccs")), cli_function_lines(strings.to_string(lines)), "functions")

	// No text shows a function's own blocks.
	want := [?]string{
		`0x0100 ["0x0104","0x0108"] indirect=true lift_failed=false`,
		`0x0102 [] indirect=false lift_failed=false`,
		`0x0104 [] indirect=false lift_failed=true`,
		`0x0108 [] indirect=false lift_failed=false`,
	}
	got := make([dynamic]string, context.temp_allocator)
	for f in json_list(all) do for b in json_list(json_field(f, "blocks")) {
		append(&got, fmt.tprintf("%s %s indirect=%v lift_failed=%v", json_text(b, "start"), canonical(json_field(b, "calls")), json_flag(b, "indirect"), json_flag(b, "lift_failed")))
	}
	expect_same_shown(t, got[:], want[:], "own blocks")
	expect_calls_and_callers(t, doc)
	expect_same_parts(t, s, doc)
}

// Symbols are sorted by address, and those on one address stay in the order of the file.
@(test)
export_symbol_order :: proc(t: ^testing.T) {
	N, ADDRESSES :: 1000, 7 // enough that a sort which is not stable mixes them up
	symbols := make([]Elf_Symbol, N, context.temp_allocator)
	for &sym, i in symbols do sym = {fmt.tprintf("s%03d", i), u32(0x100 + i * 5 % ADDRESSES), 0}
	s := open_updated(t, {binary = make_elf({0x0000, RET, RET, RET}, symbols)})
	if s == nil do return
	defer session.close(s)
	doc, _ := exported(t, s)
	list := json_list(json_field(doc, "symbols"))
	testing.expect_value(t, len(list), N)
	for sym, i in list[1:] {
		addr, before := json_address(sym, "addr"), json_address(list[i], "addr")
		in_order := addr > before || addr == before && json_text(sym, "name") > json_text(list[i], "name")
		testing.expectf(t, in_order, "%s comes behind %s", json_text(sym, "name"), json_text(list[i], "name"))
	}
}

// Pages give every block once, wherever they start.
@(test)
export_listing_pages :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	s := open_updated(t, {binary = #load("../workingdir/fibrec.elf")})
	if s == nil do return
	defer session.close(s)
	doc, _ := exported(t, s)
	want := json_list(json_field(json_field(doc, "listing"), "blocks"))
	for count in ([?]int{1, 7, 64, 65, 66}) {
		got := make([dynamic]json.Value)
		for from, more := u64(0), true; more; {
			part := export.listing_part(s, from, count, {})
			answer := read_json(t, transmute([]u8)written(t, part))
			blocks := json_list(json_field(json_field(answer, "listing"), "blocks"))
			testing.expect(t, len(blocks) > 0 && len(blocks) <= count, "a page has the wrong size")
			append(&got, ..blocks)
			expect_plain_runs(t, answer)
			if next := json_address(answer, "next"); part.next != nil do from = next
			else do more = false
			if len(got) > len(want) do break
		}
		testing.expect_value(t, len(got), len(want))
		for b, i in got do if i < len(want) do testing.expect_value(t, canonical(b), canonical(want[i]))
	}
	// Between two blocks, behind the last one, and sizes that make no sense.
	second := json_address(want[1], "start")
	testing.expect_value(t, export.listing_part(s, second - 1, 1, {}).listing.blocks[0].start, json_text(want[1], "start"))
	testing.expect_value(t, len(export.listing_part(s, max(u64), 1, {}).listing.blocks), 0)
	none := export.listing_part(s, 0, -1, {})
	testing.expect_value(t, len(none.listing.blocks), 0)
	testing.expect(t, none.next == nil, "a page without blocks has a next one")
	_, found := export.function_part(s, 1, {})
	testing.expect(t, !found, "a function where there is none")
}

// A program can put its own fields beside a part, before and behind it.
@(test)
export_part_in_an_answer :: proc(t: ^testing.T) {
	s := open_updated(t, {binary = make_hex({RET})})
	if s == nil do return
	defer session.close(s)
	Layout :: struct {
		start: string,
		x, y:  int,
	}
	Answer :: struct {
		holodec_export: int,
		state:          int,
		using _:        export.Function_Part,
		layout:         []Layout,
	}
	part, _ := export.function_part(s, 0, {}, context.temp_allocator)
	text := written(t, Answer{export.VERSION, 7, part, {{"0x0000", 40, -20}}})
	testing.expect(t, strings.has_prefix(text, `{"holodec_export":1,"state":7,"function":{"entry":"0x0000",`), text)
	testing.expect(t, strings.has_suffix(text, `],"layout":[{"start":"0x0000","x":40,"y":-20}]}` + "\n"), text)
}

// The result outlives the session, and nothing is left anywhere else: not in the session, not in the
// caller's allocators.
@(test)
export_memory :: proc(t: ^testing.T) {
	kept, temp, caller, given: mem.Tracking_Allocator
	for a in ([?]^mem.Tracking_Allocator{&kept, &temp, &caller, &given}) do mem.tracking_allocator_init(a, context.allocator)
	defer for a in ([?]^mem.Tracking_Allocator{&kept, &temp, &caller, &given}) do mem.tracking_allocator_destroy(a)

	s, err := session.open({binary = small_elf()}, mem.tracking_allocator(&kept))
	testing.expect_value(t, err.kind, session.Error_Kind.None)
	if s == nil do return
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	for detail in ssa.Detail { // the session keeps the form from now on
		_, _ = export.ssa_part(s, 0x100, detail, context.temp_allocator)
	}
	before, generation := kept.total_allocation_count, s.fs.generation
	want := strings.clone(written(t, export.document(s, {ir = true}, context.temp_allocator)), context.temp_allocator)

	data: []u8
	{
		context.allocator = mem.tracking_allocator(&caller)
		context.temp_allocator = mem.tracking_allocator(&temp)
		json_err: json.Marshal_Error
		data, json_err = export.to_json(s, {ir = true}, mem.tracking_allocator(&given))
		testing.expect(t, json_err == nil)
		testing.expect_value(t, len(given.allocation_map), 1)

		// The parts use the allocator they are given for all they return, and an arena for the rest.
		arena := mem.tracking_allocator(&given)
		_ = export.program_part(s, arena)
		_ = export.facts_part(s, arena)
		_ = export.listing_part(s, 0, 2, {ir = true}, arena)
		_, _ = export.function_part(s, 0x100, {ir = true}, arena)
		for detail in ssa.Detail do _, _ = export.ssa_part(s, 0x100, detail, arena)
		_ = export.document(s, {}, arena)
	}
	testing.expect_value(t, caller.total_allocation_count, 0)
	testing.expect_value(t, temp.total_allocation_count, 0)
	testing.expect_value(t, kept.total_allocation_count, before)
	testing.expect_value(t, s.fs.generation, generation)
	session.close(s)
	testing.expect_value(t, string(data), want)
	for ptr in given.allocation_map do free(ptr, context.allocator)
	clear(&given.allocation_map)
}

@(private = "file")
expect_file_error :: proc(t: ^testing.T, err: session.Error, text: string, loc := #caller_location) {
	e := err
	defer session.error_destroy(&e)
	testing.expectf(t, e.kind == (text == "" ? .None : .Export) && e.text == text, "got  %v: %s\nwant %s", e.kind, e.text, text, loc = loc)
}

@(private = "file")
file_content :: proc(t: ^testing.T, path: string, loc := #caller_location) -> string {
	data, err := os.read_entire_file(path, context.temp_allocator)
	testing.expectf(t, err == nil, "cannot read %s: %v", path, err, loc = loc)
	return string(data)
}

// The names in a folder, sorted.
@(private = "file")
expect_files :: proc(t: ^testing.T, folder: string, want: ..string, loc := #caller_location) {
	infos, err := os.read_all_directory_by_path(folder, context.temp_allocator)
	testing.expectf(t, err == nil, "cannot read %s: %v", folder, err, loc = loc)
	names := make([dynamic]string, context.temp_allocator)
	for info in infos do append(&names, info.name)
	slice.sort(names[:])
	testing.expectf(t, slice.equal(names[:], want), "got %v, want %v", names[:], want, loc = loc)
}

// A new file and an old export both become exactly what to_json gives, and nothing else is left.
@(test)
export_file :: proc(t: ^testing.T) {
	FOLDER :: "build/export_file"
	FILE :: FOLDER + "/a.json"
	os.remove(FILE)
	os.make_directory(FOLDER)
	defer os.remove(FOLDER)
	defer os.remove(FILE)
	s := open_updated(t, {binary = small_elf()})
	if s == nil do return
	defer session.close(s)
	_, plain := exported(t, s)
	_, with_ir := exported(t, s, {ir = true})
	testing.expect(t, len(with_ir) > len(plain))

	expect_file_error(t, export.check_file(s, FILE), "")
	expect_files(t, FOLDER) // only the check
	expect_file_error(t, export.write_file(s, FILE, {ir = true}), "")
	expect_same_line(t, file_content(t, FILE), with_ir, "the new file")
	when ODIN_OS != .Windows do testing.expect_value(t, os.chmod(FILE, {.Read_User, .Write_User}), nil)
	expect_file_error(t, export.check_file(s, FILE), "")
	expect_same_line(t, file_content(t, FILE), with_ir, "the file after a check")
	expect_file_error(t, export.write_file(s, FILE, {}), "")
	expect_same_line(t, file_content(t, FILE), plain, "the replaced file") // shorter than the old one
	expect_files(t, FOLDER, "a.json")
	when ODIN_OS != .Windows {
		info, err := os.stat(FILE, context.temp_allocator)
		testing.expect_value(t, err, nil)
		testing.expect_value(t, info.mode & os.Permissions_All, os.Permissions{.Read_User, .Write_User})
	}
}

// What may not be written to stays as it is, with the same error from the check.
@(test)
export_file_refused :: proc(t: ^testing.T) {
	FOLDER :: "build/export_file_refused"
	BIN :: FOLDER + "/fw.hex"
	PROJECT :: BIN + ".holodec"
	FILE :: FOLDER + "/a.json"
	LINK :: FOLDER + "/link.json"
	clean :: proc() {
		for path in ([?]string{BIN, FILE, LINK, FOLDER}) do os.remove(path)
	}
	clean()
	defer clean()
	os.make_directory(FOLDER)
	testing.expect_value(t, os.write_entire_file(BIN, make_hex({RET})), nil)
	s := open_updated(t, {binary_path = BIN, lock_wait = 0})
	if s == nil do return
	defer session.close(s)

	refused :: proc(t: ^testing.T, s: ^session.Session, path, text: string, loc := #caller_location) {
		want := strings.contains(text, "%s") ? fmt.tprintf(text, path) : text
		expect_file_error(t, export.check_file(s, path), want, loc)
		expect_file_error(t, export.write_file(s, path, {}), want, loc)
	}
	OTHER_FILE :: "%s: file exists already and is no JSON export, so it is not replaced; remove it or give another name"
	TAKEN :: "%s: a later run would use a file of this name as the project; give another name"
	SAVING :: "%s: saving the project uses and removes a file of this name; give another name"

	for content in ([?]string{"", "{", `{"holodec_export"`, `{"holodec_project": 1}`, ` {"holodec_export":1}`, "PK\x03\x04", "\xff\xfe{\x00"}) {
		testing.expect_value(t, os.write_entire_file(FILE, content), nil)
		refused(t, s, FILE, OTHER_FILE)
		testing.expect_value(t, file_content(t, FILE), content)
	}
	os.remove(FILE)

	for path in ([?]string{PROJECT, PROJECT + ".json", FOLDER + "/../export_file_refused/fw.hex.holodec"}) do refused(t, s, path, TAKEN)
	for suffix in ([?]string{"-temp", "-journal", "-lock"}) do refused(t, s, fmt.tprintf("%s%s", PROJECT, suffix), SAVING)
	refused(t, s, "", "cannot write the JSON export: no file name")
	refused(t, s, BIN, "%s: this is the input file; give another name")
	refused(t, s, FOLDER, "%s: is a folder, not a file")
	refused(t, s, FOLDER + "/no_such_folder/a.json", "cannot write %s: Not_Exist")
	refused(t, s, FOLDER + "/a.json/", "cannot write %s: Not_Exist")
	expect_files(t, FOLDER, "fw.hex")

	// The input file also if it has gone since, and an old export there.
	content := file_content(t, BIN)
	os.remove(BIN)
	refused(t, s, BIN, "%s: this is the input file; give another name")
	testing.expect_value(t, os.write_entire_file(BIN, content), nil)

	// A link to an export is not replaced, and neither is the export. Making one needs a right on Windows.
	expect_file_error(t, export.write_file(s, FILE, {}), "")
	before := file_content(t, FILE)
	if os.symlink("a.json", LINK) == nil {
		refused(t, s, LINK, "%s: is a link, which is not followed; name the file itself")
		os.remove(LINK)
	}
	when ODIN_OS == .Windows {
		refused(t, s, FILE + ":x", "%s: a file name cannot have a colon in it; give another name")
		testing.expect_value(t, os.chmod(FILE, {.Read_User}), nil)
		refused(t, s, FILE, "cannot write %s: Permission_Denied")
		testing.expect(t, bool(win32.SetFileAttributesW(FILE, win32.FILE_ATTRIBUTE_NORMAL))) // os.chmod cannot undo it
		// A program that only forbids to replace it is not noticed before the rename.
		h := win32.CreateFileW(FILE, win32.GENERIC_READ, win32.FILE_SHARE_READ | win32.FILE_SHARE_WRITE, nil, win32.OPEN_EXISTING, 0, nil)
		testing.expect(t, h != win32.INVALID_HANDLE_VALUE)
		expect_file_error(t, export.check_file(s, FILE), "")
		expect_file_error(t, export.write_file(s, FILE, {ir = true}), "cannot write " + FILE + ": Permission_Denied")
		win32.CloseHandle(h)
	}
	testing.expect_value(t, file_content(t, FILE), before)
	expect_files(t, FOLDER, "a.json", "fw.hex")
}
