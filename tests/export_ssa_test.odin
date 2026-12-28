// The SSA form of a function in the JSON (export.ssa_part) and in the answers of the website.
package tests

import "core:encoding/json"
import "core:fmt"
import "core:log"
import "core:mem/virtual"
import "core:os"
import "core:strings"
import "core:testing"
import "core:time"
import "../src/arch"
import "../src/export"
import "../src/facts"
import "../src/functions"
import "../src/ir"
import "../src/session"
import "../src/ssa"
import "../src/web"

@(private = "file")
open_updated :: proc(t: ^testing.T, binary: []u8, loc := #caller_location) -> ^session.Session {
	s, err := session.open({binary = binary})
	defer session.error_destroy(&err)
	if !testing.expectf(t, s != nil, "open failed: %s", err.text, loc = loc) do return nil
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None, loc = loc)
	return s
}

@(private = "file")
ssa_json :: proc(t: ^testing.T, s: ^session.Session, entry: u64, detail: ssa.Detail, loc := #caller_location) -> (text: string, form: json.Value) {
	part, part_err := export.ssa_part(s, entry, detail, context.temp_allocator)
	testing.expectf(t, part_err == .None, "0x%04x: %v", entry, part_err, loc = loc)
	sb := strings.builder_make(context.temp_allocator)
	err := export.write(&sb, part)
	testing.expectf(t, err == nil, "write: %v", err, loc = loc)
	return strings.to_string(sb), json_field(read_json(t, sb.buf[:], loc), "ssa")
}

// What -ssa prints for each function, without the line of the function. By entry, as the list of functions.
cli_ssa_texts :: proc(t: ^testing.T, s: ^session.Session, detail: ssa.Detail, loc := #caller_location) -> []string {
	sb := strings.builder_make(context.temp_allocator)
	err := session.write_ssa(&sb, s, detail)
	defer session.error_destroy(&err)
	testing.expectf(t, err.kind == .None, "%s", err.text, loc = loc)
	out := strings.split(strings.to_string(sb), "\n; function ", context.temp_allocator)[1:]
	for &text in out {
		_, _, text = strings.partition(text, "\n")
	}
	return out
}

// Looks only at the JSON: every number leads somewhere, and what is said twice agrees.
@(private = "file")
expect_sound_ssa :: proc(t: ^testing.T, form: json.Value, loc := #caller_location) {
	blocks, values := json_list(json_field(form, "blocks")), json_list(json_field(form, "values"))
	testing.expect(t, json_is_null(form, "error") && len(blocks) > 0, "no form", loc = loc)
	named := make([]int, len(values), context.temp_allocator)
	defined := make([]bool, len(values), context.temp_allocator)
	next := 0 // the values are in the order of the text
	for b, i in blocks {
		testing.expect_value(t, json_count(b, "number"), i, loc = loc)
		// Each edge from both ends.
		for list, k in ([?]string{"successors", "predecessors"}) {
			other := k == 0 ? "predecessors" : "successors"
			for item in json_list(json_field(b, list)) {
				to := int(item.(json.Integer))
				if !testing.expect(t, to >= 0 && to < len(blocks), "no such block", loc = loc) do return
				testing.expect_value(t, count_of(json_field(blocks[to], other), i), count_of(json_field(b, list), to), loc = loc)
			}
		}
		for l, k in json_list(json_field(b, "lines")) {
			first := -1
			for p in json_list(json_field(l, "pieces")) {
				object := p.(json.Object) or_continue
				if "block" in object {
					testing.expect_value(t, json_text(p, "text"), fmt.tprintf("b%d", json_count(p, "block")), loc = loc)
					testing.expect(t, json_count(p, "block") < len(blocks), "no such block", loc = loc)
					continue
				}
				id := json_count(p, "value")
				if !testing.expect(t, "value" in object && id < len(values), "no such value", loc = loc) do return
				if first < 0 do first = id
				if named[id] == 0 {
					testing.expect_value(t, id, next, loc = loc)
					next += 1
				}
				named[id] += 1
				name, kind := json_text(values[id], "name"), json_text(values[id], "kind")
				testing.expectf(t, json_text(p, "text") == name || kind == "Const", "%s is called %s", name, json_text(p, "text"), loc = loc)
			}
			if json_is_null(l, "value") do continue
			id := json_count(l, "value")
			testing.expect_value(t, first, id, loc = loc)
			testing.expect(t, !defined[id], "defined twice", loc = loc)
			defined[id] = true
			at := json_field(values[id], "defined")
			testing.expect(t, json_count(at, "block") == i && json_count(at, "line") == k, "another line defines it", loc = loc)
		}
	}
	testing.expect_value(t, next, len(values), loc = loc)
	names := make(map[string]bool, context.temp_allocator)
	for v, i in values {
		name, kind := json_text(v, "name"), json_text(v, "kind")
		has_line := !json_is_null(v, "defined")
		testing.expect_value(t, json_count(v, "uses"), named[i] - int(has_line), loc = loc)
		testing.expectf(t, defined[i] || kind == "Const" || kind == "Entry", "%s is not defined", name, loc = loc)
		testing.expectf(t, kind != "Const" || !has_line, "a line defines %s", name, loc = loc)
		testing.expectf(t, json_is_null(v, "bits") != json_is_null(v, "space"), "%s: bits or a space", name, loc = loc)
		// Constants of two widths can have one name.
		testing.expectf(t, kind == "Const" || name not_in names, "two values are called %s", name, loc = loc)
		names[name] = true
		last := -1
		for text in json_texts(json_field(v, "instructions")) {
			addr := int(parse_addr(text))
			testing.expectf(t, addr > last, "%s: instructions are not in order", name, loc = loc)
			last = addr
		}
	}
}

// The operations as data against the function itself. Which value has which index is taken from the text; the
// lines without a value of their own are the effects of the block, in their order.
@(private = "file")
expect_same_ops :: proc(t: ^testing.T, f: ^ssa.Function, form: json.Value, detail: ssa.Detail, loc := #caller_location) {
	text, err := ssa.function_text(f, detail, context.temp_allocator)
	testing.expect_value(t, err, nil, loc = loc)
	blocks := json_list(json_field(form, "blocks"))
	id_of := make([]ssa.Value_Id, len(json_list(json_field(form, "values"))), context.temp_allocator)
	for b, i in blocks do for l, k in json_list(json_field(b, "lines")) {
		in_text := text.lines[int(text.blocks[i].first) + k]
		for p, n in json_list(json_field(l, "pieces")) {
			if object, _ := p.(json.Object); "value" in object do id_of[json_count(p, "value")] = ssa.Value_Id(text.pieces[int(in_text.first) + n].ref)
		}
	}
	value_at :: proc(ids: []ssa.Value_Id, index: json.Value) -> ssa.Value_Id {
		n, is_index := index.(json.Integer)
		return is_index && n >= 0 && int(n) < len(ids) ? ids[n] : ssa.NO_VALUE
	}

	line_of := make(map[[2]int]ssa.Value_Id, context.temp_allocator)
	for b, i in blocks {
		b_of_f := &f.blocks[i]
		effects := make([dynamic]ssa.Value_Id, context.temp_allocator)
		for id in b_of_f.values {
			v := &f.values[id]
			#partial switch v.kind {
			case .Call, .Intrinsic, .Ordered_Write: append(&effects, id)
			case .Op: if v.code == .Store do append(&effects, id)
			}
		}
		lines := json_list(json_field(b, "lines"))
		for l, k in lines {
			is_end := k == len(lines) - 1
			// Only lines of shared code have a site, and that is the jump at the end of the block.
			_, has_site := l.(json.Object)["site"]
			own_addr := !has_site || (json_address(l, "site") == b_of_f.term.addr && b_of_f.term.through != nil && !is_end)
			testing.expect(t, own_addr && has_site == (text.lines[int(text.blocks[i].first) + k].site != nil), "another site", loc = loc)
			if k == 0 || (i == 0 && k == 1 && detail == .Complete) {
				testing.expect(t, json_is_null(l, "op"), "an operation in a line without one", loc = loc)
				continue
			}
			op := json_field(l, "op")
			object, is_object := op.(json.Object)
			if !testing.expect(t, is_object, "a line without an operation", loc = loc) do return
			kind := json_text(op, "kind")

			// What the function says.
			want_kind: string
			want: []ssa.Value_Id
			has_state := false
			offset, bits: Maybe(int)
			reg, space, intrinsic: string
			if is_end {
				term := &b_of_f.term
				want = term.args
				has_state = term.kind == .Exit
				want_kind = has_state ? fmt.tprint(term.exit) : fmt.tprint(term.kind)
				testing.expect_value(t, "cases" in object, term.kind == .Switch, loc = loc)
				through, any_through := term.through.?
				testing.expect(t, ("through" in object) == any_through && (!any_through || json_address(op, "through") == through), "another way", loc = loc)
				cases := json_texts(json_field(op, "cases"))
				testing.expect_value(t, len(cases), len(term.cases), loc = loc)
				for c, n in cases do testing.expect_value(t, parse_addr(c), term.cases[n], loc = loc)
			} else {
				id := value_at(id_of, json_field(l, "value"))
				switch kind {
				case "Store", "Call", "Intrinsic", "Ordered_Write":
					if !testing.expect(t, len(effects) > 0, "an effect too many", loc = loc) do return
					defined := id
					id = effects[0]
					ordered_remove(&effects, 0)
					testing.expect(t, defined == ssa.NO_VALUE || defined == id || ssa.args(f, defined)[0] == id, "the line defines another value", loc = loc)
				}
				if !testing.expect(t, id != ssa.NO_VALUE, "a line for no value", loc = loc) do return
				line_of[{i, k}] = id
				v := &f.values[id]
				want = ssa.args(f, id)
				want_kind = v.kind == .Op ? fmt.tprint(v.code) : fmt.tprint(v.kind)
				#partial switch v.kind {
				case .Op:
					#partial switch v.code {
					case .Load, .Store: space = f.arch.spaces[v.space].name
					case .Extract:      offset, bits = int(v.imm), int(v.bits)
					case .Carry:        bits = int(v.imm)
					}
				case .Call:
					has_state = true
				case .Intrinsic:
					intrinsic = f.arch.intrinsics[v.imm]
				case .Ordered_Write:
					reg = f.arch.registers[f.vars[v.imm].reg].name
					if "offset" in object {
						// The Extract is not named, but what it is made from.
						extract := &f.values[want[0]]
						testing.expect(t, detail == .Short && extract.kind == .Op && extract.code == .Extract, "only an Extract can be in the line", loc = loc)
						offset, bits = int(extract.imm), int(extract.bits)
						inner := make([]ssa.Value_Id, len(want), context.temp_allocator)
						copy(inner, want)
						inner[0] = ssa.args(f, want[0])[0]
						want = inner
					}
				case .Result:
					reg, space = variable_names(f, int(v.imm))
					at := json_field(op, "result_of")
					testing.expect(t, line_of[{json_count(at, "block"), json_count(at, "line")}] == want[0], "the result of something else", loc = loc)
					want = nil
				}
				testing.expect_value(t, "result_of" in object, v.kind == .Result, loc = loc)
			}
			testing.expect_value(t, kind, want_kind, loc = loc)
			testing.expect_value(t, json_text(op, "reg"), reg, loc = loc)
			testing.expect_value(t, json_text(op, "space"), space, loc = loc)
			testing.expect_value(t, json_text(op, "intrinsic"), intrinsic, loc = loc)
			for n, name in ([2]Maybe(int){offset, bits}) {
				field := name == 0 ? "offset" : "bits"
				number, has := n.?
				testing.expect(t, (field in object) == has && json_count(op, field) == number, "another constant", loc = loc)
			}

			// The arguments, and that the line names just these in this order.
			named := make([dynamic]ssa.Value_Id, context.temp_allocator)
			for p in json_list(json_field(l, "pieces")) {
				if piece, _ := p.(json.Object); "value" in piece do append(&named, value_at(id_of, json_field(p, "value")))
			}
			if !json_is_null(l, "value") do ordered_remove(&named, 0)
			args := json_list(json_field(op, "args"))
			if !testing.expect_value(t, len(args), has_state ? 1 : len(want), loc = loc) do return
			shown := 0
			expect_next :: proc(t: ^testing.T, named: []ssa.Value_Id, shown: ^int, got, want: ssa.Value_Id, loc := #caller_location) {
				testing.expect_value(t, got, want, loc = loc)
				testing.expect(t, shown^ < len(named) && named[shown^] == got, "the line names something else", loc = loc)
				shown^ += 1
			}
			for arg, n in args {
				if _, is_null := arg.(json.Null); is_null {
					is_target := is_end && b_of_f.term.exit == .Return
					testing.expect(t, detail == .Short && (is_target || f.values[want[n]].type == .Memory), "an argument is not there", loc = loc)
					continue
				}
				expect_next(t, named[:], &shown, value_at(id_of, arg), want[n], loc)
			}
			testing.expect_value(t, "state" in object, has_state, loc = loc)
			var := 0
			for item in json_list(json_field(op, "state")) {
				for var < len(want) - 1 {
					state_reg, state_space := variable_names(f, var)
					if json_text(item, "reg") == state_reg && json_text(item, "space") == state_space do break
					var += 1
				}
				if !testing.expect(t, var < len(want) - 1, "the state has no such variable, or another order", loc = loc) do return
				expect_next(t, named[:], &shown, value_at(id_of, json_field(item, "value")), want[1 + var], loc)
				var += 1
			}
			testing.expect_value(t, shown, len(named), loc = loc)
			testing.expect_value(t, json_count(op, "left_out"), len(want) - shown, loc = loc)
			testing.expect_value(t, "left_out" in object, len(want) > shown, loc = loc)
			testing.expect(t, detail == .Short || shown == len(want), "the complete text leaves something out", loc = loc)
		}
		testing.expect(t, len(effects) == 0, "an effect has no line", loc = loc)
	}
}

@(private = "file")
variable_names :: proc(f: ^ssa.Function, var: int) -> (reg, space: string) {
	v := f.vars[var]
	if v.reg != arch.REG_NONE do return f.arch.registers[v.reg].name, ""
	return "", f.arch.spaces[v.space].name
}

@(private = "file")
count_of :: proc(list: json.Value, n: int) -> (count: int) {
	for item in json_list(list) do count += int(item.(json.Integer) == json.Integer(n))
	return
}

@(private = "file")
parse_addr :: proc(text: string) -> u64 {
	object := make(json.Object, context.temp_allocator)
	object["addr"] = text
	return json_address(object, "addr")
}

// Every function, short and complete, as the command line prints it.
@(private = "file")
expect_cli_texts :: proc(t: ^testing.T, name: string, binary: []u8) -> (count: int) {
	s := open_updated(t, binary)
	if s == nil do return
	defer session.close(s)
	for detail in ssa.Detail {
		texts: virtual.Arena
		defer virtual.arena_destroy(&texts)
		want: []string
		{
			context.temp_allocator = virtual.arena_allocator(&texts)
			want = cli_ssa_texts(t, s, detail)
		}
		if !testing.expect_value(t, len(want), len(s.analysis.fns.list)) do return
		for fn, i in s.analysis.fns.list {
			scratch: virtual.Arena
			defer virtual.arena_destroy(&scratch)
			context.temp_allocator = virtual.arena_allocator(&scratch)
			_, form := ssa_json(t, s, fn.entry, detail)
			testing.expect_value(t, json_address(form, "entry"), fn.entry)
			testing.expectf(t, json_ssa_text(form) == want[i], "%s: 0x%04x differs, %v", name, fn.entry, detail)
			expect_sound_ssa(t, form)
			f, err := session.function_ssa(s, fn.entry)
			defer session.error_destroy(&err)
			if testing.expect(t, f != nil) do expect_same_ops(t, f, form, detail)
			count += 1
		}
	}
	return
}

@(test)
export_ssa_shows_what_the_cli_shows :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 120 * time.Second)
	media := MEDIA_UNIT_FW
	testing.expect_value(t, expect_cli_texts(t, "fibrec.elf", #load("../workingdir/fibrec.elf")), 2 * 12)
	testing.expect_value(t, expect_cli_texts(t, "media_unit_fw.hex", transmute([]u8)media), 2 * 199)
	testing.expect(t, expect_cli_texts(t, "two switches", two_switches(t, TWO_SWITCHES_328)) > 0)
	if !os.is_dir(CORPUS_OUT) {
		log.infof("skipped the corpus: %s is absent; build it with corpus/build.sh (Linux or WSL)", CORPUS_OUT)
		return
	}
	for program in ([?]string{"loops", "structs", "switch_dense"}) {
		path := corpus_output_path(.Atmega328p, program, "Os", "elf")
		defer delete(path)
		data := corpus_read(t, path) or_continue
		defer delete(data)
		testing.expect(t, expect_cli_texts(t, path, transmute([]u8)data) > 10)
	}
}

// 0x00: out SREG, r24; 0x02: dec r24; 0x04: brne 0x00; 0x06: ret
@(private = "file")
LOOP := [?]u16{0xBF8F, 0x958A, 0xF7E9, 0x9508}

// Checked by hand.
@(private = "file")
LOOP_JSON :: `{"ssa":{"entry":"0x0000","error":null,"blocks":[
	{"number":0,"kind":"Entry","addr":"0x0000","predecessors":[],"successors":[1],"lines":[
		{"addr":null,"value":null,"pieces":[{"text":"b0","block":0},":  0x0000"],"op":null},
		{"addr":null,"value":null,"pieces":["  goto ",{"text":"b1","block":1}],"op":{"kind":"Goto","args":[]}}
	]},
	{"number":1,"kind":"Code","addr":"0x0000","predecessors":[0,1],"successors":[1,2],"lines":[
		{"addr":null,"value":null,"pieces":[{"text":"b1","block":1},":  0x0000  from ",{"text":"b0","block":0},", ",{"text":"b1","block":1}],"op":null},
		{"addr":null,"value":0,"pieces":["  ",{"text":"r24.1","value":0}," = phi  ",{"text":"b0","block":0},": ",{"text":"r24.0","value":1},", ",{"text":"b1","block":1},": ",{"text":"r24.2","value":2}],"op":{"kind":"Phi","args":[1,2]}},
		{"addr":"0x0000","value":3,"pieces":["  set ",{"text":"if.1","value":3}," = ",{"text":"r24.1","value":0},"[7:1]"],"op":{"kind":"Ordered_Write","args":[0,null,null],"left_out":2,"offset":7,"bits":1,"reg":"if"}},
		{"addr":"0x0002","value":2,"pieces":["  ",{"text":"r24.2","value":2}," = sub ",{"text":"r24.1","value":0},", ",{"text":"0x1","value":4}],"op":{"kind":"Sub","args":[0,4]}},
		{"addr":"0x0002","value":5,"pieces":["  ",{"text":"zf.1","value":5},"  = eq ",{"text":"r24.2","value":2},", ",{"text":"0x0","value":6}],"op":{"kind":"Eq","args":[2,6]}},
		{"addr":"0x0004","value":7,"pieces":["  ",{"text":"t1","value":7},"    = not ",{"text":"zf.1","value":5}],"op":{"kind":"Not","args":[5]}},
		{"addr":"0x0004","value":null,"pieces":["  if ",{"text":"t1","value":7}," goto ",{"text":"b1","block":1}," else ",{"text":"b2","block":2}],"op":{"kind":"Branch","args":[7]}}
	]},
	{"number":2,"kind":"Code","addr":"0x0006","predecessors":[1],"successors":[],"lines":[
		{"addr":null,"value":null,"pieces":[{"text":"b2","block":2},":  0x0006  from ",{"text":"b1","block":1}],"op":null},
		{"addr":"0x0006","value":null,"pieces":["  return  r24 = ",{"text":"r24.2","value":2},", ..."],"op":{"kind":"Return","args":[null],"state":[{"reg":"r24","value":2}],"left_out":45}}
	]}
],"values":[
	{"name":"r24.1","kind":"Phi","reg":"r24","space":null,"bits":8,"instructions":[],"uses":2,"defined":{"block":1,"line":1}},
	{"name":"r24.0","kind":"Entry","reg":"r24","space":null,"bits":8,"instructions":[],"uses":1,"defined":null},
	{"name":"r24.2","kind":"Op","reg":"r24","space":null,"bits":8,"instructions":["0x0002"],"uses":3,"defined":{"block":1,"line":3}},
	{"name":"if.1","kind":"Result","reg":"if","space":null,"bits":1,"instructions":["0x0000"],"uses":0,"defined":{"block":1,"line":2}},
	{"name":"0x1","kind":"Const","reg":null,"space":null,"bits":8,"instructions":[],"uses":1,"defined":null},
	{"name":"zf.1","kind":"Op","reg":"zf","space":null,"bits":1,"instructions":["0x0002"],"uses":1,"defined":{"block":1,"line":4}},
	{"name":"0x0","kind":"Const","reg":null,"space":null,"bits":8,"instructions":[],"uses":1,"defined":null},
	{"name":"t1","kind":"Op","reg":null,"space":null,"bits":1,"instructions":["0x0004"],"uses":1,"defined":{"block":1,"line":5}}
]}}`

@(private = "file")
value_named :: proc(form: json.Value, name: string) -> json.Value {
	for v in json_list(json_field(form, "values")) do if json_text(v, "name") == name do return v
	return nil
}

@(test)
export_ssa_document :: proc(t: ^testing.T) {
	s := open_updated(t, make_hex(LOOP[:]))
	if s == nil do return
	defer session.close(s)
	got, _ := ssa_json(t, s, 0, .Short)
	want := strings.builder_make(context.temp_allocator)
	for c in transmute([]u8)string(LOOP_JSON) do if c != '\n' && c != '\r' && c != '\t' do strings.write_byte(&want, c)
	strings.write_byte(&want, '\n')
	testing.expectf(t, got == strings.to_string(want), "got  %s\nwant %s", got, strings.to_string(want))

	// Only the complete text has a line for the values at the entry, and memory.
	_, form := ssa_json(t, s, 0, .Complete)
	at := json_field(value_named(form, "r24.0"), "defined")
	testing.expect(t, json_count(at, "line") == 1 && !json_is_null(value_named(form, "r24.0"), "defined"), "no line for the entry")
	memory := value_named(form, "dmem.0")
	testing.expect_value(t, json_text(memory, "space"), "dmem")
	testing.expect(t, json_is_null(memory, "bits") && json_is_null(memory, "reg"))
	again, _ := ssa_json(t, s, 0, .Short)
	testing.expect(t, again == got, "the second answer differs")

	_, err := export.ssa_part(s, 2, .Short, context.temp_allocator)
	testing.expect_value(t, err, export.Ssa_Part_Error.No_Function)
}

// The operations that LOOP has not, checked by hand.
@(test)
export_ssa_operations :: proc(t: ^testing.T) {
	s := open_updated(t, make_hex({
		0x95A8, // 0x00: wdr
		0xD003, // 0x02: rcall 0x0a
		0x9409, // 0x04: ijmp
		0x9508, // 0x06: ret
		0x9508, // 0x08: ret
		0x9100, 0x0100, // 0x0a: lds r16, 0x0100
		0x9508, // 0x0e: ret
	}))
	if s == nil do return
	defer session.close(s)
	targets := [?]u64{6, 8}
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Jump_Targets, facts.code(4)), facts.Targets{addrs = targets[:]}), facts.Error.None)
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	f, err := session.function_ssa(s, 0)
	defer session.error_destroy(&err)
	if !testing.expect(t, f != nil) do return
	for detail in ssa.Detail {
		_, form := ssa_json(t, s, 0, detail)
		expect_sound_ssa(t, form)
		expect_same_ops(t, f, form, detail)
		seen: bit_set[Seen]
		for b in json_list(json_field(form, "blocks")) do for l, k in json_list(json_field(b, "lines")) {
			op := json_field(l, "op")
			switch json_text(op, "kind") {
			case "Intrinsic":
				seen += {.Intrinsic}
				testing.expect_value(t, json_text(op, "intrinsic"), "wdr")
				testing.expect_value(t, json_count(op, "left_out"), detail == .Short ? 2 : 0)
			case "Call":
				seen += {.Call}
				target := json_list(json_field(op, "args"))[0].(json.Integer)
				testing.expect_value(t, json_text(json_list(json_field(form, "values"))[target], "name"), "0xa")
				testing.expect_value(t, len(json_list(json_field(op, "state"))), detail == .Short ? 1 : len(f.vars))
			case "Result":
				if json_text(op, "reg") != "r30" do continue
				seen += {.Result}
				at := json_field(op, "result_of")
				testing.expect(t, json_count(at, "line") < k)
			case "Switch":
				seen += {.Switch}
				testing.expect_value(t, fmt.tprint(json_texts(json_field(op, "cases"))), `["0x0006", "0x0008"]`)
				testing.expect_value(t, len(json_list(json_field(b, "successors"))), 3) // and any other address
			}
		}
		testing.expect_value(t, seen, ~bit_set[Seen]{})
	}
}

@(private = "file")
Seen :: enum {
	Intrinsic,
	Call,
	Result,
	Switch,
}

@(private = "file")
end_of :: proc(form: json.Value, block: int) -> json.Value {
	lines := json_list(json_field(json_list(json_field(form, "blocks"))[block], "lines"))
	return json_field(lines[len(lines) - 1], "op")
}

@(test)
export_ssa_not_lifted :: proc(t: ^testing.T) {
	s := open_updated(t, make_hex({0x958A, 0xFFFF, 0x9508})) // 0x00: dec r24; 0x02: no instruction; 0x04: ret
	if s == nil do return
	defer session.close(s)
	f, err := session.function_ssa(s, 0)
	defer session.error_destroy(&err)
	if !testing.expect(t, f != nil) do return
	for detail in ssa.Detail {
		_, form := ssa_json(t, s, 0, detail)
		expect_sound_ssa(t, form)
		expect_same_ops(t, f, form, detail)
		found := 0
		for b, i in json_list(json_field(form, "blocks")) {
			op := end_of(form, i)
			if json_text(op, "kind") != "Not_Lifted" do continue
			found += 1
			testing.expect_value(t, len(json_list(json_field(b, "successors"))), 0)
			args := json_list(json_field(op, "args"))
			if !testing.expect_value(t, len(args), 1) do return
			target, is_index := args[0].(json.Integer)
			if !testing.expect(t, is_index, "no address") do return
			testing.expect_value(t, json_text(json_list(json_field(form, "values"))[target], "name"), "0x2")
			testing.expect_value(t, len(json_list(json_field(op, "state"))), detail == .Short ? 1 : len(f.vars)) // r24
		}
		testing.expect_value(t, found, 1)
	}
}

// Both ways of a branch go to the next instruction: two edges between the same blocks.
@(test)
export_ssa_doubled_edge :: proc(t: ^testing.T) {
	s := open_updated(t, make_hex({0x958A, 0xF401, 0x958A, 0x9508})) // 0x00: dec r24; 0x02: brne 0x04; 0x04: dec r24; 0x06: ret
	if s == nil do return
	defer session.close(s)
	f, err := session.function_ssa(s, 0)
	defer session.error_destroy(&err)
	if !testing.expect(t, f != nil) do return
	for detail in ssa.Detail {
		_, form := ssa_json(t, s, 0, detail)
		expect_sound_ssa(t, form)
		expect_same_ops(t, f, form, detail)
		blocks := json_list(json_field(form, "blocks"))
		if !testing.expect_value(t, len(blocks), 2) do return
		testing.expect_value(t, json_text(end_of(form, 0), "kind"), "Branch")
		testing.expect_value(t, fmt.tprint(json_field(blocks[0], "successors")), "[1, 1]")
		testing.expect_value(t, fmt.tprint(json_field(blocks[1], "predecessors")), "[0, 0]")
	}
}

// Later phases simplify the form, which moves the origins from value to value.
@(test)
export_ssa_after_a_replace :: proc(t: ^testing.T) {
	s := open_updated(t, make_hex(LOOP[:]))
	if s == nil do return
	defer session.close(s)
	f, err := session.function_ssa(s, 0)
	defer session.error_destroy(&err)
	if !testing.expect(t, f != nil) do return
	flag, negated := ssa.NO_VALUE, ssa.NO_VALUE
	for v, i in f.values {
		if v.kind != .Op do continue
		if v.code == .Eq do flag = ssa.Value_Id(i)
		if v.code == .Not && v.addr == 4 do negated = ssa.Value_Id(i)
	}
	// "not zf.1" is always 1, and that is what the branch uses.
	testing.expect_value(t, ssa.replace(f, negated, ssa.constant(f, 1, 1)), ssa.Replace_Error.None)
	testing.expect_value(t, ssa.validate(f).kind, ssa.Invalid_Kind.None)
	for detail in ssa.Detail {
		_, form := ssa_json(t, s, 0, detail)
		expect_sound_ssa(t, form)
		expect_same_ops(t, f, form, detail)
		testing.expect(t, value_named(form, "t1") == nil || detail == .Complete)
		found := false
		for v in json_list(json_field(form, "values")) {
			if json_text(v, "kind") != "Const" || json_text(v, "name") != "0x1" || json_count(v, "bits") != 1 do continue
			found = true
			// The constant comes from the instruction now, but still no line defines it.
			testing.expect_value(t, fmt.tprint(json_texts(json_field(v, "instructions"))), `["0x0004"]`)
			testing.expect(t, json_is_null(v, "defined"))
		}
		testing.expect(t, found, "the constant is not there")
	}

	// A value that stays without its origins still comes from its own instruction.
	f.meta[flag].origins = 0
	_, form := ssa_json(t, s, 0, .Complete)
	found := false
	for l in json_list(json_field(json_list(json_field(form, "blocks"))[1], "lines")) {
		if pieces := json_list(json_field(l, "pieces")); len(pieces) < 3 || !strings.has_suffix(pieces[2].(json.String) or_else "", "= eq ") do continue
		found = true
		value := json_list(json_field(form, "values"))[json_count(l, "value")]
		testing.expect_value(t, fmt.tprint(json_texts(json_field(value, "instructions"))), `["0x0002"]`)
	}
	testing.expect(t, found, "the value is not there")
}

// A bit that something else uses as well has a line of its own, and the ordered write names it.
@(test)
export_ssa_ordered_write_of_a_shared_bit :: proc(t: ^testing.T) {
	s := open_updated(t, make_hex({0xBF8F, 0xF00F, 0x958A, 0x9508})) // 0x00: out SREG, r24; 0x02: brie 0x06; 0x04: dec r24; 0x06: ret
	if s == nil do return
	defer session.close(s)
	f, err := session.function_ssa(s, 0)
	defer session.error_destroy(&err)
	if !testing.expect(t, f != nil) do return
	write := ssa.NO_VALUE
	for v, i in f.values do if v.kind == .Ordered_Write do write = ssa.Value_Id(i)
	if !testing.expect(t, write != ssa.NO_VALUE) do return
	bit, result := ssa.args(f, write)[0], ssa.NO_VALUE
	for v, i in f.values do if v.kind == .Result && v.type == .Bits && ssa.args(f, ssa.Value_Id(i))[0] == write do result = ssa.Value_Id(i)
	testing.expect(t, f.values[bit].code == .Extract && f.uses[f.values[bit].users].next == 0, "the bit is shared already")

	for shared in ([?]bool{false, true}) {
		if shared {
			// The branch uses the bit itself then, not what the register holds after the write.
			testing.expect_value(t, ssa.replace(f, result, bit), ssa.Replace_Error.None)
			testing.expect_value(t, ssa.validate(f).kind, ssa.Invalid_Kind.None)
		}
		for detail in ssa.Detail {
			_, form := ssa_json(t, s, 0, detail)
			expect_sound_ssa(t, form)
			expect_same_ops(t, f, form, detail)
			writes, extracts := 0, 0
			for l in json_list(json_field(json_list(json_field(form, "blocks"))[0], "lines")) {
				op := json_field(l, "op")
				switch json_text(op, "kind") {
				case "Ordered_Write":
					writes += 1
					testing.expect_value(t, "offset" in op.(json.Object), detail == .Short && !shared)
				case "Extract":
					extracts += int(json_count(op, "offset") == 7)
				}
			}
			testing.expect_value(t, writes, 1)
			testing.expect_value(t, extracts, detail == .Complete || shared ? 1 : 0)
		}
	}
}

// The instructions of the value called `name` in the complete text.
@(private = "file")
instructions_of :: proc(t: ^testing.T, s: ^session.Session, name: string, bits: int, loc := #caller_location) -> string {
	_, form := ssa_json(t, s, 0, .Complete, loc)
	expect_sound_ssa(t, form, loc)
	for v in json_list(json_field(form, "values")) {
		if json_text(v, "name") != name || json_is_null(v, "bits") || json_count(v, "bits") != bits do continue
		return fmt.tprint(json_texts(json_field(v, "instructions")))
	}
	testing.expectf(t, false, "there is no %s", name, loc = loc)
	return ""
}

// The origins come in any order, and several of one instruction. The entry value has one of the builder, which
// is no instruction.
@(test)
export_ssa_instructions_of_what_replaced_others :: proc(t: ^testing.T) {
	s := open_updated(t, make_hex({0x7F8F, 0x7F8F, 0x9508})) // 0x00: andi r24, 0xff; 0x02: andi r24, 0xff; 0x04: ret
	if s == nil do return
	defer session.close(s)
	f, err := session.function_ssa(s, 0)
	defer session.error_destroy(&err)
	if !testing.expect(t, f != nil) do return
	entry := ssa.NO_VALUE
	ands := make([dynamic]ssa.Value_Id, context.temp_allocator)
	flags := make([dynamic]ssa.Value_Id, context.temp_allocator)
	for v, i in f.values {
		if v.kind == .Entry && v.reg != arch.REG_NONE && f.arch.registers[v.reg].name == "r24" do entry = ssa.Value_Id(i)
		if v.kind == .Op && v.code == .And && v.bits == 8 do append(&ands, ssa.Value_Id(i))
		if v.kind == .Op && v.bits == 1 do append(&flags, ssa.Value_Id(i))
	}
	if !testing.expect(t, entry != ssa.NO_VALUE && len(ands) == 2 && f.values[ands[0]].addr == 0 && f.values[ands[1]].addr == 2) do return

	testing.expect_value(t, instructions_of(t, s, "r24.0", 8), `[]`)
	testing.expect_value(t, ssa.replace(f, ands[0], entry), ssa.Replace_Error.None)
	testing.expect_value(t, instructions_of(t, s, "r24.0", 8), `["0x0000"]`) // the instruction at the entry, a real one
	testing.expect_value(t, ssa.replace(f, ands[1], entry), ssa.Replace_Error.None)
	testing.expect_value(t, instructions_of(t, s, "r24.0", 8), `["0x0000", "0x0002"]`)

	// All flags are given the same value, the lower address first.
	count: [2]int
	zero := ssa.constant(f, 0, 1)
	for id in flags {
		addr := f.values[id].addr
		if !testing.expect(t, addr == 0 || (addr == 2 && count[0] > 0)) do return
		count[addr / 2] += 1
		testing.expect_value(t, ssa.replace(f, id, zero), ssa.Replace_Error.None)
	}
	testing.expect(t, count[0] > 1 && count[1] > 1, "no instruction is there twice, so this tests little")
	testing.expect_value(t, ssa.validate(f).kind, ssa.Invalid_Kind.None)
	testing.expect_value(t, instructions_of(t, s, "0x0", 1), `["0x0000", "0x0002"]`)
}

@(private = "file")
own_request :: proc(target: string) -> web.Request {
	@(static, rodata) hosts := [?]string{"127.0.0.1:8017"}
	return {method = "GET", target = target, hosts = hosts[:]}
}

@(private = "file")
ask :: proc(t: ^testing.T, a: ^web.App, target: string, status := 200, loc := #caller_location) -> string {
	r := web.respond(a, own_request(target), context.temp_allocator)
	testing.expectf(t, r.status == status, "%s: status %d", target, r.status, loc = loc)
	return string(r.body)
}

@(test)
web_ssa :: proc(t: ^testing.T) {
	at_start := ssa.live_functions
	s := open_updated(t, make_hex({
		0xC001, // 0x00: rjmp 0x04
		0x9508, // 0x02: ret
		0x958A, // 0x04: dec r24
		0x9508, // 0x06: ret
	}))
	if s == nil do return
	defer session.close(s)
	a := web.App{session = s, state = 5, port = 8017}
	URL :: "/api/ssa?entry=0x0000"
	PREFIX :: `{"holodec_export":1,"state":5,`
	short, _ := ssa_json(t, s, 0, .Short)
	complete, _ := ssa_json(t, s, 0, .Complete)
	testing.expect(t, short != complete)
	for c in ([?][2]string{{URL, short}, {URL + "&detail=short", short}, {URL + "&detail=complete", complete}, {"/api/ssa?detail=complete&entry=0x0", complete}}) {
		testing.expect_value(t, ask(t, &a, c[0]), fmt.tprintf("%s%s", PREFIX, c[1][1:]))
	}
	testing.expect_value(t, len(s.ssa_forms), 1)
	ask(t, &a, "/api/ssa?entry=0x0002", 404)
	testing.expect_value(t, len(s.ssa_forms), 1)

	// As an entry of its own, 0x04 is a tail call. An update that changes the function drops the form, and the answer is that of the new function.
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Function_Entry, facts.code(4)), facts.Entry_Info{is_entry = true}), facts.Error.None)
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	testing.expect_value(t, len(s.ssa_forms), 0)
	testing.expect_value(t, ssa.live_functions, at_start)
	after := ask(t, &a, URL)
	want, _ := ssa_json(t, s, 0, .Short)
	testing.expect(t, after == fmt.tprintf("%s%s", PREFIX, want[1:]) && want != short, "the old form is still shown")

	// Without a form the answer says why, nothing half-built stays, and the next one tries again.
	testing.expect_value(t, session.remove_fact(s, facts.make_key(.Function_Entry, facts.code(4))), facts.Error.None)
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	ops := s.code.ops[s.code.instrs[s.code.by_addr[4]].first_op:]
	saved := ops[0]
	ops[0] = ir.Op{code = .Invalid}
	for detail in ([?]string{"", "&detail=complete"}) {
		testing.expect_value(t, ask(t, &a, fmt.tprintf("%s%s", URL, detail)),
			PREFIX + `"ssa":{"entry":"0x0000","error":"no SSA form of the function at 0x0000: the instruction at 0x0004 has an invalid operation","blocks":null,"values":null}}` + "\n")
		testing.expect_value(t, len(s.ssa_forms), 0)
		testing.expect_value(t, ssa.live_functions, at_start)
	}
	ops[0] = saved
	testing.expect_value(t, ask(t, &a, URL), fmt.tprintf("%s%s", PREFIX, short[1:]))
	free_all(context.temp_allocator)
}

// It says nothing about the function, so it must not look like the answer for one without an SSA form.
@(test)
web_ssa_out_of_memory :: proc(t: ^testing.T) {
	at_start := ssa.live_functions
	s := open_updated(t, make_hex(LOOP[:]))
	if s == nil do return
	full := Failing_Allocator{backing = s.allocator}
	defer session.close(s)
	a := web.App{session = s, state = 1, port = 8017}
	URL :: "/api/ssa?entry=0x0000"

	// The session cannot keep the form.
	s.allocator = {failing_allocator_proc, &full}
	full.fail_at = 1
	testing.expect_value(t, ask(t, &a, URL, 500), "out of memory\n")
	testing.expect(t, full.calls >= 1 && full.alive == 0, "nothing failed, or something is left")
	testing.expect(t, len(s.ssa_forms) == 0 && ssa.live_functions == at_start, "a form is left")
	_, form := ssa_json(t, s, 0, .Short) // the next one tries again
	testing.expect(t, json_is_null(form, "error"))
	ask(t, &a, URL)

	// There is no room for the text.
	none := Failing_Allocator{backing = context.allocator, fail_at = 1}
	_, err := export.ssa_part(s, 0, .Short, {failing_allocator_proc, &none})
	testing.expect_value(t, err, export.Ssa_Part_Error.Out_Of_Memory)
	testing.expect_value(t, none.alive, 0)
}
