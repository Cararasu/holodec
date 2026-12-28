// Reads the text of the command line back (session.write_listing without IR, and
// functions.write_functions) and brings the JSON of package export into the same form, so that tests
// can compare the two. The JSON is only looked at as JSON, not through the types of the package: that
// is what a reader of the format sees.
package tests

import "core:encoding/json"
import "core:fmt"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:testing"

// A block as the listing shows it.
Shown_Block :: struct {
	start:  string,
	label:  string,   // of a function: "main (Binary_Metadata: symbol) (Call_Target) (no return: Proven)"
	shared: []string, // the functions it belongs to, if there are several: at most 8, then "and N more"; "in no function"
	code:   []string, // "0100  rcall 0x110"
	ends:   []string, // "through 0x0200", "Jump 0x0110 (tail call)", "call 0x0110", "return", "indirect", "indirect for others", "lift failed",
	                 // "no targets"
}

// A line of -functions.
Shown_Function :: struct {
	entry, name:       string,
	blocks:            int,
	ranges:            []string, // "0x0028-0x00a6"
	calls, tail_calls: []string, // each target once
	through:           []string, // the same for the shared code that its jumps go through
	unknown_exit:      bool,
	recursive:         bool,
	recursive_with:    []string,
	no_return:         string, // "does not return (Proven: no reachable return)"
	guess:             string, // the note
}

// All of it is allocated with context.temp_allocator, here and below.
cli_listing_blocks :: proc(text: string) -> []Shown_Block {
	context.allocator = context.temp_allocator
	out := make([dynamic]Shown_Block)
	sections := strings.split(text, "\n\n")
	for section in sections[1:] { // the first one is the summary
		b: Shown_Block
		code, ends, shared: [dynamic]string
		for line in strings.split_lines(strings.trim_suffix(section, "\n")) {
			switch {
			case strings.has_prefix(line, "  -> "):
				rest := line[len("  -> "):]
				lift_failed := cut_suffix(&rest, " (runs into unliftable code)")
				indirect := cut_suffix(&rest, " (indirect target unresolved)")
				for_others := cut_suffix(&rest, " (indirect, each jump through here has its own targets)")
				is_return := cut_suffix(&rest, "return")
				if strings.has_prefix(rest, "through ") {
					colon := strings.index(rest, ": ")
					append(&ends, rest[:colon])
					rest = rest[colon + 2:]
				}
				if rest != "" do append(&ends, ..strings.split(rest, ", "))
				if is_return do append(&ends, "return")
				if indirect do append(&ends, "indirect")
				if for_others do append(&ends, "indirect for others")
				if lift_failed do append(&ends, "lift failed")
			case strings.has_prefix(line, "  "):
				append(&code, line[2:])
			case strings.has_prefix(line, "block_"):
				colon := strings.index_byte(line, ':')
				b.start = fmt.tprintf("0x%s", line[len("block_"):colon])
				if rest := line[colon + 1:]; rest != "" {
					rest = strings.trim_prefix(strings.trim_prefix(rest, "    ; "), "shared by ")
					list, _, more := strings.partition(rest, " and ")
					append(&shared, ..strings.split(list, ", "))
					if more != "" do append(&shared, fmt.tprintf("and %s", more))
				}
			case strings.contains(line, ":    ; function entry "): // with a symbol
				name, _, rest := strings.partition(line, ":    ; function entry ")
				b.label = fmt.tprintf("%s%s", name, rest[strings.index_byte(rest, ' '):])
			case strings.contains(line, ":    ; entry"):
				_, _, rest := strings.partition(line, ":    ; entry")
				b.label = rest
			}
		}
		b.code, b.ends, b.shared = code[:], ends[:], shared[:]
		append(&out, b)
	}
	return out[:]
}

cli_function_lines :: proc(text: string) -> []Shown_Function {
	context.allocator = context.temp_allocator
	out := make([dynamic]Shown_Function)
	for line in strings.split_lines(text) {
		if !strings.has_prefix(line, "; function 0x") do continue
		f: Shown_Function
		head, _, rest := strings.partition(line[len("; function "):], ": ")
		f.entry, _, f.name = strings.partition(head, " ")
		for part, i in strings.split(rest, "; ") {
			switch {
			case i == 0:
				if strings.has_prefix(part, "no blocks") {
					f.unknown_exit = true // the text says it only once, see write_functions
					continue
				}
				n, _, ranges := strings.partition(part, " ")
				f.blocks, _ = strconv.parse_int(n, 10)
				_, _, ranges = strings.partition(ranges, ", ")
				f.ranges = strings.split(ranges, ", ")
			case strings.has_prefix(part, "calls "):      f.calls = strings.split(part[len("calls "):], ", ")
			case strings.has_prefix(part, "tail calls "): f.tail_calls = strings.split(part[len("tail calls "):], ", ")
			case strings.has_prefix(part, "jumps through "): f.through = strings.split(part[len("jumps through "):], ", ")
			case part == "may continue in unknown code":  f.unknown_exit = true
			case part == "recursive":                     f.recursive = true
			case strings.has_prefix(part, "recursive (with "):
				f.recursive = true
				f.recursive_with = strings.split(part[len("recursive (with "):len(part) - 1], ", ")
			case strings.has_prefix(part, "guessed ("): f.guess = part[len("guessed ("):len(part) - 1]
			case:                                       f.no_return = part
			}
		}
		append(&out, f)
	}
	return out[:]
}

// `blocks` and `instructions` as in the listing of the JSON, `functions` with at least those that
// start at one of the blocks. An instruction is looked up where the format says that it is: at the
// start of its block, or where the one before it ends.
json_listing_blocks :: proc(t: ^testing.T, blocks, instructions, functions: json.Value, loc := #caller_location) -> []Shown_Block {
	context.allocator = context.temp_allocator
	by_addr := make(map[string]json.Value)
	for i in json_list(instructions) do by_addr[json_text(i, "addr")] = i
	by_entry := make(map[string]json.Value)
	for f in json_list(functions) do by_entry[json_text(f, "entry")] = f

	out := make([dynamic]Shown_Block)
	for block in json_list(blocks) {
		b := Shown_Block{start = json_text(block, "start")}
		if f, is_entry := by_entry[b.start]; is_entry {
			label := strings.builder_make()
			strings.write_string(&label, json_text(f, "name"))
			for r in json_list(json_field(f, "reasons")) {
				switch kind := json_text(r, "kind"); kind {
				case "Fact":
					fmt.sbprintf(&label, " (%s", json_text(r, "source"))
					if note := json_text(r, "note"); note != "" do fmt.sbprintf(&label, ": %s", note)
					strings.write_byte(&label, ')')
				case "No_Return_Fact": strings.write_string(&label, " (User: No_Return fact)")
				case:                  fmt.sbprintf(&label, " (%s)", kind)
				}
			}
			nr := json_field(f, "no_return")
			if json_flag(nr, "value") do fmt.sbprintf(&label, " (no return: %s)", json_text(nr, "source"))
			b.label = strings.to_string(label)
		}
		owners := json_texts(json_field(block, "functions"))
		if len(owners) == 0 do b.shared = slice.clone([]string{"in no function"})
		if len(owners) > 1 {
			shared := slice.clone_to_dynamic(owners[:min(8, len(owners))])
			if len(owners) > 8 do append(&shared, fmt.tprintf("and %d more", len(owners) - 8))
			b.shared = shared[:]
		}

		code, ends: [dynamic]string
		addr := json_address(block, "start")
		for _ in 0 ..< json_count(block, "instructions") {
			i, found := by_addr[fmt.tprintf("0x%04x", addr)]
			if !testing.expectf(t, found, "block %s: no instruction at 0x%04x", b.start, addr, loc = loc) do break
			append(&code, fmt.tprintf("%04x  %s", addr, json_text(i, "text")))
			addr += u64(json_count(i, "size"))
		}
		testing.expectf(t, addr == json_address(block, "end"), "block %s ends at 0x%04x, not at %s", b.start, addr, json_text(block, "end"), loc = loc)
		if through := json_text(block, "through"); through != "" do append(&ends, fmt.tprintf("through %s", through))
		for e in json_list(json_field(block, "edges")) {
			note := ""
			switch json_text(e, "tail_call_in_listing") {
			case "no":
			case "yes":           note = " (tail call)"
			case "except_target": note = fmt.tprintf(" (tail call except in %s)", json_text(e, "target"))
			case:                 testing.expectf(t, false, "block %s: an edge does not say whether it is a tail call", b.start, loc = loc)
			}
			append(&ends, fmt.tprintf("%s %s%s", json_text(e, "kind"), json_text(e, "target"), note))
		}
		for target in json_texts(json_field(block, "calls")) do append(&ends, fmt.tprintf("call %s", target))
		if json_flag(block, "is_return") do append(&ends, "return")
		if json_flag(block, "indirect") do append(&ends, json_flag(block, "run_through") ? "indirect for others" : "indirect")
		if json_flag(block, "lift_failed") do append(&ends, "lift failed")
		if len(ends) == (json_text(block, "through") == "" ? 0 : 1) do append(&ends, "no targets")
		b.code, b.ends = code[:], ends[:]
		append(&out, b)
	}
	return out[:]
}

// `functions` must have their blocks, `sccs` are those of the call graph.
json_function_lines :: proc(functions, sccs: json.Value) -> []Shown_Function {
	context.allocator = context.temp_allocator
	graph := json_list(sccs)
	out := make([dynamic]Shown_Function)
	for v in json_list(functions) {
		f := Shown_Function{
			entry        = json_text(v, "entry"),
			name         = json_text(v, "name"),
			blocks       = len(json_list(json_field(v, "blocks"))),
			unknown_exit = json_flag(v, "unknown_exit"),
		}
		ranges, calls, tail_calls, through, others: [dynamic]string
		for b in json_list(json_field(v, "blocks")) do if at := json_text(b, "through"); at != "" do append(&through, at)
		f.through = sorted_targets(through[:])
		for r in json_list(json_field(v, "ranges")) {
			ends := json_list(r)
			append(&ranges, fmt.tprintf("%s-%s", ends[0].(json.String), ends[1].(json.String)))
		}
		for c in json_list(json_field(v, "calls")) {
			append(json_flag(c, "tail") ? &tail_calls : &calls, json_text(c, "target"))
		}
		f.ranges, f.calls, f.tail_calls = ranges[:], sorted_targets(calls[:]), sorted_targets(tail_calls[:])
		if n := json_count(v, "scc"); n < len(graph) {
			f.recursive = json_flag(graph[n], "recursive")
			for entry in json_texts(json_field(graph[n], "functions")) do if entry != f.entry do append(&others, entry)
			f.recursive_with = others[:]
		}
		if nr := json_field(v, "no_return"); !json_is_null(v, "no_return") {
			note := json_text(nr, "note")
			f.no_return = fmt.tprintf("%s (%s%s%s)", json_flag(nr, "value") ? "does not return" : "returns",
				json_text(nr, "source"), note != "" ? ": " : "", note)
		}
		if json_flag(v, "guessed") do for r in json_list(json_field(v, "reasons")) {
			if json_text(r, "kind") == "Fact" do f.guess = json_text(r, "note")
		}
		append(&out, f)
	}
	return out[:]
}

// Says which item differs, instead of printing all of both.
expect_same_shown :: proc(t: ^testing.T, got, want: []$T, what: string, loc := #caller_location) {
	testing.expectf(t, len(got) == len(want), "%s: got %d, want %d", what, len(got), len(want), loc = loc)
	for i in 0 ..< min(len(got), len(want)) {
		g, w := fmt.tprintf("%v", got[i]), fmt.tprintf("%v", want[i])
		if !testing.expectf(t, g == w, "%s: got\n%s\nwant\n%s", what, g, w, loc = loc) do return
	}
}

// The lines of an SSA form, each with a line end, as -ssa prints them.
json_ssa_text :: proc(form: json.Value) -> string {
	sb := strings.builder_make(context.temp_allocator)
	for b in json_list(json_field(form, "blocks")) do for l in json_list(json_field(b, "lines")) {
		for p in json_list(json_field(l, "pieces")) {
			plain, is_plain := p.(json.String)
			strings.write_string(&sb, is_plain ? plain : json_text(p, "text"))
		}
		strings.write_byte(&sb, '\n')
	}
	return strings.to_string(sb)
}

// --- reading JSON -----------------------------------------------------------------------
// What is missing or has another type is the zero value.

// Strict JSON, also without duplicate names, in context.temp_allocator.
read_json :: proc(t: ^testing.T, data: []u8, loc := #caller_location) -> json.Value {
	context.allocator = context.temp_allocator
	v, err := json.parse(data, .JSON, true)
	testing.expectf(t, err == .None, "not valid JSON: %v", err, loc = loc)
	return v
}

json_field :: proc(v: json.Value, name: string) -> json.Value {
	object, _ := v.(json.Object)
	return object[name]
}

json_list :: proc(v: json.Value) -> []json.Value {
	list, _ := v.(json.Array)
	return list[:]
}

json_text :: proc(v: json.Value, name: string) -> string {
	s, _ := json_field(v, name).(json.String)
	return s
}

json_texts :: proc(v: json.Value) -> []string {
	list := json_list(v)
	out := make([]string, len(list), context.temp_allocator)
	for item, i in list do out[i], _ = item.(json.String)
	return out
}

json_flag :: proc(v: json.Value, name: string) -> bool {
	b, _ := json_field(v, name).(json.Boolean)
	return b
}

json_count :: proc(v: json.Value, name: string) -> int {
	n, _ := json_field(v, name).(json.Integer)
	return int(n)
}

// Not true for a field that is missing.
json_is_null :: proc(v: json.Value, name: string) -> bool {
	_, is_null := json_field(v, name).(json.Null)
	return is_null
}

json_address :: proc(v: json.Value, name: string) -> u64 {
	addr, _ := strconv.parse_u64(json_text(v, name))
	return addr
}

@(private = "file")
cut_suffix :: proc(s: ^string, suffix: string) -> bool {
	if !strings.has_suffix(s^, suffix) do return false
	s^ = s[:len(s) - len(suffix)]
	return true
}

// By address, each once.
@(private = "file")
sorted_targets :: proc(targets: []string) -> []string {
	slice.sort_by(targets, proc(a, b: string) -> bool { return len(a) < len(b) || len(a) == len(b) && a < b })
	return slice.unique(targets)
}
