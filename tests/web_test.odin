// Package web (src/web): requests and answers as data, without a server.
package tests

import "core:encoding/json"
import "core:fmt"
import "core:mem"
import "core:mem/virtual"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"
import "../src/export"
import "../src/facts"
import "../src/functions"
import "../src/session"
import "../src/ssa"
import "../src/web"

@(private = "file")
RET :: u16(0x9508)

@(private = "file")
PORT :: 8017

@(private = "file")
open_updated :: proc(t: ^testing.T, o: session.Open_Options, allocator := context.allocator, loc := #caller_location) -> ^session.Session {
	s, err := session.open(o, allocator)
	defer session.error_destroy(&err)
	if !testing.expectf(t, s != nil, "open failed: %s", err.text, loc = loc) do return nil
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None, loc = loc)
	return s
}

// A request as a browser sends it from our own page.
@(private = "file")
own_request :: proc(target: string) -> web.Request {
	@(static, rodata) hosts := [?]string{"127.0.0.1:8017"}
	@(static, rodata) sites := [?]string{"same-origin"}
	return {method = "GET", target = target, hosts = hosts[:], fetch_sites = sites[:]}
}

// Every answer in these tests comes from here, so all of them are looked at.
@(private = "file")
ask :: proc(t: ^testing.T, a: ^web.App, r: web.Request, loc := #caller_location) -> web.Response {
	out := web.respond(a, r, context.temp_allocator)
	expect_headers(t, out, loc)
	return out
}

@(private = "file")
expect_headers :: proc(t: ^testing.T, r: web.Response, loc := #caller_location) {
	r := r
	want := [?]web.Header{
		{"Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"},
		{"X-Content-Type-Options", "nosniff"},
		{"Cross-Origin-Resource-Policy", "same-origin"},
		{"Referrer-Policy", "no-referrer"},
		{"Cache-Control", "no-store"},
		{"Content-Type", header(r, "Content-Type")},
		{"Allow", "GET, HEAD"},
	}
	n := r.status == 405 ? len(want) : len(want) - 1
	testing.expect(t, header(r, "Content-Type") != "", "an answer without a type", loc = loc)
	testing.expectf(t, slice.equal(r.headers[:], want[:n]), "status %d has the headers %v", r.status, r.headers[:], loc = loc)
	testing.expect(t, len(r.body) > 0, "an answer without a body", loc = loc)
}

@(private = "file")
header :: proc(r: web.Response, name: string) -> string {
	r := r
	for h in r.headers[:] do if h.name == name do return h.value
	return ""
}

// The JSON of a path, which must begin with the version and, but for the whole document, the state.
@(private = "file")
get :: proc(t: ^testing.T, a: ^web.App, target: string, status := 200, loc := #caller_location) -> json.Value {
	r := ask(t, a, own_request(target), loc)
	testing.expectf(t, r.status == status, "%.80s: status %d, want %d", target, r.status, status, loc = loc)
	testing.expect_value(t, header(r, "Content-Type"), "application/json", loc = loc)
	start := target == "/api/export" ? `{"holodec_export":1,"program":` : fmt.tprintf(`{{"holodec_export":1,"state":%d,`, a.state)
	testing.expectf(t, strings.has_prefix(string(r.body), start), "%.80s: got %.80s", target, string(r.body), loc = loc)
	return read_json(t, r.body, loc)
}

@(test)
web_refuses_foreign_requests :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	s := open_updated(t, {binary = make_hex({RET})})
	if s == nil do return
	defer session.close(s)

	Case :: struct {
		status:  int,
		port:    int,
		method:  string,
		target:  string,
		hosts:   []string,
		origins: []string,
		sites:   []string,
	}
	IP :: "127.0.0.1:8017"
	cases := [?]Case{
		// Ours.
		{200, PORT, "GET", "/", {IP}, {}, {}},
		{200, PORT, "HEAD", "/", {IP}, {}, {}},
		{200, PORT, "GET", "/api/state", {"localhost:8017"}, {}, {"none"}},
		{200, PORT, "GET", "/api/state", {IP}, {"http://127.0.0.1:8017"}, {"same-origin"}},
		{200, PORT, "GET", "/api/state", {"localhost:8017"}, {"http://localhost:8017"}, {"same-origin"}},
		{200, 80, "GET", "/", {"127.0.0.1"}, {"http://localhost"}, {}},
		{200, 80, "GET", "/", {"localhost:80"}, {"http://localhost:80"}, {}},
		// Host.
		{403, PORT, "GET", "/", {}, {}, {}},
		{403, PORT, "GET", "/", {IP, IP}, {}, {}},
		{403, PORT, "GET", "/", {""}, {}, {}},
		{403, PORT, "GET", "/", {"marker.example:8017"}, {}, {}},
		{403, PORT, "GET", "/", {"127.0.0.1.marker.example:8017"}, {}, {}},
		{403, PORT, "GET", "/", {"marker@127.0.0.1:8017"}, {}, {}},
		{403, PORT, "GET", "/", {"127.0.0.1"}, {}, {}},
		{403, PORT, "GET", "/", {"127.0.0.1:"}, {}, {}},
		{403, PORT, "GET", "/", {"127.0.0.1:8018"}, {}, {}},
		{403, PORT, "GET", "/", {"127.0.0.1:08017"}, {}, {}},
		{403, PORT, "GET", "/", {"127.0.0.1:+8017"}, {}, {}},
		{403, PORT, "GET", "/", {"127.0.0.1:8017:8017"}, {}, {}},
		{403, PORT, "GET", "/", {"127.0.0.1:80170"}, {}, {}},
		{403, PORT, "GET", "/", {" 127.0.0.1:8017"}, {}, {}},
		{403, PORT, "GET", "/", {"LOCALHOST:8017"}, {}, {}},
		{403, PORT, "GET", "/", {"localhost.:8017"}, {}, {}},
		{403, PORT, "GET", "/", {"[::1]:8017"}, {}, {}},
		{403, PORT, "GET", "/", {"0.0.0.0:8017"}, {}, {}},
		{403, PORT, "GET", "/", {"127.1:8017"}, {}, {}},
		{403, 80, "GET", "/", {"localhost:"}, {}, {}},
		{403, 0, "GET", "/", {"localhost"}, {}, {}}, // nobody has set the port
		// Origin.
		{403, PORT, "GET", "/api/state", {IP}, {"http://marker.example"}, {}},
		{403, PORT, "GET", "/api/state", {IP}, {"http://marker.example:8017"}, {}},
		{403, PORT, "GET", "/api/state", {IP}, {"null"}, {}},
		{403, PORT, "GET", "/api/state", {IP}, {""}, {}},
		{403, PORT, "GET", "/api/state", {IP}, {"https://127.0.0.1:8017"}, {}},
		{403, PORT, "GET", "/api/state", {IP}, {"http://127.0.0.1"}, {}},
		{403, PORT, "GET", "/api/state", {IP}, {"http://127.0.0.1:8018"}, {}},
		{403, PORT, "GET", "/api/state", {IP}, {"http://127.0.0.1:8017/"}, {}},
		{403, PORT, "GET", "/api/state", {IP}, {"127.0.0.1:8017"}, {}},
		{403, PORT, "GET", "/api/state", {IP}, {"file://127.0.0.1:8017"}, {}}, // as long as http://
		{403, PORT, "GET", "/api/state", {IP}, {"HTTP://127.0.0.1:8017"}, {}},
		{403, PORT, "GET", "/api/state", {IP}, {"http://127.0.0.1:8017", "http://127.0.0.1:8017"}, {}},
		{403, PORT, "GET", "/api/state", {IP}, {"http://127.0.0.1:8017", "http://marker.example"}, {}},
		// Sec-Fetch-Site.
		{403, PORT, "GET", "/api/state", {IP}, {}, {"cross-site"}},
		{403, PORT, "GET", "/api/state", {IP}, {}, {"same-site"}},
		{403, PORT, "GET", "/api/state", {IP}, {}, {""}},
		{403, PORT, "GET", "/api/state", {IP}, {}, {"none", "cross-site"}},
		{403, PORT, "GET", "/api/state", {IP}, {}, {"none", "none"}},
		// The target.
		{403, PORT, "GET", "http://127.0.0.1:8017/", {IP}, {}, {}},
		{403, PORT, "GET", "http://marker.example/", {IP}, {}, {}},
		{403, PORT, "OPTIONS", "*", {IP}, {}, {}},
		{403, PORT, "GET", "", {IP}, {}, {}},
		// The method, after all of these.
		{403, PORT, "POST", "/api/state", {IP}, {"http://marker.example"}, {}},
		{405, PORT, "POST", "/", {IP}, {}, {}},
		{405, PORT, "POST", "/api/program", {IP}, {}, {}},
		{405, PORT, "PUT", "/api/state", {IP}, {}, {}},
		{405, PORT, "DELETE", "/api/state", {IP}, {}, {}},
		{405, PORT, "OPTIONS", "/api/state", {IP}, {}, {}},
		{405, PORT, "get", "/", {IP}, {}, {}},
		{405, PORT, "", "/", {IP}, {}, {}},
	}
	for c in cases {
		a := web.App{session = s, state = 1, port = c.port}
		r := ask(t, &a, {method = c.method, target = c.target, hosts = c.hosts, origins = c.origins, fetch_sites = c.sites})
		testing.expectf(t, r.status == c.status, "%v: got %d", c, r.status)
		// Always the same text, so nothing of the request is in it.
		switch r.status {
		case 403: testing.expect_value(t, string(r.body), "refused\n")
		case 405: testing.expect_value(t, string(r.body), "only GET and HEAD\n")
		}
	}
}

@(test)
web_checks_addresses :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	s := open_updated(t, {binary = make_hex({RET})})
	if s == nil do return
	defer session.close(s)
	a := web.App{session = s, state = 7, port = PORT}

	for target in ([?]string{
		"/marker", "//", "//marker.example/", "/index.html", "/app.js/", "/APP.JS", "/app%2ejs", "/../app.js", "/static/app.js",
		"/api", "/api/", "/api/marker", "/api/state/", "/api/State", "/api/state#", "/api/function/0x0000", "/api/marker?entry=0x0000",
		"/api/function?entry=0x0001", "/api/function?entry=0xffffffffffffffff",
		"/api/ssa?entry=0x0001", "/api/ssa/?entry=0x0000",
	}) {
		text := json_text(get(t, &a, target, 404), "error")
		testing.expectf(t, text != "" && !strings.contains(text, "marker") && !strings.contains(text, "0x"), "%s: %s", target, text)
	}

	long := strings.repeat("9", 100000)
	long_zeros := strings.repeat("0", 100000)
	for target in ([?]string{
		// Names.
		"/?marker=1", "/app.js?v=1", "/api/state?marker", "/api/state?ir=1", "/api/program?ir=1", "/api/facts?entry=0x0000",
		"/api/export?ir=1", "/api/function", "/api/function?", "/api/function?ir=1", "/api/function?ENTRY=0x0000",
		"/api/function?entry=0x0000&marker=1", "/api/function?entry=0x0000&entry=0x0000", "/api/function?entry=0x0000&ir=1&ir=1",
		"/api/function?entry=0x0000&", "/api/function?&entry=0x0000", "/api/function?entry=0x0000&&ir=1", "/api/function?=0x0000",
		"/api/function?entry=0x0000&count=1", "/api/function?entry=0x0000;ir=1", "/api/listing", "/api/listing?from=0x0000",
		"/api/listing?count=1", "/api/listing?from=0x0000&count=1&entry=0x0000",
		// Addresses.
		"/api/function?entry", "/api/function?entry=", "/api/function?entry=0x", "/api/function?entry=0", "/api/function?entry=0000",
		"/api/function?entry=0X0000", "/api/function?entry=0x00g0", "/api/function?entry=0x0_0", "/api/function?entry=0x+0",
		"/api/function?entry=-0x1", "/api/function?entry=+0x0", "/api/function?entry=%30x0", "/api/function?entry=0x0000%00",
		"/api/function?entry=0x0000=", "/api/function?entry=0x0000#", "/api/function?entry=0x10000000000000000",
		fmt.tprintf("/api/function?entry=0x%s", long_zeros), "/api/listing?from=0x10000000000000000&count=1",
		// Counts.
		"/api/listing?from=0x0000&count=", "/api/listing?from=0x0000&count=0", "/api/listing?from=0x0000&count=501",
		"/api/listing?from=0x0000&count=-1", "/api/listing?from=0x0000&count=+1", "/api/listing?from=0x0000&count=1_0",
		"/api/listing?from=0x0000&count=1.5", "/api/listing?from=0x0000&count=0x1", "/api/listing?from=0x0000&count=a",
		"/api/listing?from=0x0000&count=4294967297", "/api/listing?from=0x0000&count=18446744073709551617",
		fmt.tprintf("/api/listing?from=0x0000&count=%s", long),
		// ir.
		"/api/function?entry=0x0000&ir", "/api/function?entry=0x0000&ir=", "/api/function?entry=0x0000&ir=2",
		"/api/function?entry=0x0000&ir=true", "/api/function?entry=0x0000&ir=01",
		// detail.
		"/api/ssa", "/api/ssa?detail=complete", "/api/ssa?entry=0x0000&ir=1", "/api/ssa?entry=0x0000&detail", "/api/ssa?entry=0x0000&detail=",
		"/api/ssa?entry=0x0000&detail=Complete", "/api/ssa?entry=0x0000&detail=all", "/api/ssa?entry=0x0000&detail=short&detail=short",
		"/api/ssa?entry=0x0000&detail=1", "/api/function?entry=0x0000&detail=short",
	}) {
		text := json_text(get(t, &a, target, 400), "error")
		testing.expect_value(t, text, "the part of the address after ? is not valid")
	}

	for target in ([?]string{
		"/api/state?", "/api/function?entry=0x0", "/api/function?entry=0x0000000000000000", "/api/function?ir=0&entry=0x0000",
		"/api/listing?count=500&from=0x0000&ir=1", "/api/listing?from=0xFFFFffffFFFFffff&count=001",
		"/api/ssa?entry=0x0000", "/api/ssa?detail=complete&entry=0x0",
	}) {
		get(t, &a, target)
	}
}

@(test)
web_paths :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	s := open_updated(t, {binary = #load("../workingdir/fibrec.elf"), binary_path = "some/folder/fibrec.elf"})
	if s == nil do return
	defer session.close(s)
	a := web.App{session = s, state = 3, port = PORT}

	for file in web.STATIC_FILES {
		r := ask(t, &a, own_request(file.path))
		testing.expect_value(t, r.status, 200)
		testing.expect_value(t, header(r, "Content-Type"), file.content_type)
		testing.expect_value(t, string(r.body), string(file.body))
	}
	testing.expect_value(t, web.STATIC_FILES[0].content_type, "text/html; charset=utf-8")

	r := ask(t, &a, own_request("/api/state"))
	testing.expect_value(t, string(r.body),
		`{"holodec_export":1,"state":3,"binary":"fibrec.elf","project":null,"revision":0,"reload_error":null}` + "\n")
	// The other fields come from the caller of respond.
	a.state, a.reload_error = 4, `cannot read "x"`
	testing.expect_value(t, json_text(get(t, &a, "/api/state"), "reload_error"), `cannot read "x"`)
	a.reload_error = ""

	// The whole document has the same bytes as the export, and every part the same contents.
	want, err := export.to_json(s, {})
	testing.expect(t, err == nil)
	testing.expect_value(t, string(ask(t, &a, own_request("/api/export")).body), string(want))
	doc := read_json(t, want)
	same :: proc(t: ^testing.T, part, doc: json.Value, names: ..string, loc := #caller_location) {
		for name in names {
			testing.expectf(t, canonical(json_field(part, name)) == canonical(json_field(doc, name)), "%s differs", name, loc = loc)
		}
		object, _ := part.(json.Object)
		testing.expect_value(t, len(object), len(names) + 2, loc = loc) // and holodec_export and state
	}
	program := get(t, &a, "/api/program")
	short := json_field(program, "functions")
	testing.expect_value(t, len(json_list(short)), 12)
	for f in json_list(short) {
		testing.expect(t, json_text(f, "entry") != "" && json_field(f, "blocks") == nil)
		if json_text(f, "name") == "vfprintf" do testing.expect_value(t, json_count(f, "block_count"), 2) // 3 in the listing
	}
	object, _ := program.(json.Object)
	delete_key(&object, "functions") // compared by web_shows_what_the_cli_shows
	delete_key(&object, "project_id") // see web_layout_tells_projects_apart
	same(t, object, doc, "program", "warnings", "call_graph", "symbols")
	same(t, get(t, &a, "/api/facts"), doc, "facts", "suppressed", "disabled_sources")

	// The operations only if they are asked for.
	entry := json_text(json_list(json_field(doc, "functions"))[0], "entry")
	for path in ([?]string{fmt.tprintf("/api/function?entry=%s", entry), "/api/listing?from=0x0000&count=2"}) {
		for suffix in ([?]string{"", "&ir=0", "&ir=1"}) {
			list := json_list(json_field(get(t, &a, fmt.tprintf("%s%s", path, suffix)), "instructions"))
			testing.expect(t, len(list) > 0)
			operations := 0
			for i in list {
				_, has_ir := i.(json.Object)["ir"]
				testing.expect_value(t, has_ir, suffix == "&ir=1")
				operations += len(json_list(json_field(i, "ir")))
			}
			testing.expect_value(t, operations > 0, suffix == "&ir=1")
		}
	}

	// HEAD has all that GET has; the server leaves out the body.
	head := own_request("/api/program")
	head.method = "HEAD"
	testing.expect_value(t, string(ask(t, &a, head).body), string(ask(t, &a, own_request("/api/program")).body))
}

// The name of the project, without its folder.
@(test)
web_state_names_the_project :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	PROJECT :: "build/web_state.holodec"
	os.remove(PROJECT)
	defer os.remove(PROJECT)
	{
		s := open_updated(t, {binary = make_hex({RET}), binary_path = "fw.hex", state_path = PROJECT})
		if s == nil do return
		defer session.close(s)
		// There is no project before the first save.
		a := web.App{session = s, state = 1, port = PORT}
		testing.expect(t, json_is_null(get(t, &a, "/api/state"), "project"))
		err := session.save(s)
		defer session.error_destroy(&err)
		testing.expectf(t, err.kind == .None, "%s", err.text)
	}
	s := open_updated(t, {binary_path = PROJECT})
	if s == nil do return
	defer session.close(s)
	a := web.App{session = s, state = 1, port = PORT}
	state := get(t, &a, "/api/state")
	testing.expect_value(t, json_text(state, "project"), "web_state.holodec")
	testing.expect_value(t, json_text(state, "binary"), "fw.hex")
	testing.expect_value(t, json_count(state, "revision"), 1)
}

// After the error .Fact there are no results, and saying "no functions" would be wrong.
@(test)
web_without_results :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	s := open_updated(t, {binary = make_hex({RET})})
	if s == nil do return
	defer session.close(s)
	a := web.App{session = s, state = 1, port = PORT}
	s.analysis.outcome = {kind = .Fact}
	for target in ([?]string{"/api/program", "/api/function?entry=0x0000", "/api/listing?from=0x0000&count=1", "/api/facts", "/api/ssa?entry=0x0000"}) {
		testing.expect_value(t, json_text(get(t, &a, target, 500), "error"), "the analysis has failed, there are no results")
	}
	r := ask(t, &a, own_request("/api/export"))
	testing.expect_value(t, r.status, 500)
	testing.expect(t, !strings.contains(string(r.body), "functions"))
	get(t, &a, "/api/state")
	testing.expect_value(t, ask(t, &a, own_request("/")).status, 200)
	// Not converged is a warning.
	s.analysis.outcome = {kind = .Not_Converged}
	program := json_field(get(t, &a, "/api/program"), "program")
	testing.expect(t, !json_is_null(program, "converged") && !json_flag(program, "converged"))
}

// The exit criterion of 2.4 but for the server and the browser: the website shows the functions and
// blocks that the command line shows, and both show those of the export.
@(test)
web_shows_what_the_cli_shows :: proc(t: ^testing.T) {
	context.allocator = context.temp_allocator
	Case :: struct {
		name:                      string,
		binary:                    []u8,
		listing_blocks, own_count: int,
		functions:                 int,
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
		a := web.App{session = s, state = 1, port = PORT}
		listing, lines := strings.builder_make(), strings.builder_make()
		session.write_listing(&listing, s)
		functions.write_functions(&lines, &s.analysis, &s.code, &s.fs, s.names)

		doc := get(t, &a, "/api/export")
		program := get(t, &a, "/api/program")
		doc_blocks := json_list(json_field(json_field(doc, "listing"), "blocks"))
		doc_functions := json_list(json_field(doc, "functions"))
		doc_instructions := make(map[string]json.Value)
		for i in json_list(json_field(doc, "instructions")) do doc_instructions[json_text(i, "addr")] = i
		// Exactly the instructions that belong to these blocks, as in the export.
		expect_instructions :: proc(t: ^testing.T, answer: json.Value, blocks: []json.Value, all: map[string]json.Value, loc := #caller_location) {
			used := make(map[u64]bool)
			for b in blocks {
				addr := json_address(b, "start")
				for _ in 0 ..< json_count(b, "instructions") {
					used[addr] = true
					addr += u64(json_count(all[fmt.tprintf("0x%04x", addr)], "size"))
				}
			}
			list := json_list(json_field(answer, "instructions"))
			testing.expect_value(t, len(list), len(used), loc = loc)
			for i in list {
				testing.expect(t, json_address(i, "addr") in used, "an instruction of no block", loc = loc)
				testing.expect_value(t, canonical(i), canonical(all[json_text(i, "addr")]), loc = loc)
			}
		}

		// All pages of the listing, every block once.
		for count in ([?]int{200, 7}) {
			shown := make([dynamic]Shown_Block)
			blocks := make([dynamic]json.Value)
			from := "0x0000"
			for {
				page := get(t, &a, fmt.tprintf("/api/listing?from=%s&count=%d", from, count))
				list := json_field(json_field(page, "listing"), "blocks")
				expect_instructions(t, page, json_list(list), doc_instructions)
				append(&blocks, ..json_list(list))
				append(&shown, ..json_listing_blocks(t, list, json_field(page, "instructions"), json_field(program, "functions")))
				from = json_text(page, "next")
				if json_is_null(page, "next") do break
				if !testing.expect_value(t, len(json_list(list)), count) do break
				if !testing.expect(t, len(blocks) < c.listing_blocks, "the pages do not end") do break
			}
			testing.expect_value(t, len(blocks), c.listing_blocks)
			testing.expect_value(t, len(doc_blocks), c.listing_blocks)
			for b, i in blocks do if i < len(doc_blocks) do testing.expect_value(t, canonical(b), canonical(doc_blocks[i]))
			expect_same_shown(t, shown[:], cli_listing_blocks(strings.to_string(listing)), fmt.tprintf("%s: blocks", c.name))
		}

		// Every function of the list by itself.
		own := make(json.Array)
		n := 0
		for f, i in json_list(json_field(program, "functions")) {
			answer := get(t, &a, fmt.tprintf("/api/function?entry=%s", json_text(f, "entry")))
			one := json_field(answer, "function")
			own_blocks := json_list(json_field(one, "blocks"))
			testing.expect_value(t, canonical(one), canonical(doc_functions[i]))
			expect_instructions(t, answer, own_blocks, doc_instructions)
			append(&own, one)
			n += len(own_blocks)

			if json_text(one, "name") != "vfprintf" do continue
			// Its own blocks are not those of the listing.
			testing.expect_value(t, len(own_blocks), 2)
			in_listing := 0
			for b in doc_blocks do if slice.contains(json_texts(json_field(b, "functions")), json_text(f, "entry")) do in_listing += 1
			testing.expect_value(t, in_listing, 3)
		}
		testing.expect_value(t, len(own), c.functions)
		testing.expect_value(t, len(doc_functions), c.functions)
		testing.expect_value(t, n, c.own_count)
		sccs := json_field(json_field(program, "call_graph"), "sccs")
		expect_same_shown(t, json_function_lines(own, sccs), cli_function_lines(strings.to_string(lines)), fmt.tprintf("%s: functions", c.name))

		// And its SSA form, short and complete.
		for detail in ssa.Detail {
			want := cli_ssa_texts(t, s, detail)
			if !testing.expect_value(t, len(want), c.functions) do break
			for f, i in own {
				scratch: virtual.Arena
				defer virtual.arena_destroy(&scratch)
				context.temp_allocator = virtual.arena_allocator(&scratch)
				context.allocator = context.temp_allocator
				entry := json_text(f, "entry")
				form := json_field(get(t, &a, fmt.tprintf("/api/ssa?entry=%s%s", entry, detail == .Complete ? "&detail=complete" : "")), "ssa")
				testing.expectf(t, json_text(form, "entry") == entry && json_ssa_text(form) == want[i], "%s: the SSA form of %s differs, %v", c.name, entry, detail)
			}
		}
	}
}

// An answer is one allocation of the given allocator or none, and still right when the session is gone
// and its memory is used for something else.
@(test)
web_answers_outlive_the_session :: proc(t: ^testing.T) {
	memory := make([]u8, 32 * mem.Megabyte)
	defer delete(memory)
	arena: mem.Arena
	mem.arena_init(&arena, memory)
	kept, given, caller: mem.Tracking_Allocator
	mem.tracking_allocator_init(&kept, mem.arena_allocator(&arena))
	defer mem.tracking_allocator_destroy(&kept)
	kept.bad_free_callback = mem.tracking_allocator_bad_free_callback_add_to_array
	for a in ([?]^mem.Tracking_Allocator{&given, &caller}) do mem.tracking_allocator_init(a, context.allocator)
	defer for a in ([?]^mem.Tracking_Allocator{&given, &caller}) do mem.tracking_allocator_destroy(a)

	binary := make_elf({0x0000, RET, RET}, {{"main", 0x100, 2}, {"helper", 0x102, 2}})
	s := open_updated(t, {binary = binary, binary_path = "small.elf"}, mem.tracking_allocator(&kept))
	if s == nil do return
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Function_Entry, facts.code(0x104)), facts.Entry_Info{is_entry = true, name = "third"}, "a note"), facts.Error.None)
	testing.expect_value(t, session.update(s).kind, functions.Update_Error_Kind.None)
	app := web.App{session = s, state = 1, port = PORT, reload_error = "some text"}

	targets := [?]string{
		"/", "/app.css", "/app.js", "/api/state", "/api/program", "/api/function?entry=0x0100&ir=1", "/api/listing?from=0x0000&count=9&ir=1",
		"/api/facts", "/api/export", "/marker", "/api/state?marker", "/api/function?entry=0x9999", "http://marker/",
		"/api/ssa?entry=0x0100", "/api/ssa?entry=0x0100&detail=complete", "/api/ssa?entry=0x9999",
	}
	answers: [len(targets)]web.Response
	before: [len(targets)]string
	// The first request for an SSA form leaves it in the session.
	testing.expect_value(t, web.respond(&app, own_request("/api/ssa?entry=0x0100"), context.temp_allocator).status, 200)
	allocations := kept.total_allocation_count
	for target, i in targets {
		had := len(given.allocation_map)
		{
			// The request goes away as well.
			request := own_request(strings.clone(target, context.temp_allocator))
			context.allocator = mem.tracking_allocator(&caller)
			context.temp_allocator = mem.tracking_allocator(&caller)
			answers[i] = web.respond(&app, request, mem.tracking_allocator(&given))
			mem.set(raw_data(request.target), 0xDD, len(request.target))
		}
		expect_headers(t, answers[i])
		is_json := header(answers[i], "Content-Type") == "application/json"
		testing.expect_value(t, len(given.allocation_map) - had, is_json ? 1 : 0)
		before[i] = strings.clone(string(answers[i].body), context.temp_allocator)
	}
	testing.expect_value(t, caller.total_allocation_count, 0)
	testing.expect_value(t, kept.total_allocation_count, allocations)

	session.close(s)
	mem.set(raw_data(memory), 0xDD, len(memory))
	for r, i in answers {
		testing.expectf(t, string(r.body) == before[i], "%s: the answer has changed", targets[i])
		expect_headers(t, r)
	}
	testing.expect(t, strings.contains(before[4], `"name":"main"`) && strings.contains(before[7], `"note":"a note"`), "nothing from the session")
	for ptr in given.allocation_map do free(ptr, context.allocator)
}

// Fails at one call, and counts what is allocated.
Failing_Allocator :: struct {
	backing:               mem.Allocator,
	calls, fail_at, alive: int, // fail_at 0: never
}

failing_allocator_proc :: proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]u8, mem.Allocator_Error) {
	f := (^Failing_Allocator)(data)
	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
		f.calls += 1
		if f.calls == f.fail_at do return nil, .Out_Of_Memory
	}
	out, err := f.backing.procedure(f.backing.data, mode, size, alignment, old, old_size, loc)
	if err != nil do return out, err
	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed:   f.alive += 1
	case .Resize, .Resize_Non_Zeroed: if old == nil do f.alive += 1
	case .Free:                       if old != nil do f.alive -= 1
	}
	return out, nil
}

// No memory for the answer is an answer, too, and nothing is left of what was written of the other one.
@(test)
web_out_of_memory :: proc(t: ^testing.T) {
	s := open_updated(t, {binary = make_hex({RET})})
	if s == nil do return
	defer session.close(s)
	a := web.App{session = s, state = 1, port = PORT}
	for target in ([?]string{"/api/state", "/api/program", "/api/export", "/api/ssa?entry=0x0000", "/marker"}) {
		r := web.respond(&a, own_request(target), mem.nil_allocator())
		testing.expect_value(t, r.status, 500)
		testing.expect_value(t, string(r.body), "out of memory\n")
		expect_headers(t, r)

		full := Failing_Allocator{backing = context.allocator}
		whole := web.respond(&a, own_request(target), {failing_allocator_proc, &full})
		defer delete(whole.body)
		testing.expect_value(t, full.alive, 1)
		testing.expect(t, full.calls > 1, "the answer does not grow, so this tests nothing")
		for n in 1 ..= full.calls {
			f := Failing_Allocator{backing = context.allocator, fail_at = n}
			r = web.respond(&a, own_request(target), {failing_allocator_proc, &f})
			expect_headers(t, r)
			testing.expectf(t, r.status == 500 && string(r.body) == "out of memory\n", "%s, call %d fails: status %d", target, n, r.status)
			testing.expectf(t, f.alive == 0, "%s, call %d fails: %d allocations are left", target, n, f.alive)
		}
	}
}

// --- the files of the page --------------------------------------------------------------

@(private = "file")
is_name :: proc(c: u8) -> bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$'
}

@(private = "file")
is_quote :: proc(c: u8) -> bool { return c == '"' || c == '\'' || c == '`' }

@(private = "file")
skip_space :: proc(text: string, at: int) -> int {
	i := at
	for i < len(text) && strings.is_ascii_space(rune(text[i])) do i += 1
	return i
}

// The files that a script imports: from "x", import "x", import("x"). "" for import(x), which nobody can check.
@(private = "file")
imports_of :: proc(text: string) -> (found: [dynamic]string) {
	found.allocator = context.temp_allocator
	for i := 0; i < len(text); {
		if !is_name(text[i]) {
			i += 1
			continue
		}
		start := i
		for i < len(text) && is_name(text[i]) do i += 1
		word, next := text[start:i], skip_space(text, i)
		if word != "from" && word != "import" do continue
		call := word == "import" && next < len(text) && text[next] == '('
		if call do next = skip_space(text, next + 1)
		if next < len(text) && is_quote(text[next]) {
			end := strings.index_byte(text[next + 1:], text[next])
			append(&found, end < 0 ? "" : text[next + 1:][:end])
		} else if call {
			append(&found, "")
		}
	}
	return
}

// What could turn text from a binary into markup or code, or ask another website. Text of the page
// itself must do without these words, too. Comments count: this is no parser.
@(private = "file")
forbidden_in_page :: proc(text: string) -> (found: [dynamic]string) {
	context.allocator = context.temp_allocator
	found = make([dynamic]string)
	lower := strings.to_lower(text)
	for word in ([?]string{
		"innerhtml", "outerhtml", "insertadjacenthtml", "sethtml", "parsehtml", "document.write", "createcontextualfragment", "domparser", "srcdoc",
		"http", "://", "\"ws:", "'ws:", "`ws:", "\"wss:", "'wss:", "`wss:", "javascript:", "@import", "\"//", "'//", "`//", "url(//", "=//", "<style", "<base",
	}) {
		if strings.contains(lower, word) do append(&found, word)
	}

	// Whole words, as "retrieval" and "isFunction(" are harmless, and so is `const on = 1`.
	for i := 0; i < len(text); {
		if !is_name(text[i]) {
			i += 1
			continue
		}
		start := i
		for i < len(text) && is_name(text[i]) do i += 1
		word, next := text[start:i], skip_space(text, i)
		follows := next < len(text) ? text[next] : 0
		// The string that is the first argument of a call, from behind its quote.
		argument := ""
		if follows == '(' {
			quote := skip_space(text, next + 1)
			if quote < len(text) && is_quote(text[quote]) do argument = text[quote + 1:]
		}
		switch {
		case word == "eval":                     append(&found, "eval")
		case strings.equal_fold(word, "data") && i < len(text) && text[i] == ':':
			append(&found, "data:") // not Binary_Metadata:
		case word == "Function" && follows == '(': append(&found, "Function(")
		case (word == "setTimeout" || word == "setInterval") && argument != "":
			append(&found, "a string as code")
		case word == "setAttribute" && len(argument) > 2 && strings.equal_fold(argument[:2], "on"):
			append(&found, "setAttribute(on...)")
		case len(word) > 2 && strings.equal_fold(word[:2], "on") && start > 1 && is_quote(text[start - 1]) && text[start - 2] == '[' && is_quote(follows) && strings.has_prefix(text[skip_space(text, next + 1):], "]"):
			append(&found, "[on...]")
		case len(word) > 2 && strings.equal_fold(word[:2], "on") && follows == '=':
			// An attribute, or a property that takes a handler: addEventListener does the same.
			if start > 0 && strings.contains_rune(" \t\r\n\"'/.", rune(text[start - 1])) do append(&found, "on...=")
		}
	}
	// A script has a file and nothing between its tags.
	for rest := lower; true; {
		_, tag, after := strings.partition(rest, "<script")
		if tag == "" do break
		attributes, _, content := strings.partition(after, ">")
		if !strings.contains(attributes, " src=") || !strings.has_prefix(content, "</script>") do append(&found, "<script>")
		rest = content
	}
	return
}

@(test)
web_page_has_nothing_forbidden :: proc(t: ^testing.T) {
	// The search itself.
	for bad in ([?]string{
		"x.innerHTML = name", "x.outerHTML", "x.insertAdjacentHTML(a, b)", "document.write(x)", "eval(x)", "window.eval (x)",
		"new Function(x)", "Function (x)", "<p onclick=\"f()\">", "<img src=x\nonerror = f()>", "<img src='x'onerror=f()>", "<svg/onload=f()>",
		"<P ONCLICK=f()>", "x.onclick = f",
		"const only = 1", // looks like a handler, so the page cannot have such a name
		"<script>f()</script>", "<script src=\"/a.js\">f()</script>", "<SCRIPT >\n</SCRIPT>",
		"fetch(\"https://marker.example\")", "<img src=\"//marker.example\">", "<img src=//marker.example>", "<a href=\"javascript:f()\">",
		"Document.parseHTMLUnsafe(x)", "x.setHTMLUnsafe(y)", "new WebSocket(\"ws:marker.example\")", "open('ftp://marker.example')", "x[\"onclick\"] = f",
		"x['onclick'] = f", "x.setAttribute(\"onclick\", y)", "x.setAttribute( 'ONCLICK', y)", "<img src=data:x>", "'DATA:text/html,x'", "setTimeout(\"f()\", 1)", "window.setInterval( `f()`, 1)",
	}) {
		testing.expectf(t, len(forbidden_in_page(bad)) > 0, "not found: %s", bad)
	}
	for good in ([?]string{
		"x.textContent = name", "retrieval(x)", "isFunction(x)", "function(x) {}", "const on = 1, x = on", "<p class=\"on\">",
		"<script src=\"/a.js\" defer></script>", "x.addEventListener(\"click\", f) // go on", "json = f()",
		"setTimeout(f, 1)", "setTimeout(() => f(\"x\"), 1)", "x.setAttribute(\"class\", \"on\")", "x = {rows: 1}", "x[\"one\", 2]", "x = {Binary_Metadata: 1}",
	}) {
		found := forbidden_in_page(good)
		testing.expectf(t, len(found) == 0, "found %v, but allowed: %s", found, good)
	}

	imports := imports_of("import {a} from \"./a.js\"; import './b.js'; import(`./c.js`); import ( x ); f(from, important(\"./d.js\"), import.meta)")
	testing.expect(t, slice.equal(imports[:], []string{"./a.js", "./b.js", "./c.js", ""}))

	for file in web.STATIC_FILES {
		text := string(file.body)
		found := forbidden_in_page(text)
		testing.expectf(t, len(found) == 0, "%s has %v", file.path, found)
		// A script that asks for one that is not there does not run at all, and the page stays empty.
		if strings.has_prefix(file.content_type, "text/javascript") {
			for target in imports_of(text) {
				known := false
				for other in web.STATIC_FILES do known ||= strings.has_prefix(target, "./") && other.path == target[1:]
				testing.expectf(t, known, "%s imports \"%s\", which is not there", file.path, target)
			}
		}
		if !strings.has_prefix(file.content_type, "text/html") do continue
		// What the page asks for is there. style="..." would not work with our headers.
		testing.expect(t, !strings.contains(text, " style="), "a style in the page")
		n := 0
		for attribute in ([?]string{" src=\"", " href=\""}) {
			for rest := text; true; {
				_, start, after := strings.partition(rest, attribute)
				if start == "" do break
				target: string
				target, _, rest = strings.partition(after, "\"")
				known := false
				for other in web.STATIC_FILES do known ||= other.path == target
				testing.expectf(t, known, "%s asks for %s, which is not there", file.path, target)
				n += 1
			}
		}
		testing.expect(t, n >= 3, "the page has no script, no style or no icon")
	}

	// Every file in the folder is served, so all of them were looked at.
	files, err := os.read_all_directory_by_path("src/web/static", context.temp_allocator)
	testing.expectf(t, err == nil, "cannot read src/web/static: %v", err)
	testing.expect_value(t, len(files), len(web.STATIC_FILES))
	for file in files {
		path := file.name == "index.html" ? "/" : fmt.tprintf("/%s", file.name)
		served := false
		for other in web.STATIC_FILES do served ||= other.path == path
		testing.expectf(t, served, "src/web/static/%s is not served", file.name)
	}
}
