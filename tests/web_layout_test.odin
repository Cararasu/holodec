// The positions of blocks from the website (src/web/layout.odin): what is refused, what is written, and that
// nothing else ever changes. The body over a socket is in web_server_test.odin.
package tests

import "core:archive/zip"
import "core:fmt"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"
import "../src/facts"
import "../src/project"
import "../src/session"
import "../src/web"

@(private = "file")
IP :: "127.0.0.1:8017"
@(private = "file")
OWN :: "http://127.0.0.1:8017"
@(private = "file")
JSON :: "application/json"
@(private = "file")
STATE :: 1735130000000001 // as large as real ones

// vfprintf has the blocks 0x00b0 and 0x0610. In the listing the second one is split at 0x0630, where printf
// jumps in, so that is no block of vfprintf.
@(private = "file")
VFPRINTF :: "/api/function?entry=0x00b0"

@(private = "file")
fibrec :: proc() -> project.Contents {
	DECISIONS :: `{"holodec_project": 1, "facts": [], "suppressed": [], "disabled_sources": []}`
	return {binary_name = "fibrec.elf", binary = FIBREC_ELF, decisions = transmute([]u8)string(DECISIONS)}
}

@(private = "file")
open_app :: proc(t: ^testing.T, o: session.Open_Options, loc := #caller_location) -> (a: web.App, ok: bool) {
	err: session.Error
	a, err = web.open_app({options = o})
	defer session.error_destroy(&err)
	testing.expectf(t, err.kind == .None, "open failed: %s", err.text, loc = loc)
	a.port = 8017
	a.state = STATE
	return a, err.kind == .None
}

// As the page sends it.
@(private = "file")
own_post :: proc(body: string) -> web.Request {
	@(static, rodata) hosts := [?]string{IP}
	@(static, rodata) origins := [?]string{OWN}
	@(static, rodata) sites := [?]string{"same-origin"}
	@(static, rodata) types := [?]string{JSON}
	@(static, rodata) markers := [?]string{"1"}
	return {
		method = "POST", target = "/api/layout", hosts = hosts[:], origins = origins[:], fetch_sites = sites[:],
		content_types = types[:], markers = markers[:], body_length = len(body), body = transmute([]u8)body,
	}
}

// As the server does it, with a look at the headers.
@(private = "file")
ask :: proc(t: ^testing.T, a: ^web.App, r: web.Request, loc := #caller_location) -> (out: web.Response) {
	if web.takes_body(a, r) {
		out = web.post(a, r, context.temp_allocator)
	} else {
		web.refresh(a, r)
		out = web.respond(a, r, context.temp_allocator)
	}
	testing.expect(t, len(out.headers) >= len(web.FIXED_HEADERS), loc = loc)
	for h, i in web.FIXED_HEADERS do testing.expect_value(t, out.headers[i], h, loc = loc)
	testing.expect(t, len(out.body) > 0, "an answer without a body", loc = loc)
	return
}

@(private = "file")
get :: proc(t: ^testing.T, a: ^web.App, target: string, loc := #caller_location) -> string {
	hosts := [?]string{IP}
	r := ask(t, a, {method = "GET", target = target, hosts = hosts[:]}, loc)
	testing.expect_value(t, r.status, 200, loc = loc)
	return string(r.body)
}

// A POST for vfprintf with the current state.
@(private = "file")
move :: proc(t: ^testing.T, a: ^web.App, blocks: string, status := 200, loc := #caller_location) -> string {
	body := fmt.tprintf(`{{"state":%d,"entry":"0x00b0","blocks":[%s]}}`, a.state, blocks)
	r := ask(t, a, own_post(body), loc)
	testing.expectf(t, r.status == status, "%s: status %d (%s), want %d", blocks, r.status, string(r.body), status, loc = loc)
	return string(r.body)
}

@(private = "file")
moved :: proc(state: int, only_in_memory: bool) -> string {
	return fmt.tprintf("{{\"holodec_export\":1,\"state\":%d,\"only_in_memory\":%v}}\n", state, only_in_memory)
}

@(private = "file")
refused :: proc(state: int, text: string) -> string {
	return fmt.tprintf("{{\"holodec_export\":1,\"state\":%d,\"error\":\"%s\"}}\n", state, text)
}

// What /api/function says about the positions of vfprintf, at the end of its answer.
@(private = "file")
expect_layout :: proc(t: ^testing.T, a: ^web.App, want: string, loc := #caller_location) {
	got := get(t, a, VFPRINTF, loc)
	at := strings.index(got, `,"layout":`)
	if !testing.expect(t, at >= 0, "no layout", loc = loc) do return
	got = strings.trim_suffix(got[at + len(`,"layout":`):], "}\n")
	testing.expectf(t, got == want, "got  %s\nwant %s", got, want, loc = loc)
}

@(private = "file")
in_project :: proc(blocks: string) -> string {
	return fmt.tprintf(`{{"blocks":[%s],"only_in_memory":false,"note":null,"error":null,"busy":false}}`, blocks)
}

@(private = "file")
file_text :: proc(t: ^testing.T, path: string, loc := #caller_location) -> string {
	data, err := os.read_entire_file(path, context.temp_allocator)
	testing.expect_value(t, err, nil, loc = loc)
	return string(data)
}

// All members with their names and bytes, sorted by name, as a save writes the manifest last. layout.json is
// apart from the others.
@(private = "file")
members :: proc(t: ^testing.T, path: string, loc := #caller_location) -> (others, layout: string) {
	context.allocator = context.temp_allocator
	r: zip.Reader
	testing.expect_value(t, zip.open(&r, path), nil, loc = loc)
	defer zip.close(&r)
	list: [dynamic]string
	it := zip.iterator_create(&r)
	defer zip.iterator_destroy(&it)
	for fi in zip.iterate(&it) {
		one := strings.builder_make()
		testing.expect_value(t, zip.extract_current(&it, strings.to_writer(&one)), nil, loc = loc)
		if fi.path == "layout.json" do layout = strings.to_string(one)
		else do append(&list, fmt.aprintf("%s:%d:%s\n", fi.path, strings.builder_len(one), strings.to_string(one)))
	}
	slice.sort(list[:])
	return strings.concatenate(list[:]), layout
}

@(private = "file")
put_member :: proc(t: ^testing.T, path, name, text: string, loc := #caller_location) {
	context.allocator = context.temp_allocator // zip.update leaves some of its memory to this one
	zw: zip.Writer
	testing.expect_value(t, zip.update(&zw, path, {no_sync = true}), nil, loc = loc)
	defer zip.close(&zw)
	_ = zip.remove_entry(&zw, name)
	testing.expect_value(t, zip.write_entry(&zw, name, transmute([]u8)text), nil, loc = loc)
	testing.expect_value(t, zip.commit(&zw), nil, loc = loc)
}

// The command line: adds an entry and saves.
@(private = "file")
cli_save :: proc(t: ^testing.T, o: session.Open_Options, addr: u64, loc := #caller_location) {
	s, err := session.open(o)
	defer session.error_destroy(&err)
	if !testing.expectf(t, s != nil, "open failed: %s", err.text, loc = loc) do return
	defer session.close(s)
	testing.expect_value(t, session.set_fact(s, facts.make_key(.Function_Entry, facts.code(addr)), facts.Entry_Info{is_entry = true}), facts.Error.None, loc = loc)
	err = session.save(s)
	testing.expectf(t, err.kind == .None, "save failed: %s", err.text, loc = loc)
}

@(private = "file")
GOOD_BODY :: `{"state":1735130000000001,"entry":"0x00b0","blocks":[{"start":"0x0610","x":1,"y":2}]}`

@(test)
web_layout_checks_the_request :: proc(t: ^testing.T) {
	PROJECT :: "build/web_layout_checks.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec())
	before := file_text(t, PROJECT)
	a, ok := open_app(t, {binary_path = PROJECT})
	if !ok do return
	defer web.close_app(&a)

	Case :: struct {
		status:  int,
		method:  string,
		target:  string,
		hosts:   []string,
		origins: []string,
		sites:   []string,
		types:   []string,
		markers: []string,
		length:  Maybe(int),
	}
	POST :: "POST"
	PATH :: "/api/layout"
	SITE :: "same-origin"
	cases := [?]Case{
		// The checks of every request come first, whatever else is wrong.
		{403, POST, PATH, {}, {OWN}, {SITE}, {JSON}, {"1"}, 10},
		{403, POST, PATH, {"marker.example:8017"}, {OWN}, {SITE}, {JSON}, {"1"}, 10},
		{403, POST, PATH, {IP}, {OWN}, {"cross-site"}, {JSON}, {"1"}, 10},
		{403, POST, PATH, {IP}, {OWN}, {"same-site"}, {JSON}, {"1"}, 10},
		{403, "GET", PATH, {IP}, {"http://marker.example"}, {}, {}, {}, nil},
		{403, "OPTIONS", PATH, {IP}, {"http://marker.example"}, {"cross-site"}, {}, {}, nil},
		{403, POST, "http://127.0.0.1:8017" + PATH, {IP}, {OWN}, {SITE}, {JSON}, {"1"}, 10},
		// Origin.
		{403, POST, PATH, {IP}, {}, {SITE}, {JSON}, {"1"}, 10},
		{403, POST, PATH, {IP}, {}, {}, {JSON}, {"1"}, 10},
		{403, POST, PATH, {IP}, {"http://marker.example"}, {}, {JSON}, {"1"}, 10},
		{403, POST, PATH, {IP}, {"http://marker.example:8017"}, {}, {JSON}, {"1"}, 10},
		{403, POST, PATH, {IP}, {"null"}, {}, {JSON}, {"1"}, 10},
		{403, POST, PATH, {IP}, {""}, {}, {JSON}, {"1"}, 10},
		{403, POST, PATH, {IP}, {OWN, OWN}, {SITE}, {JSON}, {"1"}, 10},
		{403, POST, PATH, {IP}, {OWN, "http://marker.example"}, {SITE}, {JSON}, {"1"}, 10},
		{403, POST, PATH, {IP}, {"http://127.0.0.1:8018"}, {}, {JSON}, {"1"}, 10},
		// Content-Type. A form of a foreign page can send the last three.
		{403, POST, PATH, {IP}, {OWN}, {SITE}, {}, {"1"}, 10},
		{403, POST, PATH, {IP}, {OWN}, {SITE}, {""}, {"1"}, 10},
		{403, POST, PATH, {IP}, {OWN}, {SITE}, {JSON, JSON}, {"1"}, 10},
		{403, POST, PATH, {IP}, {OWN}, {SITE}, {JSON + "; charset=utf-8"}, {"1"}, 10},
		{403, POST, PATH, {IP}, {OWN}, {SITE}, {JSON + ", text/plain"}, {"1"}, 10},
		{403, POST, PATH, {IP}, {OWN}, {SITE}, {"Application/JSON"}, {"1"}, 10},
		{403, POST, PATH, {IP}, {OWN}, {SITE}, {"text/plain"}, {"1"}, 10},
		{403, POST, PATH, {IP}, {OWN}, {SITE}, {"multipart/form-data"}, {"1"}, 10},
		{403, POST, PATH, {IP}, {OWN}, {SITE}, {"application/x-www-form-urlencoded"}, {"1"}, 10},
		// X-Holodec.
		{403, POST, PATH, {IP}, {OWN}, {SITE}, {JSON}, {}, 10},
		{403, POST, PATH, {IP}, {OWN}, {SITE}, {JSON}, {""}, 10},
		{403, POST, PATH, {IP}, {OWN}, {SITE}, {JSON}, {"0"}, 10},
		{403, POST, PATH, {IP}, {OWN}, {SITE}, {JSON}, {"1, 1"}, 10},
		{403, POST, PATH, {IP}, {OWN}, {SITE}, {JSON}, {"1", "1"}, 10},
		// Methods.
		{405, "GET", PATH, {IP}, {OWN}, {SITE}, {JSON}, {"1"}, nil},
		{405, "HEAD", PATH, {IP}, {}, {}, {}, {}, nil},
		{405, "PUT", PATH, {IP}, {OWN}, {SITE}, {JSON}, {"1"}, 10},
		{405, "OPTIONS", PATH, {IP}, {OWN}, {SITE}, {}, {}, nil},
		{405, "GET", PATH + "?marker", {IP}, {}, {}, {}, {}, nil},
		{405, POST, "/", {IP}, {OWN}, {SITE}, {JSON}, {"1"}, 10},
		{405, POST, "/api/state", {IP}, {OWN}, {SITE}, {JSON}, {"1"}, 10},
		{405, POST, "/api/function?entry=0x00b0", {IP}, {OWN}, {SITE}, {JSON}, {"1"}, 10},
		{405, POST, "/api/layout/", {IP}, {OWN}, {SITE}, {JSON}, {"1"}, 10},
		{405, POST, "/api/Layout", {IP}, {OWN}, {SITE}, {JSON}, {"1"}, 10},
		{405, POST, "/marker", {IP}, {OWN}, {SITE}, {JSON}, {"1"}, 10},
		// The rest.
		{400, POST, PATH + "?marker=1", {IP}, {OWN}, {SITE}, {JSON}, {"1"}, 10},
		{411, POST, PATH, {IP}, {OWN}, {SITE}, {JSON}, {"1"}, nil},
		{413, POST, PATH, {IP}, {OWN}, {SITE}, {JSON}, {"1"}, web.BODY_MAX + 1},
		{413, POST, PATH, {IP}, {OWN}, {SITE}, {JSON}, {"1"}, max(int)},
	}
	for c in cases {
		r := web.Request{c.method, c.target, c.hosts, c.origins, c.sites, c.types, c.markers, c.length, transmute([]u8)string(GOOD_BODY)}
		testing.expectf(t, !web.takes_body(&a, r), "the body would be read: %v", c)
		// post does not rely on takes_body.
		for answer in ([?]web.Response{ask(t, &a, r), web.post(&a, r, context.temp_allocator)}) {
			answer := answer
			testing.expectf(t, answer.status == c.status, "status %d: %v", answer.status, c)
			if c.status == 403 do testing.expect_value(t, string(answer.body), "refused\n")
			testing.expect(t, !strings.contains(string(answer.body), "marker"), "the answer repeats the request")
			allow := ""
			for h in answer.headers[:] {
				if h.name == "Allow" do allow = h.value
				testing.expect(t, !strings.has_prefix(h.name, "Access-Control"))
			}
			want := c.status != 405 ? "" : strings.has_prefix(c.target, PATH) && c.target != PATH + "/" ? "POST" : "GET, HEAD"
			testing.expectf(t, allow == want, "Allow: %q: %v", allow, c)
		}
	}
	testing.expect(t, file_text(t, PROJECT) == before, "the project has changed")

	// Only post carries one out.
	good := own_post(GOOD_BODY)
	testing.expect(t, web.takes_body(&a, good))
	testing.expect_value(t, web.respond(&a, good, context.temp_allocator).status, 500)
	testing.expect(t, file_text(t, PROJECT) == before, "respond has changed the project")
	at_limit := good
	at_limit.body_length = web.BODY_MAX
	testing.expect(t, web.takes_body(&a, at_limit))
	testing.expect_value(t, web.post(&a, at_limit, context.temp_allocator).status, 400) // not that long

	local := good
	local.hosts, local.origins, local.fetch_sites = {"localhost:8017"}, {"http://localhost:8017"}, {}
	testing.expect_value(t, string(ask(t, &a, local).body), moved(STATE, false))
}

@(test)
web_layout_checks_the_body :: proc(t: ^testing.T) {
	PROJECT :: "build/web_layout_body.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec())
	a, ok := open_app(t, {binary_path = PROJECT})
	if !ok do return
	defer web.close_app(&a)
	move(t, &a, `{"start":"0x0610","x":7,"y":8}`)
	before := file_text(t, PROJECT)

	NOT_JSON :: "not the expected JSON"
	HEAD :: `{"state":1735130000000001,"entry":"0x00b0","blocks":[`
	BLOCK :: `{"start":"0x0610","x":1,"y":2}`
	Case :: struct {
		status:     int,
		body, text: string,
	}
	cases := [?]Case{
		{400, "", NOT_JSON},
		{400, "marker", NOT_JSON},
		{400, "null", NOT_JSON},
		{400, "[]", NOT_JSON},
		{400, "{}", "missing field"},
		{400, `{"entry":"0x00b0","blocks":[]}`, "missing field"},
		{400, `{"state":1735130000000001,"blocks":[]}`, "missing field"},
		{400, `{"state":1735130000000001,"entry":"0x00b0"}`, "missing field"},
		{400, HEAD + `],"marker":1}`, "unknown field"},
		{400, HEAD + `],"blocks":[]}`, "field given twice"},
		{400, `{"state":1735130000000001,"state":1735130000000001,"entry":"0x00b0","blocks":[]}`, "field given twice"},
		{400, `{"state":1735130000000001,"entry":"0x0068","entry":"0x00b0","blocks":[]}`, "field given twice"},
		{400, `{"State":1735130000000001,"entry":"0x00b0","blocks":[]}`, "unknown field"},
		{400, `{"\u0073tate":1735130000000001,"entry":"0x00b0","blocks":[]}`, "unknown field"},
		{400, `{"state":"1735130000000001","entry":"0x00b0","blocks":[]}`, NOT_JSON},
		{400, `{"state":1735130000000001.0,"entry":"0x00b0","blocks":[]}`, NOT_JSON},
		{400, `{"state":null,"entry":"0x00b0","blocks":[]}`, NOT_JSON},
		{400, `{"state":18448479203709551617,"entry":"0x00b0","blocks":[]}`, "bad state"}, // STATE + 2^64
		{400, `{"state":1735130000000001,"entry":176,"blocks":[]}`, NOT_JSON},
		{400, `{"state":1735130000000001,"entry":"marker","blocks":[]}`, "bad address"},
		{400, `{"state":1735130000000001,"entry":"","blocks":[]}`, "bad address"},
		{400, `{"state":1735130000000001,"entry":"-0xb0","blocks":[]}`, "bad address"},
		{400, `{"state":1735130000000001,"entry":"0x100000000000000b0","blocks":[]}`, "bad address"}, // + 2^64
		{400, `{"state":1735130000000001,"entry":"0x00b0","blocks":null}`, NOT_JSON},
		{400, `{"state":1735130000000001,"entry":"0x00b0","blocks":{}}`, NOT_JSON},
		{400, HEAD + BLOCK + `,]}`, NOT_JSON},
		{400, HEAD + BLOCK + `]`, NOT_JSON},
		{400, HEAD + BLOCK + `]}{}`, NOT_JSON},
		{400, HEAD + BLOCK + "]}\x00", "not valid JSON"},
		{400, HEAD + "],\"\xff\":1}", "not valid JSON"},
		{400, HEAD + `[` + BLOCK + `]]}`, NOT_JSON},
		{400, HEAD + `{"start":"0x0610","x":1}]}`, "missing field"},
		{400, HEAD + `{"start":"0x0610","x":1,"y":2,"marker":3}]}`, "unknown field"},
		{400, HEAD + `{"start":"0x0610","x":1,"y":2,"y":2}]}`, "field given twice"},
		{400, HEAD + `{"start":1552,"x":1,"y":2}]}`, NOT_JSON},
		{400, HEAD + `{"start":"0x0610","x":"1","y":2}]}`, NOT_JSON},
		{400, HEAD + `{"start":"0x0610","x":1.5,"y":2}]}`, NOT_JSON},
		{400, HEAD + `{"start":"0x0610","x":1e3,"y":2}]}`, NOT_JSON},
		{400, HEAD + `{"start":"0x0610","x":NaN,"y":2}]}`, NOT_JSON},
		{400, HEAD + `{"start":"0x0610","x":1000001,"y":2}]}`, "position out of range"},
		{400, HEAD + `{"start":"0x0610","x":1,"y":-1000001}]}`, "position out of range"},
		{400, HEAD + `{"start":"0x0610","x":4294967297,"y":2}]}`, "position out of range"}, // 1 as an i32
		{400, HEAD + `{"start":"0x0610","x":1,"y":18446744073709551617}]}`, "position out of range"}, // 1 as an i64
		{400, HEAD + BLOCK + "," + BLOCK + `]}`, "a block is there twice"},
		{400, HEAD + BLOCK + `,{"start":"1552","x":1,"y":2}]}`, "a block is there twice"},
		{400, strings.repeat("[", 100_000, context.temp_allocator), NOT_JSON},
		{400, strings.repeat("[", web.BODY_MAX, context.temp_allocator), "too many values"},
		{400, `{"state":1735130000000000,"entry":"0x00b0","blocks":[],"marker":1}`, "unknown field"}, // not a 409
	}
	expect :: proc(t: ^testing.T, a: ^web.App, status: int, body, want: string, loc := #caller_location) {
		r := ask(t, a, own_post(body), loc)
		what := body[:min(len(body), 120)]
		testing.expectf(t, r.status == status && string(r.body) == want, "%s: %d\ngot  %swant %s", what, r.status, string(r.body), want, loc = loc)
	}
	for c in cases do expect(t, &a, c.status, c.body, refused(STATE, fmt.tprintf("the request is not valid: %s", c.text)))

	LOADED :: "the program was loaded again meanwhile"
	NO_BLOCK :: "the function has no such block"
	NO_FUNCTION :: "there is no function at this entry"
	for c in ([?]Case{
		{409, `{"state":1735130000000000,"entry":"0x00b0","blocks":[]}`, LOADED},
		{409, `{"state":-1735130000000001,"entry":"0x00b0","blocks":[]}`, LOADED},
		{409, `{"state":0,"entry":"0x9999","blocks":[` + BLOCK + `]}`, LOADED}, // before the function
		{400, `{"state":1735130000000001,"entry":"0x00b2","blocks":[]}`, NO_FUNCTION},
		{400, `{"state":1735130000000001,"entry":"0x0610","blocks":[]}`, NO_FUNCTION}, // only a block
		{400, `{"state":1735130000000001,"entry":"0xffffffffffffffff","blocks":[]}`, NO_FUNCTION},
		{400, HEAD + BLOCK + `,{"start":"0x0630","x":1,"y":2}]}`, NO_BLOCK}, // only in the listing
		{400, HEAD + `{"start":"0x0612","x":1,"y":2}]}`, NO_BLOCK},
		{400, HEAD + `{"start":"0x0068","x":1,"y":2}]}`, NO_BLOCK}, // of another function
	}) {
		expect(t, &a, c.status, c.body, refused(STATE, c.text))
	}

	// The largest request there can be fits.
	many := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(&many, `{{"state":%d,"entry":"0x00b0","blocks":[`, STATE)
	for i in 0 ..< session.LAYOUT_BLOCKS_MAX {
		if i > 0 do strings.write_byte(&many, ',')
		fmt.sbprintf(&many, `{{"start":"0x%x","x":-1000000,"y":-1000000}}`, max(u64) - u64(i))
	}
	largest := fmt.tprintf("%s]}", strings.to_string(many))
	expect(t, &a, 400, largest, refused(STATE, NO_BLOCK))
	one_more := fmt.tprintf(`%s,%s]}`, strings.to_string(many), BLOCK)
	expect(t, &a, 400, one_more, refused(STATE, "the request is not valid: too many blocks in a function"))

	testing.expect(t, file_text(t, PROJECT) == before, "a refused request has changed the project")
	// In any order, with white space and a byte order mark, and at the limits.
	expect(t, &a, 200, "\ufeff{ \"blocks\": [\n{\"y\": 1000000, \"start\": \"0X610\", \"x\": -1000000}, {\"start\": \"176\", \"x\": 0, \"y\": 0}],\t\"entry\": \"0xB0\", \"state\": 1735130000000001 }\r\n", moved(STATE, false))
	expect_layout(t, &a, in_project(`{"start":"0x00b0","x":0,"y":0},{"start":"0x0610","x":-1000000,"y":1000000}`))
}

@(test)
web_layout_changes_nothing_else :: proc(t: ^testing.T) {
	PROJECT :: "build/web_layout_saved.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec())
	put_member(t, PROJECT, "cache/x", "x")
	put_member(t, PROJECT, "notes.txt", "mine")
	before, _ := members(t, PROJECT)
	a, ok := open_app(t, {binary_path = PROJECT})
	if !ok do return
	defer web.close_app(&a)
	first := a.session
	state := get(t, &a, "/api/state")
	export := get(t, &a, "/api/export")
	facts_before := get(t, &a, "/api/facts")
	expect_layout(t, &a, in_project(""))

	testing.expect_value(t, move(t, &a, `{"start":"0x0610","x":40,"y":-120}`), moved(STATE, false))
	expect_layout(t, &a, in_project(`{"start":"0x0610","x":40,"y":-120}`))
	now, layout := members(t, PROJECT)
	testing.expect(t, now == before, "another member has changed")
	testing.expect_value(t, layout, "{\"holodec_layout\": 1, \"functions\": [\n{\"entry\": \"0x00b0\", \"blocks\": [{\"start\": \"0x0610\", \"x\": 40, \"y\": -120}]}\n]}\n")
	// The page must not load everything again because of what it has saved.
	testing.expect_value(t, get(t, &a, "/api/state"), state)
	testing.expect(t, a.session == first && a.state == STATE)
	testing.expect(t, get(t, &a, "/api/export") == export && get(t, &a, "/api/facts") == facts_before)

	// Another program moves a block that this function no longer has, and one of another function.
	{
		other, err := session.open({binary_path = PROJECT})
		if !testing.expect(t, other != nil, err.text) do return
		defer session.close(other)
		testing.expect_value(t, session.set_function_layout(other, 0xb0, {{0xb0, 1, 1}, {0x630, 2, 2}}).kind, session.Error_Kind.None)
		testing.expect_value(t, session.set_function_layout(other, 0x68, {{0x6e, 3, 3}}).kind, session.Error_Kind.None)
	}
	expect_layout(t, &a, in_project(`{"start":"0x00b0","x":1,"y":1}`))

	// The command line saves a fact in between: the positions can still be saved, until the page has seen it.
	cli_save(t, {binary_path = PROJECT}, 0x20)
	before, _ = members(t, PROJECT)
	testing.expect_value(t, move(t, &a, `{"start":"0x00b0","x":5,"y":6}`), moved(STATE, false))
	now, layout = members(t, PROJECT)
	testing.expect(t, now == before, "what the command line has saved is changed")
	testing.expect(t, strings.contains(layout, `{"entry": "0x0068", "blocks": [{"start": "0x006e", "x": 3, "y": 3}]}`), layout)
	// The page does not know of the block that is gone. It can come back, so its position stays.
	testing.expect(t, strings.contains(layout, `{"entry": "0x00b0", "blocks": [{"start": "0x00b0", "x": 5, "y": 6}, {"start": "0x0630", "x": 2, "y": 2}]}`), layout)
	testing.expect(t, strings.contains(get(t, &a, "/api/state"), `"revision":2,`))
	testing.expect_value(t, a.state, STATE + 1)
	expect_layout(t, &a, in_project(`{"start":"0x00b0","x":5,"y":6}`))
	old := ask(t, &a, own_post(GOOD_BODY))
	testing.expect_value(t, old.status, 409)
	testing.expect_value(t, string(old.body), refused(STATE + 1, "the program was loaded again meanwhile"))

	// No room for those that are gone, too.
	{
		other, err := session.open({binary_path = PROJECT})
		if !testing.expect(t, other != nil, err.text) do return
		defer session.close(other)
		many := make([]session.Block_Position, session.LAYOUT_BLOCKS_MAX, context.temp_allocator)
		for &b, i in many do b = {0x10000 + u64(i), 7, 7}
		testing.expect_value(t, session.set_function_layout(other, 0xb0, many[1:]).kind, session.Error_Kind.None)
		move(t, &a, `{"start":"0x00b0","x":5,"y":6}`)
		_, layout = members(t, PROJECT)
		testing.expect_value(t, strings.count(layout, `"x": 7`), session.LAYOUT_BLOCKS_MAX - 1)
		testing.expect_value(t, session.set_function_layout(other, 0xb0, many).kind, session.Error_Kind.None)
		move(t, &a, `{"start":"0x00b0","x":5,"y":6}`)
		_, layout = members(t, PROJECT)
		testing.expect(t, strings.contains(layout, `{"entry": "0x00b0", "blocks": [{"start": "0x00b0", "x": 5, "y": 6}]}`), layout)
		testing.expect_value(t, session.set_function_layout(other, 0xb0, {{0x630, 2, 2}}).kind, session.Error_Kind.None)
	}

	// No blocks: all of them are back, also those that are gone. The other function stays.
	testing.expect_value(t, move(t, &a, ""), moved(STATE + 1, false))
	expect_layout(t, &a, in_project(""))
	now, layout = members(t, PROJECT)
	testing.expect(t, now == before, "another member has changed")
	testing.expect_value(t, layout, "{\"holodec_layout\": 1, \"functions\": [\n{\"entry\": \"0x0068\", \"blocks\": [{\"start\": \"0x006e\", \"x\": 3, \"y\": 3}]}\n]}\n")
}

@(test)
web_layout_without_a_project :: proc(t: ^testing.T) {
	FOLDER :: "build/web_layout_none"
	BIN :: FOLDER + "/fibrec.elf"
	PROJECT :: BIN + ".holodec"
	_ = os.make_directory(FOLDER)
	defer os.remove(FOLDER)
	testing.expect_value(t, os.write_entire_file(BIN, FIBREC_ELF), nil)
	defer os.remove(BIN)
	defer os.remove(PROJECT)
	a, ok := open_app(t, {binary_path = BIN})
	if !ok do return
	defer web.close_app(&a)

	MEMORY :: `{"blocks":[{"start":"0x0610","x":1,"y":2}],"only_in_memory":true,"note":null,"error":null,"busy":false}`
	expect_layout(t, &a, in_project(""))
	testing.expect_value(t, move(t, &a, `{"start":"0x0610","x":1,"y":2}`), moved(STATE, true))
	expect_layout(t, &a, MEMORY)
	get(t, &a, "/api/state")
	testing.expect_value(t, a.state, STATE)
	list, err := os.read_all_directory_by_path(FOLDER, context.temp_allocator)
	testing.expect(t, err == nil && len(list) == 1, "a file was made")
	testing.expect_value(t, move(t, &a, ""), moved(STATE, false))
	expect_layout(t, &a, in_project(""))

	// The user makes one, as the page says: they go into it with the next look at the state.
	move(t, &a, `{"start":"0x0610","x":1,"y":2}`)
	cli_save(t, {binary_path = BIN}, 0x20)
	expect_layout(t, &a, MEMORY)
	testing.expect(t, strings.contains(get(t, &a, "/api/state"), `"project":"fibrec.elf.holodec","revision":1,"reload_error":null`))
	testing.expect_value(t, a.state, STATE + 1)
	expect_layout(t, &a, in_project(`{"start":"0x0610","x":1,"y":2}`))
	_, layout := members(t, PROJECT)
	testing.expect(t, strings.contains(layout, `"x": 1, "y": 2`), layout)
}

// The id in /api/program, by which a page sees that its moves belong to another project of the same binary.
@(test)
web_layout_tells_projects_apart :: proc(t: ^testing.T) {
	FOLDER :: "build/web_layout_ids"
	BIN :: FOLDER + "/fibrec.elf"
	ONE :: FOLDER + "/marker_one.holodec"
	TWO :: FOLDER + "/marker_two.holodec"
	_ = os.make_directory(FOLDER)
	defer os.remove(FOLDER)
	testing.expect_value(t, os.write_entire_file(BIN, FIBREC_ELF), nil)
	defer os.remove(BIN)
	defer os.remove(ONE)
	defer os.remove(TWO)
	make_project(t, ONE, fibrec())
	make_project(t, TWO, fibrec())

	// What is behind "project_id":, without the quotes. All else must be the same for every start.
	id_of :: proc(t: ^testing.T, o: session.Open_Options, loc := #caller_location) -> string {
		a, ok := open_app(t, o, loc)
		if !ok do return ""
		defer web.close_app(&a)
		program := get(t, &a, "/api/program", loc)
		testing.expect(t, !strings.contains(program, "marker") && !strings.contains(program, "web_layout_ids"), "a path in the answer", loc = loc)
		_, _, id := strings.partition(program, `,"project_id":`)
		testing.expect_value(t, get(t, &a, "/api/program", loc), program, loc = loc)
		return strings.trim_suffix(id, "}\n")
	}
	one := id_of(t, {binary_path = BIN, state_path = ONE})
	testing.expect_value(t, len(one), 64 + 2)
	testing.expect_value(t, id_of(t, {binary_path = ONE}), one)
	testing.expect_value(t, id_of(t, {binary_path = FOLDER + "/../web_layout_ids/marker_one.holodec"}), one)
	when ODIN_OS == .Windows do testing.expect_value(t, id_of(t, {binary_path = `build\WEB_LAYOUT_IDS\Marker_One.holodec`}), one)
	two := id_of(t, {binary_path = BIN, state_path = TWO})
	testing.expect(t, len(two) == 64 + 2 && two != one, two)
	// No project, or not yet.
	testing.expect_value(t, id_of(t, {binary_path = BIN}), "null")
	testing.expect_value(t, id_of(t, {binary = FIBREC_ELF}), "null")
	testing.expect_value(t, id_of(t, {binary_path = BIN, state_path = FOLDER + "/marker_three.holodec"}), "null")
}

@(test)
web_layout_that_cannot_be_saved :: proc(t: ^testing.T) {
	PROJECT :: "build/web_layout_errors.holodec"
	defer os.remove(PROJECT)
	make_project(t, PROJECT, fibrec())
	a, ok := open_app(t, {binary_path = PROJECT, lock_wait = 20 * time.Second})
	if !ok do return
	defer web.close_app(&a)
	unknown :: proc(text: string, busy: bool) -> string {
		return fmt.tprintf(`{{"blocks":null,"only_in_memory":false,"note":null,"error":"%s","busy":%v}}`, text, busy)
	}
	MOVE :: `{"start":"0x0610","x":1,"y":2}`

	// Damaged: the page is told, and nothing is written over it.
	put_member(t, PROJECT, "layout.json", "marker")
	before := file_text(t, PROJECT)
	WHY :: PROJECT + ": layout.json: damaged in line 1: not the expected JSON; the positions of the blocks "
	expect_layout(t, &a, unknown(WHY + "cannot be used", false))
	testing.expect_value(t, move(t, &a, MOVE, 500), refused(STATE, WHY + "cannot be used"))
	move(t, &a, "", 500)
	testing.expect(t, file_text(t, PROJECT) == before, "the project has changed")
	put_member(t, PROJECT, "layout.json", strings.repeat(" ", project.LAYOUT_MAX + 1, context.temp_allocator))
	move(t, &a, MOVE, 500)
	put_member(t, PROJECT, "layout.json", `{"holodec_layout": 2}`)
	move(t, &a, MOVE, 500)

	// There is no room for more: that is no fault of the file.
	full := strings.builder_make(context.temp_allocator)
	strings.write_string(&full, "{\"holodec_layout\": 1, \"functions\": [")
	for i in 0 ..< 4 {
		fmt.sbprintf(&full, `%s{{"entry": "%d", "blocks": [`, i > 0 ? ", " : "", i + 1)
		for k in 0 ..< 4095 do fmt.sbprintf(&full, `%s{{"start": "0x%x", "x": -1000000, "y": -1000000}}`, k > 0 ? ", " : "", max(u64) - u64(k))
		strings.write_string(&full, "]}")
	}
	room := project.LAYOUT_MAX - strings.builder_len(full) - len("\n") // ours takes a little more
	testing.expect(t, room > 100)
	fmt.sbprintf(&full, `, {{"entry": "5", "blocks": [`)
	for k := 0; strings.builder_len(full) + 130 < project.LAYOUT_MAX; k += 1 {
		fmt.sbprintf(&full, `%s{{"start": "0x%x", "x": -1000000, "y": -1000000}}`, k > 0 ? ", " : "", max(u64) - u64(k))
	}
	strings.write_string(&full, "]}]}")
	put_member(t, PROJECT, "layout.json", strings.to_string(full))
	before = file_text(t, PROJECT)
	expect_layout(t, &a, in_project(""))
	text := move(t, &a, MOVE + `,{"start":"0x00b0","x":-1000000,"y":-1000000}`, 400)
	testing.expect(t, strings.contains(text, "too large"), text)
	testing.expect(t, file_text(t, PROJECT) == before, "the project has changed")

	// Another program is using it. Nobody waits for that as long as the session would.
	{
		context.allocator = context.temp_allocator
		writer: zip.Writer
		testing.expect_value(t, zip.update(&writer, PROJECT), nil)
		defer zip.close(&writer)
		BUSY :: PROJECT + ": another program is using the file: Busy; the positions of the blocks "
		start := time.tick_now()
		expect_layout(t, &a, unknown(BUSY + "cannot be used, try again", true))
		testing.expect_value(t, move(t, &a, MOVE, 503), refused(STATE, BUSY + "cannot be used, try again"))
		testing.expect(t, time.tick_since(start) < 10 * time.Second, "waited too long")
		testing.expect_value(t, a.session.lock_wait, 20 * time.Second)
	}

	testing.expect_value(t, os.remove(PROJECT), nil)
	text = move(t, &a, MOVE, 500)
	testing.expect(t, strings.contains(text, "file not found"), text)
	testing.expect(t, !os.exists(PROJECT), "the project was made again")
}
