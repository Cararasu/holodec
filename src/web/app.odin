// Package web is the website. respond answers its requests, as plain data in and out: no socket, no
// thread, no printing. serve.odin is the server around it, which fills a Request and sends what respond gives:
//
//	app, err := web.open_app({options = {binary_path = "fw.hex"}})
//	...                                                     // err.kind as from session.open
//	defer web.close_app(&app)
//	app.port = 8017
//	answer: web.Response
//	if web.takes_body(&app, request) {
//		request.body = ...                              // only now read it
//		answer = web.post(&app, request, request_allocator) // may write positions of blocks, see layout.odin
//	} else {
//		web.refresh(&app, request)                      // may load a changed project, see reload.odin
//		answer = web.respond(&app, request, request_allocator)
//	}
//	...                                                     // send status, all headers, body
//
// The paths are described in src/README.md, "Website".
package web

import "core:encoding/hex"
import "core:encoding/json"
import "core:mem"
import "core:mem/virtual"
import "core:os"
import "core:strings"
import "../export"
import "../project"
import "../session"

// What the requests are answered from. respond changes no result, post may change the positions of blocks in the
// session and in its project, and refresh all but the port. One thread at a time, like the session. Without
// `input` it can also be filled by hand: then nothing is ever loaded again, and the session stays the caller's.
App :: struct {
	session:      ^session.Session, // after an update
	// Another one for each session, so that a page never mixes two of them: it goes up when `session` is
	// replaced, and starts with the time, as a page can stay open while the program is started again.
	state:        int,
	port:         int,              // the one that is really listened on; the checks compare with it
	// Why the session is not what the project has now, "" if nothing is wrong. With `input` it is in the
	// allocator of the session.
	reload_error: string,
	input:        Maybe(Input),     // what `session` was opened with
	failed:       Maybe(Failed_Load), // the last reload, if it did not work
}

// All values as they were sent. Of a header that may be there several times, all of them: the checks
// refuse more than one.
Request :: struct {
	method:        string,
	target:        string,   // with the query: "/api/function?entry=0x0610"
	hosts:         []string, // Host
	origins:       []string, // Origin
	fetch_sites:   []string, // Sec-Fetch-Site
	content_types: []string, // Content-Type
	markers:       []string, // X-Holodec
	body_length:   Maybe(int), // Content-Length; nil without one
	body:          []u8,     // only for post
}

Header :: struct {
	name, value: string,
}

Response :: struct {
	status:  int,
	headers: [dynamic; 8]Header, // all but those about the connection and the length
	body:    []u8,               // for HEAD the one of GET: send only its length
}

// Never fails: every error is an answer. The body is in `allocator` or a constant, and the headers are
// constants. Nothing points into the session or the request, so both may be gone when it is sent.
//
// It changes nothing that an answer shows: the session only keeps the SSA forms that /api/ssa has asked for,
// until an update or a reload drops them. A POST that passes the checks is an error here: that one is for post.
respond :: proc(a: ^App, r: Request, allocator: mem.Allocator) -> Response {
	answer, refused := check(a, r)
	switch {
	case refused:
	case r.method == "POST": answer = text_answer(500, "not carried out\n")
	case:                    answer = route(a, r, allocator)
	}
	return response(answer)
}

// The only place that makes a Response, so no answer is without the fixed headers.
@(private)
response :: proc(answer: Answer) -> (out: Response) {
	out.status, out.body = answer.status, answer.body
	append(&out.headers, ..FIXED_HEADERS[:])
	append(&out.headers, Header{"Content-Type", answer.content_type})
	if answer.allow != "" do append(&out.headers, Header{"Allow", answer.allow})
	return
}

@(rodata)
FIXED_HEADERS := [?]Header{
	// Nothing but our own files, and no script or style inside a page: even if text from a binary got into
	// the page as markup, it could not run or send anything.
	{"Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"},
	{"X-Content-Type-Options", "nosniff"},
	{"Cross-Origin-Resource-Policy", "same-origin"},
	{"Referrer-Policy", "no-referrer"},
	{"Cache-Control", "no-store"}, // firmware does not belong into the cache of a browser
}

// --- private ----------------------------------------------------------------------------

@(private)
Answer :: struct {
	status:       int,
	content_type: string,
	body:         []u8,
	allow:        string, // only with 405
}

@(private)
TEXT :: "text/plain; charset=utf-8"
@(private = "file")
JSON :: "application/json"

// `text` is a constant.
@(private)
text_answer :: proc(status: int, text: string, allow := "") -> Answer {
	return {status, TEXT, transmute([]u8)text, allow}
}

// For a request that has passed the checks.
@(private = "file")
route :: proc(a: ^App, r: Request, allocator: mem.Allocator) -> Answer {
	path, _, query := strings.partition(r.target, "?")
	for file in STATIC_FILES {
		if path != file.path do continue
		if _, ok := parse_query(query, {}, {}); !ok do return bad_query(a, allocator)
		return {status = 200, content_type = file.content_type, body = file.body}
	}

	allowed, needed: bit_set[Param]
	switch path {
	case "/api/state", "/api/program", "/api/facts", "/api/export":
	case "/api/function": allowed, needed = {.Entry, .Ir}, {.Entry}
	case "/api/ssa":      allowed, needed = {.Entry, .Detail}, {.Entry}
	case "/api/listing":  allowed, needed = {.From, .Count, .Ir}, {.From, .Count}
	case:                 return error_answer(a, 404, "there is nothing at this address", allocator)
	}
	q, ok := parse_query(query, allowed, needed)
	if !ok do return bad_query(a, allocator)

	s := a.session
	if path == "/api/state" {
		part := State_Part{binary = s.binary_name, revision = s.revision}
		if s.state_from != "" do part.project = os.base(s.state_from)
		if a.reload_error != "" do part.reload_error = a.reload_error
		return json_answer(200, Part_Answer(State_Part){export.VERSION, a.state, part}, allocator)
	}

	// Without results there is nothing to export, see package export.
	if s.analysis.outcome.kind == .Fact do return no_results(a, allocator)

	// The parts hold texts of the session. Only what is written from them leaves this proc. The pages
	// come from the system, not from `allocator`: no test sees it if they are not freed.
	arena: virtual.Arena
	defer virtual.arena_destroy(&arena)
	scratch := virtual.arena_allocator(&arena)
	switch path {
	case "/api/program":
		answer := Program_Answer{export.program_part(s, scratch), project_id(s, scratch)}
		return json_answer(200, Part_Answer(Program_Answer){export.VERSION, a.state, answer}, allocator)
	case "/api/function":
		part, found := export.function_part(s, q.entry, {ir = q.ir}, scratch)
		if !found do return error_answer(a, 404, "there is no function at this entry", allocator)
		answer := Function_Answer{part, read_layout(a, q.entry, scratch)}
		return json_answer(200, Part_Answer(Function_Answer){export.VERSION, a.state, answer}, allocator)
	case "/api/ssa":
		part, err := export.ssa_part(s, q.entry, q.detail, scratch)
		switch err {
		case .None:
		case .No_Function:   return error_answer(a, 404, "there is no function at this entry", allocator)
		case .Out_Of_Memory: return out_of_memory() // not in `error` of the part: a page may keep that answer
		}
		return json_answer(200, Part_Answer(export.Ssa_Part){export.VERSION, a.state, part}, allocator)
	case "/api/listing":
		part := export.listing_part(s, q.from, q.count, {ir = q.ir}, scratch)
		return json_answer(200, Part_Answer(export.Listing_Part){export.VERSION, a.state, part}, allocator)
	case "/api/facts":
		return json_answer(200, Part_Answer(export.Facts_Part){export.VERSION, a.state, export.facts_part(s, scratch)}, allocator)
	}
	return json_answer(200, export.document(s, {}, scratch), allocator) // the same bytes as with -json=
}

@(private)
Part_Answer :: struct($Part: typeid) {
	holodec_export: int, // export.VERSION
	state:          int, // App.state
	using _:        Part, // the JSON has its fields beside ours only if it is called _
}

@(private = "file")
Program_Answer :: struct {
	using _:    export.Program_Part,
	project_id: Maybe(string), // no part of the format either, see project_id
}

// Another one for each project file, so that a page sees when the program was started again with another project of
// the same binary: positions of blocks must not get from one to the other. nil: there is no project.
@(private = "file")
project_id :: proc(s: ^session.Session, allocator: mem.Allocator) -> Maybe(string) {
	if !s.seen.exists do return nil
	hash, ok := project.path_hash(s.state_path)
	if !ok do return nil
	return string(hex.encode(hash[:], allocator))
}

@(private = "file")
Function_Answer :: struct {
	using _: export.Function_Part,
	layout:  Layout, // no part of the format: it is not about the program
}

@(private = "file")
State_Part :: struct {
	binary:       string,
	project:      Maybe(string), // the file the decisions were read from, without its folder; null: none
	revision:     i64,           // of that project, 0 without one
	reload_error: Maybe(string),
}

// With `state`: a function can be gone because the page still shows an older one.
@(private = "file")
Error_Part :: struct {
	error: string,
}

// `text` says nothing that was in the request.
@(private)
error_answer :: proc(a: ^App, status: int, text: string, allocator: mem.Allocator) -> Answer {
	return json_answer(status, Part_Answer(Error_Part){export.VERSION, a.state, {text}}, allocator)
}

@(private)
no_results :: proc(a: ^App, allocator: mem.Allocator) -> Answer {
	return error_answer(a, 500, "the analysis has failed, there are no results", allocator)
}

@(private = "file")
bad_query :: proc(a: ^App, allocator: mem.Allocator) -> Answer {
	return error_answer(a, 400, "the part of the address after ? is not valid", allocator)
}

@(private = "file")
out_of_memory :: proc() -> Answer { return text_answer(500, "out of memory\n") }

@(private)
json_answer :: proc(status: int, value: any, allocator: mem.Allocator) -> Answer {
	sb: strings.Builder
	sb.buf.allocator = allocator
	err: json.Marshal_Error = export.write(&sb, value)
	if err != nil { // only a lack of memory, see export.to_json
		strings.builder_destroy(&sb)
		return out_of_memory()
	}
	return {status = status, content_type = JSON, body = sb.buf[:]}
}
