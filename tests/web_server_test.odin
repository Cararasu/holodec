// The website on a socket (src/web/serve.odin): only what web_test.odin cannot see without one. Every
// server has its own thread and a port that the system picks, and nothing here sleeps.
package tests

import "core:fmt"
import "core:net"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "../src/session"
import "../src/web"

@(private = "file")
WAIT :: 5 * time.Second

@(private = "file")
Running :: struct {
	server:       web.Server,
	thread:       ^thread.Thread,
	ready, ended: sync.Sema,
	listen_error: web.Listen_Error,
	serve_error:  web.Serve_Error,
}

// A server that answers from `s`, or nil. stop must be called for it.
@(private = "file")
start :: proc(t: ^testing.T, s: ^session.Session) -> ^Running {
	r := new(Running)
	r.server.app = {session = s, state = 1}
	r.thread = thread.create_and_start_with_poly_data(r, proc(r: ^Running) {
		defer sync.sema_post(&r.ended)
		defer web.destroy(&r.server)
		r.listen_error = web.listen(&r.server, 0)
		sync.sema_post(&r.ready)
		if r.listen_error == nil do r.serve_error = web.serve(&r.server)
	}, context)
	if !testing.expect(t, sync.sema_wait_with_timeout(&r.ready, WAIT), "the server does not start") do return nil
	if !testing.expectf(t, r.listen_error == nil, "the server cannot listen: %v", r.listen_error) {
		thread.destroy(r.thread)
		free(r)
		return nil
	}
	return r
}

@(private = "file")
stop :: proc(t: ^testing.T, r: ^Running, loc := #caller_location) {
	testing.expect(t, web.shutdown(&r.server), "nothing to shut down", loc = loc)
	// To wait for the thread without a limit could stop the whole test run.
	if !testing.expect(t, sync.sema_wait_with_timeout(&r.ended, WAIT), "the server does not end", loc = loc) do return
	testing.expectf(t, r.serve_error == nil, "the server ended with %v", r.serve_error, loc = loc)
	thread.destroy(r.thread)
	free(r)
}

@(private = "file")
connect :: proc(t: ^testing.T, r: ^Running, loc := #caller_location) -> (socket: net.TCP_Socket, ok: bool) {
	err: net.Network_Error
	socket, err = net.dial_tcp(net.Endpoint{net.IP4_Loopback, r.server.app.port})
	testing.expectf(t, err == nil, "cannot connect: %v", err, loc = loc) or_return
	testing.expect(t, net.set_option(socket, .Receive_Timeout, WAIT) == nil, loc = loc)
	testing.expect(t, net.set_option(socket, .Send_Timeout, WAIT) == nil, loc = loc)
	return socket, true
}

@(private = "file")
send :: proc(t: ^testing.T, socket: net.TCP_Socket, text: string, loc := #caller_location) {
	err := send_all(socket, transmute([]u8)text)
	testing.expectf(t, err == nil, "cannot send: %v", err, loc = loc)
}

// On Linux the system may interrupt a wait on a socket that has a time limit, with no fault of either side.
// Then one has to try again, which core:net leaves to its caller.
send_all :: proc(socket: net.TCP_Socket, data: []u8) -> net.TCP_Send_Error {
	rest := data
	for {
		n, err := net.send_tcp(socket, rest)
		rest = rest[n:]
		if err != .Interrupted do return err
	}
}

// Like net.recv_tcp, but goes on after an interruption, as send_all does.
receive_some :: proc(socket: net.TCP_Socket, buf: []u8) -> (n: int, err: net.TCP_Recv_Error) {
	for {
		n, err = net.recv_tcp(socket, buf)
		if err != .Interrupted do return
	}
}

@(private = "file")
Reply :: struct {
	status: int,
	head:   string, // all lines with their ends
	body:   string,
}

// Reads one answer, but not more, as the connection may stay open. In context.temp_allocator.
@(private = "file")
receive :: proc(t: ^testing.T, socket: net.TCP_Socket, has_body := true, loc := #caller_location) -> (reply: Reply) {
	END :: "\r\n\r\n"
	text := strings.builder_make(context.temp_allocator)
	head_len, want := -1, 0
	buf: [4096]u8
	for head_len < 0 || strings.builder_len(text) < want {
		n, err := receive_some(socket, buf[:])
		if !testing.expectf(t, err == nil && n > 0, "the answer ends too early: %v after %q", err, strings.to_string(text), loc = loc) do return
		strings.write_bytes(&text, buf[:n])
		if head_len >= 0 do continue
		so_far := strings.to_string(text)
		at := strings.index(so_far, END)
		if at < 0 do continue
		head_len = at + len(END)
		length, ok := strconv.parse_int(reply_header({head = so_far[:head_len]}, "Content-Length"), 10)
		if !testing.expectf(t, ok, "no length in %q", so_far, loc = loc) do return
		want = head_len + (has_body ? length : 0)
	}
	all := strings.to_string(text)
	testing.expectf(t, len(all) == want, "more than the answer: %q", all, loc = loc)
	reply.head, reply.body = all[:head_len], all[head_len:]
	VERSION :: "HTTP/1.1 "
	if testing.expectf(t, strings.has_prefix(reply.head, VERSION) && len(reply.head) > len(VERSION) + 3, "got %q", reply.head, loc = loc) {
		reply.status, _ = strconv.parse_int(reply.head[len(VERSION):][:3], 10)
	}
	return
}

@(private = "file")
reply_header :: proc(r: Reply, name: string) -> string {
	rest := r.head
	for line in strings.split_lines_iterator(&rest) {
		key, _, value := strings.partition(line, ":")
		if strings.equal_fold(key, name) do return strings.trim_space(value)
	}
	return ""
}

// One request on a connection of its own.
@(private = "file")
fetch :: proc(t: ^testing.T, r: ^Running, text: string, has_body := true, loc := #caller_location) -> Reply {
	socket, ok := connect(t, r, loc)
	if !ok do return {}
	defer net.close(socket)
	send(t, socket, text, loc)
	return receive(t, socket, has_body, loc)
}

@(private = "file")
open_session :: proc(t: ^testing.T) -> ^session.Session {
	s, err := session.open({binary = #load("../workingdir/fibrec.elf"), binary_path = "fibrec.elf"})
	defer session.error_destroy(&err)
	if !testing.expectf(t, s != nil, "open failed: %s", err.text) do return nil
	testing.expect(t, session.update(s).kind == .None)
	return s
}

@(test)
web_server_answers :: proc(t: ^testing.T) {
	s := open_session(t)
	if s == nil do return
	defer session.close(s)
	r := start(t, s)
	if r == nil do return
	defer stop(t, r)
	port := r.server.app.port
	testing.expect(t, port != 0)
	testing.expect_value(t, r.server.backend.endpoint, net.Endpoint{net.IP4_Loopback, port})
	// Waiting for them would take too long here.
	testing.expect_value(t, r.server.backend.opts.response_limits.min, web.STUCK_LIMIT)
	testing.expect_value(t, r.server.backend.opts.request_limits.min, web.STUCK_LIMIT)
	testing.expect_value(t, r.server.backend.opts.body_limits.min, web.STUCK_LIMIT)
	testing.expect_value(t, r.server.backend.opts.body_limits.max, 2 * web.STUCK_LIMIT)
	testing.expect_value(t, r.server.backend.opts.body_limits.max_size, web.BODY_MAX)
	own := fmt.tprintf("Host: 127.0.0.1:%d\r\n", port)

	// The same status, headers and body as from respond. The connection stays open for the next request.
	socket, connected := connect(t, r)
	if !connected do return
	defer net.close(socket)
	app := r.server.app
	host := fmt.tprintf("127.0.0.1:%d", port)
	expect_same :: proc(t: ^testing.T, got: Reply, want: web.Response, loc := #caller_location) {
		want := want
		testing.expect_value(t, got.status, want.status, loc = loc)
		testing.expect_value(t, got.body, string(want.body), loc = loc)
		for h in want.headers[:] do testing.expect_value(t, reply_header(got, h.name), h.value, loc = loc)
	}
	for target in ([?]string{"/", "/api/state", "/api/export", "/api/marker", "/api/state?marker"}) {
		send(t, socket, fmt.tprintf("GET %s HTTP/1.1\r\n%s\r\n", target, own))
		want := web.respond(&app, {method = "GET", target = target, hosts = {host}}, context.temp_allocator)
		expect_same(t, receive(t, socket), want)

		send(t, socket, fmt.tprintf("HEAD %s HTTP/1.1\r\n%s\r\n", target, own))
		head := receive(t, socket, has_body = false)
		testing.expect_value(t, reply_header(head, "Content-Length"), fmt.tprint(len(want.body)))
		want.body = nil
		expect_same(t, head, want)
	}

	// A body is not read, and must not be taken for the next request.
	post := fetch(t, r, fmt.tprintf("POST /api/state HTTP/1.1\r\n%sContent-Length: 25\r\n\r\nGET /marker HTTP/1.1\r\n\r\n.", own))
	expect_same(t, post, web.respond(&app, {method = "POST", target = "/api/state", hosts = {host}}, context.temp_allocator))
	testing.expect_value(t, reply_header(post, "Connection"), "close")
}

@(test)
web_server_refuses_foreign_requests :: proc(t: ^testing.T) {
	s := open_session(t)
	if s == nil do return
	defer session.close(s)
	r := start(t, s)
	if r == nil do return
	defer stop(t, r)
	port := r.server.app.port
	own := fmt.tprintf("Host: 127.0.0.1:%d\r\n", port)
	own_origin := fmt.tprintf("Origin: http://127.0.0.1:%d\r\n", port)

	Case :: struct {
		status:  int,
		line:    string,
		headers: []string,
	}
	STATE :: "GET /api/state HTTP/1.1"
	for c in ([?]Case{
		{200, STATE, {own, own_origin, "sec-fetch-site: same-origin\r\n"}},
		{200, STATE, {fmt.tprintf("host: localhost:%d\r\n", port)}},
		{403, STATE, {"Host: marker.example\r\n"}},
		{403, STATE, {fmt.tprintf("Host: marker.example:%d\r\n", port)}},
		{403, STATE, {own, "Origin: http://marker.example\r\n"}},
		{403, STATE, {own, "origin: null\r\n"}},
		// Of several, the first one is not enough.
		{403, STATE, {own, own_origin, "Origin: http://marker.example\r\n"}},
		{403, STATE, {own, own_origin, "oRIGIN: http://marker.example\r\n"}},
		{403, STATE, {own, "Sec-Fetch-Site: same-origin\r\n", "Sec-Fetch-Site: cross-site\r\n"}},
		{403, STATE, {own, "Sec-Fetch-Site: cross-site\r\n"}},
		{403, fmt.tprintf("GET http://127.0.0.1:%d/api/state HTTP/1.1", port), {own}},
		{403, "GET /api/state HTTP/1.0", {}}, // only HTTP/1.1 must have a Host
	}) {
		request := fmt.tprintf("%s\r\n%s\r\n", c.line, strings.concatenate(c.headers, context.temp_allocator))
		reply := fetch(t, r, request)
		testing.expectf(t, reply.status == c.status, "%q: got %d", request, reply.status)
		if c.status == 403 do testing.expect_value(t, reply.body, "refused\n")
		testing.expect(t, strings.has_prefix(reply_header(reply, "Content-Security-Policy"), "default-src 'none'"))
		testing.expect(t, !strings.contains(reply.head, "marker"))
	}
}

@(test)
web_server_port_in_use :: proc(t: ^testing.T) {
	s := open_session(t)
	if s == nil do return
	defer session.close(s)
	r := start(t, s)
	if r == nil do return
	defer stop(t, r)

	port := r.server.app.port
	second := web.Server{app = {session = s, state = 1}}
	defer web.destroy(&second)
	testing.expect(t, !web.shutdown(&second)) // nothing to end yet
	err := web.listen(&second, port)
	testing.expect(t, err != nil)
	testing.expect_value(t, second.app.port, 0)
	sb := strings.builder_make(context.temp_allocator)
	web.write_listen_error(&sb, err, port)
	testing.expect_value(t, strings.to_string(sb), fmt.tprintf("port %d is in use by another program", port))

	// The same Server can try another one.
	err = web.listen(&second, 0)
	testing.expectf(t, err == nil, "cannot listen: %v", err)
	testing.expect(t, second.app.port != 0 && second.app.port != port)

	never: web.Server
	web.destroy(&never)
}

@(test)
web_server_silent_clients :: proc(t: ^testing.T) {
	s := open_session(t)
	if s == nil do return
	defer session.close(s)
	r := start(t, s)
	if r == nil do return
	nothing: net.TCP_Socket
	defer if nothing != {} do net.close(nothing) // after the server has ended, which it must not hold up
	defer stop(t, r)
	own := fmt.tprintf("Host: 127.0.0.1:%d\r\n", r.server.app.port)

	ok: bool
	nothing, ok = connect(t, r)
	if !ok do return
	// Requests that have begun are waited for up to web.STUCK_LIMIT, so these two are closed before.
	half, half_ok := connect(t, r)
	if !half_ok do return
	defer net.close(half)
	send(t, half, "GET /api/state HTTP/1.1\r\nHo")
	// Asks for a lot and does not read it.
	reader, reader_ok := connect(t, r)
	if !reader_ok do return
	defer net.close(reader)
	for _ in 0 ..< 20 do send(t, reader, fmt.tprintf("GET /api/export HTTP/1.1\r\n%s\r\n", own))

	testing.expect_value(t, fetch(t, r, fmt.tprintf("GET /api/state HTTP/1.1\r\n%s\r\n", own)).status, 200)
	// The rest of the request comes late, but is still answered.
	send(t, half, own[2:])
	send(t, half, "\r\n")
	testing.expect_value(t, receive(t, half).status, 200)
}

// POST /api/layout. What is in the body is tested in web_layout_test.odin.
@(test)
web_server_takes_a_body :: proc(t: ^testing.T) {
	s := open_session(t)
	if s == nil do return
	defer session.close(s)
	r := start(t, s)
	if r == nil do return
	defer stop(t, r)
	port := r.server.app.port
	host := fmt.tprintf("Host: 127.0.0.1:%d\r\n", port)
	origin := fmt.tprintf("Origin: http://127.0.0.1:%d\r\n", port)
	JSON :: "Content-Type: application/json\r\n"
	MARK :: "X-Holodec: 1\r\n"
	POST :: "POST /api/layout HTTP/1.1\r\n"
	body := `{"state":1,"entry":"0x00b0","blocks":[{"start":"0x0610","x":1,"y":2}]}`
	LENGTH := fmt.tprintf("Content-Length: %d\r\n", len(body))
	get := fmt.tprintf("GET /api/function?entry=0x00b0 HTTP/1.1\r\n%s\r\n", host)
	EMPTY :: `"layout":{"blocks":[],`

	// Refused without reading the body, which does not even come here.
	Case :: struct {
		status:  int,
		headers: []string,
	}
	for c in ([?]Case{
		{403, {host, JSON, MARK, LENGTH}},
		{403, {host, "Origin: http://marker.example\r\n", JSON, MARK, LENGTH}},
		{403, {host, origin, "origin: http://marker.example\r\n", JSON, MARK, LENGTH}},
		{403, {host, origin, JSON, "content-type: text/plain\r\n", MARK, LENGTH}},
		{403, {host, origin, JSON, MARK, "x-holodec: 2\r\n", LENGTH}},
		{403, {host, origin, JSON, LENGTH}},
		{411, {host, origin, JSON, MARK, "Transfer-Encoding: chunked\r\n"}},
		{413, {host, origin, JSON, MARK, fmt.tprintf("Content-Length: %d\r\n", web.BODY_MAX + 1)}},
		{413, {host, origin, JSON, MARK, "Content-Length: 1000000000000\r\n", "Expect: 100-continue\r\n"}},
	}) {
		request := fmt.tprintf("%s%s\r\n", POST, strings.concatenate(c.headers, context.temp_allocator))
		reply := fetch(t, r, request)
		testing.expectf(t, reply.status == c.status, "%q: got %d", request, reply.status)
		testing.expect(t, strings.has_prefix(reply_header(reply, "Content-Security-Policy"), "default-src 'none'"))
		testing.expect_value(t, reply_header(reply, "Connection"), "close")
	}
	testing.expect(t, strings.contains(fetch(t, r, get).body, EMPTY), "a refused request was carried out")

	// Never finished: it changes nothing and holds nobody up.
	half, half_ok := connect(t, r)
	if !half_ok do return
	defer net.close(half)
	send(t, half, fmt.tprintf("%s%s%s%s%s%s\r\n%s", POST, host, origin, JSON, MARK, LENGTH, body[:30]))

	// In pieces. The requests in between make sure that the server has seen each of them alone.
	socket, ok := connect(t, r)
	if !ok do return
	defer net.close(socket)
	send(t, socket, fmt.tprintf("%s%s%s%s%s%s\r\n", POST, host, origin, JSON, MARK, LENGTH))
	testing.expect(t, strings.contains(fetch(t, r, get).body, EMPTY))
	for i := 0; i < len(body); i += 25 {
		testing.expect(t, strings.contains(fetch(t, r, get).body, EMPTY), "carried out before the end of the body")
		send(t, socket, body[i:min(i + 25, len(body))])
	}
	reply := receive(t, socket)
	testing.expect_value(t, reply.status, 200)
	testing.expect_value(t, reply.body, "{\"holodec_export\":1,\"state\":1,\"only_in_memory\":true}\n")
	testing.expect(t, strings.has_prefix(reply_header(reply, "Content-Security-Policy"), "default-src 'none'"))
	// The connection goes on with the next request, and with one that comes together with its body.
	send(t, socket, get)
	testing.expect(t, strings.contains(receive(t, socket).body, `"layout":{"blocks":[{"start":"0x0610","x":1,"y":2}],"only_in_memory":true,`))
	send(t, socket, fmt.tprintf("%s%s%s%s%sContent-Length: 0\r\n\r\n", POST, host, origin, JSON, MARK))
	testing.expect_value(t, receive(t, socket).status, 400)
	largest := strings.repeat(" ", web.BODY_MAX, context.temp_allocator)
	send(t, socket, fmt.tprintf("%s%s%s%s%sContent-Length: %d\r\n\r\n%s", POST, host, origin, JSON, MARK, len(largest), largest))
	testing.expect_value(t, receive(t, socket).status, 400)
}
