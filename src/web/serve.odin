package web

import "core:fmt"
import "core:mem"
import "core:net"
import "core:strings"
import "core:time"
import http "core:http/server"

// The website on a real socket. This file is the only one that uses core:http/server: everything it has
// to do is to turn its requests into ours and to send what respond gives.
//
//	server := web.Server{app = app}                         // from web.open_app
//	defer web.close_app(&server.app)
//	defer web.destroy(&server)
//	if err := web.listen(&server, 0); err != nil { ... }    // now server.app.port is known
//	err := web.serve(&server)                               // until shutdown
//
// listen, serve and destroy belong on one thread, the one of the session. A Server must not be moved
// after listen.
Server :: struct {
	app:      App, // the caller fills it but for `port`, which listen sets
	backend:  http.Server,
	handlers: [1]http.Handler,
}

Listen_Error :: http.Error
Serve_Error :: http.Serve_Error

// How long a connection may make no progress. The end of the server waits for the requests that have
// begun, so without a short limit a stuck browser would hold it up. The package's default is 20 s.
STUCK_LIMIT :: 5 * time.Second

// Port 0 is a free one that the system picks. After an error it can be called again, with another port.
listen :: proc(s: ^Server, port: int) -> Listen_Error {
	s.app.port = 0 // refuses everything
	s.handlers[0] = http.handler_with_data(s, handle)
	send, receive := http.DEFAULT_SEND_LIMITS, http.DEFAULT_HEADERS_LIMITS
	send.min = STUCK_LIMIT
	receive.min, receive.max = STUCK_LIMIT, 2 * STUCK_LIMIT
	s.backend = http.server_make({
		// Never another address: the website is for this computer only.
		address         = http.IP4_Loopback,
		port            = port,
		thread_count    = 1, // a session is for one thread at a time
		handlers        = s.handlers[:],
		request_limits  = receive,
		response_limits = send,
	})
	http.listen(&s.backend) or_return
	if s.backend.endpoint.port == 0 { // the system did not say which one it is
		http.server_destroy(&s.backend)
		return net.Bind_Error.Unknown
	}
	s.app.port = s.backend.endpoint.port
	return nil
}

// Answers requests until shutdown. Frees all of context.temp_allocator again and again, so the caller
// must have nothing in it.
serve :: proc(s: ^Server) -> Serve_Error {
	return http.serve(&s.backend)
}

// Lets serve return when the requests that have begun are answered, or stuck for too long. For any
// thread and for signal handlers. False if there is nothing to end: not after listen, or a second time.
shutdown :: proc "contextless" (s: ^Server) -> bool {
	return http.shutdown_async(&s.backend)
}

// Also after an error, and if listen was never called. The app stays open.
destroy :: proc(s: ^Server) {
	if s.backend.allocator.procedure == nil do return
	http.server_destroy(&s.backend)
}

// One line for the user, without a newline at the end.
write_listen_error :: proc(sb: ^strings.Builder, err: Listen_Error, port: int) {
	if is_in_use(err) do fmt.sbprintf(sb, "port %d is in use by another program", port)
	else do fmt.sbprintf(sb, "cannot listen on 127.0.0.1, port %d: %v", port, err)
}

@(private = "file")
is_in_use :: proc(err: Listen_Error) -> bool {
	#partial switch e in err {
	case net.Bind_Error:   return e == .Address_In_Use
	case net.Listen_Error: return e == .Address_In_Use
	}
	return false
}

@(private = "file")
handle :: proc(data: rawptr, ctx: ^http.Ctx) {
	s := (^Server)(data)
	allocator := http.transaction_allocator(ctx) // until the answer is sent
	headers := &ctx.req.headers
	hosts, hosts_ok := all_values(headers, "Host", allocator)
	origins, origins_ok := all_values(headers, "Origin", allocator)
	sites, sites_ok := all_values(headers, "Sec-Fetch-Site", allocator)
	if !hosts_ok || !origins_ok || !sites_ok {
		http.connection_close(ctx)
		return
	}
	// No path takes a body so far. One that was sent is not read, and the connection ends after the answer.
	request := Request{
		method      = http.method_string(ctx.req.line.method),
		target      = ctx.req.line.target,
		hosts       = hosts,
		origins     = origins,
		fetch_sites = sites,
	}
	refresh(&s.app, request)
	answer := respond(&s.app, request, allocator)

	ctx.res.status = http.Status(answer.status)
	for h in answer.headers[:] {
		if http.set_header(ctx, h.name, h.value) == nil do continue
		// Better no answer than one without the content security policy.
		http.connection_close(ctx)
		return
	}
	http.respond_bytes(ctx, answer.body) // without a copy, and for HEAD only the length
}

// Not headers_get, which gives only the first one. Fails for lack of memory: the checks must never see
// fewer values than were sent.
@(private = "file")
all_values :: proc(headers: ^http.Headers, name: string, allocator: mem.Allocator) -> (values: []string, ok: bool) {
	list := make([dynamic]string, allocator)
	it := http.headers_get_all_iterator(headers, name)
	for value in http.headers_get_all_iter(&it) {
		if _, err := append(&list, value); err != nil do return nil, false
	}
	return list[:], true
}
