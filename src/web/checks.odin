package web

import "core:strconv"
import "core:strings"
import "../ssa"

// Keeps other websites out: a browser that has one of them open can send requests to this server as
// well. Before anything else is looked at. The answers are the same whatever is wrong and repeat nothing.
@(private)
check :: proc(a: ^App, r: Request) -> (answer: Answer, refused: bool) {
	if !is_our_own(a, r) do return text_answer(403, "refused\n"), true
	path, _, query := strings.partition(r.target, "?")
	if path == LAYOUT_PATH {
		if r.method != "POST" do return text_answer(405, "only POST\n", allow = "POST"), true
		return check_post(r, query)
	}
	if r.method != "GET" && r.method != "HEAD" do return text_answer(405, "only GET and HEAD\n", allow = "GET, HEAD"), true
	return {}, false
}

// On top of is_our_own: what a POST must have, up to its body.
@(private = "file")
check_post :: proc(r: Request, query: string) -> (answer: Answer, refused: bool) {
	// Browsers always send an Origin with a POST. A page of another website cannot send this type and
	// X-Holodec before a CORS answer that we never give, and a form not at all. Each exactly once and as our
	// page writes it, so no parameter like "; charset=utf-8" either: JSON has only one.
	if len(r.origins) != 1 || !is_only(r.content_types, "application/json") || !is_only(r.markers, "1") {
		return text_answer(403, "refused\n"), true
	}
	if query != "" do return text_answer(400, "nothing may follow the address\n"), true
	// So a large body is refused before any of it is read. Without a length it would be a chunked one, which
	// no browser sends for a text.
	length, known := r.body_length.?
	if !known do return text_answer(411, "the length is missing\n"), true
	if length > BODY_MAX do return text_answer(413, "too large\n"), true
	return {}, false
}

@(private = "file")
is_only :: proc(values: []string, wanted: string) -> bool {
	return len(values) == 1 && values[0] == wanted
}

@(private = "file")
is_our_own :: proc(a: ^App, r: Request) -> bool {
	// Not "http://...", which a proxy gets.
	if !strings.has_prefix(r.target, "/") do return false
	// Another name can lead to 127.0.0.1 (DNS rebinding), and then its pages are of one origin with us.
	if len(r.hosts) != 1 || !is_our_host(r.hosts[0], a.port) do return false
	// "null" is no origin of ours: any page can send it from a sandboxed frame.
	HTTP :: "http://"
	switch len(r.origins) {
	case 0:
	case 1:
		origin := r.origins[0]
		if !strings.has_prefix(origin, HTTP) || !is_our_host(origin[len(HTTP):], a.port) do return false
	case: return false
	}
	// <img src="http://127.0.0.1:..."> in a foreign page sends no Origin, but this.
	switch len(r.fetch_sites) {
	case 0:
	case 1:  if r.fetch_sites[0] != "same-origin" && r.fetch_sites[0] != "none" do return false
	case:    return false
	}
	return true
}

// Exactly as browsers write it: lower case, no dot at the end, the port in decimal and left out only if
// it is 80.
@(private = "file")
is_our_host :: proc(host: string, port: int) -> bool {
	name, colon, digits := strings.partition(host, ":")
	if name != "127.0.0.1" && name != "localhost" do return false
	if colon == "" do return port == 80
	buf: [32]u8
	return digits == strconv.write_int(buf[:], i64(port), 10)
}

@(private)
Param :: enum {
	Entry,
	From,
	Count,
	Ir,
	Detail,
}

@(rodata, private = "file")
param_names := [Param]string{
	.Entry  = "entry",
	.From   = "from",
	.Count  = "count",
	.Ir     = "ir",
	.Detail = "detail",
}

@(private)
Query :: struct {
	entry, from: u64,
	count:       int, // 1 to COUNT_MAX
	ir:          bool,
	detail:      ssa.Detail,
}

// Blocks in one answer of /api/listing.
COUNT_MAX :: 500

// Only names in `allowed`, each at most once, and all in `needed`. Values have only one form, without
// percent codes: addresses as in the JSON (capital digits are fine too), `count` in decimal, `ir` 0 or 1,
// `detail` short (as without it) or complete.
@(private)
parse_query :: proc(text: string, allowed, needed: bit_set[Param]) -> (q: Query, ok: bool) {
	given: bit_set[Param]
	rest := text
	for more := text != ""; more; {
		item, amp, tail := strings.partition(rest, "&")
		rest, more = tail, amp != ""
		name, _, value := strings.partition(item, "=")
		param := find_param(name) or_return
		if param not_in allowed || param in given do return
		given += {param}
		switch param {
		case .Entry: q.entry = parse_address(value) or_return
		case .From:  q.from = parse_address(value) or_return
		case .Count:
			q.count = int(parse_digits(value, 10, 3) or_return)
			if q.count < 1 || q.count > COUNT_MAX do return
		case .Ir:
			if value != "0" && value != "1" do return
			q.ir = value == "1"
		case .Detail:
			switch value {
			case "short":    q.detail = .Short
			case "complete": q.detail = .Complete
			case:            return
			}
		}
	}
	return q, needed <= given
}

@(private = "file")
find_param :: proc(name: string) -> (Param, bool) {
	for known, param in param_names do if name == known do return param, true
	return {}, false
}

@(private = "file")
parse_address :: proc(text: string) -> (addr: u64, ok: bool) {
	if !strings.has_prefix(text, "0x") do return
	return parse_digits(text[2:], 16, 16)
}

// Not strconv.parse_u64, which also takes "_" and "+". `digits_max` must be so small that nothing overflows.
@(private = "file")
parse_digits :: proc(text: string, base: u64, digits_max: int) -> (n: u64, ok: bool) {
	if len(text) == 0 || len(text) > digits_max do return
	for c in transmute([]u8)text {
		digit: u64
		switch c {
		case '0' ..= '9': digit = u64(c - '0')
		case 'a' ..= 'f': digit = u64(c - 'a') + 10
		case 'A' ..= 'F': digit = u64(c - 'A') + 10
		case:             return 0, false
		}
		if digit >= base do return 0, false
		n = n * base + digit
	}
	return n, true
}
