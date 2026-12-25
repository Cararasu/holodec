// Package strict_json reads a JSON document of a known form token by token. For input that others can write, as
// the JSON parser takes double fields and numbers that do not fit, and recurses once per nesting level. This does
// neither: what is not expected is a problem, and only the caller's own procs go deeper.
//
//	r := strict_json.make_reader(data)
//	take(&r, .Open_Brace)
//	for first := true; next_item(&r, &first, .Close_Brace); {
//		switch field_name(&r) {
//		case `"x"`: once(&r, &has_x); x = take(&r, .Integer)
//		case:       fail(&r, "unknown field")
//		}
//	}
//	take(&r, .EOF)                    // then look at r.problem
//
// Texts are given as they are written, a string with its quotes. An escape in it is not decoded, so a name with
// one is just another name. A byte order mark in front of the document is skipped, as some editors write one.
package strict_json

import "core:encoding/json"
import "core:slice"
import "core:unicode/utf8"

// After the first problem nothing goes on: all procs give empty values then, and no loop with next_item turns.
Reader :: struct {
	t:       json.Tokenizer,
	tok:     json.Token, // the next one
	problem: Problem,
}

Problem :: struct {
	text: string, // a constant; "" if nothing is wrong
	line: int,
}

// The texts that the reader gives point into `data`.
make_reader :: proc(data: []u8) -> (r: Reader) {
	// The tokenizer takes a NUL byte for the end.
	if !utf8.valid_string(string(data)) || slice.contains(data, 0) {
		r.problem = {"not valid JSON", 1}
		return
	}
	r.t = json.make_tokenizer(string(data), .JSON, true)
	advance(&r)
	return
}

// The next field of an object with its quotes, up to the value.
field_name :: proc(r: ^Reader) -> string {
	name := take(r, .String)
	take(r, .Colon)
	return name
}

// Whether there is another field or element. Takes the comma in front of it, or `close` behind the last one.
next_item :: proc(r: ^Reader, first: ^bool, close: json.Token_Kind) -> bool {
	if r.problem.text != "" do return false
	if r.tok.kind == close {
		advance(r)
		return false
	}
	if !first^ do take(r, .Comma)
	first^ = false
	return r.problem.text == ""
}

// "" if the next token is of another kind.
take :: proc(r: ^Reader, kind: json.Token_Kind) -> string {
	if r.problem.text != "" do return ""
	if r.tok.kind != kind {
		fail(r, "not the expected JSON")
		return ""
	}
	text := r.tok.text
	advance(r)
	return text
}

once :: proc(r: ^Reader, has: ^bool) {
	if has^ do fail(r, "field given twice")
	has^ = true
}

// `text` is a constant. Only the first problem counts.
fail :: proc(r: ^Reader, text: string) {
	if r.problem.text == "" do r.problem = {text, r.tok.line}
}

@(private = "file")
advance :: proc(r: ^Reader) {
	line := r.t.line
	err: json.Error
	r.tok, err = json.get_token(&r.t)
	if err == .EOF do r.tok.kind = .EOF
	else if err != .None do r.tok.kind = .Invalid
	if r.tok.line == 0 do r.tok.line = line
}
