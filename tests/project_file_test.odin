// The container of a project (src/project): what it accepts, and what it refuses without a crash,
// a leak or a large allocation. Bad files are made with core:archive/zip, which allows double names,
// or by changing bytes of a good one.
package tests

import "core:archive"
import "core:archive/zip"
import "core:bytes"
import "core:encoding/endian"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"
import "../src/project"

@(private = "file")
EMPTY_DECISIONS :: `{"holodec_project": 1, "facts": [], "suppressed": [], "disabled_sources": []}`

// The SHA-256 of "abc", which small_members has as the binary.
@(private = "file")
ABC_SHA :: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

@(private = "file")
GOOD_MANIFEST :: `{"holodec_project": 2, "revision": 7, "binary": "binary/fw.hex", "binary_sha256": "` + ABC_SHA + `"}`

@(private = "file")
Zip_Member :: struct {
	path, data: string,
	type:       archive.Entry_Type,
	password:   string,
}

@(private = "file")
as_bytes :: proc(s: string) -> []byte { return transmute([]byte)s }

@(private = "file")
error_text :: proc(e: project.Error) -> string {
	sb := strings.builder_make(context.temp_allocator)
	project.write_error(&sb, e)
	return strings.to_string(sb)
}

// Writes a zip file with these members in this order.
@(private = "file")
make_zip :: proc(t: ^testing.T, path: string, members: []Zip_Member, loc := #caller_location) {
	zw: zip.Writer
	testing.expect_value(t, zip.create(&zw, path, {no_sync = true}), nil, loc = loc)
	defer zip.close(&zw)
	for m in members {
		fi := archive.File_Info{path = m.path, type = m.type, size = i64(len(m.data))}
		data: zip.Entry_Data
		if m.type != .Directory do data = as_bytes(m.data)
		opts := zip.Entry_Options{}
		if m.password != "" do opts.password = m.password
		testing.expect_value(t, zip.write_entry(&zw, fi, data, opts), nil, loc = loc)
	}
	testing.expect_value(t, zip.commit(&zw), nil, loc = loc)
}

// Reads `path`, which must fail, and returns the error.
@(private = "file")
read_fails :: proc(t: ^testing.T, path: string, kind: project.Error_Kind, member := project.Member.None, what := "", loc := #caller_location) -> project.Error {
	c, seen, err := project.read(path)
	testing.expectf(t, err.kind == kind && err.member == member, "%s: got %v %v (%s), want %v %v",
		what, err.kind, err.member, error_text(err), kind, member, loc = loc)
	testing.expectf(t, !seen.exists && seen.manifest == nil && c.binary == nil, "%s: an error comes with contents", what, loc = loc)
	project.contents_destroy(&c)
	project.seen_destroy(&seen)
	return err
}

@(private = "file")
expect_same_contents :: proc(t: ^testing.T, got, want: project.Contents, loc := #caller_location) {
	testing.expect_value(t, got.revision, want.revision, loc = loc)
	testing.expect_value(t, got.binary_name, want.binary_name, loc = loc)
	testing.expect(t, bytes.equal(got.binary, want.binary), "other binary", loc = loc)
	testing.expect(t, got.sha256 == want.sha256, "other hash", loc = loc)
	testing.expect_value(t, got.device, want.device, loc = loc)
	testing.expectf(t, slice.equal(got.overrides, want.overrides), "overrides %q, want %q", got.overrides, want.overrides, loc = loc)
	testing.expectf(t, slice.equal(got.options, want.options), "options %q, want %q", got.options, want.options, loc = loc)
	testing.expect(t, bytes.equal(got.decisions, want.decisions), "other decisions", loc = loc)
}

// Contents of a small project. The strings are static.
@(private = "file")
small_contents :: proc() -> project.Contents {
	return {binary_name = "fw.hex", binary = as_bytes("abc"), decisions = as_bytes(EMPTY_DECISIONS)}
}

@(test)
container_round_trip :: proc(t: ^testing.T) {
	every_byte: [512]byte
	for &b, i in every_byte do b = u8(i)
	cases := [?]project.Contents{
		{
			binary_name = "fibrec.hex",
			binary      = every_byte[:],
			device      = "atmega328p",
			overrides   = {"pc3", "no_isa_check"},
			// What JSON has to escape. The package takes any string.
			options     = {"no_default_entry", "a\"b\\c\n\x01\x7f\u2028\ufffd\U0001f600ä", ""},
			decisions   = as_bytes(EMPTY_DECISIONS),
		},
		small_contents(),
		{binary_name = "empty"}, // nothing in it at all
	}
	paths := [2]string{"build/container_round_trip.holodec", "build/container_round_trip2.holodec"}
	for &want in cases {
		data: [2][]byte
		for path, i in paths {
			os.remove(path)
			written: project.Seen
			got: project.Contents
			seen: project.Seen
			err: project.Error
			{
				// Nobody frees the caller's temporary allocator in a program that runs for long.
				context.temp_allocator = mem.panic_allocator()
				err = project.write(path, &want, &written)
				if err.kind == .None do got, seen, err = project.read(path)
			}
			defer project.seen_destroy(&written)
			defer project.contents_destroy(&got)
			defer project.seen_destroy(&seen)
			testing.expectf(t, err.kind == .None, "%s", error_text(err))
			testing.expect_value(t, want.revision, 1)
			expect_same_contents(t, got, want)
			testing.expect(t, seen.exists && written.exists)
			testing.expect(t, bytes.equal(seen.manifest, written.manifest), "write remembers another manifest")
			testing.expect(t, bytes.equal(seen.decisions, written.decisions), "write remembers other decisions")
			testing.expect(t, len(seen.manifest) > 0 && bytes.equal(seen.decisions, want.decisions))

			os_err: os.Error
			data[i], os_err = os.read_entire_file(path, context.allocator)
			testing.expect_value(t, os_err, nil)
			testing.expect(t, !os.exists(fmt.tprintf("%s-temp", path)), "a temporary file is left")
		}
		testing.expect(t, bytes.equal(data[0], data[1]), "the same contents give other bytes")
		for d in data do delete(d)
	}
	for path in paths do os.remove(path)
}

// What the file looks like. A change here is a change of the format.
@(test)
container_manifest_text :: proc(t: ^testing.T) {
	PATH :: "build/container_text.holodec"
	os.remove(PATH)
	c := small_contents()
	c.device = "atmega328p"
	c.overrides = {"pc3"}
	seen: project.Seen
	err := project.write(PATH, &c, &seen)
	defer project.seen_destroy(&seen)
	defer os.remove(PATH)
	testing.expectf(t, err.kind == .None, "%s", error_text(err))
	testing.expect_value(t, string(seen.manifest), `{
	"holodec_project": 2,
	"revision": 1,
	"binary": "binary/fw.hex",
	"binary_sha256": "` + ABC_SHA + `",
	"device": "atmega328p",
	"overrides": [
		"pc3"
	]
}
`)
	r: zip.Reader
	testing.expect_value(t, zip.open(&r, PATH), nil)
	defer zip.close(&r)
	names := make([dynamic]string, context.temp_allocator)
	it := zip.iterator_create(&r)
	defer zip.iterator_destroy(&it)
	for fi in zip.iterate(&it) {
		append(&names, fi.path)
		// The time is fixed, or the same contents would give other bytes a few seconds later.
		testing.expect_value(t, time.time_to_unix(fi.modification_time), 315532800) // 1980-01-01
	}
	testing.expectf(t, slice.equal(names[:], []string{"project.json", "decisions.json", "binary/fw.hex"}), "members %q", names[:])
}

@(test)
container_write_errors :: proc(t: ^testing.T) {
	PATH :: "build/container_write_errors.holodec"
	os.remove(PATH)
	defer os.remove(PATH)

	refused :: proc(t: ^testing.T, path: string, c: project.Contents, kind: project.Error_Kind, member: project.Member, field: string, loc := #caller_location) {
		c := c
		seen: project.Seen
		err := project.write(path, &c, &seen)
		testing.expectf(t, err.kind == kind && err.member == member && err.field == field, "got %s", error_text(err), loc = loc)
		testing.expect(t, !seen.exists && seen.manifest == nil && c.revision == 0, "an error has changed something", loc = loc)
		testing.expect(t, !os.exists(fmt.tprintf("%s-temp", path)), "a temporary file is left", loc = loc)
	}

	c := small_contents()
	c.binary_name = "a/b"
	refused(t, PATH, c, .Bad_Value, .Manifest, "binary")
	c = small_contents()
	c.device = "\xff"
	refused(t, PATH, c, .Bad_Value, .Manifest, "device")
	c = small_contents()
	c.overrides = {"pc3", "\xff"}
	refused(t, PATH, c, .Bad_Value, .Manifest, "overrides")
	c = small_contents()
	c.options = {"\xed\xa0\x80"} // a surrogate
	refused(t, PATH, c, .Bad_Value, .Manifest, "options")
	testing.expect(t, !os.exists(PATH), "a refused project was written")
	refused(t, "build/no_such_folder/a.holodec", small_contents(), .Write_Failed, .None, "")

	// A file that is there stays as it is, whatever it is.
	testing.expect_value(t, os.write_entire_file(PATH, "mine"), nil)
	refused(t, PATH, small_contents(), .Exists, .None, "")
	data, _ := os.read_entire_file(PATH, context.allocator)
	defer delete(data)
	testing.expect_value(t, string(data), "mine")
	refused(t, "build", small_contents(), .Exists, .None, "")
	{
		holder, open_err := os.open(PATH)
		testing.expect_value(t, open_err, nil)
		defer os.close(holder)
		refused(t, PATH, small_contents(), .Exists, .None, "")
	}

	// The caller has seen a file, which is gone now.
	os.remove(PATH)
	c = small_contents()
	seen := project.Seen{exists = true}
	err := project.write(PATH, &c, &seen)
	testing.expect_value(t, err.kind, project.Error_Kind.Exists)
	testing.expect(t, seen.exists && seen.manifest == nil && c.revision == 0, "an error has changed something")
	testing.expect(t, !os.exists(PATH) && !os.exists(PATH + "-temp"), "a refused project was written")
}

// Creates a file at `path` when it is first asked for memory.
@(private = "file")
Intruder :: struct {
	backing: mem.Allocator,
	path:    string,
	done:    bool,
}

@(private = "file")
intruder_proc :: proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, mem.Allocator_Error) {
	i := (^Intruder)(data)
	if mode != .Free && !i.done {
		i.done = os.write_entire_file(i.path, "mine") == nil
	}
	return i.backing.procedure(i.backing.data, mode, size, alignment, old, old_size, loc)
}

// `write` looks for a file once more just before the commit. It asks the caller's allocator for memory
// only after it has looked for the first time and written the temporary file.
@(test)
container_file_that_appears_during_a_write :: proc(t: ^testing.T) {
	PATH :: "build/container_appears.holodec"
	os.remove(PATH)
	defer os.remove(PATH)
	intruder := Intruder{context.allocator, PATH, false}
	c := small_contents()
	seen: project.Seen
	err := project.write(PATH, &c, &seen, mem.Allocator{intruder_proc, &intruder})
	testing.expect(t, intruder.done, "no file has appeared, so this tests nothing")
	testing.expectf(t, err.kind == .Exists, "got %s", error_text(err))
	testing.expect(t, !seen.exists && seen.manifest == nil && c.revision == 0, "an error has changed something")
	data, _ := os.read_entire_file(PATH, context.allocator)
	defer delete(data)
	testing.expect_value(t, string(data), "mine")
	testing.expect(t, !os.exists(PATH + "-temp"), "a temporary file is left")
}

// A rename that is refused after everything has been written. On Windows this name is a stream of the
// file "container_stream", which can be written but is no target for a rename. Elsewhere it is a
// name like any other, and there is no simple way to have only the rename fail.
@(test)
container_removes_the_temporary_file_after_a_failed_commit :: proc(t: ^testing.T) {
	when ODIN_OS == .Windows {
		HOST :: "build/container_stream"
		PATH :: HOST + ":b"
		os.remove(HOST)
		defer os.remove(HOST)
		c := small_contents()
		seen: project.Seen
		err := project.write(PATH, &c, &seen)
		testing.expectf(t, err.kind == .Write_Failed && err.member == .None && err.cause != nil, "got %s", error_text(err))
		testing.expect(t, !seen.exists && seen.manifest == nil && c.revision == 0, "an error has changed something")
		testing.expect(t, os.exists(HOST), "the name was refused earlier, so this tests nothing")
		testing.expect(t, !os.exists(PATH + "-temp"), "the temporary file is left")
	}
}

// Gives memory `left` times, then none.
@(private = "file")
Rationed :: struct {
	backing: mem.Allocator,
	left:    int,
}

@(private = "file")
rationed_proc :: proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, mem.Allocator_Error) {
	r := (^Rationed)(data)
	if mode != .Free && size > 0 {
		if r.left == 0 do return nil, .Out_Of_Memory
		r.left -= 1
	}
	return r.backing.procedure(r.backing.data, mode, size, alignment, old, old_size, loc)
}

@(test)
container_without_memory :: proc(t: ^testing.T) {
	PATH :: "build/container_memory.holodec"
	defer os.remove(PATH)
	c := small_contents()
	c.device = "atmega328p"
	c.overrides = {"pc3", "no_isa_check"}
	c.options = {"no_guess"}

	// The test runner reports what is not freed.
	writes, reads := 0, 0
	for ; writes < 100; writes += 1 {
		os.remove(PATH)
		r := Rationed{context.allocator, writes}
		allocator := mem.Allocator{rationed_proc, &r}
		seen: project.Seen
		err := project.write(PATH, &c, &seen, allocator)
		project.seen_destroy(&seen, allocator)
		if err.kind == .None do break
		testing.expectf(t, err.kind == .Write_Failed && !os.exists(PATH), "write with %d allocations: %s", writes, error_text(err))
	}
	for ; reads < 100; reads += 1 {
		r := Rationed{context.allocator, reads}
		allocator := mem.Allocator{rationed_proc, &r}
		got, seen, err := project.read(PATH, allocator)
		if err.kind == .None do expect_same_contents(t, got, c)
		project.contents_destroy(&got, allocator)
		project.seen_destroy(&seen, allocator)
		if err.kind == .None do break
		testing.expectf(t, err.kind == .Bad_Member && err.cause == archive.Error(mem.Allocator_Error.Out_Of_Memory), "read with %d allocations: %s", reads, error_text(err))
	}
	testing.expect_value(t, writes, 2) // the manifest and the decisions in Seen
	testing.expect_value(t, reads, 11) // these; decisions, binary, name and device; two lists with three strings
}

@(test)
container_manifest_errors :: proc(t: ^testing.T) {
	PATH :: "build/container_manifest.holodec"
	defer os.remove(PATH)
	SHA :: `"binary_sha256": "` + ABC_SHA + `"`
	BIN :: `"binary": "binary/fw.hex"`
	REV :: `"revision": 7`
	V2 :: `"holodec_project": 2`
	ALL :: V2 + "," + REV + "," + BIN + "," + SHA

	Case :: struct {
		manifest: string,
		kind:     project.Error_Kind,
		field:    string,
	}
	cases := [?]Case{
		{"{" + ALL + "}", .None, ""},
		{"{" + ALL + `, "device": "a", "overrides": [], "options": ["x"]}`, .None, ""},
		{"{" + SHA + "," + BIN + "," + REV + "," + V2 + "}", .None, ""},
		{"{" + V2 + `, "revision": 9007199254740991,` + BIN + "," + SHA + "}", .None, ""},
		{"\ufeff{" + ALL + "}", .None, ""}, // some editors add this mark

		// The version comes first, whatever else is wrong.
		{`{"holodec_project": 1, "facts": []}`, .Version, ""},
		{`{"holodec_project": 3,` + REV + "," + BIN + "," + SHA + "}", .Version, ""},
		{`{"new": {"a": [1]}, "revision": "x", "holodec_project": 3}`, .Version, ""},
		{`{"new": 1, "new": 1, "holodec_project": 3}`, .Version, ""},
		{"{" + REV + "," + BIN + "," + SHA + "}", .Missing_Field, "holodec_project"},
		{`{"holodec_project": "2",` + REV + "," + BIN + "," + SHA + "}", .Wrong_Type, "holodec_project"},
		{`{"holodec_project": 2.0,` + REV + "," + BIN + "," + SHA + "}", .Wrong_Type, "holodec_project"},
		{`{"holodec_project": null,` + REV + "," + BIN + "," + SHA + "}", .Wrong_Type, "holodec_project"},
		{`{"holodec_project": 18446744073709551618,` + REV + "," + BIN + "," + SHA + "}", .Bad_Value, "holodec_project"}, // 2^64 + 2

		{"{" + ALL + `, "devise": "a"}`, .Unknown_Field, ""},
		{"{" + ALL + `, "Device": "a"}`, .Unknown_Field, ""},
		{"{" + ALL + `, "device": "a", "device": "a"}`, .Double_Field, ""},
		{"{" + ALL + "," + V2 + "}", .Double_Field, ""},
		{"{" + ALL + `, "rev\u0069sion": 8}`, .Double_Field, ""},

		{"{" + V2 + "," + BIN + "," + SHA + "}", .Missing_Field, "revision"},
		{"{" + V2 + "," + REV + "," + SHA + "}", .Missing_Field, "binary"},
		{"{" + V2 + "," + REV + "," + BIN + "}", .Missing_Field, "binary_sha256"},

		{"{" + V2 + `, "revision": "7",` + BIN + "," + SHA + "}", .Wrong_Type, "revision"},
		{"{" + V2 + `, "revision": 7.0,` + BIN + "," + SHA + "}", .Wrong_Type, "revision"},
		{"{" + V2 + `, "revision": null,` + BIN + "," + SHA + "}", .Wrong_Type, "revision"},
		{"{" + V2 + `, "revision": true,` + BIN + "," + SHA + "}", .Wrong_Type, "revision"},
		{"{" + V2 + `, "revision": 0,` + BIN + "," + SHA + "}", .Bad_Value, "revision"},
		{"{" + V2 + `, "revision": -1,` + BIN + "," + SHA + "}", .Bad_Value, "revision"},
		{"{" + V2 + `, "revision": 9007199254740992,` + BIN + "," + SHA + "}", .Bad_Value, "revision"},
		{"{" + V2 + `, "revision": 18446744073709551623,` + BIN + "," + SHA + "}", .Bad_Value, "revision"}, // 2^64 + 7

		{"{" + V2 + "," + REV + `, "binary": 1,` + SHA + "}", .Wrong_Type, "binary"},
		{"{" + V2 + "," + REV + `, "binary": "fw.hex",` + SHA + "}", .Bad_Value, "binary"},
		{"{" + V2 + "," + REV + `, "binary": "decisions.json",` + SHA + "}", .Bad_Value, "binary"},
		{"{" + V2 + "," + REV + `, "binary": "binary/",` + SHA + "}", .Bad_Value, "binary"},
		{"{" + V2 + "," + REV + `, "binary": "binary/.",` + SHA + "}", .Bad_Value, "binary"},
		{"{" + V2 + "," + REV + `, "binary": "binary/..",` + SHA + "}", .Bad_Value, "binary"},
		{"{" + V2 + "," + REV + `, "binary": "binary/../fw.hex",` + SHA + "}", .Bad_Value, "binary"},
		{"{" + V2 + "," + REV + `, "binary": "binary/a/fw.hex",` + SHA + "}", .Bad_Value, "binary"},
		{"{" + V2 + "," + REV + `, "binary": "binary/a\\fw.hex",` + SHA + "}", .Bad_Value, "binary"},
		{"{" + V2 + "," + REV + `, "binary": "/binary/fw.hex",` + SHA + "}", .Bad_Value, "binary"},

		{"{" + V2 + "," + REV + "," + BIN + `, "binary_sha256": 1}`, .Wrong_Type, "binary_sha256"},
		{"{" + V2 + "," + REV + "," + BIN + `, "binary_sha256": ""}`, .Bad_Value, "binary_sha256"},
		{"{" + V2 + "," + REV + "," + BIN + `, "binary_sha256": "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"}`, .Bad_Value, "binary_sha256"},
		{"{" + V2 + "," + REV + "," + BIN + `, "binary_sha256": "` + ABC_SHA + `0"}`, .Bad_Value, "binary_sha256"},
		{"{" + V2 + "," + REV + "," + BIN + `, "binary_sha256": "ga7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}`, .Bad_Value, "binary_sha256"},

		{"{" + ALL + `, "device": null}`, .Wrong_Type, "device"},
		{"{" + ALL + `, "device": ["a"]}`, .Wrong_Type, "device"},
		{"{" + ALL + `, "device": ""}`, .Bad_Value, "device"},
		{"{" + ALL + `, "overrides": "pc3"}`, .Wrong_Type, "overrides"},
		{"{" + ALL + `, "overrides": ["pc3", 1]}`, .Wrong_Type, "overrides"},
		{"{" + ALL + `, "options": {"a": 1}}`, .Wrong_Type, "options"},
		{"{" + ALL + `, "options": [null]}`, .Wrong_Type, "options"},

		{"", .Bad_Json, ""},
		{"[]", .Wrong_Type, ""},
		{"2", .Wrong_Type, ""},
		{"null", .Missing_Field, "holodec_project"},
		{"{" + ALL + "} x", .Bad_Json, ""},
		{"{" + ALL + ",}", .Bad_Json, ""},                    // JSON5
		{"{" + ALL + "} // comment", .Bad_Json, ""},          // JSON5
		{"{" + ALL + `, 'device': "a"}`, .Bad_Json, ""},      // JSON5
		{"{" + ALL + ", \"device\": \"\xff\"}", .Bad_Json, ""},
	}
	for c in cases {
		make_zip(t, PATH, {{path = "project.json", data = c.manifest}, {path = "decisions.json"}, {path = "binary/fw.hex", data = "abc"}})
		if c.kind == .None {
			got, seen, err := project.read(PATH)
			testing.expectf(t, err.kind == .None, "%s: %s", c.manifest, error_text(err))
			testing.expect_value(t, string(seen.manifest), c.manifest)
			project.contents_destroy(&got)
			project.seen_destroy(&seen)
			continue
		}
		err := read_fails(t, PATH, c.kind, .Manifest, c.manifest)
		testing.expectf(t, err.field == c.field, "%s: field %q, want %q", c.manifest, err.field, c.field)
	}

	// The texts, and a long name that is cut inside a rune.
	texts := [?][2]string{
		{`{"holodec_project": 3}`, "project.json: unsupported holodec_project version 3 (expected 2)"},
		{"{" + ALL + `, "devise": 1}`, `project.json: unknown field "devise"`},
		{"{" + ALL + `, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaäb": 1}`, `project.json: unknown field "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`},
		{"{" + V2 + "}", "project.json: missing field (field revision)"},
		{"[]", "project.json: not a JSON object"},
	}
	for text in texts {
		make_zip(t, PATH, {{path = "project.json", data = text[0]}})
		_, _, err := project.read(PATH)
		testing.expect_value(t, error_text(err), text[1])
	}
}

@(test)
container_refuses_bad_members :: proc(t: ^testing.T) {
	PATH :: "build/container_members.holodec"
	defer os.remove(PATH)
	MAN :: Zip_Member{path = "project.json", data = GOOD_MANIFEST}
	DEC :: Zip_Member{path = "decisions.json", data = EMPTY_DECISIONS}
	BIN :: Zip_Member{path = "binary/fw.hex", data = "abc"}

	Case :: struct {
		what:    string,
		members: []Zip_Member,
		kind:    project.Error_Kind,
		member:  project.Member,
	}
	cases := [?]Case{
		{"no manifest", {DEC, BIN}, .Missing_Member, .Manifest},
		{"no decisions", {MAN, BIN}, .Missing_Member, .Decisions},
		{"no binary", {MAN, DEC}, .Missing_Member, .Binary},
		{"another binary", {MAN, DEC, {path = "binary/other.hex", data = "abc"}}, .Missing_Member, .Binary},
		{"no member", {}, .Missing_Member, .Manifest},
		{"two manifests", {MAN, DEC, BIN, MAN}, .Double_Member, .Manifest},
		{"two manifests, one a folder", {MAN, DEC, BIN, {path = "project.json", type = .Directory}}, .Double_Member, .Manifest},
		{"two decisions", {MAN, DEC, DEC, BIN}, .Double_Member, .Decisions},
		{"two binaries", {MAN, DEC, BIN, {path = "binary/fw.hex", data = "abd"}}, .Double_Member, .Binary},
		{"other hash", {MAN, DEC, {path = "binary/fw.hex", data = "abd"}}, .Wrong_Hash, .Binary},
		{"folder", {MAN, DEC, {path = "binary/fw.hex", type = .Directory}}, .Bad_Member, .Binary},
		{"encrypted", {MAN, {path = "decisions.json", data = "{}", password = "x"}, BIN}, .Bad_Member, .Decisions},
	}
	for c in cases {
		make_zip(t, PATH, c.members)
		err := read_fails(t, PATH, c.kind, c.member, c.what)
		if c.what == "encrypted" do testing.expect_value(t, err.cause, archive.Error(archive.General_Error.Encrypted))
	}

	// Members that are not ours do no harm, in any order.
	make_zip(t, PATH, {{path = "notes.txt", data = "hello"}, BIN, {path = "cache", type = .Directory}, DEC, {path = "binary/old.hex"}, {path = "notes.txt"}, MAN})
	got, seen, err := project.read(PATH)
	testing.expectf(t, err.kind == .None, "%s", error_text(err))
	testing.expect_value(t, got.revision, 7)
	testing.expect_value(t, string(got.binary), "abc")
	project.contents_destroy(&got)
	project.seen_destroy(&seen)

	// No zip at all.
	for data in ([?]string{"", "PK\x03\x04", ":00000001FF\n", `{"holodec_project": 1}`}) {
		testing.expect_value(t, os.write_entire_file(PATH, data), nil)
		read_fails(t, PATH, .Not_A_Project, what = data)
	}
	read_fails(t, "build", .Read_Failed, what = "a folder")
	read_fails(t, "build/no_such_file.holodec", .Not_Found, what = "no file")
	read_fails(t, "", .Not_Found, what = "no name")
}

// Offset of the size of the member `path` in the directory of the zip file `data`, and of the size
// in its local header.
@(private = "file")
size_fields :: proc(t: ^testing.T, data: []byte, path: string, loc := #caller_location) -> (central, local: int) {
	name := as_bytes(path)
	for i in 0 ..< len(data) - 46 {
		if string(data[i:][:4]) == "PK\x01\x02" && bytes.has_prefix(data[i + 46:], name) do central = i + 24
		if string(data[i:][:4]) == "PK\x03\x04" && bytes.has_prefix(data[i + 30:], name) do local = i + 22
	}
	testing.expectf(t, central > 0 && local > 0, "%s not found", path, loc = loc)
	return
}

@(private = "file")
small_project :: proc(t: ^testing.T, path: string, loc := #caller_location) -> []byte {
	os.remove(path)
	c := small_contents()
	seen: project.Seen
	err := project.write(path, &c, &seen)
	project.seen_destroy(&seen)
	testing.expectf(t, err.kind == .None, "%s", error_text(err), loc = loc)
	data, os_err := os.read_entire_file(path, context.allocator)
	testing.expect_value(t, os_err, nil, loc = loc)
	return data
}

@(test)
container_checks_sizes_before_unpacking :: proc(t: ^testing.T) {
	PATH :: "build/container_sizes.holodec"
	defer os.remove(PATH)
	good := small_project(t, PATH)
	defer delete(good)

	Case :: struct {
		path:   string,
		member: project.Member,
		limit:  i64,
	}
	cases := [?]Case{
		{"project.json", .Manifest, project.MANIFEST_MAX},
		{"decisions.json", .Decisions, project.DECISIONS_MAX},
		{"binary/fw.hex", .Binary, project.BINARY_MAX},
	}
	for c in cases {
		data := slice.clone(good)
		defer delete(data)
		central, local := size_fields(t, data, c.path)
		for size in ([?]u32{u32(c.limit) + 1, 0xFFFF_FFFE}) {
			endian.unchecked_put_u32le(data[central:], size)
			testing.expect_value(t, os.write_entire_file(PATH, data), nil)

			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, context.allocator)
			defer mem.tracking_allocator_destroy(&track)
			_, _, err := project.read(PATH, mem.tracking_allocator(&track))
			testing.expectf(t, err.kind == .Too_Large && err.member == c.member && err.limit == c.limit, "%s: %s", c.path, error_text(err))
			testing.expectf(t, track.total_memory_allocated < 4096, "%s: %d bytes allocated", c.path, track.total_memory_allocated)
			testing.expectf(t, len(track.allocation_map) == 0, "%s: %d leaks", c.path, len(track.allocation_map))
		}

		// A size that is a lie in the allowed range: never more than that, and never less.
		real := endian.unchecked_get_u32le(good[central:])
		for size in ([?]u32{0, real - 1, real + 1, u32(c.limit)}) {
			endian.unchecked_put_u32le(data[central:], size)
			endian.unchecked_put_u32le(data[local:], size)
			testing.expect_value(t, os.write_entire_file(PATH, data), nil)
			err := read_fails(t, PATH, .Bad_Member, c.member, c.path)
			testing.expect_value(t, err.cause, archive.Error(archive.Zip_Error.Size_Mismatch))
		}
	}

	// Writing refuses what reading would refuse.
	os.remove(PATH)
	seen: project.Seen
	big := make([]byte, project.BINARY_MAX + 1)
	defer delete(big)
	c := small_contents()
	c.binary = big
	err := project.write(PATH, &c, &seen)
	testing.expectf(t, err.kind == .Too_Large && err.member == .Binary, "%s", error_text(err))
	c = small_contents()
	c.decisions = big[:project.DECISIONS_MAX + 1]
	err = project.write(PATH, &c, &seen)
	testing.expectf(t, err.kind == .Too_Large && err.member == .Decisions, "%s", error_text(err))
	testing.expect_value(t, error_text(err), "decisions.json: too large (more than 16777216 bytes)")
	for &b in big[:project.MANIFEST_MAX] do b = 'a'
	c = small_contents()
	c.device = string(big[:project.MANIFEST_MAX])
	err = project.write(PATH, &c, &seen)
	testing.expectf(t, err.kind == .Too_Large && err.member == .Manifest, "%s", error_text(err))
	testing.expect(t, !os.exists(PATH) && !seen.exists)
}

// Exactly at a limit is allowed.
@(test)
container_limits :: proc(t: ^testing.T) {
	PATH :: "build/container_limits.holodec"
	os.remove(PATH)
	defer os.remove(PATH)

	big := make([]byte, project.DECISIONS_MAX)
	defer delete(big)
	c := small_contents()
	c.decisions = big
	seen, seen2: project.Seen
	got: project.Contents
	err := project.write(PATH, &c, &seen)
	if err.kind == .None do got, seen2, err = project.read(PATH)
	testing.expectf(t, err.kind == .None && len(got.decisions) == len(big), "%s", error_text(err))
	project.contents_destroy(&got)
	project.seen_destroy(&seen)
	project.seen_destroy(&seen2)

	// The members, also those that are not ours.
	members := make([]Zip_Member, project.MEMBERS_MAX + 1, context.temp_allocator)
	for &m in members do m.path = "notes.txt"
	members[0] = {path = "project.json", data = GOOD_MANIFEST}
	members[1] = {path = "decisions.json", data = EMPTY_DECISIONS}
	members[2] = {path = "binary/fw.hex", data = "abc"}
	make_zip(t, PATH, members[:project.MEMBERS_MAX])
	got, seen, err = project.read(PATH)
	testing.expectf(t, err.kind == .None, "%s", error_text(err))
	project.contents_destroy(&got)
	project.seen_destroy(&seen)
	make_zip(t, PATH, members)
	err = read_fails(t, PATH, .Too_Many_Members)
	testing.expect_value(t, error_text(err), "too many files in the project (more than 4096)")

	// The whole file. Extending it writes nothing on either system.
	f, os_err := os.create(PATH)
	testing.expect_value(t, os_err, nil)
	testing.expect_value(t, os.truncate(f, project.FILE_MAX + 1), nil)
	os.close(f)
	err = read_fails(t, PATH, .Too_Large)
	testing.expect_value(t, err.limit, project.FILE_MAX)
	f, os_err = os.open(PATH, {.Read, .Write})
	testing.expect_value(t, os_err, nil)
	testing.expect_value(t, os.truncate(f, project.FILE_MAX), nil)
	os.close(f)
	read_fails(t, PATH, .Not_A_Project)
}

@(test)
container_survives_truncation :: proc(t: ^testing.T) {
	PATH :: "build/container_truncated.holodec"
	defer os.remove(PATH)
	good := small_project(t, PATH)
	defer delete(good)
	want := small_contents()

	// In memory, as thousands of files would take long. The file is a different way in only for the
	// first step, so a few lengths go through it below.
	open_and_read :: proc(data: []byte) -> (c: project.Contents, ok: bool) {
		r: zip.Reader
		if zip.open(&r, data) != nil do return {}, false
		defer zip.close(&r)
		seen: project.Seen
		err: project.Error
		c, seen, err = project.read_archive(&r)
		project.seen_destroy(&seen)
		return c, err.kind == .None
	}

	all, all_ok := open_and_read(good)
	testing.expect(t, all_ok && string(all.binary) == "abc", "the whole file is refused")
	project.contents_destroy(&all)
	for n in 0 ..< len(good) {
		c, ok := open_and_read(good[:n])
		testing.expectf(t, !ok, "%d of %d bytes are accepted", n, len(good))
		project.contents_destroy(&c)
	}
	for n := 0; n < len(good); n += 101 {
		testing.expect_value(t, os.write_entire_file(PATH, good[:n]), nil)
		c, seen, err := project.read(PATH)
		testing.expectf(t, err.kind != .None, "%d of %d bytes are accepted", n, len(good))
		project.contents_destroy(&c)
		project.seen_destroy(&seen)
	}

	// A changed byte is refused or changes nothing that we read (a time, the mode of a member).
	changed := slice.clone(good)
	defer delete(changed)
	for i in 0 ..< len(good) {
		for bit in ([?]u8{0x01, 0x80}) {
			changed[i] = good[i] ~ bit
			c, ok := open_and_read(changed)
			if ok {
				same := string(c.binary) == string(want.binary) && string(c.decisions) == string(want.decisions) && c.binary_name == want.binary_name && c.revision == 1
				testing.expectf(t, same, "byte %d changed by %x: accepted with other contents", i, bit)
			}
			project.contents_destroy(&c)
		}
		changed[i] = good[i]
	}
}

@(test)
container_binary_names :: proc(t: ^testing.T) {
	PATH :: "build/container_names.holodec"
	defer os.remove(PATH)
	Case :: struct { name, want: string }
	cases := [?]Case{
		{"fw.hex", "fw.hex"},
		{"my firmware 1.hex", "my firmware 1.hex"},
		{"gerät.hex", "gerät.hex"},
		{"ファーム.elf", "ファーム.elf"},
		{".hidden", ".hidden"},
		{"a:b", project.DEFAULT_BINARY_NAME},
		{"C:", project.DEFAULT_BINARY_NAME},
		{"CON", project.DEFAULT_BINARY_NAME},
		{"con.hex", project.DEFAULT_BINARY_NAME},
		{`a\b`, project.DEFAULT_BINARY_NAME},
		{"a/b", project.DEFAULT_BINARY_NAME},
		{"", project.DEFAULT_BINARY_NAME},
		{".", project.DEFAULT_BINARY_NAME},
		{"..", project.DEFAULT_BINARY_NAME},
		{"fw.", project.DEFAULT_BINARY_NAME},
		{"fw ", project.DEFAULT_BINARY_NAME},
		{"a\nb", project.DEFAULT_BINARY_NAME},
		{"a\x00b", project.DEFAULT_BINARY_NAME},
		{"ger\xe4t.hex", project.DEFAULT_BINARY_NAME}, // Latin-1
	}
	for c in cases {
		name := project.safe_binary_name(c.name)
		testing.expectf(t, name == c.want, "%q: got %q, want %q", c.name, name, c.want)

		os.remove(PATH)
		contents := small_contents()
		contents.binary_name = c.name
		seen, seen2: project.Seen
		got: project.Contents
		err := project.write(PATH, &contents, &seen)
		if name != c.name {
			testing.expectf(t, err.kind == .Bad_Value && err.field == "binary", "%q: %s", c.name, error_text(err))
			testing.expect(t, !os.exists(PATH))
			continue
		}
		if err.kind == .None do got, seen2, err = project.read(PATH)
		testing.expectf(t, err.kind == .None, "%q: %s", name, error_text(err))
		testing.expect_value(t, got.binary_name, name)
		project.contents_destroy(&got)
		project.seen_destroy(&seen)
		project.seen_destroy(&seen2)
	}
}
