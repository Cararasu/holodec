// The container of a project (src/project): what it accepts, and what it refuses without a crash,
// a leak or a large allocation. Bad files are made with core:archive/zip, which allows double names,
// or by changing bytes of a good one.
package tests

import "base:runtime"
import "core:archive"
import "core:archive/zip"
import "core:bytes"
import "core:crypto/hash"
import "core:encoding/endian"
import "core:fmt"
import "core:mem"
import "core:mem/virtual"
import "core:os"
import "core:slice"
import "core:strings"
import "core:sync"
import win32 "core:sys/windows"
import "core:testing"
import "core:thread"
import "core:time"
import "../src/project"

_ :: win32 // used on Windows only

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

// Writes a project with revision 1, in place of the file at `path`. As it does not wait for the
// disk (a save takes 100 ms and more), it is for tests that need a project but do not test the save.
make_project :: proc(t: ^testing.T, path: string, c: project.Contents, loc := #caller_location) {
	context.allocator = context.temp_allocator
	sum: [32]byte
	hash.hash_bytes_to_buffer(.SHA256, c.binary, sum[:])
	sb := strings.builder_make()
	fmt.sbprintf(&sb, "{{\n\t\"holodec_project\": 2,\n\t\"revision\": 1,\n\t\"binary\": \"%s%s\",\n\t\"binary_sha256\": \"", project.BINARY_DIR, c.binary_name)
	for b in sum do fmt.sbprintf(&sb, "%02x", b)
	strings.write_byte(&sb, '"')
	if c.device != "" do fmt.sbprintf(&sb, ",\n\t\"device\": \"%s\"", c.device)
	if len(c.overrides) > 0 do fmt.sbprintf(&sb, ",\n\t\"overrides\": [\"%s\"]", strings.join(c.overrides, `", "`))
	if len(c.options) > 0 do fmt.sbprintf(&sb, ",\n\t\"options\": [\"%s\"]", strings.join(c.options, `", "`))
	strings.write_string(&sb, "\n}\n")
	make_zip(t, path, {
		{path = project.MANIFEST_PATH, data = strings.to_string(sb)},
		{path = project.DECISIONS_PATH, data = string(c.decisions)},
		{path = strings.concatenate({project.BINARY_DIR, c.binary_name}), data = string(c.binary)},
	}, loc)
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

	// It refuses the same, but does not look at the binary.
	only_seen, seen_err := project.read_seen(path)
	want := member == .Binary ? project.Error{} : err
	testing.expectf(t, seen_err == want, "%s: read_seen: got %s, want %s", what, error_text(seen_err), error_text(want), loc = loc)
	testing.expectf(t, only_seen.exists == (member == .Binary), "%s: read_seen: an error comes with contents", what, loc = loc)
	project.seen_destroy(&only_seen)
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
	for &want, n in cases {
		data: [2][]byte
		for path, i in paths[:n == 0 ? 2 : 1] { // one case is enough for "the same bytes"
			os.remove(path)
			written: project.Seen
			got: project.Contents
			seen, only_seen: project.Seen
			err, seen_err: project.Error
			{
				// Nobody frees the caller's temporary allocator in a program that runs for long.
				context.temp_allocator = mem.panic_allocator()
				err = project.write(path, &want, &written)
				if err.kind == .None do got, seen, err = project.read(path)
				only_seen, seen_err = project.read_seen(path)
			}
			defer project.seen_destroy(&written)
			defer project.contents_destroy(&got)
			defer project.seen_destroy(&seen)
			defer project.seen_destroy(&only_seen)
			testing.expectf(t, err.kind == .None, "%s", error_text(err))
			testing.expectf(t, seen_err.kind == .None && project.seen_equal(&only_seen, &seen), "read_seen: %s", error_text(seen_err))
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
		testing.expect(t, n > 0 || bytes.equal(data[0], data[1]), "the same contents give other bytes")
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
	testing.expect_value(t, err.kind, project.Error_Kind.Changed_On_Disk)
	testing.expect_value(t, error_text(err), "the file is gone since it was last read or saved here")
	testing.expect(t, seen.exists && seen.manifest == nil && c.revision == 0, "an error has changed something")
	testing.expect(t, !os.exists(PATH) && !os.exists(PATH + "-temp"), "a refused project was written")
}

// Creates a file with `data` at `path` when it is first asked for memory.
@(private = "file")
Intruder :: struct {
	backing: mem.Allocator,
	path:    string,
	data:    []byte, // nil for a junction that leads nowhere
	done:    bool,
}

@(private = "file")
intruder_proc :: proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, mem.Allocator_Error) {
	i := (^Intruder)(data)
	if mode != .Free && !i.done {
		i.done = i.data == nil ? make_dangling_junction(i.path) : os.write_entire_file(i.path, i.data) == nil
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
	intruder := Intruder{context.allocator, PATH, as_bytes("mine"), false}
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

	// With `overwrite` it is saved over, if it is a project, also if there is no time left.
	other := small_project(t, PATH)
	defer delete(other)
	os.remove(PATH)
	intruder = Intruder{context.allocator, PATH, other, false}
	c.device = "atmega8"
	err = project.write(PATH, &c, &seen, mem.Allocator{intruder_proc, &intruder}, overwrite = true, wait = 0)
	defer project.seen_destroy(&seen)
	testing.expect(t, intruder.done, "no file has appeared, so this tests nothing")
	testing.expectf(t, err.kind == .None && c.revision == 2, "revision %d: %s", c.revision, error_text(err))
	expect_clean(t, PATH)
}

// A file to save over that disappears during the save. `write` calls nothing of the test between the
// look for the file and the opening of it, so a junction to a folder that does not exist takes its
// place: it is there for the look, and when it is opened there is nothing. Elsewhere there is nothing
// like it: on Linux a link that leads nowhere is not there for the look either.
@(test)
container_file_that_disappears_during_a_write :: proc(t: ^testing.T) {
	when ODIN_OS == .Windows {
		PATH :: "build/container_disappears.holodec"
		os.remove(PATH)
		defer os.remove(PATH)
		c := small_contents()
		seen: project.Seen

		// A new file is tried at once, also if there is no time left. Windows denies that, as the junction
		// is still there. Without that try the error would be Changed_On_Disk.
		if !testing.expect(t, make_dangling_junction(PATH), "no junction, so this tests nothing") do return
		err := project.write(PATH, &c, &seen, overwrite = true, wait = 0)
		denied: os.Error = .Permission_Denied
		testing.expectf(t, err.kind == .Write_Failed && err.cause == archive.Error(denied), "got %s", error_text(err))

		// Here it appears first. The try to save over it is the one more that there is, so no new file is
		// tried after it. Two programs that go on like that could keep `write` busy forever.
		os.remove(PATH)
		intruder := Intruder{context.allocator, PATH, nil, false}
		err = project.write(PATH, &c, &seen, mem.Allocator{intruder_proc, &intruder}, overwrite = true, wait = 0)
		testing.expect(t, intruder.done, "no junction has appeared, so this tests nothing")
		testing.expectf(t, err.kind == .Changed_On_Disk && err.revision == 0, "got %s", error_text(err))
		testing.expect(t, !seen.exists && seen.manifest == nil && c.revision == 0, "an error has changed something")
		testing.expect(t, !os.exists(PATH + "-temp"), "a temporary file is left")
	}
}

// Windows only. A junction needs no special rights there, unlike a symbolic link.
@(private = "file")
make_dangling_junction :: proc(path: string) -> bool {
	when ODIN_OS == .Windows {
		Mount_Point :: struct {
			tag:                        u32,
			length, reserved:           u16,
			name_offset, name_length:   u16,
			print_offset, print_length: u16,
			names:                      [64]u16,
		}
		NAME :: `\??\C:\holodec-no-such-folder`

		// The name and an empty one to show, each with a zero behind it.
		data := Mount_Point{tag = win32.IO_REPARSE_TAG_MOUNT_POINT, name_length = 2 * len(NAME), print_offset = 2 * len(NAME) + 2}
		for ch, i in NAME do data.names[i] = u16(ch)
		data.length = u16(offset_of(Mount_Point, names) - offset_of(Mount_Point, name_offset)) + data.print_offset + 2
		size := u32(offset_of(Mount_Point, name_offset)) + u32(data.length)

		if os.make_directory(path) != nil do return false
		flags := u32(win32.FILE_FLAG_BACKUP_SEMANTICS | win32.FILE_FLAG_OPEN_REPARSE_POINT)
		folder := win32.CreateFileW(win32.utf8_to_wstring(path), win32.GENERIC_WRITE, 0, nil, win32.OPEN_EXISTING, flags, nil)
		if folder == win32.INVALID_HANDLE_VALUE do return false
		defer win32.CloseHandle(folder)
		returned: u32
		return bool(win32.DeviceIoControl(folder, win32.FSCTL_SET_REPARSE_POINT, &data, size, nil, 0, &returned, nil))
	} else {
		return false
	}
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
	only_seen := 0
	for ; only_seen < 100; only_seen += 1 {
		r := Rationed{context.allocator, only_seen}
		allocator := mem.Allocator{rationed_proc, &r}
		seen, err := project.read_seen(PATH, allocator)
		project.seen_destroy(&seen, allocator)
		if err.kind == .None do break
		testing.expectf(t, err.kind == .Bad_Member && !seen.exists, "read_seen with %d allocations: %s", only_seen, error_text(err))
	}
	testing.expect_value(t, only_seen, 2) // the same two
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
	read_fails(t, "build", .Is_Folder, what = "a folder")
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
	make_project(t, path, small_contents(), loc)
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
		// A good name fails only when all members are packed. Not every one needs a whole save, which is slow.
		whole := name != c.name || c.name == "ファーム.elf"
		ration := Rationed{context.allocator, 0}
		err := project.write(PATH, &contents, &seen, whole ? context.allocator : mem.Allocator{rationed_proc, &ration})
		if !whole {
			testing.expectf(t, err.kind == .Write_Failed && err.cause == archive.Error(mem.Allocator_Error.Out_Of_Memory), "%q: %s", name, error_text(err))
			make_project(t, PATH, contents)
			err = {}
		}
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

// --- saving over a file -----------------------------------------------------------------

// Long enough for one more try. The default would make the tests slow.
@(private = "file")
SHORT_WAIT :: 30 * time.Millisecond

@(private = "file")
file_bytes :: proc(t: ^testing.T, path: string, loc := #caller_location) -> []byte {
	data, err := os.read_entire_file(path, context.temp_allocator)
	testing.expect_value(t, err, nil, loc = loc)
	return data
}

// None of the files that a save needs is there.
@(private = "file")
expect_clean :: proc(t: ^testing.T, path: string, loc := #caller_location) {
	for suffix in ([?]string{archive.TEMP_SUFFIX, archive.JOURNAL_SUFFIX, project.LOCK_SUFFIX}) {
		testing.expectf(t, !os.exists(fmt.tprintf("%s%s", path, suffix)), "a %s file is left", suffix, loc = loc)
	}
}

// Writes `c`, which must be refused and change nothing.
@(private = "file")
write_refused :: proc(t: ^testing.T, path: string, c: project.Contents, seen: ^project.Seen, kind: project.Error_Kind, overwrite := false, loc := #caller_location) -> project.Error {
	c := c
	revision, manifest := c.revision, raw_data(seen.manifest)
	before := file_bytes(t, path, loc)
	draws: int
	count_draws :: proc(data: rawptr, mode: runtime.Random_Generator_Mode, p: []byte) { (^int)(data)^ += 1 }
	err: project.Error
	{
		context.random_generator = {procedure = count_draws, data = &draws}
		err = project.write(path, &c, seen, overwrite = overwrite, wait = SHORT_WAIT)
	}
	testing.expect(t, draws == 0, "write has used the random generator of the caller", loc = loc)
	testing.expectf(t, err.kind == kind, "got %v (%s), want %v", err.kind, error_text(err), kind, loc = loc)
	testing.expect(t, c.revision == revision && raw_data(seen.manifest) == manifest, "an error has changed something", loc = loc)
	testing.expect(t, bytes.equal(before, file_bytes(t, path, loc)), "the file has changed", loc = loc)
	expect_clean(t, path, loc)
	return err
}

@(private = "file")
write_works :: proc(t: ^testing.T, path: string, c: ^project.Contents, seen: ^project.Seen, revision: i64, overwrite := false, loc := #caller_location) {
	allocator := context.allocator
	err: project.Error
	{
		context.allocator = mem.panic_allocator() // write has to use the one it is given
		err = project.write(path, c, seen, allocator, overwrite)
	}
	testing.expectf(t, err.kind == .None, "%s", error_text(err), loc = loc)
	testing.expect_value(t, c.revision, revision, loc = loc)
	got, got_seen, read_err := project.read(path)
	defer project.contents_destroy(&got)
	defer project.seen_destroy(&got_seen)
	testing.expectf(t, read_err.kind == .None, "%s", error_text(read_err), loc = loc)
	expect_same_contents(t, got, c^, loc)
	testing.expect(t, bytes.equal(got_seen.manifest, seen.manifest) && bytes.equal(got_seen.decisions, seen.decisions), "write remembers something else", loc = loc)
	expect_clean(t, path, loc)
}

@(test)
project_file_refuses_a_changed_file :: proc(t: ^testing.T) {
	PATH :: "build/project_changed.holodec"
	defer os.remove(PATH)
	delete(small_project(t, PATH))
	mine, seen, err := project.read(PATH)
	defer project.contents_destroy(&mine)
	defer project.seen_destroy(&seen)
	testing.expectf(t, err.kind == .None, "%s", error_text(err))
	c := mine
	c.device = "atmega328p"

	MANIFEST :: `{{"holodec_project": 2, "revision": %d, "binary": "binary/fw.hex", "binary_sha256": "%s"}}` // for fmt
	XYZ_SHA :: "3608bca1e44ea6c4d268eb6db02260269892c0b42b86bbf1e77a6fa16c3c9282"
	other_decisions := `{"holodec_project": 1, "facts": [], "suppressed": [], "disabled_sources": ["heuristic"]}`
	Case :: struct {
		what, manifest, decisions, binary: string,
		revision: i64,
	}
	for k in ([?]Case{
		{"a newer revision", fmt.tprintf(MANIFEST, 2, ABC_SHA), other_decisions, "abc", 2},
		{"only other decisions", string(seen.manifest), other_decisions, "abc", 1},
		{"another binary", fmt.tprintf(MANIFEST, 1, XYZ_SHA), EMPTY_DECISIONS, "xyz", 1},
		{"a manifest with other spaces", fmt.tprintf(MANIFEST, 1, ABC_SHA), EMPTY_DECISIONS, "abc", 1},
	}) {
		make_zip(t, PATH, {{path = "project.json", data = k.manifest}, {path = "decisions.json", data = k.decisions}, {path = "binary/fw.hex", data = k.binary}})
		e := write_refused(t, PATH, c, &seen, .Changed_On_Disk)
		testing.expectf(t, e.revision == k.revision && e.seen_revision == 1, "%s: %s", k.what, error_text(e))
		// Also if the file has what we want by chance: the caller does not know this file.
		write_refused(t, PATH, mine, &seen, .Changed_On_Disk)
	}
	e := project.Error{kind = .Changed_On_Disk, revision = 9, seen_revision = 7}
	testing.expect_value(t, error_text(e), "changed by another program since it was last read or saved here (revision 9 now, 7 before)")

	// The caller knows of no file. (The one that is gone is in container_write_errors.)
	none: project.Seen
	write_refused(t, PATH, c, &none, .Exists)
}

@(test)
project_file_reports_a_held_file :: proc(t: ^testing.T) {
	PATH :: "build/project_held.holodec"
	defer os.remove(PATH)
	delete(small_project(t, PATH))
	c, seen, err := project.read(PATH)
	defer project.contents_destroy(&c)
	defer project.seen_destroy(&seen)
	testing.expectf(t, err.kind == .None, "%s", error_text(err))
	changed := c
	changed.device = "atmega8"

	holder: zip.Reader
	testing.expect_value(t, zip.open(&holder, PATH), nil)
	start := time.tick_now()
	err = write_refused(t, PATH, changed, &seen, .Locked)
	testing.expect(t, time.tick_since(start) >= SHORT_WAIT, "write has not waited")
	testing.expect_value(t, err.cause, archive.Error(archive.General_Error.Busy))
	testing.expect_value(t, error_text(err), "another program is using the file: Busy")
	zip.close(&holder)
	write_works(t, PATH, &changed, &seen, 2)

	// A writer locks readers out as well.
	writer: zip.Writer
	testing.expect_value(t, zip.update(&writer, PATH), nil)
	read_fails(t, PATH, .Locked)
	zip.close(&writer)
}

// Another writer that is between closing its files and the rename has only this lock.
@(test)
project_file_waits_for_the_lock_of_another_writer :: proc(t: ^testing.T) {
	when ODIN_OS == .Windows {
		PATH :: "build/project_lock.holodec"
		LOCK :: PATH + project.LOCK_SUFFIX
		os.remove(PATH)
		defer os.remove(PATH)
		hold :: proc(t: ^testing.T, loc := #caller_location) -> win32.HANDLE {
			h := win32.CreateFileW(LOCK, win32.GENERIC_WRITE, 0, nil, win32.OPEN_ALWAYS, win32.FILE_FLAG_DELETE_ON_CLOSE, nil)
			testing.expect(t, h != win32.INVALID_HANDLE_VALUE, "cannot take the lock", loc = loc)
			return h
		}
		c := small_contents()
		seen: project.Seen
		defer project.seen_destroy(&seen)

		h := hold(t)
		start := time.tick_now()
		err := project.write(PATH, &c, &seen, wait = SHORT_WAIT)
		testing.expectf(t, err.kind == .Locked, "a new file: %s", error_text(err))
		testing.expect(t, time.tick_since(start) >= SHORT_WAIT, "write has not waited")
		err = project.write("build/../" + PATH + ".", &c, &seen, wait = 0) // the same file for Windows
		testing.expectf(t, err.kind == .Locked, "another way to write the path: %s", error_text(err))
		testing.expect(t, !os.exists(PATH) && !os.exists(PATH + archive.TEMP_SUFFIX), "a file was written without the lock")
		win32.CloseHandle(h)
		// One that is left after a power failure is no obstacle.
		testing.expect_value(t, os.write_entire_file(LOCK, ""), nil)
		write_works(t, PATH, &c, &seen, 1)

		h = hold(t)
		before := file_bytes(t, PATH)
		changed := c
		changed.device = "atmega8"
		err = project.write(PATH, &changed, &seen, wait = SHORT_WAIT)
		testing.expectf(t, err.kind == .Locked, "an old file: %s", error_text(err))
		put_layout(t, PATH, "layout", .Locked)
		testing.expect(t, bytes.equal(before, file_bytes(t, PATH)) && changed.revision == 1, "saved without the lock")
		testing.expect(t, !os.exists(PATH + archive.TEMP_SUFFIX) && !os.exists(PATH + archive.JOURNAL_SUFFIX), "something is left")
		read_c, read_seen, read_err := project.read(PATH) // a reader needs no lock of ours
		testing.expectf(t, read_err.kind == .None, "%s", error_text(read_err))
		project.contents_destroy(&read_c)
		project.seen_destroy(&read_seen)
		win32.CloseHandle(h)
		write_works(t, PATH, &changed, &seen, 2)

		// A folder of that name gives "access denied", like a folder that may not be written to.
		testing.expect_value(t, os.make_directory(LOCK), nil)
		defer os.remove(LOCK)
		changed.device = "atmega328p"
		start = time.tick_now()
		err = project.write(PATH, &changed, &seen, wait = SHORT_WAIT)
		testing.expect_value(t, error_text(err), "cannot write file: Permission_Denied")
		testing.expect(t, time.tick_since(start) >= SHORT_WAIT, "write has not waited")
	}
}

when ODIN_OS == .Windows {
	// Looks whether the lock is held whenever it is asked for memory or gets some back. write uses the
	// caller's allocator only while it has the lock: before the commit, and right after it for the old
	// `seen`.
	@(private = "file")
	Watcher :: struct {
		backing:       mem.Allocator,
		lock:          string,
		path:          string,
		held, free:    int,
		before, after: int, // of the rename: with and without a temporary file
	}

	@(private = "file")
	watcher_proc :: proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, mem.Allocator_Error) {
		w := (^Watcher)(data)
		SHARE_ALL :: win32.FILE_SHARE_READ | win32.FILE_SHARE_WRITE | win32.FILE_SHARE_DELETE
		buf: [256]u16
		h := win32.CreateFileW(win32.utf8_to_wstring(buf[:], w.lock), win32.GENERIC_READ, SHARE_ALL, nil, win32.OPEN_EXISTING, 0, nil)
		if h == win32.INVALID_HANDLE_VALUE && win32.GetLastError() == win32.ERROR_SHARING_VIOLATION do w.held += 1
		else do w.free += 1
		if h != win32.INVALID_HANDLE_VALUE do win32.CloseHandle(h)
		if os.exists(w.path) do w.before += 1
		else do w.after += 1
		return w.backing.procedure(w.backing.data, mode, size, alignment, old, old_size, loc)
	}
}

// No other writer may come in before the rename is done.
@(test)
project_file_holds_the_lock_until_after_the_rename :: proc(t: ^testing.T) {
	when ODIN_OS == .Windows {
		PATH :: "build/project_watch.holodec"
		os.remove(PATH)
		defer os.remove(PATH)
		c := small_contents()
		seen: project.Seen
		defer project.seen_destroy(&seen)
		w := Watcher{backing = context.allocator, lock = PATH + project.LOCK_SUFFIX, path = PATH + archive.TEMP_SUFFIX}
		for device in ([?]string{"", "atmega8"}) { // a new file, then an old one
			c.device = device
			err := project.write(PATH, &c, &seen, mem.Allocator{watcher_proc, &w})
			testing.expectf(t, err.kind == .None, "%s", error_text(err))
		}
		testing.expectf(t, w.free == 0 && w.held > 0, "the lock was free %d times, held %d times", w.free, w.held)
		testing.expectf(t, w.before > 0 && w.after > 0, "looked %d times before the rename and %d times after, so this tests too little", w.before, w.after)
	}
}

when ODIN_OS == .Windows {
	// Makes a file at `path` that is deleted, but stays there until the handle is closed. Meanwhile
	// Windows says "access denied" to everybody.
	@(private = "file")
	delete_pending :: proc(path: string) -> win32.HANDLE {
		SHARE_ALL :: win32.FILE_SHARE_READ | win32.FILE_SHARE_WRITE | win32.FILE_SHARE_DELETE
		buf: [256]u16
		wide := win32.utf8_to_wstring(buf[:], path)
		h := win32.CreateFileW(wide, win32.GENERIC_READ, SHARE_ALL, nil, win32.OPEN_ALWAYS, win32.FILE_ATTRIBUTE_NORMAL, nil)
		win32.CloseHandle(win32.CreateFileW(wide, win32.DELETE, SHARE_ALL, nil, win32.OPEN_EXISTING, win32.FILE_FLAG_DELETE_ON_CLOSE, nil))
		return h
	}

	// Calls delete_pending when it is first asked for memory: write has looked for a file by then, and
	// the rename comes next.
	@(private = "file")
	Denier :: struct {
		backing: mem.Allocator,
		path:    string,
		handle:  win32.HANDLE,
	}

	@(private = "file")
	denier_proc :: proc(data: rawptr, mode: mem.Allocator_Mode, size, alignment: int, old: rawptr, old_size: int, loc := #caller_location) -> ([]byte, mem.Allocator_Error) {
		d := (^Denier)(data)
		if mode != .Free && d.handle == nil do d.handle = delete_pending(d.path)
		return d.backing.procedure(d.backing.data, mode, size, alignment, old, old_size, loc)
	}
}

// On Windows "access denied" is no answer yet.
@(test)
project_file_tries_again_when_denied :: proc(t: ^testing.T) {
	when ODIN_OS == .Windows {
		PATH :: "build/project_denied.holodec"
		os.remove(PATH)
		defer os.remove(PATH)
		c := small_contents()
		none: project.Seen

		// Refused by the rename.
		denier := Denier{backing = context.allocator, path = PATH}
		start := time.tick_now()
		err := project.write(PATH, &c, &none, mem.Allocator{denier_proc, &denier}, wait = SHORT_WAIT)
		testing.expect(t, denier.handle != nil, "the file was not made, so this tests nothing")
		testing.expectf(t, err.kind == .Locked, "%s", error_text(err))
		testing.expect(t, time.tick_since(start) >= SHORT_WAIT, "write has not waited after the rename")
		win32.CloseHandle(denier.handle)
		testing.expect(t, !os.exists(PATH), "the file is not gone, so this tests nothing")
		expect_clean(t, PATH)

		// Refused when it looks at the file that it saves over.
		delete(small_project(t, PATH))
		seen: project.Seen
		c, seen, err = project.read(PATH)
		defer project.contents_destroy(&c)
		defer project.seen_destroy(&seen)
		testing.expectf(t, err.kind == .None, "%s", error_text(err))
		changed := c
		changed.device = "atmega8"
		h := delete_pending(PATH)
		start = time.tick_now()
		err = project.write(PATH, &changed, &seen, wait = SHORT_WAIT)
		testing.expect_value(t, error_text(err), "cannot read file: Permission_Denied")
		testing.expect(t, time.tick_since(start) >= SHORT_WAIT, "write has not waited for the file")
		win32.CloseHandle(h)
		err = project.write(PATH, &changed, &seen, wait = SHORT_WAIT)
		testing.expectf(t, err.kind == .Changed_On_Disk && err.revision == 0, "%s", error_text(err))
		expect_clean(t, PATH)
	}
}

@(test)
project_file_unchanged_writes_nothing :: proc(t: ^testing.T) {
	PATH :: "build/project_unchanged.holodec"
	defer os.remove(PATH)
	// Formatted by hand, and with a cache. That is no reason to write either.
	make_zip(t, PATH, {
		{path = "project.json", data = GOOD_MANIFEST},
		{path = "decisions.json", data = EMPTY_DECISIONS},
		{path = "binary/fw.hex", data = "abc"},
		{path = "cache/x", data = "x"},
	})
	before := file_bytes(t, PATH)
	c, seen, err := project.read(PATH)
	defer project.contents_destroy(&c)
	defer project.seen_destroy(&seen)
	testing.expectf(t, err.kind == .None, "%s", error_text(err))
	write_works(t, PATH, &c, &seen, 7)
	testing.expect(t, bytes.equal(before, file_bytes(t, PATH)), "the file has changed")
	testing.expect_value(t, string(seen.manifest), GOOD_MANIFEST)
}

@(test)
project_file_keeps_unknown_members :: proc(t: ^testing.T) {
	PATH :: "build/project_unknown.holodec"
	defer os.remove(PATH)
	long := strings.repeat("a text that can be packed, ", 20, context.temp_allocator)
	{
		zw: zip.Writer
		testing.expect_value(t, zip.create(&zw, PATH, {no_sync = true, comment = "about this project"}), nil)
		defer zip.close(&zw)
		add :: proc(t: ^testing.T, zw: ^zip.Writer, path, data: string, comment := "", method := archive.Method.Unknown, loc := #caller_location) {
			fi := archive.File_Info{path = path, type = .Regular, size = i64(len(data)), comment = comment}
			testing.expect_value(t, zip.write_entry(zw, fi, as_bytes(data), {method = method}), nil, loc = loc)
		}
		add(t, &zw, "notes.txt", "my notes", comment = "a comment")
		testing.expect_value(t, zip.write_entry(&zw, archive.File_Info{path = "empty", type = .Directory}), nil)
		add(t, &zw, "project.json", GOOD_MANIFEST)
		testing.expect_value(t, zip.write_entry(&zw, archive.File_Info{path = "cache", type = .Directory}), nil)
		add(t, &zw, "cache/a", "a")
		add(t, &zw, "decisions.json", EMPTY_DECISIONS)
		add(t, &zw, "binary/fw.hex", "abc")
		add(t, &zw, "binary/other.txt", "not named in the manifest")
		add(t, &zw, "binary/new.hex", "in the way of the binary of the second save")
		add(t, &zw, "packed.txt", long, method = .XZ)
		add(t, &zw, "cache/b/c", "c")
		add(t, &zw, "cache/a", "twice")
		add(t, &zw, "cached", "not in cache/")
		testing.expect_value(t, zip.commit(&zw), nil)
	}

	c, seen, err := project.read(PATH)
	defer project.contents_destroy(&c)
	defer project.seen_destroy(&seen)
	testing.expectf(t, err.kind == .None, "%s", error_text(err))
	changed := c
	changed.decisions = as_bytes(`{"holodec_project": 1, "facts": [], "suppressed": [], "disabled_sources": ["heuristic"]}`)
	write_works(t, PATH, &changed, &seen, 8)
	changed.binary_name = "new.hex" // the same bytes, but the old member goes, and the one in the way
	write_works(t, PATH, &changed, &seen, 9)

	r: zip.Reader
	testing.expect_value(t, zip.open(&r, PATH), nil)
	defer zip.close(&r)
	testing.expect_value(t, zip.info(&r).comment, "about this project")
	names := make([dynamic]string, context.temp_allocator)
	it := zip.iterator_create(&r)
	defer zip.iterator_destroy(&it)
	for fi in zip.iterate(&it) {
		append(&names, strings.clone(fi.path, context.temp_allocator))
		want: string
		switch fi.path {
		case "notes.txt":
			want = "my notes"
			testing.expect_value(t, fi.comment, "a comment")
		case "packed.txt":
			want = long
			testing.expect_value(t, fi.method, archive.Method.XZ)
		case "empty":
			testing.expect_value(t, fi.type, archive.Entry_Type.Directory)
			continue
		case "binary/other.txt":
			want = "not named in the manifest"
		case "cached":
			want = "not in cache/"
		case:
			continue
		}
		sb := strings.builder_make(context.temp_allocator)
		testing.expect_value(t, zip.extract(&r, fi.handle, strings.to_writer(&sb)), nil)
		testing.expect_value(t, strings.to_string(sb), want)
	}
	slice.sort(names[:])
	want := []string{"binary/new.hex", "binary/other.txt", "cached", "decisions.json", "empty", "notes.txt", "packed.txt", "project.json"}
	testing.expectf(t, slice.equal(names[:], want), "members %q", names[:])
}

@(test)
project_file_overwrite_raises_the_revision :: proc(t: ^testing.T) {
	PATH :: "build/project_overwrite.holodec"
	defer os.remove(PATH)
	members := [?]Zip_Member{
		{path = "project.json", data = GOOD_MANIFEST},
		{path = "decisions.json", data = "theirs"},
		{path = "binary/fw.hex", data = "abc"},
	}
	make_zip(t, PATH, members[:])
	c := small_contents()
	seen: project.Seen // knows of no file
	defer project.seen_destroy(&seen)
	c.revision = 3
	write_works(t, PATH, &c, &seen, 8, overwrite = true)

	// The file was put back to an older one. The caller's revision counts.
	make_zip(t, PATH, members[:])
	c.revision = 20
	write_refused(t, PATH, c, &seen, .Changed_On_Disk)
	write_works(t, PATH, &c, &seen, 21, overwrite = true)

	// It has what we want already: nothing to write, but the caller gets to know the file.
	project.seen_destroy(&seen)
	c.revision = 3
	write_works(t, PATH, &c, &seen, 21, overwrite = true)

	// The file is gone: made again, above the revision that was seen.
	testing.expect_value(t, os.remove(PATH), nil)
	gone := project.write(PATH, &c, &seen)
	testing.expectf(t, gone.kind == .Changed_On_Disk && gone.revision == 0 && gone.seen_revision == 21, "%s", error_text(gone))
	testing.expect(t, !os.exists(PATH), "made again without overwrite")
	c.revision = 3
	write_works(t, PATH, &c, &seen, 22, overwrite = true)
	gone = project.write("build/no_such_folder/a.holodec", &c, &seen, overwrite = true)
	testing.expectf(t, gone.kind == .Write_Failed && c.revision == 22, "%s", error_text(gone)) // the folder is gone, too

	c.revision, c.device = project.REVISION_MAX, "atmega8"
	err := write_refused(t, PATH, c, &seen, .Bad_Value, overwrite = true)
	testing.expect_value(t, err.field, "revision")
}

@(test)
project_file_does_not_write_over_a_damaged_file :: proc(t: ^testing.T) {
	PATH :: "build/project_damaged.holodec"
	defer os.remove(PATH)
	good := small_project(t, PATH)
	defer delete(good)
	c, seen, err := project.read(PATH)
	defer project.contents_destroy(&c)
	defer project.seen_destroy(&seen)
	testing.expectf(t, err.kind == .None, "%s", error_text(err))
	changed := c
	changed.device = "atmega8"

	for overwrite in ([?]bool{false, true}) {
		for n in ([?]int{0, 4, len(good) / 2, len(good) - 1}) {
			testing.expect_value(t, os.write_entire_file(PATH, good[:n]), nil)
			write_refused(t, PATH, changed, &seen, .Not_A_Project, overwrite)
		}
		make_zip(t, PATH, {{path = "project.json", data = GOOD_MANIFEST}, {path = "decisions.json", data = EMPTY_DECISIONS}, {path = "binary/fw.hex", data = "abd"}})
		write_refused(t, PATH, changed, &seen, .Wrong_Hash, overwrite)
	}
	err = project.write("build", &changed, &seen, overwrite = true)
	testing.expectf(t, err.kind == .Is_Folder, "a folder: %s", error_text(err))
}

// What a killed process leaves: new members behind the old file, and a journal that says so.
@(test)
project_file_recovers_after_a_killed_save :: proc(t: ^testing.T) {
	PATH :: "build/project_killed.holodec"
	defer os.remove(PATH)
	good := small_project(t, PATH)
	defer delete(good)
	{
		arena: virtual.Arena
		defer virtual.arena_destroy(&arena)
		context.allocator = virtual.arena_allocator(&arena) // the package takes one map from here
		zw: zip.Writer
		testing.expect_value(t, zip.update(&zw, PATH), nil)
		testing.expect_value(t, zip.write_entry(&zw, "cache/x", as_bytes("half")), nil)
		os.close(zw.disk.target)
	}
	testing.expect(t, os.exists(PATH + archive.JOURNAL_SUFFIX), "no journal, so this tests nothing")
	testing.expect_value(t, os.write_entire_file(PATH + archive.TEMP_SUFFIX, "half"), nil)
	// A file of the largest size with a new binary behind it. Extending it writes nothing.
	f, os_err := os.open(PATH, {.Read, .Write})
	testing.expect_value(t, os_err, nil)
	testing.expect_value(t, os.truncate(f, project.FILE_MAX + 1), nil)
	os.close(f)

	c, seen, err := project.read(PATH)
	defer project.contents_destroy(&c)
	defer project.seen_destroy(&seen)
	testing.expectf(t, err.kind == .None, "%s", error_text(err))
	testing.expect_value(t, string(c.binary), "abc")
	changed := c
	changed.device = "atmega8"
	write_works(t, PATH, &changed, &seen, 2) // checks that neither file is left
}

// A save must not make a file that read refuses.
@(test)
project_file_limits_when_saving :: proc(t: ^testing.T) {
	PATH :: "build/project_limits.holodec"
	os.remove(PATH)
	defer os.remove(PATH)
	members := make([]Zip_Member, project.MEMBERS_MAX, context.temp_allocator)
	for &m in members do m.path = "notes.txt"
	members[0] = {path = "project.json", data = GOOD_MANIFEST}
	members[1] = {path = "decisions.json", data = EMPTY_DECISIONS}
	members[2] = {path = "binary/fw.hex", data = "abc"}
	make_zip(t, PATH, members)
	c, seen, err := project.read(PATH)
	testing.expectf(t, err.kind == .None, "%s", error_text(err))
	changed := c
	changed.binary_name, changed.decisions = "new.hex", as_bytes("other")
	write_works(t, PATH, &changed, &seen, 8)
	project.contents_destroy(&c)
	project.seen_destroy(&seen)

	// layout.json is one more, if it was not there.
	make_zip(t, PATH, members)
	put_layout(t, PATH, "layout", .Too_Many_Members)
	make_zip(t, PATH, members[:project.MEMBERS_MAX - 1])
	put_layout(t, PATH, "layout")
	put_layout(t, PATH, "another")
	expect_layout(t, PATH, "another")

	noise: [8000]byte
	x := u32(1)
	for &b in noise {
		x = x * 1664525 + 1013904223
		b = u8(x >> 24)
	}
	members[3] = {path = "cache/x", data = string(noise[:3000])}

	// Just below the limit, with a lot in front of the first member, which the package keeps.
	{
		f, os_err := os.create(PATH)
		testing.expect_value(t, os_err, nil)
		defer os.close(f)
		when ODIN_OS == .Windows {
			// Sparse, as it is on Linux anyway. Else 256 MiB go to the disk, which takes seconds.
			returned: win32.DWORD
			FSCTL_SET_SPARSE :: 0x900C4
			win32.DeviceIoControl(win32.HANDLE(os.fd(f)), FSCTL_SET_SPARSE, nil, 0, nil, 0, &returned, nil)
		}
		_, os_err = os.seek(f, project.FILE_MAX - 5000, .Start)
		testing.expect_value(t, os_err, nil)
		zw: zip.Writer
		testing.expect_value(t, zip.create(&zw, os.to_stream(f)), nil)
		defer zip.close(&zw)
		for m in members[:4] do testing.expect_value(t, zip.write_entry(&zw, m.path, as_bytes(m.data)), nil)
		testing.expect_value(t, zip.commit(&zw), nil)
	}
	c, seen, err = project.read(PATH)
	defer project.contents_destroy(&c)
	defer project.seen_destroy(&seen)
	testing.expectf(t, err.kind == .None, "%s", error_text(err))
	changed = c
	// This fits, as cache/x goes. To write 256 MiB takes too long, so let it fail right after the check.
	changed.binary = noise[:3000]
	ration := Rationed{context.allocator, 0}
	err = project.write(PATH, &changed, &seen, mem.Allocator{rationed_proc, &ration}, wait = SHORT_WAIT)
	testing.expectf(t, err.kind == .Write_Failed && err.cause == archive.Error(mem.Allocator_Error.Out_Of_Memory), "%s", error_text(err))
	changed.binary = noise[:]
	err = project.write(PATH, &changed, &seen, wait = SHORT_WAIT)
	testing.expectf(t, err.kind == .Too_Large && err.member == .None && err.limit == project.FILE_MAX, "%s", error_text(err))
	err = put_layout(t, PATH, string(noise[:]), .Too_Large, unchanged = false) // comparing 256 MiB takes long
	testing.expectf(t, err.member == .None && err.limit == project.FILE_MAX, "%s", error_text(err))
	project.contents_destroy(&c)
	project.seen_destroy(&seen)
	c, seen, err = project.read(PATH)
	testing.expectf(t, err.kind == .None && string(c.binary) == "abc" && c.revision == 7, "the old project is gone: %s", error_text(err))
	expect_clean(t, PATH)
}

// --- layout.json ------------------------------------------------------------------------

// The SHA-256 of "abc".
@(private = "file")
abc_sha :: proc() -> [32]byte { return project.sha256_of(as_bytes("abc")) }

// Makes `text` the layout.json of the project, whatever it is now. If that must be refused, nothing may
// change.
@(private = "file")
put_layout :: proc(t: ^testing.T, path, text: string, want := project.Error_Kind.None, unchanged := true, loc := #caller_location) -> project.Error {
	put :: proc(data: rawptr, old: []byte, found: bool) -> (new: []byte, ok: bool) { return as_bytes((^string)(data)^), true }
	text := text
	before: []byte
	if want != .None && unchanged do before = file_bytes(t, path, loc)
	err: project.Error
	{
		// Neither belongs to it.
		context.allocator, context.temp_allocator = mem.panic_allocator(), mem.panic_allocator()
		err = project.write_layout(path, abc_sha(), {put, &text}, SHORT_WAIT)
	}
	testing.expectf(t, err.kind == want, "got %v (%s), want %v", err.kind, error_text(err), want, loc = loc)
	if want != .None && unchanged do testing.expect(t, bytes.equal(before, file_bytes(t, path, loc)), "the file has changed", loc = loc)
	if want != .Locked do expect_clean(t, path, loc)
	return err
}

// "": there is none.
@(private = "file")
expect_layout :: proc(t: ^testing.T, path, want: string, loc := #caller_location) {
	l, err := project.read_layout(path)
	defer delete(l.data)
	testing.expectf(t, err.kind == .None && l.sha256 == abc_sha(), "%s", error_text(err), loc = loc)
	testing.expectf(t, l.found == (want != "") && string(l.data) == want, "layout %q, want %q", string(l.data), want, loc = loc)
}

// Every member with its contents, sorted, without layout.json.
@(private = "file")
other_members :: proc(t: ^testing.T, path: string, loc := #caller_location) -> string {
	context.allocator = context.temp_allocator
	r: zip.Reader
	testing.expect_value(t, zip.open(&r, path), nil, loc = loc)
	defer zip.close(&r)
	list := make([dynamic]string)
	it := zip.iterator_create(&r)
	defer zip.iterator_destroy(&it)
	for fi in zip.iterate(&it) {
		if fi.path == project.LAYOUT_PATH do continue
		sb := strings.builder_make()
		fmt.sbprintf(&sb, "%s (%v, %s): ", fi.path, fi.type, fi.comment)
		if fi.type == .Regular do testing.expect_value(t, zip.extract(&r, fi.handle, strings.to_writer(&sb)), nil, loc = loc)
		append(&list, strings.to_string(sb))
	}
	slice.sort(list[:])
	return fmt.tprintf("%s\n%s", zip.info(&r).comment, strings.join(list[:], "\n"))
}

@(test)
project_layout_changes_nothing_else :: proc(t: ^testing.T) {
	PATH :: "build/project_layout.holodec"
	defer os.remove(PATH)
	make_zip(t, PATH, {
		{path = "notes.txt", data = "my notes"},
		{path = "project.json", data = GOOD_MANIFEST},
		{path = "cache", type = .Directory},
		{path = "cache/x", data = "x"},
		{path = "decisions.json", data = EMPTY_DECISIONS},
		{path = "notes.txt", data = "twice"},
		{path = "binary/fw.hex", data = "abc"},
	})
	others := other_members(t, PATH)
	c, seen, err := project.read(PATH)
	defer project.contents_destroy(&c)
	defer project.seen_destroy(&seen)
	testing.expectf(t, err.kind == .None, "%s", error_text(err))

	expect_layout(t, PATH, "")
	untouched := file_bytes(t, PATH)
	put_layout(t, PATH, "") // nothing to remove
	testing.expect(t, bytes.equal(untouched, file_bytes(t, PATH)), "written without a change")
	for text in ([?]string{"first", "second, longer", "", "third"}) {
		put_layout(t, PATH, text)
		expect_layout(t, PATH, text)
		testing.expect_value(t, other_members(t, PATH), others)
		now, seen_err := project.read_seen(PATH)
		testing.expectf(t, seen_err.kind == .None && project.seen_equal(&now, &seen), "it looks changed: %s", error_text(seen_err))
		project.seen_destroy(&now)
	}
	untouched = file_bytes(t, PATH)
	put_layout(t, PATH, "third")
	testing.expect(t, bytes.equal(untouched, file_bytes(t, PATH)), "written without a change")

	// Saves that know nothing of it keep it. The bytes of the binary count, not its name.
	changed := c
	changed.device = "atmega8"
	write_works(t, PATH, &changed, &seen, 8)
	expect_layout(t, PATH, "third")
	changed.decisions = as_bytes("other")
	changed.binary_name = "new.hex"
	write_works(t, PATH, &changed, &seen, 9)
	expect_layout(t, PATH, "third")
	changed.decisions = as_bytes("overwritten")
	changed.revision = 3
	write_works(t, PATH, &changed, &seen, 10, overwrite = true)
	expect_layout(t, PATH, "third")
	changed.binary = as_bytes("xyz")
	write_works(t, PATH, &changed, &seen, 11)
	l, layout_err := project.read_layout(PATH)
	testing.expectf(t, layout_err.kind == .None && !l.found && l.sha256 == changed.sha256, "the layout of the old binary is still there")
	delete(l.data)
}

@(test)
project_layout_is_refused :: proc(t: ^testing.T) {
	PATH :: "build/project_layout_refused.holodec"
	os.remove(PATH)
	defer os.remove(PATH)
	MAN :: Zip_Member{path = "project.json", data = GOOD_MANIFEST}
	DEC :: Zip_Member{path = "decisions.json", data = EMPTY_DECISIONS}
	BIN :: Zip_Member{path = "binary/fw.hex", data = "abc"}

	// No file: none is made.
	put := project.Layout_Change{procedure = proc(data: rawptr, old: []byte, found: bool) -> ([]byte, bool) { return as_bytes("x"), true }}
	for path in ([?]string{PATH, "build/no_such_folder/a.holodec"}) {
		err := project.write_layout(path, abc_sha(), put, SHORT_WAIT)
		testing.expectf(t, err.kind == .Changed_On_Disk && err.revision == 0, "%s: %s", path, error_text(err))
		_, err = project.read_layout(path)
		testing.expectf(t, err.kind == .Not_Found, "%s: %s", path, error_text(err))
	}
	testing.expect(t, !os.exists(PATH), "a file was made")
	expect_clean(t, PATH)

	// A layout.json that cannot be read. The project can, and a save keeps it as it is.
	Case :: struct {
		what:    string,
		members: []Zip_Member,
		kind:    project.Error_Kind,
	}
	large := strings.repeat("a", project.LAYOUT_MAX + 1, context.temp_allocator)
	for k in ([?]Case{
		{"twice", {MAN, DEC, BIN, {path = "layout.json", data = "a"}, {path = "layout.json", data = "b"}}, .Double_Member},
		{"a folder", {MAN, DEC, BIN, {path = "layout.json", type = .Directory}}, .Bad_Member},
		{"encrypted", {MAN, DEC, BIN, {path = "layout.json", data = "a", password = "x"}}, .Bad_Member},
		{"too large", {MAN, DEC, BIN, {path = "layout.json", data = large}}, .Too_Large},
	}) {
		make_zip(t, PATH, k.members)
		_, err := project.read_layout(PATH)
		testing.expectf(t, err.kind == k.kind && err.member == .Layout, "%s: %s", k.what, error_text(err))
		testing.expect_value(t, put_layout(t, PATH, "new", k.kind), err)

		c, seen, read_err := project.read(PATH)
		testing.expectf(t, read_err.kind == .None, "%s: %s", k.what, error_text(read_err))
		changed := c
		changed.device = "atmega8"
		write_works(t, PATH, &changed, &seen, 8)
		_, again := project.read_layout(PATH)
		testing.expectf(t, again == err, "%s: a save has changed it: %s", k.what, error_text(again))
		project.contents_destroy(&c)
		project.seen_destroy(&seen)
	}

	make_zip(t, PATH, {MAN, DEC, BIN, {path = "layout.json", data = "old"}})
	err := put_layout(t, PATH, large, .Too_Large)
	testing.expect_value(t, error_text(err), "layout.json: too large (more than 1048576 bytes)")
	put_layout(t, PATH, large[1:]) // exactly at the limit
	expect_layout(t, PATH, large[1:])
	put_layout(t, PATH, "old")

	before := file_bytes(t, PATH)
	stop := project.Layout_Change{procedure = proc(data: rawptr, old: []byte, found: bool) -> ([]byte, bool) {
		(^bool)(data)^ = found && string(old) == "old"
		return as_bytes("new"), false
	}}
	called: bool
	stop.data = &called
	err = project.write_layout(PATH, abc_sha(), stop, SHORT_WAIT)
	testing.expectf(t, err.kind == .Stopped && called, "%s", error_text(err))
	err = project.write_layout(PATH, project.sha256_of(as_bytes("xyz")), put, SHORT_WAIT)
	testing.expectf(t, err.kind == .Other_Binary && err.revision == 7, "%s", error_text(err))
	testing.expect(t, bytes.equal(before, file_bytes(t, PATH)), "the file has changed")
	{
		holder: zip.Reader
		testing.expect_value(t, zip.open(&holder, PATH), nil)
		defer zip.close(&holder)
		put_layout(t, PATH, "new", .Locked)
	}
	expect_clean(t, PATH)

	// What is no good project gets no layout either.
	make_zip(t, PATH, {MAN, BIN})
	put_layout(t, PATH, "new", .Missing_Member)
	testing.expect_value(t, os.write_entire_file(PATH, before[:len(before) / 2]), nil)
	put_layout(t, PATH, "new", .Not_A_Project)
	testing.expect_value(t, project.write_layout("build", abc_sha(), put, SHORT_WAIT).kind, project.Error_Kind.Is_Folder)
}

@(test)
project_layout_without_memory :: proc(t: ^testing.T) {
	PATH :: "build/project_layout_memory.holodec"
	defer os.remove(PATH)
	delete(small_project(t, PATH))
	put_layout(t, PATH, "layout")
	r := Rationed{context.allocator, 0}
	l, err := project.read_layout(PATH, mem.Allocator{rationed_proc, &r})
	testing.expectf(t, err.kind == .Bad_Member && err.member == .Layout && err.cause == archive.Error(mem.Allocator_Error.Out_Of_Memory), "%s", error_text(err))
	testing.expect(t, !l.found && l.data == nil, "an error comes with a layout")
	r.left = 1 // nothing but the layout comes from the caller
	l, err = project.read_layout(PATH, mem.Allocator{rationed_proc, &r})
	testing.expectf(t, err.kind == .None && string(l.data) == "layout", "%s", error_text(err))
	delete(l.data)
}

// What a process leaves that is killed while it saves a layout: after it has packed the new members, in the
// middle of the new file, and just before the rename. Each time the old state is there, and both kinds of
// save work.
@(test)
project_layout_recovers_after_a_killed_save :: proc(t: ^testing.T) {
	PATH :: "build/project_layout_killed.holodec"
	defer os.remove(PATH)
	defer os.remove(PATH + archive.TEMP_SUFFIX)
	delete(small_project(t, PATH))
	put_layout(t, PATH, "old")
	old := file_bytes(t, PATH)
	put_layout(t, PATH, "new")
	new := file_bytes(t, PATH)

	for temp, i in ([?][]byte{nil, new[:len(new) / 2], new}) {
		for with_layout in ([?]bool{true, false}) {
			testing.expect_value(t, os.write_entire_file(PATH, old), nil)
			if i < 2 {
				arena: virtual.Arena
				defer virtual.arena_destroy(&arena)
				context.allocator = virtual.arena_allocator(&arena) // the package takes one map from here
				zw: zip.Writer
				testing.expect_value(t, zip.update(&zw, PATH), nil)
				for name in ([?]string{project.MANIFEST_PATH, project.LAYOUT_PATH}) {
					testing.expect_value(t, zip.remove_entry(&zw, name), nil)
					testing.expect_value(t, zip.write_entry(&zw, name, as_bytes("half")), nil)
				}
				os.close(zw.disk.target)
				testing.expect(t, os.exists(PATH + archive.JOURNAL_SUFFIX), "no journal, so this tests nothing")
			}
			if temp != nil do testing.expect_value(t, os.write_entire_file(PATH + archive.TEMP_SUFFIX, temp), nil)

			expect_layout(t, PATH, "old")
			c, seen, err := project.read(PATH)
			defer project.contents_destroy(&c)
			defer project.seen_destroy(&seen)
			testing.expectf(t, err.kind == .None && c.revision == 1, "%s", error_text(err))
			if with_layout {
				put_layout(t, PATH, "newer") // looks whether something is left
				expect_layout(t, PATH, "newer")
			}
			changed := c
			changed.device = "atmega8"
			write_works(t, PATH, &changed, &seen, 2)
			expect_layout(t, PATH, with_layout ? "newer" : "old")
		}
	}
}

// --- long paths -------------------------------------------------------------------------

// A relative path of a file in `folder` that has `length` characters when it is made absolute. (Or a
// few more, if the current folder is a very long one.)
long_path :: proc(folder: string, length: int, ending: string) -> string {
	cwd, _ := os.get_working_directory(context.temp_allocator)
	missing := length - len(cwd) - len(folder) - len(ending) - 2 // two separators
	return fmt.tprintf("%s/%s%s", folder, strings.repeat("n", max(missing, 1), context.temp_allocator), ending)
}

// Names of small and large letters are one file on Windows only.
@(test)
project_path_hash_is_like_same_path :: proc(t: ^testing.T) {
	paths := [?]string{
		"build/x.holodec", "build/y.holodec", "build/../build/x.holodec", "build/X.holodec",
		"build/\u03c3k.holodec", "build/\u03c2k.holodec", "build/\u03a3\u212a.holodec", // three sigmas, and the sign for Kelvin
		"build/\u00dfs.holodec", "build/\u1e9e\u017f.holodec", "build/i.holodec", "build/\u0131.holodec", "build/\u0130.holodec",
	}
	for a in paths do for b in paths {
		hash_a, ok_a := project.path_hash(a)
		hash_b, ok_b := project.path_hash(b)
		testing.expect(t, ok_a && ok_b)
		testing.expectf(t, (hash_a == hash_b) == project.same_path(a, b), "%s and %s", a, b)
	}
	testing.expect_value(t, project.same_path(paths[5], paths[6]), ODIN_OS == .Windows)
}

// Windows has a limit of 260 with the zero at the end, for the file and those that a save puts beside
// it. The package has none, so a check that does not find the file must not lead to a new one.
@(test)
project_file_with_a_long_relative_path :: proc(t: ^testing.T) {
	FOLDER :: "build/project_long_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	os.remove_all(project.full_path(FOLDER))
	testing.expect_value(t, os.make_directory(FOLDER), nil)
	defer os.remove_all(project.full_path(FOLDER))
	for length in ([?]int{252, 259, 260, 270}) {
		path := long_path(FOLDER, length, ".holodec")
		full := project.full_path(path) // for what the test itself does
		if length == 260 { // a new one
			c := small_contents()
			seen: project.Seen
			defer project.seen_destroy(&seen)
			err := project.write(path, &c, &seen, wait = SHORT_WAIT)
			testing.expectf(t, err.kind == .None, "%d: new: %s", length, error_text(err))
		} else {
			make_project(t, path, small_contents())
		}
		before := file_bytes(t, full)

		c := small_contents()
		c.device = "atmega8"
		none: project.Seen
		defer project.seen_destroy(&none)
		err := project.write(path, &c, &none, wait = SHORT_WAIT)
		testing.expectf(t, err.kind == .Exists, "%d: the caller knows of no file: %s", length, error_text(err))
		testing.expectf(t, bytes.equal(before, file_bytes(t, full)), "%d: the project was replaced", length)

		got, seen, read_err := project.read(path)
		defer project.contents_destroy(&got)
		defer project.seen_destroy(&seen)
		testing.expectf(t, read_err.kind == .None && got.revision == 1, "%d: read: %s", length, error_text(read_err))
		err = project.write(path, &c, &seen, wait = SHORT_WAIT)
		testing.expectf(t, err.kind == .None && c.revision == 2, "%d: update: %s", length, error_text(err))
		expect_clean(t, full)
	}
}

// --- several writers --------------------------------------------------------------------

@(private = "file")
SAVERS :: 4
@(private = "file")
SAVES_EACH :: 3 // two that meet, see saver_run, and one that does not

// Each thread has its own. `failure` is what must not happen, .None if all went well.
@(private = "file")
Saver :: struct {
	path:    string,
	arrived: ^int, // atomic, of all threads together, see saver_meet
	meets:   int,
	id:      int,
	saved:   int,
	refused: int,
	failure: project.Error,
}

// Waits until all threads are here, but not for ever: one of them may have failed.
@(private = "file")
saver_meet :: proc(s: ^Saver) {
	s.meets += 1
	sync.atomic_add(s.arrived, 1)
	start := time.tick_now()
	for sync.atomic_load(s.arrived) < s.meets * SAVERS && time.tick_since(start) < 5 * time.Second {
		time.sleep(100 * time.Microsecond)
	}
}

// Adds its lines to the decisions one by one, and starts over with what the file has then whenever a
// save is refused. A line that is there already is not added again.
@(private = "file")
saver_run :: proc(s: ^Saver) {
	// The allocators of a test are for its own thread only.
	context.allocator = runtime.heap_allocator()
	start := time.tick_now()
	for s.saved < SAVES_EACH {
		// A refused save means that another one has worked, so there are not many. How often a read finds
		// the file locked says nothing.
		if s.refused > 200 || time.tick_since(start) > 40 * time.Second do return
		// For the first line and the second, all threads know the same state before any of them writes:
		// first no file, then one with four lines. Only one of them can be right, every time.
		together := s.meets == 2 * s.saved && s.saved < 2
		if together do saver_meet(s)
		c, seen, err := project.read(s.path)
		defer project.contents_destroy(&c)
		defer project.seen_destroy(&seen)
		if together do saver_meet(s)
		#partial switch err.kind {
		case .None:
		case .Not_Found:
			c = {binary_name = strings.clone("fw.hex"), binary = slice.clone(as_bytes("abc"))}
		case .Locked, .Read_Failed: // Read_Failed: on Windows during a rename
			time.sleep(5 * time.Millisecond)
			continue
		case:
			s.failure = err
			return
		}
		buf: [16]byte
		line := fmt.bprintf(buf[:], "<%d.%d>", s.id, s.saved)
		if strings.contains(string(c.decisions), line) {
			s.saved += 1
			continue
		}
		mine := c
		mine.decisions = transmute([]byte)strings.concatenate({string(c.decisions), line})
		defer delete(mine.decisions)
		err = project.write(s.path, &mine, &seen)
		#partial switch err.kind {
		case .None:
			s.saved += 1
		case .Changed_On_Disk, .Exists, .Locked:
			s.refused += 1
		case:
			s.failure = err
			return
		}
	}
}

@(test)
project_file_concurrent_saves_lose_nothing :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	PATH :: "build/project_concurrent.holodec"
	os.remove(PATH)
	defer os.remove(PATH)
	savers: [SAVERS]Saver
	arrived: int
	threads: [SAVERS]^thread.Thread
	for &s, i in savers {
		s = {path = PATH, arrived = &arrived, id = i}
		threads[i] = thread.create_and_start_with_poly_data(&s, saver_run)
	}
	for th in threads do thread.join(th)
	for th in threads do thread.destroy(th)

	c, seen, err := project.read(PATH)
	defer project.contents_destroy(&c)
	defer project.seen_destroy(&seen)
	testing.expectf(t, err.kind == .None, "%s", error_text(err))
	for s in savers {
		testing.expectf(t, s.failure.kind == .None, "thread %d: %s", s.id, error_text(s.failure))
		testing.expectf(t, s.saved == SAVES_EACH, "thread %d has given up after %d saves, %d were refused", s.id, s.saved, s.refused)
		for k in 0 ..< SAVES_EACH {
			line := fmt.tprintf("<%d.%d>", s.id, k)
			testing.expectf(t, strings.count(string(c.decisions), line) == 1, "%s is there %d times", line, strings.count(string(c.decisions), line))
		}
	}
	testing.expect_value(t, c.revision, SAVERS * SAVES_EACH)
	expect_clean(t, PATH)
}
