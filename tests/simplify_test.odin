package tests

import "core:fmt"
import "core:log"
import "core:math/rand"
import "core:slice"
import "core:strings"
import "core:testing"
import "core:time"
import "../src/facts"
import "../src/functions"
import "../src/session"
import "../src/simplify"
import "../src/ssa"
import "../src/tables"

// Package simplify on real programs: the simplified form of every function beside the plain one, see two_forms.odin.
// Whole programs in simplified forms against the flat IR are in ssa_call_test.odin and ssa_interp_test.odin.

@(test)
simplify_media_unit_fw :: proc(t: ^testing.T) {
	f: Fixture
	defer fixture_destroy(&f)
	if !testing.expect(t, fixture_init_hex(&f, MEDIA_UNIT_FW)) do return
	walk: Two_Forms_Walk
	shrunk: Shrunk
	testing.expect_value(t, simplify_program(t, &f, "media_unit_fw.hex", 5, 40, 300, &walk, &shrunk), 199)
	expect_walk(t, "media_unit_fw.hex", walk)
	expect_shrunk(t, "media_unit_fw.hex", shrunk, 74.4, 86.5)
	free_all(context.temp_allocator)
}

// One test per device, so that they run beside each other.
@(test)
simplify_the_corpus_atmega328p :: proc(t: ^testing.T) { simplify_corpus(t, .Atmega328p) }
@(test)
simplify_the_corpus_atmega2560 :: proc(t: ^testing.T) { simplify_corpus(t, .Atmega2560) }
@(test)
simplify_the_corpus_attiny85 :: proc(t: ^testing.T) { simplify_corpus(t, .Attiny85) }

// Of the device that this thread is at.
@(private = "file", thread_local)
corpus_walk: Two_Forms_Walk
@(private = "file", thread_local)
corpus_shrunk: Shrunk

@(private = "file")
simplify_corpus :: proc(t: ^testing.T, dev: Corpus_Device) {
	most := [Corpus_Device]f64{.Atmega328p = 86.7, .Atmega2560 = 91.1, .Attiny85 = 84.2}
	comparisons := [Corpus_Device]f64{.Atmega328p = 75, .Atmega2560 = 75, .Attiny85 = 73.5}
	corpus_walk, corpus_shrunk = {}, {}
	for_each_corpus_build(t, dev, proc(t: ^testing.T, x: ^Fixture, name: string) -> int { return simplify_program(t, x, name, 1, 50, 30, &corpus_walk, &corpus_shrunk) })
	if corpus_walk.reachable == 0 do return // there is no corpus
	expect_walk(t, corpus_device_names[dev], corpus_walk)
	expect_shrunk(t, corpus_device_names[dev], corpus_shrunk, most[dev], comparisons[dev])
}

// How much smaller the simplified forms are, and how many flags have become comparisons.
@(private = "file")
Shrunk :: struct {
	values:     [Ssa_Version]int, // phis and values of blocks
	stats:      simplify.Stats,
	conditions: [Condition]int, // of the branches in the simplified forms
}

// What a branch looks at.
@(private = "file")
Condition :: enum {
	Comparison,
	Bit,       // of something: a bit test, or the sign alone
	Flags,     // a flag of a sum or a difference, or several flags together
	Elsewhere, // what a phi, a call or the entry gives, or a constant
}

@(private = "file")
condition_of :: proc(f: ^ssa.Function, id: ssa.Value_Id) -> Condition {
	v := &f.values[id]
	if v.kind != .Op do return .Elsewhere
	#partial switch v.code {
	case .Eq, .Ne, .ULt, .ULe, .SLt, .SLe: return .Comparison
	case .Extract:                         return .Bit
	case .Not:                             return condition_of(f, ssa.args(f, id)[0])
	}
	return .Flags
}

@(private = "file")
expect_shrunk :: proc(t: ^testing.T, name: string, x: Shrunk, at_most, comparisons: f64, loc := #caller_location) {
	percent := 100 * f64(x.values[.Simplified]) / f64(x.values[.Plain])
	log.infof("%s: %d phis and values in the simplified forms, %d in the plain ones (%.1f%%); %d were not used; rules applied %v, parts not joined %v", name, x.values[.Simplified], x.values[.Plain], percent, x.stats.unused, x.stats.applied, x.stats.not_joined)
	testing.expectf(t, percent <= at_most, "%s: the simplified forms have %.1f%% of the values", name, percent, loc = loc)
	branches := 0
	for n in x.conditions do branches += n
	compared := 100 * f64(x.conditions[.Comparison]) / f64(max(branches, 1))
	log.infof("%s: %.1f%% of the branches go by a comparison: %v", name, compared, x.conditions)
	testing.expectf(t, compared >= comparisons, "%s: only %.1f%% of the branches go by a comparison", name, compared, loc = loc)
}

// tools/oracle/ci_check_log.sh looks for this line.
@(private = "file")
expect_walk :: proc(t: ^testing.T, name: string, w: Two_Forms_Walk) {
	log.infof("%s: random paths through both SSA forms: %d of %d blocks reached (%.1f%%), %d values", name, w.reached, w.reachable, 100 * f64(w.reached) / f64(max(w.reachable, 1)), w.values)
	testing.expectf(t, 100 * w.reached >= 95 * w.reachable, "%s: random paths reached only %d of %d blocks", name, w.reached, w.reachable)
}

// Compares both forms of every function of a program, along `paths` random paths and in runs from `states` random states, in
// which it calls the others. The runs must come to at least `min_reached` percent of the blocks.
@(private = "file")
simplify_program :: proc(t: ^testing.T, x: ^Fixture, name: string, states, min_reached, paths: int, walk: ^Two_Forms_Walk, shrunk: ^Shrunk) -> (count: int) {
	testing.set_fail_timeout(t, 120 * time.Second)
	random := rand.create(20261229)
	context.random_generator = rand.default_random_generator(&random)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	testing.expect_value(t, session.add_seeds(&fs, &x.bin, &x.cfg), facts.Error.None)
	a: functions.Analysis
	functions.analysis_init(&a, &fs)
	defer functions.analysis_destroy(&a)
	jump_tables: tables.Updater
	tables.updater_init(&jump_tables, &fs)
	err := tables.update(&jump_tables, &a, &x.store, &fs)
	if !testing.expectf(t, err.kind == .None, "%s: %v", name, err) do return

	forms: [Ssa_Version]Ssa_Functions
	for &form, version in forms do form = {s = &x.store, fns = &a.fns, version = version}
	defer for &form in forms do ssa_functions_destroy(&form)
	pair := Two_Forms{forms = &forms}
	defer two_forms_destroy(&pair)

	values: [Ssa_Version]int
	blocks := 0
	for &fn in a.fns.list {
		_, difference := two_forms_checks(&pair, fn.entry)
		if !testing.expectf(t, difference == "", "%s, 0x%x: %s", name, fn.entry, difference) do return
		simplified := forms[.Simplified].built[fn.entry]
		difference = compare_origins(forms[.Plain].built[fn.entry], simplified)
		if !testing.expectf(t, difference == "", "%s, 0x%x: %s", name, fn.entry, difference) do return
		invalid := ssa.validate(simplified)
		if invalid.kind == .None do invalid = ssa.validate_places(simplified, &x.store, &fn)
		if !testing.expectf(t, invalid.kind == .None, "%s, 0x%x: %v", name, fn.entry, invalid) do return
		for form, version in forms do for b in form.built[fn.entry].blocks do values[version] += len(b.phis) + len(b.values)
		for b in simplified.blocks do if b.term.kind == .Branch do shrunk.conditions[condition_of(simplified, b.term.args[0])] += 1
		difference = walk_two_forms(&pair, walk, fn.entry, paths, 100)
		if !testing.expectf(t, difference == "", "%s: %s", name, difference) do return
		blocks += len(simplified.blocks)
		count += 1
	}
	for form in forms do testing.expect_value(t, form.failed, 0)
	testing.expectf(t, values[.Simplified] < values[.Plain], "%s: %v", name, values)
	for n, version in values do shrunk.values[version] += n
	shrunk.stats.unused += forms[.Simplified].stats.unused
	for n, rule in forms[.Simplified].stats.applied do shrunk.stats.applied[rule] += n
	for n, why in forms[.Simplified].stats.not_joined do shrunk.stats.not_joined[why] += n

	memory: Avr_Memory
	defer x.m.backing_user = nil
	ends: [ssa.Run_End]int
	for &fn in a.fns.list do for _ in 0 ..< states {
		stop := random_avr_call(x, &memory)
		r, difference := run_two_forms(&pair, &x.m, fn.entry, stop, 2000)
		if !testing.expectf(t, difference == "", "%s: %s", name, difference) do return
		ends[r.end] += 1
	}
	// What the runs came to is what they have compared.
	testing.expectf(t, 100 * len(pair.reached) >= min_reached * blocks, "%s: the runs came to only %d of %d blocks", name, len(pair.reached), blocks)
	for n, kind in pair.compared do testing.expectf(t, n > 100, "%s: only %d of %v compared", name, n, kind)
	if states > 1 do log.infof("%s: phis and values %v, ends %v, %d of %d blocks reached, compared %v", name, values, ends, len(pair.reached), blocks, pair.compared)
	return
}

// The loop of `fibonacci` in fibseq.elf with numbers of four bytes, of which the registers of the sum are pieces, and the
// comparison before it. Two of the numbers become each other: only the concats of the sum say that their bytes belong together.
@(private = "file")
FIBONACCI_LOOP :: `
b1:  0x004e  from b0
  t7:16 = concat 0x3, r1.0
  t8:24 = concat t7, r1.0
  t9:32 = concat t8, r1.0
  cf.1  = ult t5, t9
  if cf.1 goto b6 else b2
b2:  0x0058  from b1
  t10:16 = concat 0x1, r1.0
  t11:24 = concat t10, r1.0
  t12:32 = concat t11, r1.0
  t13:16 = concat 0x2, r1.0
  t14:24 = concat t13, r1.0
  t15:32 = concat t14, r1.0
  goto b3
b3:  0x0076  from b2, b4
  t16:32 = phi  b2: t12, b4: t19
  t17:32 = phi  b2: t15, b4: t20
  t18:32 = phi  b2: t6, b4: t16
  t19:32 = add t18, t16
  r16.1  = t19[0:8]
  r17.1  = t19[8:8]
  r18.1  = t19[16:8]
  r19.1  = t19[24:8]
  t20:32 = add t17, 0x1
  zf.2   = eq t20, t5
  if zf.2 goto b7 else b4
b4:  0x009a  from b3
  goto b3
`

// The simplified form of a function as text, in the temporary allocator.
@(private = "file")
simplified_text :: proc(t: ^testing.T, f: ^Fixture, entry: u64) -> string {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	entries := make(map[u64]bool, context.temp_allocator)
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	fn := functions.build(&f.store, &fs, entry, entries, &rs)
	fn.reads = rs
	defer functions.function_destroy(&fn)
	form, _ := ssa.build(&f.store, &fn)
	defer ssa.destroy(form)
	simplify_form(t, form)
	sb := strings.builder_make(context.temp_allocator)
	ssa.write_function(&sb, form)
	return strings.to_string(sb)
}

@(test)
simplify_fibonacci_text :: proc(t: ^testing.T) {
	f: Fixture
	defer fixture_destroy(&f)
	if !testing.expect(t, fixture_init_elf(&f, #load("../workingdir/fibseq.elf"))) do return
	text := simplified_text(t, &f, FIB_ENTRY)
	from, to := max(strings.index(text, "b1:  "), 0), max(strings.index(text, "b5:  "), 0)
	want, _ := strings.replace_all(FIBONACCI_LOOP, "\r\n", "\n", context.temp_allocator) // a checkout can have CRLF
	testing.expect(t, from < to && text[from:to] == want[1:], text)
	free_all(context.temp_allocator)
}

// a16_cmp_signed and a16_cmp_unsigned of corpus/src/arith16.c, as avr-gcc -O2 makes them for the atmega328p. They compare a and b in
// all ways: a < b, a <= b, a > b, a >= b, a == b, and != with signs, a > 100 without.
@(private = "file", rodata)
compare_signed_code := [?]u16{
	0xe031, 0x1786, 0x0797, 0xf00c, 0xe030, 0x1768, 0x0779, 0xf064, 0x2f43, 0x6042, 0x1786, 0x0797, 0xf454, 0xe220, 0x2f89, 0x9585,
	0x7480, 0x2b24, 0x2b82, 0x9508, 0x2f43, 0x604c, 0xcff6, 0x2f43, 0x604a, 0x1786, 0x0797, 0xf789, 0x2f43, 0x614a, 0xe020, 0x2f89,
	0x9585, 0x7480, 0x2b24, 0x2b82, 0x9508,
}
@(private = "file", rodata)
compare_unsigned_code := [?]u16{
	0x019c, 0xe091, 0x1726, 0x0737, 0xf008, 0xe090, 0x1762, 0x0773, 0xf058, 0x2f89, 0x6082, 0x1726, 0x0737, 0xf478, 0xe090, 0x2b89,
	0x3625, 0x0531, 0xf440, 0x9508, 0x2f89, 0x608c, 0xe090, 0x2b89, 0x3625, 0x0531, 0xf3c0, 0x6280, 0x9508, 0x2f89, 0x608a, 0x1726,
	0x0737, 0xf761, 0xe190, 0xcfeb,
}

@(private = "file")
COMPARE_SIGNED :: `
b0:  0x012a
  t1:16 = concat r24.0, r25.0
  t2:16 = concat r22.0, r23.0
  sf.1  = slt t1, t2
  if sf.1 goto b2 else b1
b1:  0x0132  from b0
  goto b2
b2:  0x0134  from b0, b1
  r19.1 = phi  b0: 0x1, b1: 0x0
  sf.2  = slt t2, t1
  if sf.2 goto b5 else b3
b3:  0x013a  from b2
  r20.1 = or r19.1, 0x2
  t3    = sle t2, t1
  if t3 goto b6 else b4
b4:  0x0144  from b3, b5, b6
  r20.2 = phi  b3: r20.1, b5: r20.3, b6: r20.4
  r24.1 = ashr r25.0, 0x1
  r24.2 = and r24.1, 0x40
  r18.1 = or r20.2, 0x20
  r24.3 = or r24.2, r18.1
  return  r18 = r18.1, r19 = r19.1, r20 = r20.2, r24 = r24.3, ...
b5:  0x0152  from b2
  r20.3 = or r19.1, 0xc
  goto b4
b6:  0x0158  from b3
  r20.4 = or r19.1, 0xa
  t4    = ne t1, t2
  if t4 goto b4 else b7
b7:  0x0162  from b6
  r20.5 = or r19.1, 0x1a
  r24.4 = ashr r25.0, 0x1
  r24.5 = and r24.4, 0x40
  r24.6 = or r24.5, r20.5
  return  r18 = r20.5, r19 = r19.1, r20 = r20.5, r24 = r24.6, ...
`

@(private = "file")
COMPARE_UNSIGNED :: `
b0:  0x0174
  t1:16 = concat r24.0, r25.0
  t2:16 = concat r22.0, r23.0
  cf.1  = ult t1, t2
  if cf.1 goto b2 else b1
b1:  0x017e  from b0
  goto b2
b2:  0x0180  from b0, b1
  r25.1 = phi  b0: 0x1, b1: 0x0
  cf.2  = ult t2, t1
  if cf.2 goto b7 else b3
b3:  0x0186  from b2
  r24.1 = or r25.1, 0x2
  t3    = ule t2, t1
  if t3 goto b9 else b4
b4:  0x0190  from b3, b9
  r24.2 = phi  b3: r24.1, b9: r24.9
  goto b5
b5:  0x0192  from b4, b10
  r24.3 = phi  b4: r24.2, b10: r24.9
  r25.2 = phi  b4: 0x0, b10: 0x10
  r24.4 = or r24.3, r25.2
  t4:16 = concat 0x65, r1.0
  t5    = ule t4, t1
  if t5 goto b8 else b6
b6:  0x019a  from b5, b7
  r24.5 = phi  b5: r24.4, b7: r24.6
  r25.3 = phi  b5: r25.2, b7: 0x0
  return  r18 = r24.0, r19 = r25.0, r24 = r24.5, r25 = r25.3, ...
b7:  0x019c  from b2
  r24.6 = or r25.1, 0xc
  t6:16 = concat 0x65, r1.0
  cf.3  = ult t1, t6
  if cf.3 goto b6 else b8
b8:  0x01aa  from b5, b7
  r24.7 = phi  b5: r24.4, b7: r24.6
  r25.4 = phi  b5: r25.2, b7: 0x0
  r24.8 = or r24.7, 0x20
  return  r18 = r24.0, r19 = r25.0, r24 = r24.8, r25 = r25.4, ...
b9:  0x01ae  from b3
  r24.9 = or r25.1, 0xa
  t7    = ne t1, t2
  if t7 goto b4 else b10
b10:  0x01b8  from b9
  goto b5
`

@(test)
simplify_comparisons_text :: proc(t: ^testing.T) {
	Example :: struct {
		code:  []u16,
		entry: u64,
		want:  string,
	}
	for x in ([]Example{{compare_signed_code[:], 0x12a, COMPARE_SIGNED}, {compare_unsigned_code[:], 0x174, COMPARE_UNSIGNED}}) {
		f: Fixture
		defer fixture_destroy(&f)
		fixture_init(&f, x.code, base = x.entry)
		text := simplified_text(t, &f, x.entry)
		want, _ := strings.replace_all(x.want, "\r\n", "\n", context.temp_allocator)
		testing.expect(t, strings.trim_space(text) == strings.trim_space(want), text)
	}
	free_all(context.temp_allocator)
}

// Functions of media_unit_fw.hex that do not write r28 and r29, or not on the way to some of their calls, but have joined phis of them.
@(test)
simplify_untouched_registers :: proc(t: ^testing.T) {
	x: Fixture
	defer fixture_destroy(&x)
	if !testing.expect(t, fixture_init_hex(&x, MEDIA_UNIT_FW)) do return
	expect_same_listed(t, &x, {0x8da, 0xa08, 0xd14, 0x2b84})
}

// If the branch is not taken, r25 to r27 get what they have already, minus 0 and a carry that is always 0. r26 and r27 are
// the address of a load, which is bits 8 to 23 of a concat of r25, r26 and r27 on that way.
@(test)
simplify_untouched_address :: proc(t: ^testing.T) {
	words := [?]u16{
		0x3080, // cpi r24, 0
		0xF01E, // brts over the next three
		0x4090, // sbci r25, 0
		0x40A0, // sbci r26, 0
		0x40B0, // sbci r27, 0
		0x900C, // ld r0, X
		0xD001, // rcall the last one
		0x9508, // ret
		0x9508, // ret
	}
	data := make([]u8, 2 * len(words))
	for w, i in words do data[2 * i], data[2 * i + 1] = u8(w), u8(w >> 8)
	x: Fixture
	defer fixture_destroy(&x)
	fixture_init_bytes(&x, data, 0)
	expect_same_listed(t, &x, {0}, "call r0 sp\nreturn\n")
}

// Calls and exits of these functions list the same registers with and without joined phis, which each of them has.
// `want`: for the last one, if it is not "".
@(private = "file")
expect_same_listed :: proc(t: ^testing.T, x: ^Fixture, entries: []u64, want := "") {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	testing.expect_value(t, session.add_seeds(&fs, &x.bin, &x.cfg), facts.Error.None)
	a: functions.Analysis
	functions.analysis_init(&a, &fs)
	defer functions.analysis_destroy(&a)
	jump_tables: tables.Updater
	tables.updater_init(&jump_tables, &fs)
	err := tables.update(&jump_tables, &a, &x.store, &fs)
	if !testing.expectf(t, err.kind == .None, "%v", err) do return
	found := 0
	for &fn in a.fns.list {
		if !slice.contains(entries, fn.entry) do continue
		found += 1
		listed: [2]string
		for &list, join in listed {
			form, _ := ssa.build(&x.store, &fn)
			defer ssa.destroy(form)
			stats, _ := simplify.simplify(form, rules = join == 1 ? ~{} : ~{.Join_Phis})
			testing.expectf(t, (stats.applied[.Join_Phis] > 0) == (join == 1), "0x%x: %v", fn.entry, stats)
			list = listed_registers(form)
		}
		testing.expectf(t, listed[0] == listed[1], "0x%x:\n%s\nand with joined phis\n%s", fn.entry, listed[0], listed[1])
		testing.expectf(t, want == "" || listed[1] == want, "0x%x:\n%s", fn.entry, listed[1])
	}
	testing.expect_value(t, found, len(entries))
	free_all(context.temp_allocator)
}

// Without memory it says so, leaves nothing behind, and the form is still a right one.
@(test)
simplify_out_of_memory :: proc(t: ^testing.T) {
	f: Fixture
	defer fixture_destroy(&f)
	if !testing.expect(t, fixture_init_hex(&f, FIBSEQ_HEX)) do return
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	entries := make(map[u64]bool, context.temp_allocator)
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	fn := functions.build(&f.store, &fs, FIB_ENTRY, entries, &rs)
	fn.reads = rs
	defer functions.function_destroy(&fn)
	for fail_at := 1; ; fail_at += 1 {
		forms: [Ssa_Version]^ssa.Function
		defer for form in forms do ssa.destroy(form)
		for &form in forms do form, _ = ssa.build(&f.store, &fn)
		failing := Failing_Allocator{backing = context.allocator, fail_at = fail_at}
		// All memory comes from the allocator that it is given, and none from those of the context.
		others := [2]Failing_Allocator{{backing = context.allocator}, {backing = context.temp_allocator}}
		stats: simplify.Stats
		err: ssa.Edit_Error
		{
			context.allocator, context.temp_allocator = {failing_allocator_proc, &others[0]}, {failing_allocator_proc, &others[1]}
			stats, err = simplify.simplify(forms[.Simplified], {failing_allocator_proc, &failing})
		}
		testing.expect(t, others[0].calls == 0 && others[1].calls == 0, fmt.tprint(fail_at, others))
		testing.expect(t, failing.alive == 0 && forms[.Simplified].edit == nil, fmt.tprint(fail_at))
		testing.expect_value(t, ssa.validate(forms[.Simplified]).kind, ssa.Invalid_Kind.None)
		_, difference := same_effects(forms[.Plain], forms[.Simplified], context.temp_allocator)
		if difference == "" do difference = compare_origins(forms[.Plain], forms[.Simplified])
		testing.expect(t, difference == "", difference)
		if failing.calls < fail_at { // enough for all
			testing.expect(t, err == .None && stats.unused > 0 && fail_at > 7, fmt.tprint(fail_at, stats, err))
			break
		}
		testing.expect_value(t, err, ssa.Edit_Error.Out_Of_Memory)
	}
	free_all(context.temp_allocator)
}
