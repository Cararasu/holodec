// Unit tests of the boundary metrics (recall plan, decision 2.10), on synthetic
// ranges, so nothing here needs the corpus.
package tests

import "core:slice"
import "core:strings"
import "core:testing"

// a [0x100, 0x120) and b [0x120, 0x140) touch; rt [0x140, 0x150) is a runtime
// routine; [0x150, 0x160) is no truth (padding).
@(private = "file")
bounds_truth_functions := [?]Recall_Truth_Function {
	{addr = 0x100, size = 0x20, name = "a", tier = .Function, direct = true},
	{addr = 0x120, size = 0x20, name = "b", tier = .Function, direct = true},
	{addr = 0x140, size = 0x10, name = "rt", tier = .Runtime, called = true},
}

@(test)
recall_ranges_are_merged :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	// Unsorted, overlapping, touching, contained and empty input.
	got := recall_ranges_merge([][2]u64{{0x30, 0x40}, {0x10, 0x18}, {0x14, 0x20}, {0x20, 0x24}, {0x32, 0x34}, {0x50, 0x50}, {0x60, 0x58}}, context.temp_allocator)
	testing.expectf(t, slice.equal(got, [][2]u64{{0x10, 0x24}, {0x30, 0x40}}), "merged %v", got)
	testing.expect(t, len(recall_ranges_merge(nil, context.temp_allocator)) == 0)

	a := [][2]u64{{0x10, 0x20}, {0x30, 0x40}}
	b := [][2]u64{{0x0, 0x12}, {0x18, 0x34}, {0x38, 0x3a}}
	testing.expect_value(t, recall_ranges_overlap(a, b), 0x2 + 0x8 + 0x4 + 0x2)
	sub := recall_ranges_subtract(a, b, context.temp_allocator)
	testing.expectf(t, slice.equal(sub, [][2]u64{{0x12, 0x18}, {0x34, 0x38}, {0x3a, 0x40}}), "a - b %v", sub)
	testing.expect_value(t, recall_ranges_size(sub), 0x6 + 0x4 + 0x6)
}

// The per-function comparison: an exact match, a run-over into the next function
// (false bytes shared), a run-over into bytes no truth owns (not shared), a missing
// tail, a shared epilogue, and unmerged, overlapping input.
@(test)
recall_bounds_compare_cases :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	truth := Recall_Truth{functions = bounds_truth_functions[:]}
	Case :: struct {
		what:   string,
		index:  int,
		ranges: [][2]u64,
		want:   Recall_Bounds_Function,
	}
	cases := [?]Case {
		{"exact", 0, {{0x100, 0x120}}, {tp = 0x20, exact = true}},
		{"run-over into b", 0, {{0x100, 0x128}}, {tp = 0x20, fp = 8, shared = 8}},
		{"run-over into padding", 2, {{0x140, 0x158}}, {tp = 0x10, fp = 8}},
		{"missing tail", 0, {{0x100, 0x118}}, {tp = 0x18, fn = 8}},
		// b jumps into an epilogue at the end of a.
		{"shared epilogue", 1, {{0x120, 0x140}, {0x118, 0x120}}, {tp = 0x20, fp = 8, shared = 8}},
		{"unmerged input", 0, {{0x110, 0x120}, {0x100, 0x108}, {0x104, 0x112}, {0x108, 0x108}}, {tp = 0x20, exact = true}},
		{"no bytes", 1, nil, {fn = 0x20}},
	}
	for c in cases {
		got := recall_bounds_compare(&truth, c.index, c.ranges)
		testing.expectf(t, got == c.want, "%s: %v, want %v", c.what, got, c.want)
	}
}

// One build: the shared epilogue counts for both functions, a missed entry counts all
// its bytes as missed, unsized truth is left out, structural entries and lift failures
// are no discovered functions, and false entries are. The same numbers come through
// recall_score, its aggregation and its log line.
@(test)
recall_bounds_score_build :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	truth := Recall_Truth {
		functions = []Recall_Truth_Function {
			{addr = 0x100, size = 0x20, name = "a", tier = .Function, direct = true},
			{addr = 0x120, size = 0x20, name = "b", tier = .Function, direct = true},
			{addr = 0x140, size = 0x10, name = "c", tier = .Function, direct = true},
			{addr = 0x160, size = 0x10, name = "d", tier = .Function, direct = true}, // missed
			{addr = 0x170, size = 0, name = "u", tier = .Function, direct = true}, // unsized
			{addr = 0x180, size = 0x10, name = "rt", tier = .Runtime},
			{addr = 0x1a0, size = 0x10, name = "ind", tier = .Function}, // indirect-only, missed
		},
		entry_points = []u64{0},
	}
	found := []Found_Function {
		{entry = 0x300, ranges = {{0x300, 0x302}}}, // failed to lift
		{entry = 0x180, ranges = {{0x180, 0x190}}}, // exact runtime routine
		{entry = 0x170, ranges = {{0x170, 0x174}}}, // at unsized truth: left out
		{entry = 0x140, ranges = {{0x140, 0x148}}}, // missing tail
		{entry = 0x120, ranges = {{0x120, 0x140}, {0x118, 0x120}}}, // shared epilogue
		{entry = 0x10a, ranges = {{0x10a, 0x10c}}}, // false: inside a
		{entry = 0x100, ranges = {{0x100, 0x120}}}, // exact, owns the epilogue
		{entry = 0x100, ranges = {{0x100, 0x200}}}, // a duplicate: the first counts
		{entry = 0, ranges = {{0, 4}}}, // structural
	}
	failed := []u64{0x300}
	want := Recall_Bounds {
		builds             = 1,
		compared           = 5, // a, b, c, d, rt
		exact              = 2, // a, rt
		non_indirect       = 4, // a, b, c, d
		non_indirect_exact = 1, // a
		discovered         = 5, // a, b, c, rt, 0x10a
		tp                 = 0x20 + 0x20 + 0x8 + 0x10,
		fp                 = 8,
		fn                 = 8 + 0x10, // c's tail, all of d
		shared             = 8,
	}
	got := recall_bounds_score(&truth, found, failed)
	testing.expectf(t, got == want, "bounds %v, want %v", got, want)

	r := recall_score(&truth, found, nil, failed, context.temp_allocator)
	testing.expectf(t, r.counts.bounds == want, "recall_score bounds %v, want %v", r.counts.bounds, want)
	// The two functions that are not exact. The missed d is in r.misses.
	if testing.expectf(t, len(r.bounds_errors) == 2, "errors %v", r.bounds_errors) {
		b, c := r.bounds_errors[0], r.bounds_errors[1]
		testing.expectf(t, b.addr == 0x120 && b.name == "b" && slice.equal(b.false_ranges, []Recall_Bounds_False{{0x118, 0x120, "a", 0x18}}) && len(b.missed) == 0, "b %v", b)
		testing.expectf(t, c.addr == 0x140 && c.name == "c" && len(c.false_ranges) == 0 && slice.equal(c.missed, [][2]u64{{0x148, 0x150}}), "c %v", c)
	}
	sums: Recall_Sums
	recall_add(&sums, r)
	recall_add(&sums, r)
	twice := want
	recall_bounds_add(&twice, want)
	testing.expectf(t, sums.total[.Device].bounds == twice, "summed %v, want %v", sums.total[.Device].bounds, twice)

	// F1: precision 2/5, recall 1/4, 2pr/(p+r) = 4/13.
	num, den := recall_bounds_f1(want)
	testing.expect(t, num == 4 && den == 13)
	sb := strings.builder_make(context.temp_allocator)
	recall_write_counts(&sb, "device", r.counts)
	testing.expect_value(t, strings.to_string(sb),
		// Entry recall counts the unsized u; boundaries leave it out.
		"recall device: 1 builds, 5 non-indirect functions (1 indirect-only left out), 4 found (80.0%), 0 as block only, 1 unreached; runtime 0/0 called found; precision 83.3% (5 correct, 1 false, 1 structural); 1 lift failures" +
		"; boundaries in 1 builds: 2/5 functions exact; boundary F1 30.8% (precision 2/5 = 40.0%, recall 1/4 = 25.0%); bytes 88 true, 8 false (8 shared), 24 missed: precision 91.7%, recall 78.6%")
}

// 95% of the non-indirect functions exact, in integers; nothing measured fails.
@(test)
recall_bounds_threshold_at_exactly_95_percent :: proc(t: ^testing.T) {
	testing.expect(t, recall_bounds_meets_threshold({non_indirect = 20, non_indirect_exact = 19}))
	testing.expect(t, recall_bounds_meets_threshold({non_indirect = 1000, non_indirect_exact = 950}))
	testing.expect(t, !recall_bounds_meets_threshold({non_indirect = 1000, non_indirect_exact = 949}))
	// Runtime routines do not make up for it.
	testing.expect(t, !recall_bounds_meets_threshold({non_indirect = 20, non_indirect_exact = 18, compared = 100, exact = 98}))
	testing.expect(t, !recall_bounds_meets_threshold({}))
}

// Without ranges nothing is measured, and the totals line does not mention boundaries.
@(test)
recall_bounds_without_ranges :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	truth := Recall_Truth{functions = bounds_truth_functions[:]}
	found := []Found_Function{{entry = 0x100}, {entry = 0x120}}
	testing.expect(t, recall_bounds_score(&truth, found, nil) == {})
	r := recall_score(&truth, found, nil, nil, context.temp_allocator)
	testing.expect(t, r.counts.bounds == {})
	sb := strings.builder_make(context.temp_allocator)
	recall_write_counts(&sb, "elf", r.counts)
	testing.expectf(t, !strings.contains(strings.to_string(sb), "boundaries"), "line %s", strings.to_string(sb))

	// One function with ranges makes it a build with ranges; the other has no bytes.
	found[0].ranges = {{0x100, 0x120}}
	b := recall_bounds_score(&truth, found, nil)
	want := Recall_Bounds{builds = 1, compared = 2, exact = 1, non_indirect = 2, non_indirect_exact = 1, discovered = 2, tp = 0x20, fn = 0x20}
	testing.expectf(t, b == want, "bounds %v, want %v", b, want)
}

// The F1 fraction of decision 2.10 at its edges.
@(test)
recall_bounds_f1_formula :: proc(t: ^testing.T) {
	Case :: struct {
		b:        Recall_Bounds,
		num, den: int,
	}
	cases := [?]Case {
		{{exact = 3, discovered = 4, non_indirect_exact = 3, non_indirect = 5}, 18, 27}, // p 3/4, r 3/5: 2/3
		{{exact = 4, discovered = 4, non_indirect_exact = 4, non_indirect = 4}, 32, 32}, // all exact: 1
		{{discovered = 4, non_indirect = 5}, 0, 1}, // nothing exact: 0, not n/a
		{{exact = 1, non_indirect_exact = 1, non_indirect = 1}, 0, 0}, // no discovered functions: n/a
		{{exact = 1, discovered = 1}, 0, 0}, // no truth: n/a
	}
	for c in cases {
		num, den := recall_bounds_f1(c.b)
		testing.expectf(t, num == c.num && den == c.den, "%v: %d/%d, want %d/%d", c.b, num, den, c.num, c.den)
	}
	sb := strings.builder_make()
	defer strings.builder_destroy(&sb)
	for c in cases do recall_write_percent(&sb, c.num, c.den)
	testing.expect_value(t, strings.to_string(sb), "66.7%100.0%0.0%n/an/a")
}

// The report's boundary table on two builds: a row for each configuration and device
// that had ranges, none for the elf atmega328p build without them. Then the list of
// errors, and the rest of the report as without ranges.
@(test)
recall_bounds_report_golden :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	a, b := Recall_Build{.Atmega328p, "a", 0}, Recall_Build{.Attiny85, "b", 2}
	// x as in recall_bounds_score_build; y all exact.
	x := Recall_Bounds{builds = 1, compared = 5, exact = 2, non_indirect = 4, non_indirect_exact = 1, discovered = 5, tp = 88, fp = 8, fn = 24, shared = 8}
	y := Recall_Bounds{builds = 1, compared = 3, exact = 3, non_indirect = 3, non_indirect_exact = 3, discovered = 4, tp = 100}
	results := [?]Recall_Build_Result {
		{config = .Device, build = b, counts = {builds = 1, functions = 3, found = 3, entries = #partial {.Function = 3}, bounds = y}},
		{config = .Device, build = a, counts = {builds = 1, functions = 4, found = 3, unreached = 1, entries = #partial {.Function = 3, .Inside = 1}, bounds = x},
			bounds_errors = []Recall_Bounds_Error {
				{0x120, "b", {{0x118, 0x120, "a", 0x18}, {0x140, 0x142, "c", 0}}, nil},
				{0x140, "c", {{0x300, 0x302, "", 0x300}}, {{0x144, 0x146}, {0x148, 0x150}}},
			}},
		{config = .Elf, build = a, counts = {builds = 1, functions = 4, found = 3, unreached = 1, entries = #partial {.Function = 3}}},
		{config = .Elf, build = b, counts = {builds = 1, functions = 3, found = 3, entries = #partial {.Function = 3}, bounds = y}},
	}
	sums: Recall_Sums
	for r in results do recall_add(&sums, r)
	sb := strings.builder_make(context.temp_allocator)
	recall_write_report(&sb, &sums, results[:])
	got := strings.to_string(sb)

	// Device: exact 5/8, precision 5/9, recall 4/7, F1 2*5*4 / (5*7 + 4*9) = 40/71;
	// bytes 188 true, 8 false, 24 missed. Attiny85: F1 2*3*3 / (3*3 + 3*4) = 18/21.
	want := "\n## Function boundaries\n\n" +
		"The bytes of each discovered function against `[addr, addr + size)` of its symbol. A function is exact with no false and no missed byte. Compared are the found functions and runtime routines, and the missed non-indirect functions. Boundary F1 counts only exact functions as matched: its precision is over all discovered entries that are not structural, its recall over the non-indirect functions. Shared bytes are false bytes inside another function.\n\n" +
		"| configuration | scope | builds with ranges | exact / compared | boundary F1 | F1 precision | F1 recall | true bytes | false bytes | shared | missed bytes | byte precision | byte recall |\n" +
		"|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n" +
		"| device | all | 2 | 5/8 | 56.3% | 5/9 (55.6%) | 4/7 (57.1%) | 188 | 8 | 8 | 24 | 95.9% | 88.7% |\n" +
		"| device | atmega328p | 1 | 2/5 | 30.8% | 2/5 (40.0%) | 1/4 (25.0%) | 88 | 8 | 8 | 24 | 91.7% | 78.6% |\n" +
		"| device | attiny85 | 1 | 3/3 | 85.7% | 3/4 (75.0%) | 3/3 (100.0%) | 100 | 0 | 0 | 0 | 100.0% | 100.0% |\n" +
		"| elf | all | 1 | 3/3 | 85.7% | 3/4 (75.0%) | 3/3 (100.0%) | 100 | 0 | 0 | 0 | 100.0% | 100.0% |\n" +
		"| elf | attiny85 | 1 | 3/3 | 85.7% | 3/4 (75.0%) | 3/3 (100.0%) | 100 | 0 | 0 | 0 | 100.0% | 100.0% |\n"
	start := strings.index(got, "\n## Function boundaries\n")
	end := strings.index(got, "\n## Recall by device and level")
	if !testing.expectf(t, start >= 0 && end > start, "no boundary table before the level tables:\n%s", got) do return
	testing.expect_value(t, got[start:end], want)
	testing.expectf(t, strings.index(got, "\n## Totals\n") < start, "boundary table before the totals:\n%s", got)

	errors_start := strings.index(got, "\n## Boundary errors\n")
	if !testing.expectf(t, errors_start > end, "no boundary errors at the end:\n%s", got) do return
	testing.expect_value(t, got[errors_start:], "\n## Boundary errors\n\n" +
		"Found functions that are not exact. False bytes are listed with the place they start in.\n\n" +
		"| configuration | build | address | function | false bytes | missed bytes |\n" +
		"|---|---|---:|---|---|---|\n" +
		"| device | atmega328p a-O0 | 0x120 | `b` | 0x118-0x120 `a+0x18`, 0x140-0x142 `c` | - |\n" +
		"| device | atmega328p a-O0 | 0x140 | `c` | 0x300-0x302 | 0x144-0x146, 0x148-0x150 |\n")

	// Without errors the section says so.
	for &r in results do r.bounds_errors = nil
	sb1 := strings.builder_make(context.temp_allocator)
	recall_write_report(&sb1, &sums, results[:])
	testing.expect_value(t, strings.to_string(sb1), strings.concatenate({got[:errors_start], "\n## Boundary errors\n\nNone.\n"}, context.temp_allocator))

	// Without ranges, the report is the same text minus the two sections.
	for &r in results do r.counts.bounds = {}
	plain: Recall_Sums
	for r in results do recall_add(&plain, r)
	sb2 := strings.builder_make(context.temp_allocator)
	recall_write_report(&sb2, &plain, results[:])
	testing.expect_value(t, strings.to_string(sb2), strings.concatenate({got[:start], got[end:errors_start]}, context.temp_allocator))
}
