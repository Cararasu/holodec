// Byte-range boundary metrics of the recall evaluation (recall plan, decision 2.10).
// They compare the bytes of each discovered function (Found_Function.ranges) with
// the [addr, addr + size) of the truth symbol at its entry. recall_discover takes the
// ranges from functions.ranges.
package tests

import "core:fmt"
import "core:mem"
import "core:slice"
import "core:strings"

// Boundary counts of one build, or a sum of builds. Truth without a size is left out
// of every field.
Recall_Bounds :: struct {
	builds:             int, // builds whose discovery gave ranges; 0: nothing was measured
	// Truth functions compared: every one an entry matched, of either tier, and every
	// non-indirect Function-tier one that was missed.
	compared:           int,
	exact:              int, // matched with no false and no missed byte: the F1 precision numerator
	non_indirect:       int, // non-indirect Function-tier truth: the F1 recall denominator
	non_indirect_exact: int, // the F1 recall numerator
	discovered:         int, // lifted, non-structural entries: the F1 precision denominator
	// Bytes, summed per function, so a byte two functions share counts for each.
	tp, fp, fn:         int,
	shared:             int, // false bytes inside another truth function: shared epilogues, run-overs
}

// The comparison of one matched function.
Recall_Bounds_Function :: struct {
	tp, fp, fn, shared: int,
	exact:              bool,
}

// A matched function that is not exact, for the report.
Recall_Bounds_Error :: struct {
	addr:         u64,
	name:         string,
	false_ranges: []Recall_Bounds_False, // sorted
	missed:       [][2]u64,              // sorted
}

// False bytes [lo, hi) and what they start in, as recall_bucket names it.
Recall_Bounds_False :: struct {
	lo, hi: u64,
	name:   string,
	offset: u64,
}

// Sorted, merged [lo, hi) of `ranges`, in any order and possibly overlapping or
// touching; empty ranges are dropped.
recall_ranges_merge :: proc(ranges: [][2]u64, allocator := context.allocator) -> [][2]u64 {
	out := make([dynamic][2]u64, 0, len(ranges), allocator)
	for r in ranges {
		if r[0] < r[1] do append(&out, r)
	}
	slice.sort_by(out[:], proc(a, b: [2]u64) -> bool {return a[0] < b[0]})
	n := 0
	for r in out[:] {
		if n > 0 && r[0] <= out[n - 1][1] {
			out[n - 1][1] = max(out[n - 1][1], r[1])
			continue
		}
		out[n] = r
		n += 1
	}
	return out[:n]
}

recall_ranges_size :: proc(ranges: [][2]u64) -> (n: u64) {
	for r in ranges do n += r[1] - r[0]
	return n
}

// The bytes merged ranges a and b have in common.
recall_ranges_overlap :: proc(a, b: [][2]u64) -> (n: u64) {
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		lo, hi := max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
		if lo < hi do n += hi - lo
		if a[i][1] < b[j][1] do i += 1
		else do j += 1
	}
	return n
}

// The bytes of merged ranges a that are not in merged ranges b, merged.
recall_ranges_subtract :: proc(a, b: [][2]u64, allocator := context.allocator) -> [][2]u64 {
	out := make([dynamic][2]u64, allocator)
	j := 0
	for r in a {
		lo := r[0]
		for j < len(b) && b[j][1] <= lo do j += 1
		for k := j; k < len(b) && b[k][0] < r[1]; k += 1 {
			if b[k][0] > lo do append(&out, [2]u64{lo, b[k][0]})
			lo = max(lo, b[k][1])
		}
		if lo < r[1] do append(&out, [2]u64{lo, r[1]})
	}
	return out[:]
}

// The bytes `ranges` (any order, may overlap) gets right and wrong against truth
// function `index`. False bytes in any other sized truth function are "shared".
// Scratch arrays use context.temp_allocator.
recall_bounds_compare :: proc(truth: ^Recall_Truth, index: int, ranges: [][2]u64) -> (c: Recall_Bounds_Function) {
	t := truth.functions[index]
	found := recall_ranges_merge(ranges, context.temp_allocator)
	want := [][2]u64{{t.addr, t.addr + t.size}}
	tp := recall_ranges_overlap(found, want)
	others := make([dynamic][2]u64, 0, len(truth.functions), context.temp_allocator)
	for g, i in truth.functions {
		if i != index && g.size > 0 do append(&others, [2]u64{g.addr, g.addr + g.size})
	}
	false_bytes := recall_ranges_subtract(found, want, context.temp_allocator)
	c.tp = int(tp)
	c.fp = int(recall_ranges_size(found) - tp)
	c.fn = int(t.size - tp)
	c.shared = int(recall_ranges_overlap(false_bytes, recall_ranges_merge(others[:], context.temp_allocator)))
	c.exact = c.fp == 0 && c.fn == 0
	return c
}

// The boundaries of one build (decision 2.10), or zero when no function has ranges.
// Entries in `failed` (sorted) have no code and are left out, as in recall_score; of
// duplicate entries the first counts. In a build with ranges, a function without
// them has no bytes. A missed non-indirect function counts all its bytes as missed;
// other misses (indirect-only, runtime) are not compared, as recall leaves them out.
// Every matched function that is not exact is appended to `errors` if given, by address,
// allocated in its allocator. Scratch arrays use context.temp_allocator.
recall_bounds_score :: proc(truth: ^Recall_Truth, functions: []Found_Function, failed: []u64, errors: ^[dynamic]Recall_Bounds_Error = nil) -> (b: Recall_Bounds) {
	if !slice.any_of_proc(functions, proc(f: Found_Function) -> bool {return f.ranges != nil}) do return {}
	b.builds = 1
	found := make([dynamic]Found_Function, 0, len(functions), context.temp_allocator)
	for f in functions {
		if _, bad := slice.binary_search(failed, f.entry); !bad do append(&found, f)
	}
	slice.stable_sort_by(found[:], proc(a, b: Found_Function) -> bool {return a.entry < b.entry})
	n := 0
	for f in found[:] {
		if n > 0 && found[n - 1].entry == f.entry do continue
		found[n] = f
		n += 1
	}
	entries := found[:n]

	for f in entries {
		if i, ok := recall_truth_find(truth, f.entry); ok && truth.functions[i].size == 0 do continue
		if bucket, _, _ := recall_bucket(truth, f.entry); bucket != .Structural do b.discovered += 1
	}
	for t, i in truth.functions {
		if t.size == 0 do continue
		non_indirect := t.tier == .Function && t.direct
		k, matched := slice.binary_search_by(entries, t.addr, proc(f: Found_Function, addr: u64) -> slice.Ordering {
			return slice.cmp(f.entry, addr)
		})
		if !matched {
			if non_indirect {
				b.compared += 1
				b.non_indirect += 1
				b.fn += int(t.size)
			}
			continue
		}
		c := recall_bounds_compare(truth, i, entries[k].ranges)
		b.compared += 1
		b.tp += c.tp
		b.fp += c.fp
		b.fn += c.fn
		b.shared += c.shared
		if c.exact do b.exact += 1
		else if errors != nil do append(errors, recall_bounds_error(truth, i, entries[k].ranges, errors.allocator))
		if non_indirect {
			b.non_indirect += 1
			if c.exact do b.non_indirect_exact += 1
		}
	}
	return b
}

@(private = "file")
recall_bounds_error :: proc(truth: ^Recall_Truth, index: int, ranges: [][2]u64, allocator: mem.Allocator) -> (e: Recall_Bounds_Error) {
	t := truth.functions[index]
	found := recall_ranges_merge(ranges, context.temp_allocator)
	want := [][2]u64{{t.addr, t.addr + t.size}}
	false_bytes := recall_ranges_subtract(found, want, context.temp_allocator)
	e.addr, e.name = t.addr, strings.clone(t.name, allocator)
	e.false_ranges = make([]Recall_Bounds_False, len(false_bytes), allocator)
	for r, i in false_bytes {
		_, name, offset := recall_bucket(truth, r[0])
		e.false_ranges[i] = {r[0], r[1], strings.clone(name, allocator), offset}
	}
	e.missed = recall_ranges_subtract(want, found, allocator)
	return e
}

// The lower bound the corpus test holds: 95% of the non-indirect functions exact, compared
// like recall_meets_threshold. The other numbers are only reported. One large function whose
// cases are not found, as in switch_dense at -O0 on the attiny85, moves the byte counts a lot, and
// the F1 counts every false entry against the boundaries too.
recall_bounds_meets_threshold :: proc(b: Recall_Bounds) -> bool {
	return b.non_indirect > 0 && b.non_indirect_exact * 100 >= 95 * b.non_indirect
}

recall_bounds_add :: proc(sum: ^Recall_Bounds, b: Recall_Bounds) {
	sum.builds += b.builds
	sum.compared += b.compared
	sum.exact += b.exact
	sum.non_indirect += b.non_indirect
	sum.non_indirect_exact += b.non_indirect_exact
	sum.discovered += b.discovered
	sum.tp += b.tp
	sum.fp += b.fp
	sum.fn += b.fn
	sum.shared += b.shared
}

// Function boundary F1 as one fraction: with precision p = exact / discovered and
// recall r = non_indirect_exact / non_indirect, 2pr / (p + r) reduces to this, so it
// can be printed in integers. den is 0 when either denominator is ("n/a"); a zero
// num over a nonzero den is 0%.
recall_bounds_f1 :: proc(b: Recall_Bounds) -> (num, den: int) {
	if b.discovered == 0 || b.non_indirect == 0 do return 0, 0
	num = 2 * b.exact * b.non_indirect_exact
	den = b.exact * b.non_indirect + b.non_indirect_exact * b.discovered
	if den == 0 do return 0, 1
	return num, den
}

// The boundary columns appended to a totals line of decision 2.7.
recall_bounds_write :: proc(sb: ^strings.Builder, b: Recall_Bounds) {
	fmt.sbprintf(sb, "; boundaries in %d builds: %d/%d functions exact; boundary F1 ", b.builds, b.exact, b.compared)
	num, den := recall_bounds_f1(b)
	recall_write_percent(sb, num, den)
	fmt.sbprintf(sb, " (precision %d/%d = ", b.exact, b.discovered)
	recall_write_percent(sb, b.exact, b.discovered)
	fmt.sbprintf(sb, ", recall %d/%d = ", b.non_indirect_exact, b.non_indirect)
	recall_write_percent(sb, b.non_indirect_exact, b.non_indirect)
	fmt.sbprintf(sb, "); bytes %d true, %d false (%d shared), %d missed: precision ", b.tp, b.fp, b.shared, b.fn)
	recall_write_percent(sb, b.tp, b.tp + b.fp)
	strings.write_string(sb, ", recall ")
	recall_write_percent(sb, b.tp, b.tp + b.fn)
}

// The report's boundary table, after the totals: one row per configuration and
// device that had ranges. Without any, it writes nothing.
recall_bounds_write_report :: proc(sb: ^strings.Builder, sums: ^Recall_Sums) {
	any_ranges := false
	for config in Recall_Config do any_ranges ||= sums.total[config].bounds.builds > 0
	if !any_ranges do return
	strings.write_string(sb, "\n## Function boundaries\n\n")
	strings.write_string(sb, "The bytes of each discovered function against `[addr, addr + size)` of its symbol. A function is exact ")
	strings.write_string(sb, "with no false and no missed byte. Compared are the found functions and runtime routines, and the missed ")
	strings.write_string(sb, "non-indirect functions. Boundary F1 counts only exact functions as matched: its precision is over all ")
	strings.write_string(sb, "discovered entries that are not structural, its recall over the non-indirect functions. Shared bytes are ")
	strings.write_string(sb, "false bytes inside another function.\n\n")
	strings.write_string(sb, "| configuration | scope | builds with ranges | exact / compared | boundary F1 | F1 precision | F1 recall | true bytes | false bytes | shared | missed bytes | byte precision | byte recall |\n")
	strings.write_string(sb, "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for config in Recall_Config {
		recall_bounds_report_row(sb, recall_config_names[config], "all", sums.total[config].bounds)
		for dev in Corpus_Device {
			recall_bounds_report_row(sb, recall_config_names[config], corpus_device_names[dev], sums.device[config][dev].bounds)
		}
	}
}

// The report's last section: every function that is not exact, with its false and missed
// bytes. `results` must be sorted by build. Without any ranges, it writes nothing.
recall_bounds_write_errors :: proc(sb: ^strings.Builder, sums: ^Recall_Sums, results: []Recall_Build_Result) {
	any_ranges := false
	for config in Recall_Config do any_ranges ||= sums.total[config].bounds.builds > 0
	if !any_ranges do return
	strings.write_string(sb, "\n## Boundary errors\n\n")
	n := 0
	for config in Recall_Config {
		for r in results {
			if r.config != config do continue
			for e in r.bounds_errors {
				if n == 0 {
					strings.write_string(sb, "Found functions that are not exact. False bytes are listed with the place they start in.\n\n")
					strings.write_string(sb, "| configuration | build | address | function | false bytes | missed bytes |\n|---|---|---:|---|---|---|\n")
				}
				n += 1
				fmt.sbprintf(sb, "| %s | ", recall_config_names[config])
				recall_write_build(sb, r.build)
				fmt.sbprintf(sb, " | 0x%x | `%s` | ", e.addr, e.name)
				if len(e.false_ranges) == 0 do strings.write_string(sb, "-")
				for f, i in e.false_ranges {
					fmt.sbprintf(sb, "%s0x%x-0x%x", "" if i == 0 else ", ", f.lo, f.hi)
					switch {
					case f.name == "":
					case f.offset == 0: fmt.sbprintf(sb, " `%s`", f.name)
					case:               fmt.sbprintf(sb, " `%s+0x%x`", f.name, f.offset)
					}
				}
				strings.write_string(sb, " | ")
				if len(e.missed) == 0 do strings.write_string(sb, "-")
				for m, i in e.missed do fmt.sbprintf(sb, "%s0x%x-0x%x", "" if i == 0 else ", ", m[0], m[1])
				strings.write_string(sb, " |\n")
			}
		}
	}
	if n == 0 do strings.write_string(sb, "None.\n")
}

// One row of the boundary table, or nothing for a scope without ranges.
@(private = "file")
recall_bounds_report_row :: proc(sb: ^strings.Builder, config, scope: string, b: Recall_Bounds) {
	if b.builds == 0 do return
	fmt.sbprintf(sb, "| %s | %s | %d | %d/%d | ", config, scope, b.builds, b.exact, b.compared)
	num, den := recall_bounds_f1(b)
	recall_write_percent(sb, num, den)
	fmt.sbprintf(sb, " | %d/%d (", b.exact, b.discovered)
	recall_write_percent(sb, b.exact, b.discovered)
	fmt.sbprintf(sb, ") | %d/%d (", b.non_indirect_exact, b.non_indirect)
	recall_write_percent(sb, b.non_indirect_exact, b.non_indirect)
	fmt.sbprintf(sb, ") | %d | %d | %d | %d | ", b.tp, b.fp, b.shared, b.fn)
	recall_write_percent(sb, b.tp, b.tp + b.fp)
	strings.write_string(sb, " | ")
	recall_write_percent(sb, b.tp, b.tp + b.fn)
	strings.write_string(sb, " |\n")
}
