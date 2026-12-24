// Function-discovery evaluation against the ELF symbols of the corpus (recall
// plan). This file holds the harness, no tests. The ground truth of a build comes
// from its own .elf (bin.symbols, the only source of symbol types and sizes),
// cross-checked against avr-nm's .sym, and from the direct calls and jumps of its
// objdump listing, which decide which functions are reachable without a pointer.
// recall_discover runs discovery and the function analysis without the symbols,
// recall_score compares the entries and byte ranges with the truth, and recall_add and
// recall_log_lines sum and print the counts.
package tests

import "core:fmt"
import "core:mem"
import "core:slice"
import "core:strings"
import "../src/avr"
import "../src/blocks"
import "../src/facts"
import "../src/functions"
import "../src/loader"

// Which kind of truth an address is (decision 2.1).
Recall_Tier :: enum u8 {
	Function, // STT_FUNC with a size: scored, and the 95% applies to it
	Runtime,  // untyped, global, sized: avr-libc and libgcc assembler routines, reported apart
}

Recall_Truth_Function :: struct {
	addr, size: u64, // size is the largest of the aliases of the tier at addr
	name:       string, // as loader.symbol_names names addr; lives as long as the Binary
	tier:       Recall_Tier,
	// Function tier only: a direct call or jump reaches it from code that is itself
	// reachable that way (decision 2.2). False means indirect-only.
	direct:     bool,
	// The target of a call or rcall from outside its own range.
	called:     bool,
}

Recall_Truth :: struct {
	functions:         []Recall_Truth_Function, // sorted by address, one per address
	// [lo, hi) from __trampolines_start/_end: jmp stubs for pointers, reached only
	// through eicall/eijmp, so their branches are no direct reference. Empty if the
	// symbols are missing (has_trampolines false).
	trampolines:       [2]u64,
	has_trampolines:   bool,
	unsized_functions: int, // STT_FUNC symbols in code with size 0: no truth, only counted
	// The device's real vector table, from its profile; 0 when the profile has none.
	vector_bytes:      u64,
	vector_count:      u64,
	entry_points:      []u64, // the file's entry points (bin.entry_points), structural
	// Targets of an `rcall .+0` (avr-gcc's stack allocation: a call to the next
	// instruction), sorted and unique. Such a call must not make its target an entry.
	next_calls:        []u64,
	// Every named code address, sorted, one name each (loader.symbol_names), zero-size
	// symbols included: they only name addresses in the report.
	labels:            []Recall_Label,
}

Recall_Label :: struct {
	addr: u64,
	name: string,
}

recall_truth_destroy :: proc(truth: ^Recall_Truth, allocator := context.allocator) {
	delete(truth.functions, allocator)
	delete(truth.entry_points, allocator)
	delete(truth.next_calls, allocator)
	delete(truth.labels, allocator)
	truth^ = {}
}

// The truth of one build (decisions 2.1 and 2.2): Function and Runtime tiers from
// the code-space symbols of `bin`, the trampoline range, the direct/indirect-only
// fixed point over `branches` (lst_direct_branches of the build's listing), and the
// vector table of `profile` (avr.find_profile of the build's device). Names are
// slices of bin's symbols. Scratch arrays use context.temp_allocator, which the
// caller frees with free_all.
recall_truth :: proc(bin: ^loader.Binary, branches: []Lst_Branch, profile: avr.Profile, allocator := context.allocator) -> (truth: Recall_Truth) {
	truth.vector_bytes = u64(profile.vector_bytes)
	truth.vector_count = u64(profile.vector_count)
	truth.entry_points = slice.clone(bin.entry_points[:], allocator)

	Candidate :: struct {
		addr, size: u64,
		tier:       Recall_Tier,
	}
	cands := make([dynamic]Candidate, context.temp_allocator)
	lo, hi: Maybe(u64)
	for sym in bin.symbols {
		if sym.space != avr.PMEM do continue
		switch sym.name {
		case "__trampolines_start": if lo == nil do lo = sym.addr
		case "__trampolines_end":   if hi == nil do hi = sym.addr
		}
		switch {
		case sym.kind == .Function && sym.size == 0:
			truth.unsized_functions += 1
		case sym.kind == .Function:
			append(&cands, Candidate{sym.addr, sym.size, .Function})
		case sym.kind == .Other && sym.global && sym.size > 0:
			append(&cands, Candidate{sym.addr, sym.size, .Runtime})
		}
	}
	if l, l_ok := lo.?; l_ok {
		if h, h_ok := hi.?; h_ok && l <= h {
			truth.trampolines = {l, h}
			truth.has_trampolines = true
		}
	}

	// One entry per address: a Function symbol makes the address Function tier, and
	// only the aliases of that tier give the size.
	slice.sort_by(cands[:], proc(a, b: Candidate) -> bool {
		if a.addr != b.addr do return a.addr < b.addr
		return a.tier < b.tier
	})
	names := loader.symbol_names(bin, avr.PMEM)
	defer delete(names)
	fns := make([dynamic]Recall_Truth_Function, allocator)
	for c in cands {
		if n := len(fns); n > 0 && fns[n - 1].addr == c.addr {
			if fns[n - 1].tier == c.tier do fns[n - 1].size = max(fns[n - 1].size, c.size)
			continue
		}
		append(&fns, Recall_Truth_Function{addr = c.addr, size = c.size, name = names[c.addr], tier = c.tier})
	}
	truth.functions = fns[:]
	labels := make([]Recall_Label, len(names), allocator)
	n_labels := 0
	for addr, name in names {
		labels[n_labels] = {addr, name}
		n_labels += 1
	}
	slice.sort_by(labels, proc(a, b: Recall_Label) -> bool {return a.addr < b.addr})
	truth.labels = labels

	next_calls := make([dynamic]u64, allocator)
	for b in branches {
		if b.mnemonic == .Rcall && b.target == b.at + 2 do append(&next_calls, b.target)
	}
	slice.sort(next_calls[:])
	truth.next_calls = next_calls[:len(slice.unique(next_calls[:]))]

	// The branches into each truth address, grouped by function.
	Hit :: struct {
		fn: int,
		at: u64,
	}
	hits := make([dynamic]Hit, context.temp_allocator)
	for b in branches {
		i, found := recall_truth_find(&truth, b.target)
		if !found do continue
		f := &truth.functions[i]
		if (b.mnemonic == .Call || b.mnemonic == .Rcall) && !recall_in_function(f^, b.at) do f.called = true
		append(&hits, Hit{i, b.at})
	}
	slice.sort_by(hits[:], proc(a, b: Hit) -> bool {return a.fn < b.fn})

	// Least fixed point: `direct` only ever turns on, and a branch only counts once
	// every function around it is direct, starting from code outside them all.
	for changed := true; changed; {
		changed = false
		start := 0
		for start < len(hits) {
			end := start
			for end < len(hits) && hits[end].fn == hits[start].fn do end += 1
			f := &truth.functions[hits[start].fn]
			if f.tier == .Function && !f.direct {
				for h in hits[start:end] {
					if !recall_in_function(f^, h.at) && recall_reachable_from(&truth, h.at) {
						f.direct = true
						changed = true
						break
					}
				}
			}
			start = end
		}
	}
	return truth
}

// The truth entry at `addr`.
recall_truth_find :: proc(truth: ^Recall_Truth, addr: u64) -> (index: int, found: bool) {
	return slice.binary_search_by(truth.functions, addr, proc(f: Recall_Truth_Function, addr: u64) -> slice.Ordering {
		return slice.cmp(f.addr, addr)
	})
}

recall_in_function :: proc(f: Recall_Truth_Function, addr: u64) -> bool {
	return f.addr <= addr && addr - f.addr < f.size
}

recall_in_trampolines :: proc(truth: ^Recall_Truth, addr: u64) -> bool {
	return truth.trampolines[0] <= addr && addr < truth.trampolines[1]
}

// A branch at `at` is a direct reference unless it is a trampoline stub or lies in
// a Function-tier range that is not (yet) direct. Runtime ranges do not matter:
// libgcc and startup code count as reached, like all code outside the functions.
@(private = "file")
recall_reachable_from :: proc(truth: ^Recall_Truth, at: u64) -> bool {
	if recall_in_trampolines(truth, at) do return false
	for g in truth.functions {
		if g.tier == .Function && !g.direct && recall_in_function(g, at) do return false
	}
	return true
}

// A slot of the device's real vector table (decision 2.6, bucket 3).
recall_is_vector_slot :: proc(truth: ^Recall_Truth, addr: u64) -> bool {
	return truth.vector_bytes > 0 && addr % truth.vector_bytes == 0 && addr < truth.vector_count * truth.vector_bytes
}

// The loader's code symbols against avr-nm's (decision 2.1): every T/t symbol of
// the .sym below the data window 0x800000 must be in bin.symbols with the same
// name and address, and every code-space bin.symbols entry must be in the .sym as
// T, t, W or V. W symbols are not required the other way: avr-nm shows weak
// absolute symbols (__stack) as W too, and the loader drops absolute symbols.
// Returns one message per problem, in symbol order; nil when they agree.
recall_check_symbols :: proc(bin: ^loader.Binary, syms: []Corpus_Symbol, allocator := context.allocator) -> []string {
	problems := make([dynamic]string, allocator)
	for s in syms {
		if (s.kind != 'T' && s.kind != 't') || s.addr >= 0x800000 do continue
		found := false
		for b in bin.symbols {
			if b.space == avr.PMEM && b.addr == s.addr && b.name == s.name {
				found = true
				break
			}
		}
		if !found do append(&problems, fmt.aprintf("%s (%c) at 0x%x is not a code symbol of the ELF", s.name, s.kind, s.addr, allocator = allocator))
	}
	for b in bin.symbols {
		if b.space != avr.PMEM do continue
		found := false
		for s in syms {
			if s.addr == b.addr && s.name == b.name && (s.kind == 'T' || s.kind == 't' || s.kind == 'W' || s.kind == 'V') {
				found = true
				break
			}
		}
		if !found do append(&problems, fmt.aprintf("code symbol %s at 0x%x is not in the .sym", b.name, b.addr, allocator = allocator))
	}
	if len(problems) == 0 {
		delete(problems)
		return nil
	}
	return problems[:]
}

// The two configurations of decision 2.4, both thresholded on recall.
Recall_Config :: enum u8 {
	Device, // resolve_config(mcu, e_flags): as `-device=<mcu>`, the primary one
	Elf,    // resolve_config("", e_flags): as the CLI without -device, vector heuristic
}

recall_config_names := [Recall_Config]string {
	.Device = "device",
	.Elf    = "elf",
}

// One discovered function (decision 2.10): its entry and its bytes as sorted, merged
// [lo, hi). nil ranges mean no bytes, as for an entry that failed to lift; if no function
// of a build has any, its boundaries are not measured.
Found_Function :: struct {
	entry:  u64,
	ranges: [][2]u64,
}

recall_found_destroy :: proc(functions: []Found_Function, allocator := context.allocator) {
	for f in functions do delete(f.ranges, allocator)
	delete(functions, allocator)
}

Recall_Discover_Error :: enum u8 {
	None,
	Seed,          // the fact store refused a seed
	Symbol_Seed,   // a fact is no allowed seed and not derived from them either: the settled decision is broken
	Not_Converged, // functions.update found no stable result; what it falls back to is not what we measure
	Fact,          // the fact store refused a derived fact
	No_Function,   // functions.update has no function for an entry of its discovery
}

// Discovery and function analysis as the CLI runs them, without the symbols and without
// user facts. This is the only place the evaluation touches them, so an API change is
// fixed here alone (risk R1). The seeds mirror session_setup (src/session.odin, risk R2),
// minus the project file and the flags: the file's entry points, the reset vector when it
// gives none, the vector table. It never calls facts.add_symbols (settled decision) and
// checks that no fact brings a symbol in (decision 2.3). functions.update adds the entries
// it guesses from tail calls and drops code behind calls that never return, so the entries,
// block starts and lift failures are those of its last discovery. Returns the functions
// with their byte ranges, the block starts and the reachable addresses that could not be
// lifted, each sorted, in `allocator` (recall_found_destroy frees the functions). An entry
// that failed to lift is still in `found`, as discovery lists it; recall_score leaves it
// out.
recall_discover :: proc(bin: ^loader.Binary, cfg: avr.Config, allocator := context.allocator) -> (found: []Found_Function, block_starts: []u64, failed: []u64, err: Recall_Discover_Error) {
	cfg := cfg
	fe := avr.make_frontend(&cfg, &bin.memory)
	store: blocks.Store
	blocks.store_init(&store, &fe)
	defer blocks.store_destroy(&store)
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)

	if _, ferr := facts.add_entry_points(&fs, bin); ferr != .None do return nil, nil, nil, .Seed
	if _, ferr := facts.add_default_entry(&fs, bin, 0); ferr != .None do return nil, nil, nil, .Seed
	vectors, source := avr.vector_table_entries(&bin.memory, &cfg)
	defer delete(vectors)
	if _, ferr := facts.add_entries(&fs, vectors[:], source, "vector table"); ferr != .None do return nil, nil, nil, .Seed
	seeds := len(fs.facts)
	if !recall_facts_without_symbols(&fs, seeds) do return nil, nil, nil, .Symbol_Seed

	a: functions.Analysis
	functions.analysis_init(&a, &fs)
	defer functions.analysis_destroy(&a)
	switch functions.update(&a, &store, &fs).kind {
	case .None:
	case .Not_Converged: return nil, nil, nil, .Not_Converged
	case .Fact:          return nil, nil, nil, .Fact
	}
	// Again, now with the derived facts.
	if !recall_facts_without_symbols(&fs, seeds, a.producer, a.guesser) do return nil, nil, nil, .Symbol_Seed

	d := &a.discovery
	for f in d.functions do if f.addr not_in a.fns.index do return nil, nil, nil, .No_Function
	found = make([]Found_Function, len(d.functions), allocator)
	for f, i in d.functions {
		found[i] = {f.addr, functions.ranges(&a.fns.list[a.fns.index[f.addr]], &store, allocator)}
	}
	slice.sort_by(found, proc(a, b: Found_Function) -> bool {return a.entry < b.entry})
	// One block per key of d.block_at, so these are exactly the block starts.
	block_starts = make([]u64, len(d.blocks), allocator)
	for b, i in d.blocks do block_starts[i] = b.start
	slice.sort(block_starts)
	failed = slice.clone(d.failed[:], allocator) // discover sorts them
	return found, block_starts, failed, .None
}

// The invariant of decision 2.3. The store holds exactly `seeds` input facts, each an
// unnamed entry with the note of a seed recall_discover may add. Every other fact is
// derived from those by one of `producers` and brings no name or size in either.
recall_facts_without_symbols :: proc(fs: ^facts.Store, seeds: int, producers: ..facts.Producer_Id) -> bool {
	inputs := 0
	for f in fs.facts {
		info, is_entry := f.value.(facts.Entry_Info)
		if info.name != "" || info.size != 0 || f.note == "symbol" do return false
		if f.producer != 0 {
			if !slice.contains(producers, f.producer) do return false
			continue
		}
		inputs += 1
		if !is_entry do return false
		switch f.note {
		case "entry point", "reset vector", "vector table":
		case: return false
		}
	}
	return inputs == seeds
}

// Where a discovered entry falls (decision 2.6); the first that applies wins.
Recall_Bucket :: enum u8 {
	Function,   // at a Function-tier address: correct
	Runtime,    // at a Runtime-tier address: correct
	Structural, // the file's entry point, 0 or a real vector slot: left out of precision
	Trampoline, // inside the trampoline range: false
	Next_Call,  // the target of an `rcall .+0` at entry-2: false; discovery must give none
	Inside,     // strictly inside a truth range: false
	Outside,    // anything else: false
}

recall_bucket_names := [Recall_Bucket]string {
	.Function   = "function",
	.Runtime    = "runtime",
	.Structural = "structural",
	.Trampoline = "trampoline",
	.Next_Call  = "call to next instruction",
	.Inside     = "inside a function",
	.Outside    = "outside",
}

RECALL_FALSE_BUCKETS :: bit_set[Recall_Bucket]{.Trampoline, .Next_Call, .Inside, .Outside}

// Counts of one build, or a sum of builds.
Recall_Counts :: struct {
	builds:               int,
	functions:            int, // direct Function-tier truth: the recall denominator
	indirect:             int, // indirect-only Function-tier truth, left out of it
	found:                int,
	block_only:           int, // missed, but a block starts there (a jump target no rule takes for an entry)
	unreached:            int, // missed, no block starts there; an entry that failed to lift is one
	runtime_called:       int,
	runtime_called_found: int,
	runtime_other:        int, // runtime routines no call reaches (fall-through, jmp)
	runtime_other_found:  int,
	entries:              [Recall_Bucket]int, // discovered entries per bucket, lifted ones only
	failed:               int, // reachable addresses discovery could not lift: must be 0
	bounds:               Recall_Bounds, // decision 2.10; zero if no function has ranges
}

// The build a result or a listed item comes from.
Recall_Build :: struct {
	device:  Corpus_Device,
	program: string,
	level:   int, // index into corpus_levels
}

Recall_Miss :: struct {
	addr:        u64,
	name:        string,
	block_only:  bool, // a block starts there; else unreached
	lift_failed: bool, // unreached because discovery reached it but could not lift it
}

Recall_False_Entry :: struct {
	addr:   u64,
	bucket: Recall_Bucket,
	// The truth function the entry is inside, else the nearest label at or below it;
	// "" (and offset = addr) without one.
	name:   string,
	offset: u64,
}

Recall_Build_Result :: struct {
	config:        Recall_Config,
	build:         Recall_Build,
	counts:        Recall_Counts,
	misses:        []Recall_Miss,        // by address
	false_entries: []Recall_False_Entry, // by address
	indirect:      []Recall_Label,       // indirect-only functions, by address
	failed:        []u64,                // addresses that could not be lifted, sorted
	bounds_errors: []Recall_Bounds_Error, // found functions with wrong bytes, by address
}

// Scores one discovery against one truth (decision 2.6). `functions`, `block_starts`
// and `failed` (the addresses discovery could not lift) may come in any order. An
// entry that failed to lift has no code: it is neither found nor scored for precision,
// a truth function there is an unreached miss, and every failure is counted. The
// result and its names are allocated in `allocator`, so it outlives the Binary and the
// truth; config and build are left for the caller to fill.
recall_score :: proc(truth: ^Recall_Truth, functions: []Found_Function, block_starts: []u64, failed: []u64, allocator := context.allocator) -> (r: Recall_Build_Result) {
	failures := slice.clone(failed, allocator)
	slice.sort(failures)
	failures = failures[:len(slice.unique(failures))]
	entries := make([dynamic]u64, 0, len(functions), context.temp_allocator)
	for f in functions {
		if _, bad := slice.binary_search(failures, f.entry); !bad do append(&entries, f.entry)
	}
	slice.sort(entries[:])
	starts := slice.clone(block_starts, context.temp_allocator)
	slice.sort(starts)

	c := &r.counts
	c.builds = 1
	c.failed = len(failures)
	r.failed = failures
	misses := make([dynamic]Recall_Miss, allocator)
	indirect := make([dynamic]Recall_Label, allocator)
	for f in truth.functions {
		_, found := slice.binary_search(entries[:], f.addr)
		switch f.tier {
		case .Function:
			if !f.direct {
				c.indirect += 1
				append(&indirect, Recall_Label{f.addr, strings.clone(f.name, allocator)})
				continue
			}
			c.functions += 1
			if found {
				c.found += 1
				continue
			}
			_, block_only := slice.binary_search(starts, f.addr)
			_, lift_failed := slice.binary_search(failures, f.addr)
			if block_only do c.block_only += 1
			else do c.unreached += 1
			append(&misses, Recall_Miss{f.addr, strings.clone(f.name, allocator), block_only, lift_failed})
		case .Runtime:
			if f.called {
				c.runtime_called += 1
				if found do c.runtime_called_found += 1
			} else {
				c.runtime_other += 1
				if found do c.runtime_other_found += 1
			}
		}
	}

	false_entries := make([dynamic]Recall_False_Entry, allocator)
	for addr in slice.unique(entries[:]) {
		bucket, name, offset := recall_bucket(truth, addr)
		c.entries[bucket] += 1
		if bucket in RECALL_FALSE_BUCKETS {
			append(&false_entries, Recall_False_Entry{addr, bucket, strings.clone(name, allocator), offset})
		}
	}
	bounds_errors := make([dynamic]Recall_Bounds_Error, allocator)
	c.bounds = recall_bounds_score(truth, functions, failures, &bounds_errors)
	r.bounds_errors = bounds_errors[:]
	r.misses = misses[:]
	r.false_entries = false_entries[:]
	r.indirect = indirect[:]
	return r
}

// The bucket of an entry at `addr` and what names it: the truth function it is in,
// else the nearest label at or below it.
recall_bucket :: proc(truth: ^Recall_Truth, addr: u64) -> (bucket: Recall_Bucket, name: string, offset: u64) {
	if i, ok := recall_truth_find(truth, addr); ok {
		f := truth.functions[i]
		return .Function if f.tier == .Function else .Runtime, f.name, 0
	}
	inside := -1
	for f, i in truth.functions {
		if recall_in_function(f, addr) {
			inside = i
			break
		}
	}
	if inside >= 0 {
		name, offset = truth.functions[inside].name, addr - truth.functions[inside].addr
	} else {
		n, _ := slice.binary_search_by(truth.labels, addr, proc(l: Recall_Label, addr: u64) -> slice.Ordering {
			return slice.cmp(l.addr, addr)
		})
		// binary_search_by gives the insertion point when not found; step back to the
		// label below, but keep an exact hit.
		if n < len(truth.labels) && truth.labels[n].addr == addr {
			name, offset = truth.labels[n].name, 0
		} else if n > 0 {
			name, offset = truth.labels[n - 1].name, addr - truth.labels[n - 1].addr
		} else {
			name, offset = "", addr
		}
	}
	_, next_call := slice.binary_search(truth.next_calls, addr)
	switch {
	case addr == 0 || slice.contains(truth.entry_points, addr) || recall_is_vector_slot(truth, addr):
		bucket = .Structural
	case recall_in_trampolines(truth, addr):
		bucket = .Trampoline
	case next_call:
		bucket = .Next_Call
	case inside >= 0:
		bucket = .Inside
	case:
		bucket = .Outside
	}
	return
}

recall_counts_add :: proc(sum: ^Recall_Counts, c: Recall_Counts) {
	sum.builds += c.builds
	sum.functions += c.functions
	sum.indirect += c.indirect
	sum.found += c.found
	sum.block_only += c.block_only
	sum.unreached += c.unreached
	sum.runtime_called += c.runtime_called
	sum.runtime_called_found += c.runtime_called_found
	sum.runtime_other += c.runtime_other
	sum.runtime_other_found += c.runtime_other_found
	for n, b in c.entries do sum.entries[b] += n
	sum.failed += c.failed
	recall_bounds_add(&sum.bounds, c.bounds)
}

// The breakdown of decision 2.7: per configuration, per (configuration, device) and
// per (configuration, device, level).
Recall_Sums :: struct {
	total:  [Recall_Config]Recall_Counts,
	device: [Recall_Config][Corpus_Device]Recall_Counts,
	level:  [Recall_Config][Corpus_Device][len(corpus_levels)]Recall_Counts,
}

recall_add :: proc(sums: ^Recall_Sums, r: Recall_Build_Result) {
	recall_counts_add(&sums.total[r.config], r.counts)
	recall_counts_add(&sums.device[r.config][r.build.device], r.counts)
	recall_counts_add(&sums.level[r.config][r.build.device][r.build.level], r.counts)
}

// The 95% of the phase 1 exit, in integers so rounding cannot matter. An empty
// denominator measured nothing and fails.
recall_meets_threshold :: proc(c: Recall_Counts) -> bool {
	return c.functions > 0 && c.found * 100 >= 95 * c.functions
}

recall_correct :: proc(c: Recall_Counts) -> int {
	return c.entries[.Function] + c.entries[.Runtime]
}

recall_false :: proc(c: Recall_Counts) -> (n: int) {
	for b in RECALL_FALSE_BUCKETS do n += c.entries[b]
	return n
}

// "99.3%" to one decimal, rounded half up in integers; "n/a" for an empty denominator.
recall_write_percent :: proc(sb: ^strings.Builder, num, den: int) {
	if den == 0 {
		strings.write_string(sb, "n/a")
		return
	}
	permille := (num * 1000 + den / 2) / den
	fmt.sbprintf(sb, "%d.%d%%", permille / 10, permille % 10)
}

// One totals line of decision 2.7, after "recall <label>: ".
recall_write_counts :: proc(sb: ^strings.Builder, label: string, c: Recall_Counts) {
	fmt.sbprintf(sb, "recall %s: %d builds, %d non-indirect functions (%d indirect-only left out), %d found (",
		label, c.builds, c.functions, c.indirect, c.found)
	recall_write_percent(sb, c.found, c.functions)
	fmt.sbprintf(sb, "), %d as block only, %d unreached; runtime %d/%d called found; precision ",
		c.block_only, c.unreached, c.runtime_called_found, c.runtime_called)
	correct, wrong := recall_correct(c), recall_false(c)
	recall_write_percent(sb, correct, correct + wrong)
	fmt.sbprintf(sb, " (%d correct, %d false, %d structural); %d lift failures", correct, wrong, c.entries[.Structural], c.failed)
	// A scope without a measured boundary has none to print.
	if c.bounds.builds > 0 do recall_bounds_write(sb, c.bounds)
}

// "atmega328p evenodd-O2".
recall_write_build :: proc(sb: ^strings.Builder, b: Recall_Build) {
	fmt.sbprintf(sb, "%s %s-%s", corpus_device_names[b.device], b.program, corpus_levels[b.level])
}

recall_build_less :: proc(a, b: Recall_Build) -> bool {
	if a.device != b.device do return a.device < b.device
	if a.program != b.program do return a.program < b.program
	return a.level < b.level
}

Recall_Listed_Miss :: struct {
	build: Recall_Build,
	miss:  Recall_Miss,
}

Recall_Listed_False :: struct {
	build: Recall_Build,
	entry: Recall_False_Entry,
}

// The misses of one configuration over all results, by device, program, level and
// address, whatever order the results come in.
recall_list_misses :: proc(results: []Recall_Build_Result, config: Recall_Config, allocator := context.allocator) -> []Recall_Listed_Miss {
	out := make([dynamic]Recall_Listed_Miss, allocator)
	for r in results {
		if r.config != config do continue
		for m in r.misses do append(&out, Recall_Listed_Miss{r.build, m})
	}
	slice.sort_by(out[:], proc(a, b: Recall_Listed_Miss) -> bool {
		if a.build != b.build do return recall_build_less(a.build, b.build)
		return a.miss.addr < b.miss.addr
	})
	return out[:]
}

// The false entries of one configuration, sorted like recall_list_misses.
recall_list_false :: proc(results: []Recall_Build_Result, config: Recall_Config, allocator := context.allocator) -> []Recall_Listed_False {
	out := make([dynamic]Recall_Listed_False, allocator)
	for r in results {
		if r.config != config do continue
		for e in r.false_entries do append(&out, Recall_Listed_False{r.build, e})
	}
	slice.sort_by(out[:], proc(a, b: Recall_Listed_False) -> bool {
		if a.build != b.build do return recall_build_less(a.build, b.build)
		return a.entry.addr < b.entry.addr
	})
	return out[:]
}

RECALL_LOG_FALSE :: 5 // false entries shown in the log per configuration; the report has all

// The log of decision 2.7, deterministic: per configuration the totals, each device
// with its levels, the false entries per bucket with the first few, every miss and
// every lift failure; then the indirect-only functions per build. Lines and their
// text are allocated in `allocator`.
recall_log_lines :: proc(sums: ^Recall_Sums, results: []Recall_Build_Result, allocator := context.allocator) -> []string {
	lines := make([dynamic]string, allocator)
	sb := strings.builder_make(context.temp_allocator)
	emit :: proc(lines: ^[dynamic]string, sb: ^strings.Builder, allocator: mem.Allocator) {
		append(lines, strings.clone(strings.to_string(sb^), allocator))
		strings.builder_reset(sb)
	}
	sorted := slice.clone(results, context.temp_allocator)
	slice.sort_by(sorted, proc(a, b: Recall_Build_Result) -> bool {return recall_build_less(a.build, b.build)})
	for config in Recall_Config {
		name := recall_config_names[config]
		recall_write_counts(&sb, name, sums.total[config])
		emit(&lines, &sb, allocator)
		for dev in Corpus_Device {
			if sums.device[config][dev].builds == 0 do continue
			recall_write_counts(&sb, fmt.tprintf("%s %s", name, corpus_device_names[dev]), sums.device[config][dev])
			emit(&lines, &sb, allocator)
			for level, li in corpus_levels {
				c := sums.level[config][dev][li]
				if c.builds == 0 do continue
				recall_write_counts(&sb, fmt.tprintf("%s %s %s", name, corpus_device_names[dev], level), c)
				emit(&lines, &sb, allocator)
			}
		}

		total := sums.total[config]
		fmt.sbprintf(&sb, "recall %s false entries: %d", name, recall_false(total))
		sep := " ("
		for b in RECALL_FALSE_BUCKETS {
			fmt.sbprintf(&sb, "%s%d %s", sep, total.entries[b], recall_bucket_names[b])
			sep = ", "
		}
		strings.write_byte(&sb, ')')
		falses := recall_list_false(results, config, context.temp_allocator)
		for e, i in falses[:min(len(falses), RECALL_LOG_FALSE)] {
			strings.write_string(&sb, "; first: " if i == 0 else ", ")
			recall_write_build(&sb, e.build)
			fmt.sbprintf(&sb, " 0x%x %s (%s+0x%x)", e.entry.addr, recall_bucket_names[e.entry.bucket], e.entry.name, e.entry.offset)
		}
		emit(&lines, &sb, allocator)

		for m in recall_list_misses(results, config, context.temp_allocator) {
			fmt.sbprintf(&sb, "recall %s miss: ", name)
			recall_write_build(&sb, m.build)
			kind := "block only" if m.miss.block_only else "unreached, lift failed" if m.miss.lift_failed else "unreached"
			fmt.sbprintf(&sb, " 0x%x %s (%s)", m.miss.addr, m.miss.name, kind)
			emit(&lines, &sb, allocator)
		}
		for r in sorted {
			if r.config != config do continue
			for addr in r.failed {
				fmt.sbprintf(&sb, "recall %s lift failure: ", name)
				recall_write_build(&sb, r.build)
				fmt.sbprintf(&sb, " 0x%x", addr)
				emit(&lines, &sb, allocator)
			}
		}
	}

	// The truth does not depend on the configuration: list it from the device
	// configuration.
	for r in sorted {
		if r.config != Recall_Config.Device || len(r.indirect) == 0 do continue
		strings.write_string(&sb, "recall indirect-only: ")
		recall_write_build(&sb, r.build)
		for l, i in r.indirect do fmt.sbprintf(&sb, "%s%s", ": " if i == 0 else ", ", l.name)
		emit(&lines, &sb, allocator)
	}
	return lines[:]
}

// The environment variable that names the Markdown report of the corpus eval.
RECALL_REPORT_ENV :: "HOLODEC_RECALL_REPORT"

// The Markdown report of decision 2.7: the totals of each configuration and its
// devices, the function boundaries when discovery gave ranges, a device x level
// recall table per configuration, the false entries per bucket, then every miss,
// lift failure, indirect-only function, false entry and boundary error.
// Everything is sorted, so equal sums and results give equal text whatever order
// the results come in.
recall_write_report :: proc(sb: ^strings.Builder, sums: ^Recall_Sums, results: []Recall_Build_Result) {
	sorted := slice.clone(results, context.temp_allocator)
	slice.sort_by(sorted, proc(a, b: Recall_Build_Result) -> bool {return recall_build_less(a.build, b.build)})

	strings.write_string(sb, "# Function-entry recall\n\n")
	strings.write_string(sb, "Discovery and function analysis without symbol seeds, scored against the ELF function symbols of the corpus ")
	strings.write_string(sb, "(`tests/recall_test.odin`). Entries guessed from tail calls count as found. Recall counts the non-indirect functions; precision leaves out ")
	strings.write_string(sb, "the structural entries (the entry point, 0, the real vector slots).\n")

	strings.write_string(sb, "\n## Totals\n\n")
	strings.write_string(sb, "| configuration | scope | builds | non-indirect functions | found | recall | block only | unreached | indirect-only | runtime called found | runtime not called found | precision | correct | false | structural | lift failures |\n")
	strings.write_string(sb, "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for config in Recall_Config {
		recall_report_totals_row(sb, recall_config_names[config], "all", sums.total[config])
		for dev in Corpus_Device {
			c := sums.device[config][dev]
			if c.builds > 0 do recall_report_totals_row(sb, recall_config_names[config], corpus_device_names[dev], c)
		}
	}
	recall_bounds_write_report(sb, sums)

	for config in Recall_Config {
		fmt.sbprintf(sb, "\n## Recall by device and level: %s\n\n| device |", recall_config_names[config])
		for level in corpus_levels do fmt.sbprintf(sb, " %s |", level)
		strings.write_string(sb, "\n|---|")
		for _ in corpus_levels do strings.write_string(sb, "---:|")
		strings.write_byte(sb, '\n')
		for dev in Corpus_Device {
			if sums.device[config][dev].builds == 0 do continue
			fmt.sbprintf(sb, "| %s |", corpus_device_names[dev])
			for c in sums.level[config][dev] {
				if c.builds > 0 {
					fmt.sbprintf(sb, " %d/%d (", c.found, c.functions)
					recall_write_percent(sb, c.found, c.functions)
					strings.write_string(sb, ") |")
				} else {
					strings.write_string(sb, " |")
				}
			}
			strings.write_byte(sb, '\n')
		}
	}

	strings.write_string(sb, "\n## False entries by bucket\n\n| configuration |")
	for b in RECALL_FALSE_BUCKETS do fmt.sbprintf(sb, " %s |", recall_bucket_names[b])
	strings.write_string(sb, " total |\n|---|")
	for _ in RECALL_FALSE_BUCKETS do strings.write_string(sb, "---:|")
	strings.write_string(sb, "---:|\n")
	for config in Recall_Config {
		c := sums.total[config]
		fmt.sbprintf(sb, "| %s |", recall_config_names[config])
		for b in RECALL_FALSE_BUCKETS do fmt.sbprintf(sb, " %d |", c.entries[b])
		fmt.sbprintf(sb, " %d |\n", recall_false(c))
	}

	strings.write_string(sb, "\n## Misses\n\n")
	n_misses := 0
	for config in Recall_Config {
		for m in recall_list_misses(results, config, context.temp_allocator) {
			if n_misses == 0 do strings.write_string(sb, "| configuration | build | address | function | kind |\n|---|---|---:|---|---|\n")
			n_misses += 1
			fmt.sbprintf(sb, "| %s | ", recall_config_names[config])
			recall_write_build(sb, m.build)
			kind := "block only" if m.miss.block_only else "unreached, lift failed" if m.miss.lift_failed else "unreached"
			fmt.sbprintf(sb, " | 0x%x | `%s` | %s |\n", m.miss.addr, m.miss.name, kind)
		}
	}
	if n_misses == 0 do strings.write_string(sb, "None.\n")

	strings.write_string(sb, "\n## Lift failures\n\n")
	n_failed := 0
	for config in Recall_Config {
		for r in sorted {
			if r.config != config do continue
			for addr in r.failed {
				if n_failed == 0 do strings.write_string(sb, "| configuration | build | address |\n|---|---|---:|\n")
				n_failed += 1
				fmt.sbprintf(sb, "| %s | ", recall_config_names[config])
				recall_write_build(sb, r.build)
				fmt.sbprintf(sb, " | 0x%x |\n", addr)
			}
		}
	}
	if n_failed == 0 do strings.write_string(sb, "None.\n")

	// The truth does not depend on the configuration: list it from the device one,
	// as the log does.
	strings.write_string(sb, "\n## Indirect-only functions\n\n")
	n_indirect := 0
	for r in sorted {
		if r.config != Recall_Config.Device || len(r.indirect) == 0 do continue
		if n_indirect == 0 do strings.write_string(sb, "| build | functions |\n|---|---|\n")
		n_indirect += 1
		strings.write_string(sb, "| ")
		recall_write_build(sb, r.build)
		for l, i in r.indirect do fmt.sbprintf(sb, "%s`%s`", " | " if i == 0 else ", ", l.name)
		strings.write_string(sb, " |\n")
	}
	if n_indirect == 0 do strings.write_string(sb, "None.\n")

	strings.write_string(sb, "\n## False entries\n\n")
	n_false := 0
	for config in Recall_Config {
		for e in recall_list_false(results, config, context.temp_allocator) {
			if n_false == 0 do strings.write_string(sb, "| configuration | build | address | bucket | at |\n|---|---|---:|---|---|\n")
			n_false += 1
			fmt.sbprintf(sb, "| %s | ", recall_config_names[config])
			recall_write_build(sb, e.build)
			fmt.sbprintf(sb, " | 0x%x | %s | ", e.entry.addr, recall_bucket_names[e.entry.bucket])
			switch {
			case e.entry.name == "": strings.write_string(sb, "-")
			case e.entry.offset == 0: fmt.sbprintf(sb, "`%s`", e.entry.name)
			case: fmt.sbprintf(sb, "`%s+0x%x`", e.entry.name, e.entry.offset)
			}
			strings.write_string(sb, " |\n")
		}
	}
	if n_false == 0 do strings.write_string(sb, "None.\n")
	recall_bounds_write_errors(sb, sums, sorted)
}

// One row of the report's totals table.
@(private = "file")
recall_report_totals_row :: proc(sb: ^strings.Builder, config, scope: string, c: Recall_Counts) {
	fmt.sbprintf(sb, "| %s | %s | %d | %d | %d | ", config, scope, c.builds, c.functions, c.found)
	recall_write_percent(sb, c.found, c.functions)
	fmt.sbprintf(sb, " | %d | %d | %d | %d/%d | %d/%d | ", c.block_only, c.unreached, c.indirect,
		c.runtime_called_found, c.runtime_called, c.runtime_other_found, c.runtime_other)
	correct, wrong := recall_correct(c), recall_false(c)
	recall_write_percent(sb, correct, correct + wrong)
	fmt.sbprintf(sb, " | %d | %d | %d | %d |\n", correct, wrong, c.entries[.Structural], c.failed)
}
