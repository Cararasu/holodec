package export

import "core:encoding/hex"
import "core:encoding/json"
import "core:fmt"
import "core:mem"
import "core:mem/virtual"
import "core:os"
import "core:slice"
import "core:strings"
import "../arch"
import "../avr"
import "../blocks"
import "../facts"
import "../functions"
import "../ir"
import "../loader"
import "../project"
import "../session"
import "../tables"

// All procs here only read the session, but for ssa_part, which can fill its cache of SSA forms. Call
// session.update first: they show the results as they are, and after a change of the facts these would not
// fit the facts. After its error .Fact there are no results, and the export does not say why: do not export
// then.
//
// document and the parts allocate many small things in `allocator`, so give them an arena. They also
// hold names and texts of the session, so write them before it changes. What write and to_json
// have written has no connection to the session any more.

Options :: struct {
	ir: bool, // the lifted operations of every instruction
}

// The whole document as JSON, which belongs to the caller. An error can only be a lack of memory.
to_json :: proc(s: ^session.Session, o: Options, allocator := context.allocator) -> (data: []u8, err: json.Marshal_Error) {
	arena: virtual.Arena
	defer virtual.arena_destroy(&arena)
	doc := document(s, o, virtual.arena_allocator(&arena))
	sb := strings.builder_make(allocator)
	if err = write(&sb, doc); err != nil {
		strings.builder_destroy(&sb)
		return nil, err
	}
	return sb.buf[:], nil
}

// Appends a document, a part, or a struct with a part in it as JSON on one line, with a line end.
write :: proc(sb: ^strings.Builder, value: any) -> json.Marshal_Error {
	json.marshal_to_builder(sb, value, {spec = .JSON, use_enum_names = true}) or_return
	if strings.write_byte(sb, '\n') != 1 do return mem.Allocator_Error.Out_Of_Memory
	return nil
}

document :: proc(s: ^session.Session, o: Options, allocator := context.allocator) -> Document {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.allocator = allocator
	context.temp_allocator = virtual.arena_allocator(&scratch)
	d := &s.analysis.discovery
	return Document{
		holodec_export   = VERSION,
		program          = make_program(s),
		warnings         = make_warnings(s),
		functions        = make_functions(s, with_blocks = true),
		call_graph       = make_call_graph(s),
		listing          = make_listing(s, d.blocks[:]),
		instructions     = make_instructions(s, d.blocks[:], o),
		facts            = make_facts(s),
		suppressed       = make_suppressed(s),
		disabled_sources = make_disabled_sources(s),
		symbols          = make_symbols(s),
	}
}

program_part :: proc(s: ^session.Session, allocator := context.allocator) -> Program_Part {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.allocator = allocator
	context.temp_allocator = virtual.arena_allocator(&scratch)
	return Program_Part{
		program    = make_program(s),
		warnings   = make_warnings(s),
		functions  = make_functions(s, with_blocks = false),
		call_graph = make_call_graph(s),
		symbols    = make_symbols(s),
	}
}

// found == false: there is no function at `entry`.
function_part :: proc(s: ^session.Session, entry: u64, o: Options, allocator := context.allocator) -> (part: Function_Part, found: bool) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.allocator = allocator
	context.temp_allocator = virtual.arena_allocator(&scratch)

	fn := s.analysis.fns.index[entry] or_return
	start: blocks.Function_Start
	for f in s.analysis.discovery.functions do if f.addr == entry do start = f
	callers := make([dynamic]functions.Edge, context.temp_allocator)
	for e in s.analysis.graph.edges do if int(e.to) == fn do append(&callers, e)
	slice.sort_by(callers[:], callee_less)
	return Function_Part{
		function     = make_function(s, fn, start, callers[:], with_blocks = true),
		instructions = make_instructions(s, s.analysis.fns.list[fn].blocks[:], o),
	}, true
}

// Up to `count` blocks of the listing, from the first one that starts at `from` or behind it. Going
// on at `next` until that is null gives every block once. A count below 1 gives no blocks and no next,
// so that nobody goes on for ever.
listing_part :: proc(s: ^session.Session, from: u64, count: int, o: Options, allocator := context.allocator) -> (part: Listing_Part) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.allocator = allocator
	context.temp_allocator = virtual.arena_allocator(&scratch)

	all := s.analysis.discovery.blocks[:] // sorted by start
	first := 0
	for first < len(all) && all[first].start < from do first += 1
	n := clamp(count, 0, len(all) - first)
	page := all[first:][:n]
	part.listing = make_listing(s, page)
	part.instructions = make_instructions(s, page, o)
	if n > 0 && first + n < len(all) do part.next = address(all[first + n].start)
	return
}

facts_part :: proc(s: ^session.Session, allocator := context.allocator) -> Facts_Part {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.allocator = allocator
	context.temp_allocator = virtual.arena_allocator(&scratch)
	return Facts_Part{
		facts            = make_facts(s),
		suppressed       = make_suppressed(s),
		disabled_sources = make_disabled_sources(s),
	}
}

// An address in the format: at least 4 hex digits, like everywhere in holodec.
address :: proc(addr: u64, allocator := context.allocator) -> string {
	return fmt.aprintf("0x%04x", addr, allocator = allocator)
}

// Any other u64 in the format.
number :: proc(n: u64, allocator := context.allocator) -> string {
	return fmt.aprintf("0x%x", n, allocator = allocator)
}

// --- names that are not those of an enum ------------------------------------------------

// Where the device or an override comes from. "given": to open, e.g. on the command line.
Origin :: enum u8 {
	Given,
	Project,
	Elf,
}

@(rodata)
origin_names := [Origin]string{
	.Given   = "given",
	.Project = "project",
	.Elf     = "elf",
}

// "except_target": a tail call, but for the function that starts at the target it is a loop.
@(rodata)
tail_call_names := [functions.Tail_Call]string{
	.No            = "no",
	.Yes           = "yes",
	.Except_Target = "except_target",
}

// As in decisions.json.
@(rodata)
subject_names := [facts.Subject_Kind]string{
	.Global    = "global",
	.Code      = "code",
	.Function  = "function",
	.Call_Site = "call_site",
}

State :: enum u8 {
	Active,
	Disabled,
	Retracted, // by the user; those that an analysis has taken back are not in the export
	Source_Disabled,
}

@(rodata)
state_names := [State]string{
	.Active          = "active",
	.Disabled        = "disabled",
	.Retracted       = "retracted",
	.Source_Disabled = "source_disabled",
}

// --- private ----------------------------------------------------------------------------
// These allocate what they return with context.allocator, and scratch with context.temp_allocator.

@(private = "file")
make_program :: proc(s: ^session.Session) -> (p: Program) {
	a := s.fe.arch
	digest := s.binary_sha256.? or_else project.sha256_of(s.binary_data)
	p.binary = Binary{name = s.binary_name, format = s.bin.format, sha256 = string(hex.encode(digest[:]))}
	p.device = make_device(s)

	options := make([dynamic]string)
	for row, o in session.option_names do if o in s.options do append(&options, row.name)
	p.options = options[:]

	p.memory = make([]Memory, len(s.bin.memory.segments))
	for seg, i in s.bin.memory.segments {
		perms := make([dynamic]loader.Perm)
		for perm in loader.Perm do if perm in seg.perms do append(&perms, perm)
		p.memory[i] = Memory{
			space = space_name(a, seg.space),
			start = address(seg.base),
			end   = address(seg.base + u64(len(seg.data))),
			perms = perms[:],
		}
	}
	regions := avr.memory_regions(&s.cfg.profile)
	p.regions = make([]Region, regions.count)
	for r, i in avr.region_slice(&regions) {
		p.regions[i] = Region{space = space_name(a, r.space), start = address(r.start), end = address(r.end + 1), kind = r.kind}
	}
	if s.bin.format == .Elf {
		e := Elf{machine = int(s.bin.elf.machine), flags = number(u64(s.bin.elf.flags))}
		e.skipped = make([]Elf_Skipped, len(s.bin.elf.skipped))
		for sk, i in s.bin.elf.skipped do e.skipped[i] = {address(sk.addr), number(sk.size), sk.physical}
		p.elf = e
	}

	d := &s.analysis.discovery
	p.counts = Counts{
		functions      = len(s.analysis.fns.list),
		listing_blocks = len(d.blocks),
		instructions   = len(instructions_of(s, d.blocks[:])),
	}
	for start in d.functions do if functions.is_guessed(&s.analysis, &s.fs, start) do p.counts.guessed += 1
	for scc in s.analysis.graph.sccs do if scc.recursive do p.counts.recursive_sccs += 1
	p.converged = is_converged(s)
	return
}

@(private = "file")
make_device :: proc(s: ^session.Session) -> Device {
	d := Device{name = s.cfg.profile.name, core = avr.core_name(s.cfg.profile.core)}
	switch {
	case s.state_device:                 d.from = origin_names[.Project]
	case s.device != "":                 d.from = origin_names[.Given]
	case s.cfg.profile.core != .Unknown: d.from = origin_names[.Elf]
	}
	overrides := make([dynamic]Override)
	saved := avr.overrides_set(s.state_overrides)
	for on, i in avr.overrides_set(s.overrides) {
		if on do append(&overrides, Override{avr.override_names[i].flag, origin_names[saved[i] ? .Project : .Given]})
	}
	d.overrides = overrides[:]
	return d
}

// Not_Converged stands for both warnings of an update. The text says which one it is.
@(private = "file")
is_converged :: proc(s: ^session.Session) -> bool {
	kind := s.analysis.outcome.kind
	return kind != .Not_Converged && kind != .Tables_Not_Converged
}

// In the order of the kinds, then by address.
@(private = "file")
make_warnings :: proc(s: ^session.Session) -> []Warning {
	out := make([dynamic]Warning)
	d := &s.analysis.discovery
	if !is_converged(s) {
		sb := strings.builder_make()
		functions.write_update_error(&sb, s.analysis.outcome)
		append(&out, Warning{kind = .Not_Converged, text = strings.trim_prefix(strings.to_string(sb), "warning: ")})
	}
	if len(d.functions) == 0 do append(&out, Warning{kind = .No_Entries, text = "no entry points"})
	if s.tables.too_much_shared do append(&out, Warning{kind = .Shared_Jumps, text = tables.SHARED_WARNING})
	for addr in d.failed {
		reason := blocks.instr(&s.code, s.code.by_addr[addr]).text
		append(&out, Warning{.Lift_Failed, address(addr), fmt.aprintf("could not lift 0x%04x: %s", addr, reason)})
	}
	for pair in d.overlaps {
		size := blocks.instr(&s.code, s.code.by_addr[pair[0]]).size
		text := fmt.aprintf("overlapping instructions at 0x%04x (%d bytes) and 0x%04x", pair[0], size, pair[1])
		append(&out, Warning{.Overlap, address(pair[0]), text})
	}
	for sk in s.bin.elf.skipped {
		what := sk.physical ? "load copy at physical" : "segment at"
		append(&out, Warning{kind = .Skipped_Segment, text = fmt.aprintf("skipped %s 0x%x (%d bytes): no memory space there", what, sk.addr, sk.size)})
	}
	if s.device_note != "" do append(&out, Warning{kind = .Device, text = s.device_note})
	if s.state_note != "" {
		// It names one or two files in the folder of the project. The folder says nothing about the
		// program, and with it the export would differ from computer to computer.
		text := s.state_note
		name := os.base(s.state_path)
		if strings.has_suffix(s.state_path, name) {
			text, _ = strings.remove_all(text, s.state_path[:len(s.state_path) - len(name)])
		}
		append(&out, Warning{kind = .Project_Note, text = text})
	}
	return out[:]
}

// Edges by callee, then as `callers` lists them.
@(private = "file")
callee_less :: proc(a, b: functions.Edge) -> bool {
	if a.to != b.to do return a.to < b.to
	if a.site != b.site do return a.site < b.site
	if a.from != b.from do return a.from < b.from
	return !a.tail && b.tail
}

@(private = "file")
make_functions :: proc(s: ^session.Session, with_blocks: bool) -> []Function {
	list := s.analysis.fns.list[:]
	// The list has one function for each start, sorted by entry.
	starts := slice.clone(s.analysis.discovery.functions[:], context.temp_allocator)
	slice.sort_by(starts, proc(a, b: blocks.Function_Start) -> bool { return a.addr < b.addr })
	edges := slice.clone(s.analysis.graph.edges[:], context.temp_allocator)
	slice.sort_by(edges, callee_less)

	out := make([]Function, len(list))
	for fn in 0 ..< len(list) {
		n := 0
		for n < len(edges) && int(edges[n].to) == fn do n += 1
		out[fn] = make_function(s, fn, starts[fn], edges[:n], with_blocks)
		edges = edges[n:]
	}
	return out
}

// `fn` is an index in the list of functions, `callers` are the edges to it.
@(private = "file")
make_function :: proc(s: ^session.Session, fn: int, start: blocks.Function_Start, callers: []functions.Edge, with_blocks: bool) -> Function {
	list := s.analysis.fns.list[:]
	f := &list[fn]
	out := Function{
		entry        = address(f.entry),
		guessed      = functions.is_guessed(&s.analysis, &s.fs, start),
		returns      = f.returns,
		unknown_exit = f.unknown_exit,
		scc          = int(s.analysis.graph.scc_of[fn]),
		block_count  = len(f.blocks),
	}
	if name, named := s.names[f.entry]; named do out.name = name

	reasons := make([dynamic]Reason)
	if fact, ok := facts.get(&s.fs, start.fact); ok do append(&reasons, Reason{.Fact, fact.source, fact.note})
	if fact, ok := facts.get(&s.fs, start.no_return_fact); ok do append(&reasons, Reason{.No_Return_Fact, fact.source, fact.note})
	if start.call_target do append(&reasons, Reason{kind = .Call_Target})
	out.reasons = reasons[:]

	ranges := functions.ranges(f, &s.code, context.temp_allocator)
	out.ranges = make([][2]string, len(ranges))
	for r, i in ranges do out.ranges[i] = {address(r[0]), address(r[1])}

	if fact, ok := facts.peek(&s.fs, facts.make_key(.No_Return, facts.function(f.entry))); ok {
		out.no_return = No_Return{fact.value.(facts.No_Return_Info).no_return, fact.source, fact.note}
	}

	out.calls = make([]Call, len(f.calls))
	for c, i in f.calls do out.calls[i] = {address(c.site), address(c.target), c.tail}
	out.callers = make([]Caller, len(callers))
	for e, i in callers do out.callers[i] = {address(e.site), address(list[e.from].entry), e.tail}

	if with_blocks {
		own := make([]Block, len(f.blocks))
		for &b, i in f.blocks {
			own[i] = make_block(s, &b)
			site := last_instr(s, &b).addr
			for e, k in b.edges {
				tail := false
				if e.kind == .Jump do for c in functions.calls_at(f, site) do tail ||= c.tail && c.target == e.target
				own[i].edges[k].tail_call = tail
			}
		}
		out.blocks = own
	}
	return out
}

@(private = "file")
make_call_graph :: proc(s: ^session.Session) -> Call_Graph {
	g := &s.analysis.graph
	sccs := make([]Scc, len(g.sccs))
	for scc, i in g.sccs {
		members := functions.scc_members(g, scc)
		entries := make([]string, len(members))
		for fn, k in members do entries[k] = address(s.analysis.fns.list[fn].entry)
		sccs[i] = {entries, scc.recursive}
	}
	return {sccs}
}

@(private = "file")
make_listing :: proc(s: ^session.Session, page: []blocks.Block) -> Listing {
	out := make([]Block, len(page))
	for &b, i in page {
		out[i] = make_block(s, &b)
		site := last_instr(s, &b).addr
		for e, k in b.edges {
			tail := functions.Tail_Call.No
			if e.kind == .Jump do tail = functions.tail_call(&s.analysis, site, e.target)
			out[i].edges[k].tail_call_in_listing = tail_call_names[tail]
		}
		owners := functions.owners(&s.analysis.fns, b.start)
		entries := make([]string, len(owners))
		for m, k in owners do entries[k] = address(s.analysis.fns.list[m.fn].entry)
		out[i].functions = entries
		if functions.only_run_through(&s.analysis, &b) do out[i].run_through = true
	}
	return {out}
}

// All that the two sets of blocks have in common.
@(private = "file")
make_block :: proc(s: ^session.Session, b: ^blocks.Block) -> Block {
	last := last_instr(s, b)
	out := Block{
		start        = address(b.start),
		end          = address(last.addr + u64(last.size)),
		instructions = len(b.instrs),
		edges        = make([]Edge, len(b.edges)),
		is_return    = b.is_return,
		indirect     = b.indirect,
		lift_failed  = b.lift_failed,
	}
	if len(b.through) > 0 do out.through = address(blocks.instr(&s.code, b.through[0]).addr)
	for e, i in b.edges do out.edges[i] = Edge{kind = e.kind, target = address(e.target)}
	calls := make([dynamic]string)
	if target, ok := b.call.?; ok do append(&calls, address(target))
	for target in b.call_targets do append(&calls, address(target))
	out.calls = calls[:]
	return out
}

@(private = "file")
last_instr :: proc(s: ^session.Session, b: ^blocks.Block) -> ^blocks.Instr {
	return blocks.instr(&s.code, b.instrs[len(b.instrs) - 1])
}

// Indices of the instructions in these blocks, by address, in context.temp_allocator. Never take all of
// s.code: it also has what was lifted for an earlier state of the facts and is not reached any more.
@(private = "file")
instructions_of :: proc(s: ^session.Session, list: []blocks.Block) -> []u32 {
	out := make([dynamic]u32, context.temp_allocator)
	for b in list do append(&out, ..b.instrs[:])
	slice.sort_by_with_data(out[:], proc(a, b: u32, data: rawptr) -> bool {
		code := (^blocks.Store)(data)
		return code.instrs[a].addr < code.instrs[b].addr
	}, &s.code)
	return slice.unique(out[:])
}

@(private = "file")
make_instructions :: proc(s: ^session.Session, list: []blocks.Block, o: Options) -> []Instruction {
	indices := instructions_of(s, list)
	out := make([]Instruction, len(indices))
	for idx, i in indices {
		instr := blocks.instr(&s.code, idx)
		out[i] = Instruction{addr = address(instr.addr), size = int(instr.size), text = instr.text}
		if !o.ir do continue
		ops := blocks.instr_ops(&s.code, idx)
		lines := make([]string, len(ops))
		for op, k in ops do lines[k] = ir.op_to_string(s.fe.arch, op, context.allocator)
		out[i].ir = lines
	}
	return out
}

@(private = "file")
make_facts :: proc(s: ^session.Session) -> []Fact_Group {
	fs := &s.fs
	out := make([dynamic]Fact_Group)
	for key in facts.keys(fs, context.temp_allocator) {
		shown := make([dynamic]facts.Fact, context.temp_allocator)
		for id in facts.facts_of(fs, key) {
			if f, _ := facts.get(fs, id); !facts.is_discarded(f) do append(&shown, f)
		}
		if len(shown) == 0 do continue
		// The strongest source first. Not only by id: an analysis adds its facts again when it takes a
		// change back, and that must not change the order.
		slice.sort_by(shown[:], proc(a, b: facts.Fact) -> bool {
			if a.source != b.source do return a.source > b.source
			return a.id < b.id
		})
		winner := facts.winner(fs, key)
		group := make([]Fact, len(shown))
		for f, i in shown {
			state := State.Active
			switch {
			case f.state == .Retracted:           state = .Retracted
			case f.state == .Disabled:            state = .Disabled
			case f.source in fs.disabled_sources: state = .Source_Disabled
			}
			text := strings.builder_make()
			facts.write_value(&text, f.value)
			group[i] = Fact{
				source = f.source,
				state  = state_names[state],
				wins   = f.id == winner,
				note   = f.note,
				value  = make_value(f.value),
				text   = strings.to_string(text),
			}
		}
		append(&out, Fact_Group{make_key(s.fe.arch, key), group})
	}
	return out[:]
}

@(private = "file")
make_key :: proc(a: ^arch.Architecture, key: facts.Key) -> (out: Key) {
	out.kind = key.kind
	out.subject = subject_names[key.subject.kind]
	if key.subject.kind != .Global do out.addr = address(key.subject.addr)
	loc := key.subject.loc
	switch loc.kind {
	case .None:
	case .Register:
		out.reg = int(loc.reg) < len(a.registers) ? a.registers[loc.reg].name : fmt.aprintf("reg %d", loc.reg)
	case .Memory:
		out.space = space_name(a, loc.space)
		out.loc_addr = address(loc.addr)
		out.loc_size = loc.size
	}
	return
}

@(private = "file")
make_value :: proc(v: facts.Value) -> (out: Value) {
	switch x in v {
	case facts.Entry_Info:
		out.entry = x.is_entry
		out.name = x.name
		if x.size != 0 do out.size = number(x.size)
	case facts.No_Return_Info:
		out.no_return = x.no_return
	case facts.Targets:
		list := make([]string, len(x.addrs))
		for t, i in x.addrs do list[i] = address(t)
		out.targets = list
		out.complete = x.complete
	case facts.Const_Value:
		out.value = number(x.value)
	case facts.Stack_Delta_Info:
		out.delta = fmt.aprintf("%d", x.delta)
	case facts.Contract_Placeholder:
	}
	return
}

@(private = "file")
make_suppressed :: proc(s: ^session.Session) -> []Suppressed {
	list := facts.suppressions(&s.fs, context.temp_allocator)
	out := make([]Suppressed, len(list))
	for sup, i in list do out[i] = {make_key(s.fe.arch, sup.key), sup.source}
	return out
}

@(private = "file")
make_disabled_sources :: proc(s: ^session.Session) -> []facts.Source {
	out := make([dynamic]facts.Source)
	for source in facts.Source do if source in s.fs.disabled_sources do append(&out, source)
	return out[:]
}

// All symbols of the file, by space and address. Those on one address stay in the order of the file.
@(private = "file")
make_symbols :: proc(s: ^session.Session) -> []Symbol {
	list := slice.clone(s.bin.symbols[:], context.temp_allocator)
	slice.stable_sort_by(list, proc(a, b: loader.Symbol) -> bool {
		return a.space < b.space || (a.space == b.space && a.addr < b.addr)
	})
	out := make([]Symbol, len(list))
	for sym, i in list {
		out[i] = {sym.name, space_name(s.fe.arch, sym.space), address(sym.addr), number(sym.size), sym.kind, sym.global}
	}
	return out
}

@(private = "file")
space_name :: proc(a: ^arch.Architecture, space: arch.Space_Id) -> string {
	return int(space) < len(a.spaces) ? a.spaces[space].name : fmt.aprintf("space %d", space)
}
