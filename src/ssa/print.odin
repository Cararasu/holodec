package ssa

import "core:fmt"
import "core:mem"
import "core:mem/virtual"
import "core:slice"
import "core:strings"
import "../arch"
import "../ir"

// The text of a function. A value is named after the register it was first written to, with a number
// per register in the order of the text; `.0` is the value at the function's entry. All others are
// `tN`, with their width unless it is 1 bit. Numbers are made for the text: hidden values get none,
// so the same value can have another number in the complete text.

Detail :: enum u8 {
	// Has a line for every load, store, call, intrinsic and ordered write, but for loads of only a return
	// address. Leaves out what only the state handed to a call or exit needs, memory values, and what only
	// computes a return address. A call or exit lists the registers that this function has written,
	// without flags (and without the stack pointer at a return); "..." stands for the rest.
	Short,
	Complete,
}

// The text of a function as data, for a reader that must not parse it. A block of the function has the
// same index in `blocks`; its address and its edges are in Function.blocks.
Text :: struct {
	text:    string, // all lines, each with a line end
	pieces:  []Text_Piece,
	lines:   []Text_Line,
	blocks:  []Text_Block,
	// Per value, for write_value_name. 0 for a value at the entry, a constant, and what is not in the
	// text. The memory that a store makes has a number in the short text, too, although nothing names it there.
	numbers: []u32,
}

// lines[first:end]. The first line is the head, "b1:  0x0010  from b0", and the last one the terminator.
Text_Block :: struct {
	first, end: u32,
}

// pieces[first:end], which together are the line without its line end.
Text_Line :: struct {
	// The instruction it comes from. nil for the head of a block, the values at the entry, a value with
	// Value.no_addr, and the terminator of an Entry block or of kind None. 0 is an address like any other.
	// A goto has that of the last instruction before it, also if that only runs into the next block.
	addr:       Maybe(u64),
	// The jump that `addr` runs for, if that is in the copy of shared code for this jump, see Value.site;
	// else nil. The same line is there once for each such jump, and once more without a site if the
	// function also comes to that code in another way.
	site:       Maybe(u64),
	// The value that the line defines, and names first, or NO_VALUE. For "set if.1 = 0x0" the
	// register's new value. Values at the entry have no such line, only the complete text lists them.
	value:      Value_Id,
	// What the line shows: `value` or one without a name of its own, like a call. For "set if.1 = 0x0" the
	// Ordered_Write. NO_VALUE for the head, the values at the entry and the terminator.
	of:         Value_Id,
	first, end: u32,
	// `of` is an Ordered_Write whose first argument, an Extract, has no line: "set if.1 = r24.1[7:1]" names
	// the argument of the Extract instead.
	in_place:   bool,
}

// text[start:end].
Text_Piece :: struct {
	start, end: u32,
	ref:        u32, // a Value_Id or Block_Id, by `kind`
	arg:        u32, // it names this argument of Text_Line.of or of the terminator, counted from 1; 0 for none
	kind:       Text_Piece_Kind,
}

Text_Piece_Kind :: enum u8 {
	Plain, // also the padding and the width after a name
	// Exactly the name of a value, see write_value_name. Constants are values, too: Value.kind tells them
	// apart, and nothing defines them. Where one is a code address it has at least four digits.
	Value,
	Block, // "b1"
}

// What to tell the user about an error of `build`, without a newline; nothing for .None.
write_build_error :: proc(sb: ^strings.Builder, err: Build_Error, a: ^arch.Architecture) {
	switch err.kind {
	case .None:
	case .Out_Of_Memory: strings.write_string(sb, "out of memory")
	case .Bad_Register:  fmt.sbprintf(sb, "register %s has an impossible size or parent", a.registers[err.reg].name)
	case .Bad_Op:        fmt.sbprintf(sb, "the instruction at 0x%04x has an invalid operation", err.addr)
	case .Bad_Function:  fmt.sbprintf(sb, "its blocks do not fit together at 0x%04x", err.addr)
	}
}

@(private = "file")
Printer :: struct {
	f:         ^Function,
	sb:        ^strings.Builder,
	base:      int, // where the text starts in `sb`
	plain:     int, // where the text starts that is in no piece yet
	pieces:    [dynamic]Text_Piece,
	lines:     [dynamic]Text_Line,
	blocks:    [dynamic]Text_Block,
	scratch:   mem.Allocator,
	detail:    Detail,
	shown:     []bool,
	number:    []u32,
	untouched: []bool, // see find_untouched
	work:      [dynamic]Value_Id,
	line:      strings.Builder,
}

// Appends the text of `function_text`.
write_function :: proc(sb: ^strings.Builder, f: ^Function, detail := Detail.Short) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	// Not as context.allocator: a builder without an allocator takes that one, and `sb` lives longer.
	print(sb, f, detail, virtual.arena_allocator(&scratch))
}

// The text is freed with `destroy_text`. It does not point into `f`, but its ids are only good for `f` as
// it is now. The error is that of `allocator`, and nothing is left to free then. Like in `build`, a lack
// of memory for the tables of the printer is not checked.
function_text :: proc(f: ^Function, detail := Detail.Short, allocator := context.allocator) -> (t: Text, err: mem.Allocator_Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	alloc := virtual.arena_allocator(&scratch)
	sb := strings.builder_make(alloc)
	p := print(&sb, f, detail, alloc)

	copy_text :: proc(t: ^Text, p: ^Printer, allocator: mem.Allocator) -> mem.Allocator_Error {
		t.text = strings.clone(strings.to_string(p.sb^), allocator) or_return
		t.pieces = slice.clone(p.pieces[:], allocator) or_return
		t.lines = slice.clone(p.lines[:], allocator) or_return
		t.blocks = slice.clone(p.blocks[:], allocator) or_return
		t.numbers = slice.clone(p.number, allocator) or_return
		return nil
	}
	if err = copy_text(&t, &p, allocator); err != nil {
		destroy_text(&t, allocator)
		return {}, err
	}
	return t, nil
}

destroy_text :: proc(t: ^Text, allocator := context.allocator) {
	delete(t.text, allocator)
	delete(t.pieces, allocator)
	delete(t.lines, allocator)
	delete(t.blocks, allocator)
	delete(t.numbers, allocator)
	t^ = {}
}

// "r24.2", "t3", "dmem.1" or "0x10": without padding and width. `numbers` is that of a Text of `f`.
write_value_name :: proc(sb: ^strings.Builder, f: ^Function, numbers: []u32, id: Value_Id) {
	v := &f.values[id]
	switch {
	case v.kind == .Const:  fmt.sbprintf(sb, "0x%x", v.imm)
	case v.type == .Memory: fmt.sbprintf(sb, "%s.%d", f.arch.spaces[v.space].name, numbers[id])
	case v.reg != REG_NONE: fmt.sbprintf(sb, "%s.%d", f.arch.registers[v.reg].name, numbers[id])
	case:                   fmt.sbprintf(sb, "t%d", numbers[id])
	}
}

// Appends the text to `sb`. What it returns is in `scratch`.
@(private = "file")
print :: proc(sb: ^strings.Builder, f: ^Function, detail: Detail, scratch: mem.Allocator) -> Printer {
	p := Printer{
		f         = f,
		sb        = sb,
		base      = strings.builder_len(sb^),
		plain     = strings.builder_len(sb^),
		pieces    = make([dynamic]Text_Piece, scratch),
		lines     = make([dynamic]Text_Line, scratch),
		blocks    = make([dynamic]Text_Block, scratch),
		scratch   = scratch,
		detail    = detail,
		shown     = make([]bool, len(f.values), scratch),
		number    = make([]u32, len(f.values), scratch),
		untouched = make([]bool, len(f.values), scratch),
		work      = make([dynamic]Value_Id, scratch),
		line      = strings.builder_make(scratch),
	}
	if detail == .Complete {
		for &s in p.shown do s = true
	} else {
		find_untouched(&p)
		find_shown(&p)
	}
	number_values(&p)
	for _, i in f.blocks do write_block(&p, Block_Id(i))
	return p
}

// --- pieces and lines ---------------------------------------------------------------------------
// Plain text is written straight to p.sb. It becomes a piece when a name or the end of the line comes.

@(private = "file")
add_piece :: proc(p: ^Printer, start: int, kind: Text_Piece_Kind, ref: u32, arg: u32 = 0) {
	end := strings.builder_len(p.sb^)
	if end > start do append(&p.pieces, Text_Piece{u32(start - p.base), u32(end - p.base), ref, arg, kind})
	p.plain = end
}

@(private = "file")
write_block_name :: proc(p: ^Printer, block: Block_Id) {
	add_piece(p, p.plain, .Plain, 0)
	start := p.plain
	fmt.sbprintf(p.sb, "b%d", block)
	add_piece(p, start, .Block, u32(block))
}

@(private = "file")
end_line :: proc(p: ^Printer, addr: Maybe(u64) = nil, value := NO_VALUE, of := NO_VALUE, site: Maybe(u64) = nil) {
	add_piece(p, p.plain, .Plain, 0)
	first := len(p.lines) > 0 ? p.lines[len(p.lines) - 1].end : 0
	in_line := of != NO_VALUE && p.f.values[of].kind == .Ordered_Write && in_place(p, args(p.f, of)[0])
	append(&p.lines, Text_Line{addr = addr, site = site == addr ? nil : site, value = value, of = of, first = first, end = u32(len(p.pieces)), in_place = in_line})
	strings.write_byte(p.sb, '\n')
	p.plain = strings.builder_len(p.sb^)
}

// The instruction that made a value with a line, and the one it runs for.
@(private = "file")
made_at :: proc(f: ^Function, id: Value_Id) -> (addr, site: Maybe(u64)) {
	v := &f.values[id]
	if v.no_addr do return nil, nil
	return v.addr, v.site
}

// --- what is shown ------------------------------------------------------------------------------

// Values that a register has without this function having written it: the one at the entry, what a
// call left in it, and phis of only these. A group of phis that refer to each other counts, too.
@(private = "file")
find_untouched :: proc(p: ^Printer) {
	f := p.f
	for &v, i in f.values {
		#partial switch v.kind {
		case .Entry, .Phi: p.untouched[i] = v.type == .Bits
		case .Result:      p.untouched[i] = v.type == .Bits && f.values[v.args[0]].kind == .Call
		}
	}
	for b in f.blocks do for phi in b.phis do append(&p.work, phi)
	for len(p.work) > 0 {
		phi := pop(&p.work)
		if !p.untouched[phi] do continue
		ok := true
		for arg in args(f, phi) do ok &&= is_untouched(p, arg, int(f.values[phi].imm))
		if ok do continue
		p.untouched[phi] = false
		for use := f.values[phi].users; use != 0; use = f.uses[use].next {
			user, _ := user_value(f.uses[use].user) or_continue
			if f.values[user].kind == .Phi do append(&p.work, user)
		}
	}
}

@(private = "file")
is_untouched :: proc(p: ^Printer, id: Value_Id, var: int) -> bool {
	return p.untouched[id] && p.f.values[id].imm == u64(var)
}

// Whether a call or exit names the register, which has the value `id` there.
@(private = "file")
is_listed :: proc(p: ^Printer, var: int, id: Value_Id, is_return: bool) -> bool {
	if p.detail == .Complete do return true
	v := p.f.vars[var]
	if v.reg == REG_NONE || p.f.arch.registers[v.reg].bits == 1 do return false
	if is_return && v.reg == p.f.arch.stack_pointer do return false
	return !is_untouched(p, id, var)
}

@(private = "file")
find_shown :: proc(p: ^Printer) {
	f := p.f
	for_return := loads_of_return_address(p)
	show :: proc(p: ^Printer, id: Value_Id) {
		if p.shown[id] || p.f.values[id].type == .Memory do return
		p.shown[id] = true
		append(&p.work, id)
	}
	show_state :: proc(p: ^Printer, state: []Value_Id, is_return: bool) {
		for id, i in state do if is_listed(p, i, id, is_return) do show(p, id)
	}
	for &b in f.blocks {
		for id in b.values {
			v := &f.values[id]
			if v.type != .Memory && !is_pure(v) && v.kind != .Entry && v.kind != .Result && !for_return[id] do show(p, id)
			if v.kind == .Op && v.code == .Store {
				p.shown[id] = true
				append(&p.work, id)
			}
		}
		t := &b.term
		#partial switch t.kind {
		case .Branch, .Switch:
			show(p, t.args[0])
		case .Exit:
			if t.exit != .Return do show(p, t.args[0])
			show_state(p, t.args[1:], t.exit == .Return)
		}
	}
	for len(p.work) > 0 {
		id := pop(&p.work)
		a := args(f, id)
		#partial switch f.values[id].kind {
		case .Call:
			show(p, a[0])
			show_state(p, a[1:], false)
		case .Result: // the call is there anyway
		case .Ordered_Write:
			// Its line has the name of the new value, also if nothing uses that.
			if r := set_result(f, id); r != NO_VALUE do p.shown[r] = true
			if in_place(p, a[0]) do for arg in args(f, a[0]) do show(p, arg)
			else do show(p, a[0])
		case:
			for arg in a do show(p, arg)
		}
	}
}

// The register's new value after an ordered write.
@(private = "file")
set_result :: proc(f: ^Function, write: Value_Id) -> Value_Id {
	for use := f.values[write].users; use != 0; use = f.uses[use].next {
		id, _ := user_value(f.uses[use].user) or_continue
		if f.values[id].kind == .Result && f.values[id].type == .Bits do return id
	}
	return NO_VALUE
}

// Whether what an ordered write sets the register to is written in its line and has none itself: a bit
// taken out of a status register for only that. A line "if.1 = r0.1[7:1]" would look like a branch.
@(private = "file")
in_place :: proc(p: ^Printer, written: Value_Id) -> bool {
	v := &p.f.values[written]
	return p.detail == .Short && v.kind == .Op && v.code == .Extract && p.f.uses[v.users].next == 0
}

// The loads whose values are used for nothing but the target of a return.
@(private = "file")
loads_of_return_address :: proc(p: ^Printer) -> []bool {
	f := p.f
	member := make([]bool, len(f.values), p.scratch)
	all := make([dynamic]Value_Id, p.scratch)
	add :: proc(p: ^Printer, member: []bool, all: ^[dynamic]Value_Id, id: Value_Id) {
		if member[id] || p.f.values[id].type != .Bits || p.f.values[id].kind == .Const do return
		member[id] = true
		append(all, id)
	}
	for &b in f.blocks do if b.term.kind == .Exit && b.term.exit == .Return do add(p, member, &all, b.term.args[0])
	for i := 0; i < len(all); i += 1 do for arg in args(f, all[i]) do add(p, member, &all, arg)

	// Take out what something else uses as well, and then what that is computed from.
	work := make([dynamic]Value_Id, p.scratch)
	append(&work, ..all[:])
	for len(work) > 0 {
		id := pop(&work)
		if !member[id] do continue
		only := true
		for use := f.values[id].users; use != 0 && only; use = f.uses[use].next {
			user, block, is_val := user_value(f.uses[use].user)
			if is_val do only = member[user]
			else do only = f.blocks[block].term.exit == .Return
		}
		if only do continue
		member[id] = false
		for arg in args(f, id) do append(&work, arg)
	}
	return member
}

@(private = "file")
number_values :: proc(p: ^Printer) {
	f := p.f
	of_reg := make([]u32, len(f.arch.registers), p.scratch)
	of_space := make([]u32, len(f.arch.spaces), p.scratch)
	temps: u32
	for &b in f.blocks {
		for list in ([2][]Value_Id{b.phis[:], b.values[:]}) do for id in list {
			v := &f.values[id]
			if !p.shown[id] || v.type == .None || v.kind == .Entry do continue
			count := &temps
			if v.type == .Memory do count = &of_space[v.space]
			else if v.reg != REG_NONE do count = &of_reg[v.reg]
			count^ += 1
			p.number[id] = count^
		}
	}
}

// --- the text -----------------------------------------------------------------------------------

// `arg` as in Text_Piece. `code_address`: a constant has four digits at least, as everywhere else.
@(private = "file")
write_name :: proc(p: ^Printer, id: Value_Id, arg: int, code_address := false) {
	v := &p.f.values[id]
	add_piece(p, p.plain, .Plain, 0)
	start := p.plain
	if code_address && v.kind == .Const do fmt.sbprintf(p.sb, "0x%04x", v.imm)
	else do write_value_name(p.sb, p.f, p.number, id)
	add_piece(p, start, .Value, u32(id), u32(arg))
	if v.kind == .Const && p.detail == .Complete && !code_address do fmt.sbprintf(p.sb, ":%d", v.bits)
}

// What follows the name where the value is defined.
@(private = "file")
write_width :: proc(sb: ^strings.Builder, v: ^Value) {
	if v.type == .Bits && v.reg == REG_NONE && v.bits != 1 do fmt.sbprintf(sb, ":%d", v.bits)
}

@(private = "file")
write_names :: proc(p: ^Printer, list: []Value_Id, first_arg := 1) {
	for id, i in list {
		if i > 0 do strings.write_string(p.sb, ", ")
		write_name(p, id, first_arg + i)
	}
}

// "  r24 = r24.2, sp = sp.1, ...". The state is the arguments after the target.
@(private = "file")
write_state :: proc(p: ^Printer, state: []Value_Id, is_return: bool) {
	sep := "  "
	for id, i in state {
		if !is_listed(p, i, id, is_return) do continue
		strings.write_string(p.sb, sep)
		sep = ", "
		v := p.f.vars[i]
		strings.write_string(p.sb, v.reg != REG_NONE ? p.f.arch.registers[v.reg].name : p.f.arch.spaces[v.space].name)
		strings.write_string(p.sb, " = ")
		write_name(p, id, 2 + i)
	}
	if p.detail == .Short {
		strings.write_string(p.sb, sep)
		strings.write_string(p.sb, "...")
	}
}

@(private = "file")
write_block :: proc(p: ^Printer, block: Block_Id) {
	f, sb := p.f, p.sb
	b := &f.blocks[block]
	first := u32(len(p.lines))
	write_block_name(p, block)
	fmt.sbprintf(sb, ":  0x%04x", b.addr)
	for pred, i in b.preds {
		strings.write_string(sb, i == 0 ? "  from " : ", ")
		write_block_name(p, pred.block)
	}
	end_line(p)

	if block == 0 && p.detail == .Complete {
		sep := "  entry  "
		for id in b.values {
			if f.values[id].kind != .Entry do continue
			strings.write_string(sb, sep)
			sep = ", "
			write_name(p, id, 0)
		}
		end_line(p)
	}

	// The names of a block are padded to one width.
	width := 0
	for list in ([2][]Value_Id{b.phis[:], b.values[:]}) do for id in list {
		if !has_line(p, id) || !is_named(p, id) do continue
		strings.builder_reset(&p.line)
		write_value_name(&p.line, f, p.number, id)
		write_width(&p.line, &f.values[id])
		width = max(width, strings.builder_len(p.line))
	}
	for list in ([2][]Value_Id{b.phis[:], b.values[:]}) do for id in list {
		if !has_line(p, id) do continue
		strings.write_string(sb, "  ")
		defines := NO_VALUE
		if is_named(p, id) {
			defines = id
			start := strings.builder_len(sb^)
			write_name(p, id, 0)
			write_width(sb, &f.values[id])
			for _ in strings.builder_len(sb^) - start ..< width do strings.write_byte(sb, ' ')
			strings.write_string(sb, " = ")
		} else if f.values[id].kind == .Ordered_Write {
			defines = set_result(f, id)
		}
		write_value(p, id)
		addr, site := made_at(f, id)
		end_line(p, addr, defines, id, site)
	}
	strings.write_string(sb, "  ")
	write_terminator(p, &b.term)
	// The terminator of an Entry block has only the address of the function.
	end_line(p, b.kind == .Entry || b.term.kind == .None ? nil : b.term.addr)
	append(&p.blocks, Text_Block{first, u32(len(p.lines))})
}

@(private = "file")
has_line :: proc(p: ^Printer, id: Value_Id) -> bool {
	v := &p.f.values[id]
	if !p.shown[id] || v.kind == .Entry do return false
	// This one is in the line of its write.
	return v.kind != .Result || v.type != .Bits || p.f.values[v.args[0]].kind != .Ordered_Write
}

@(private = "file")
is_named :: proc(p: ^Printer, id: Value_Id) -> bool {
	t := p.f.values[id].type
	return t == .Bits || (t == .Memory && p.detail == .Complete)
}

@(private = "file")
write_value :: proc(p: ^Printer, id: Value_Id) {
	f, sb := p.f, p.sb
	v := &f.values[id]
	a := args(f, id)
	switch v.kind {
	case .None, .Removed, .Const, .Entry: // in no block, or without a line
	case .Phi:
		strings.write_string(sb, "phi  ")
		for arg, i in a {
			if i > 0 do strings.write_string(sb, ", ")
			preds := f.blocks[v.block].preds[:]
			if i < len(preds) {
				write_block_name(p, preds[i].block)
				strings.write_string(sb, ": ")
			}
			write_name(p, arg, 1 + i)
		}
	case .Call:
		strings.write_string(sb, "call ")
		write_name(p, a[0], 1, code_address = true)
		write_state(p, a[1:], false)
	case .Intrinsic:
		name := v.imm < u64(len(f.arch.intrinsics)) ? f.arch.intrinsics[v.imm] : "?"
		fmt.sbprintf(sb, "intrinsic %s", name)
		if p.detail == .Complete {
			strings.write_string(sb, "  ")
			write_names(p, a)
		}
	case .Ordered_Write:
		strings.write_string(sb, "set ")
		if r := set_result(f, id); r != NO_VALUE do write_name(p, r, 0)
		else do strings.write_string(sb, f.arch.registers[f.vars[v.imm].reg].name)
		strings.write_string(sb, " = ")
		if in_place(p, a[0]) do write_op(p, &f.values[a[0]], args(f, a[0]))
		else do write_name(p, a[0], 1)
		if p.detail == .Complete {
			strings.write_string(sb, "  ")
			write_names(p, a[1:], 2)
		}
	case .Result:
		var := f.vars[v.imm]
		fmt.sbprintf(sb, "result %s", var.reg != REG_NONE ? f.arch.registers[var.reg].name : f.arch.spaces[var.space].name)
	case .Op:
		write_op(p, v, a)
	}
}

@(private = "file")
write_op :: proc(p: ^Printer, v: ^Value, a: []Value_Id) {
	sb := p.sb
	#partial switch v.code {
	case .Load, .Store:
		strings.write_string(sb, v.code == .Load ? "load " : "store ")
		if p.detail == .Complete do write_name(p, a[0], 1)
		else do strings.write_string(sb, p.f.arch.spaces[v.space].name)
		strings.write_byte(sb, '[')
		write_name(p, a[1], 2)
		strings.write_byte(sb, ']')
		if v.code == .Store {
			strings.write_string(sb, " = ")
			write_name(p, a[2], 3)
		}
	case .Extract:
		write_name(p, a[0], 1)
		fmt.sbprintf(sb, "[%d:%d]", v.imm, v.bits)
	case .Carry:
		strings.write_string(sb, "carry ")
		write_name(p, a[0], 1)
		fmt.sbprintf(sb, ", %d", v.imm)
	case .Undefined:
		strings.write_string(sb, "undefined")
	case:
		strings.write_string(sb, ir.op_name(v.code))
		strings.write_byte(sb, ' ')
		write_names(p, a)
	}
}

@(private = "file")
write_through :: proc(p: ^Printer, t: ^Terminator) {
	if first, ok := t.through.?; ok do fmt.sbprintf(p.sb, " through 0x%04x", first)
}

@(private = "file")
write_terminator :: proc(p: ^Printer, t: ^Terminator) {
	sb := p.sb
	switch t.kind {
	case .None:
		strings.write_string(sb, "?")
	case .Goto:
		strings.write_string(sb, "goto ")
		write_block_name(p, t.succs[0])
	case .Branch:
		strings.write_string(sb, "if ")
		write_name(p, t.args[0], 1)
		strings.write_string(sb, " goto ")
		write_block_name(p, t.succs[0])
		strings.write_string(sb, " else ")
		write_block_name(p, t.succs[1])
	case .Switch:
		strings.write_string(sb, "switch ")
		write_name(p, t.args[0], 1, code_address = true)
		write_through(p, t)
		for to, i in t.succs {
			strings.write_string(sb, i == 0 ? "  " : ", ")
			if i < len(t.cases) do fmt.sbprintf(sb, "0x%04x: ", t.cases[i])
			else do strings.write_string(sb, "else ")
			write_block_name(p, to)
		}
	case .Exit:
		is_return := t.exit == .Return
		switch t.exit {
		case .None:         strings.write_string(sb, "?")
		case .Return:       strings.write_string(sb, "return")
		case .Tail_Call:    strings.write_string(sb, "tail call ")
		case .Unknown_Jump: strings.write_string(sb, "unknown jump ")
		case .Not_Lifted:   strings.write_string(sb, "not lifted ")
		}
		if p.detail == .Complete && is_return do strings.write_byte(sb, ' ')
		if p.detail == .Complete || !is_return do write_name(p, t.args[0], 1, code_address = true)
		write_through(p, t)
		write_state(p, t.args[1:], is_return)
	case .No_Return:
		strings.write_string(sb, "no return")
	}
}
