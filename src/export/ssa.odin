package export

import "core:mem/virtual"
import "core:slice"
import "core:strings"
import "../arch"
import "../session"
import "../ssa"

Ssa_Part_Error :: enum u8 {
	None,
	No_Function,   // none starts at `entry`
	Out_Of_Memory, // for the form or its text; what is made from that is not checked, as in the other parts
}

// The SSA form of the function at `entry`, line by line as `-ssa` prints it, .Complete as with `-ssa=all`.
// A function that has no SSA form is no error here: Ssa.error says why. A lack of memory is one, as the next
// call may well have an answer.
//
// The session makes the form if it does not have it yet, and keeps it, see session.function_ssa. No result
// changes by that.
ssa_part :: proc(s: ^session.Session, entry: u64, detail: ssa.Detail, allocator := context.allocator) -> (part: Ssa_Part, err: Ssa_Part_Error) {
	scratch: virtual.Arena
	defer virtual.arena_destroy(&scratch)
	context.allocator = allocator
	context.temp_allocator = virtual.arena_allocator(&scratch)

	if entry not_in s.analysis.fns.index do return {}, .No_Function
	f, no_form := session.function_ssa(s, entry)
	defer session.error_destroy(&no_form)
	if no_form.ssa.kind == .Out_Of_Memory do return {}, .Out_Of_Memory
	if no_form.kind != .None {
		return {ssa = {entry = address(entry), error = strings.clone(no_form.text)}}, .None
	}
	text, text_err := ssa.function_text(f, detail, context.temp_allocator)
	if text_err != nil do return {}, .Out_Of_Memory
	text.text, text_err = strings.clone(text.text) // the pieces of the answer point into it
	if text_err != nil do return {}, .Out_Of_Memory
	blocks, values := make_ssa(f, &text, detail)
	return {ssa = {entry = address(entry), blocks = blocks, values = values}}, .None
}

// --- private ----------------------------------------------------------------------------
// As in export.odin, what these return is allocated with context.allocator.

// `t.text` must live as long as the result.
@(private = "file")
make_ssa :: proc(f: ^ssa.Function, t: ^ssa.Text, detail: ssa.Detail) -> ([]Ssa_Block, []Ssa_Value) {
	values := make([dynamic]Ssa_Value)
	index := make([]int, len(f.values), context.temp_allocator) // in `values`, from 1 on
	out := make([]Ssa_Block, len(f.blocks))
	line_of := make([]Ssa_Position, len(f.values), context.temp_allocator) // where Text_Line.of is that value
	for b, i in t.blocks do for l, k in t.lines[b.first:b.end] do line_of[l.of] = {i, k}
	for &b, i in f.blocks {
		in_text := t.blocks[i]
		lines := make([]Ssa_Line, in_text.end - in_text.first)
		for l, k in t.lines[in_text.first:in_text.end] {
			pieces := make([]Ssa_Piece, l.end - l.first)
			for p, n in t.pieces[l.first:l.end] {
				shown := t.text[p.start:p.end]
				switch p.kind {
				case .Plain: pieces[n] = shown
				case .Block: pieces[n] = Ssa_Block_Piece{shown, int(p.ref)}
				case .Value:
					id := ssa.Value_Id(p.ref)
					if index[id] == 0 {
						append(&values, make_ssa_value(f, t.numbers, id))
						index[id] = len(values)
					}
					pieces[n] = Ssa_Value_Piece{shown, index[id] - 1}
					values[index[id] - 1].uses += 1
				}
			}
			lines[k].pieces = pieces
			if addr, has := l.addr.?; has do lines[k].addr = address(addr)
			if site, has := l.site.?; has do lines[k].site = address(site)

			// Each definition is one piece, which was counted as a use above.
			define :: proc(v: ^Ssa_Value, block, line: int) {
				v.defined = Ssa_Position{block, line}
				v.uses -= 1
			}
			if l.value != ssa.NO_VALUE {
				lines[k].value = index[l.value] - 1
				define(&values[index[l.value] - 1], i, k)
			}
			if i == 0 && k == 1 && detail == .Complete { // the list of what the function is entered with
				for p in pieces do if v, ok := p.(Ssa_Value_Piece); ok do define(&values[v.value], i, k)
			}
			if l.of != ssa.NO_VALUE do lines[k].op = make_ssa_op(f, t, l, index, line_of)
			else if k == len(lines) - 1 do lines[k].op = make_ssa_end(f, t, l, index, &b.term)
		}
		preds := make([]int, len(b.preds))
		for p, k in b.preds do preds[k] = int(p.block)
		succs := make([]int, len(b.term.succs))
		for to, k in b.term.succs do succs[k] = int(to)
		out[i] = {i, b.kind, address(b.addr), preds, succs, lines}
	}
	return out, values[:]
}

// The operation of a line that is not the terminator. All it names is in `index`.
@(private = "file")
make_ssa_op :: proc(f: ^ssa.Function, t: ^ssa.Text, l: ssa.Text_Line, index: []int, line_of: []Ssa_Position) -> (op: Ssa_Op) {
	v := &f.values[l.of]
	op.kind = v.kind
	args := ssa.args(f, l.of)
	#partial switch v.kind {
	case .Op:
		op.kind = v.code
		#partial switch v.code {
		case .Load, .Store: op.space = f.arch.spaces[v.space].name
		case .Extract:      op.offset, op.bits = int(v.imm), int(v.bits)
		case .Carry:        op.bits = int(v.imm)
		}
	case .Call:
		put_target_and_state(&op, f, t, l, index, len(args))
		return
	case .Intrinsic:
		op.intrinsic = v.imm < u64(len(f.arch.intrinsics)) ? f.arch.intrinsics[v.imm] : "?"
	case .Ordered_Write:
		op.reg = f.arch.registers[f.vars[v.imm].reg].name
		if l.in_place {
			extract := &f.values[args[0]]
			op.offset, op.bits = int(extract.imm), int(extract.bits)
		}
	case .Result:
		op.reg, op.space = var_names(f, int(v.imm))
		op.result_of = line_of[args[0]]
		op.args = make([]Maybe(int), 0) // the call is no value
		return
	}
	put_args(&op, t, l, index, len(args))
	return
}

@(private = "file")
make_ssa_end :: proc(f: ^ssa.Function, t: ^ssa.Text, l: ssa.Text_Line, index: []int, term: ^ssa.Terminator) -> (op: Ssa_Op) {
	op.kind = term.kind
	if through, any := term.through.?; any do op.through = address(through)
	if term.kind == .Exit {
		op.kind = term.exit
		put_target_and_state(&op, f, t, l, index, len(term.args))
		return
	}
	put_args(&op, t, l, index, len(term.args))
	if term.kind == .Switch {
		cases := make([]string, len(term.cases))
		for addr, i in term.cases do cases[i] = address(addr)
		op.cases = cases
	}
	return
}

// The `count` arguments, as far as the line names them.
@(private = "file")
put_args :: proc(op: ^Ssa_Op, t: ^ssa.Text, l: ssa.Text_Line, index: []int, count: int) {
	op.args = make([]Maybe(int), count)
	left_out := count
	for p in t.pieces[l.first:l.end] do if p.arg != 0 {
		op.args[p.arg - 1] = index[p.ref] - 1
		left_out -= 1
	}
	if left_out > 0 do op.left_out = left_out
}

// The same for a target and then every variable.
@(private = "file")
put_target_and_state :: proc(op: ^Ssa_Op, f: ^ssa.Function, t: ^ssa.Text, l: ssa.Text_Line, index: []int, count: int) {
	op.args = make([]Maybe(int), 1)
	left_out := count
	state := make([dynamic]Ssa_State)
	for p in t.pieces[l.first:l.end] do if p.arg != 0 {
		left_out -= 1
		if p.arg == 1 {
			op.args[0] = index[p.ref] - 1
			continue
		}
		reg, space := var_names(f, int(p.arg) - 2)
		append(&state, Ssa_State{reg, space, index[p.ref] - 1})
	}
	op.state = state[:]
	if left_out > 0 do op.left_out = left_out
}

// One of them is empty.
@(private = "file")
var_names :: proc(f: ^ssa.Function, var: int) -> (reg, space: string) {
	v := f.vars[var]
	if v.reg != arch.REG_NONE do return f.arch.registers[v.reg].name, ""
	return "", f.arch.spaces[v.space].name
}

@(private = "file")
make_ssa_value :: proc(f: ^ssa.Function, numbers: []u32, id: ssa.Value_Id) -> Ssa_Value {
	v := &f.values[id]
	name := strings.builder_make()
	ssa.write_value_name(&name, f, numbers, id)
	out := Ssa_Value{name = strings.to_string(name), kind = v.kind}
	if v.type == .Memory do out.space = f.arch.spaces[v.space].name
	else do out.bits = int(v.bits)
	if v.reg != arch.REG_NONE do out.reg = f.arch.registers[v.reg].name

	// A pass can move all origins to another value, but the instruction that made this one stays the same.
	addrs := make([dynamic]u64, context.temp_allocator)
	if !v.no_addr do append(&addrs, v.addr)
	for at := f.meta[id].origins; at != 0; at = f.origins[at].next {
		o := &f.origins[at]
		// The builder's own origin of an entry value, always the last, has the address of the function, but no
		// instruction. Those that a pass has moved here stay, also from the instruction at that address.
		if v.kind == .Entry && o.next == 0 && o.addr == f.entry do continue
		append(&addrs, o.addr)
	}
	slice.sort(addrs[:])
	unique := slice.unique(addrs[:])
	out.instructions = make([]string, len(unique))
	for addr, i in unique do out.instructions[i] = address(addr)
	return out
}
