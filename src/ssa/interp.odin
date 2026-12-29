package ssa

import "../blocks"
import "../ir"

// The interpreter for functions in SSA form. It works on the registers and memory of an ir.Machine, like
// `ir.execute`, does every value operation with `ir.eval`, and checks nothing: comparing it with the
// flat IR is for tests.
//
// A frame has the values of one activation of a function. The machine's registers are only up to date
// where control leaves a frame, by a call or an exit; there the state that the form gives for all variables
// is written to them. Memory always is: loads and stores are done in their order, and the memory values
// only say which order is right.
//
// Code without an SSA form is run from the flat IR. That needs no frame, so control can go back and forth
// between the two at every jump, and what the program does never depends on which one runs it.
//
// Only calls leave frames behind, waiting. A waiting frame goes on when control comes to the instruction
// after its call with the stack pointer above what the call left it at, which means that the return address
// has been taken off. Recursion comes to the same address deeper in the stack. The first jump to
// anywhere else with the stack pointer that high ends the wait, and so does a call from there: the callee
// has returned elsewhere, or something like longjmp has left it. The frame is dropped, and the rest of its
// function runs from the flat IR.
//
// This is a heuristic: address and stack pointer do not say for sure whose return it is. No choice is wrong
// as long as a form takes everything from the machine after a call, which has the whole state. With values
// kept over calls, going on with a wrong frame is wrong. Dropping the right one is not, unless its callee
// is still active: then the return of that can be taken for one to a frame further out.
//
// "Jump" here is one that leaves a function, or any in the flat IR. Nothing looks at the waiting frames when
// a function goes from block to block, or when the flat IR goes on with the next instruction.
//
// A call in the flat IR waits, too, if any frame does: with an entry without a function, which only keeps
// its return from being taken for that of a call further out.

// The function whose entry is `entry`, or nil to run that code from the flat IR. It is asked at every call
// and at every jump to somewhere outside of the running function, unless that ends the run at its Stop,
// lets a waiting frame go on, or leads to where a form says that there is no code. It is also not asked if
// the flat IR calls or jumps to the next instruction: that just goes on.
//
// What it returns must stay alive and unchanged during the run. It may build the function, also from the
// store that is being run.
Lookup :: #type proc(user: rawptr, entry: u64) -> ^Function

// Called when control comes to the end of a block, before it goes on, so for tests that compare the values of two forms.
// `values` are those of the running function by Value_Id, but not of constants. Only what was computed on the
// way to here is up to date. They are not to be kept after the call.
At_Block_End :: #type proc(user: rawptr, f: ^Function, block: Block_Id, values: []u64)

// Where a run ends: when control comes to `addr`, and to `sp` if that is given. It is looked at when a function
// is left or called and after every instruction of the flat IR, but not between the blocks of a function.
Stop :: struct {
	addr: u64,
	sp:   Maybe(u64),
}

Run_End :: enum u8 {
	None,
	Reached_Stop,
	Step_Limit,
	Lift_Failed,     // no instruction at `pc`
	Exec_Error,      // `error`, in the instruction at `pc`
	Bad_Form,        // a value at `pc` that `validate` would refuse
	// The jump at `pc` went to `target`, which is not one of those that the facts say are all. It can be a constant
	// jump, for the computed one that it leads to, see Terminator.through.
	Unlisted_Target,
	Too_Deep,        // calling `pc` needs more than max_values, or there is no memory for that or the phis at `pc`
}

// The registers of the machine are those of the program at `pc` after Reached_Stop, Lift_Failed, Too_Deep
// (but not without memory for phis), and if the run ended in the flat IR; after an Exec_Error there, with
// what the instruction at `pc` had written before it failed. Otherwise some can be older.
Run_Result :: struct {
	end:        Run_End,
	error:      ir.Exec_Error,
	pc:         u64,
	target:     u64, // only for Unlisted_Target
	steps:      int, // values computed, terminators, and instructions of the flat IR
	flat_steps: int, // of these, the instructions of the flat IR
}

// Values of all frames together, 512 MiB. The entries that wait can take about as much again.
MAX_VALUES :: 1 << 26

@(private = "file")
Frame :: struct {
	f:          ^Function, // nil for a call in the flat IR, which only waits and has no values
	base:       int, // of its values in Runner.values
	block:      Block_Id,
	index:      int, // the next one in the values of the block
	// While it waits for a call:
	returns_to: u64,
	sp:         u64,  // at the start of the callee
	pushed:     bool, // the call has changed the stack pointer
}

@(private = "file")
Runner :: struct {
	s:          ^blocks.Store,
	m:          ^ir.Machine,
	lookup:     Lookup,
	user:       rawptr,
	stop:       Stop,
	max_steps:  int,
	max_values: int,
	at_end:     At_Block_End,
	at_end_user: rawptr,
	waiting:    [dynamic]Frame,
	values:     [dynamic]u64, // of the waiting frames, then of the running one, by Value_Id
	phis:       [dynamic]u64,
	running:    Frame, // .f is nil while the flat IR runs, at result.pc
	result:     Run_Result,
}

// Runs the code at `entry` until `stop`. `m` has the registers and memory at the start, and those at the end
// afterwards. With `stop` at the return address that is in place at the start, this is one call of the
// function at `entry`.
//
// The step limit is looked at once per block, before it, so up to a block's steps may be left. The program's
// calls do not use the native stack. `s` lifts instructions if the flat IR comes to new ones.
run :: proc(s: ^blocks.Store, m: ^ir.Machine, lookup: Lookup, user: rawptr, entry: u64, stop: Stop, max_steps: int,
	max_values := MAX_VALUES, at_block_end: At_Block_End = nil, at_block_end_user: rawptr = nil) -> Run_Result {
	x := Runner{
		s = s, m = m, lookup = lookup, user = user, stop = stop, max_steps = max_steps, max_values = max_values,
		at_end = at_block_end, at_end_user = at_block_end_user,
	}
	defer {
		delete(x.waiting)
		delete(x.values)
		delete(x.phis)
	}
	go_to(&x, entry)
	for x.result.end == .None {
		if x.running.f != nil do run_block(&x)
		else do run_flat(&x)
	}
	return x.result
}

@(private = "file")
end :: proc(x: ^Runner, why: Run_End, pc: u64, error := ir.Exec_Error.None) {
	x.result.end, x.result.pc, x.result.error = why, pc, error
}

@(private = "file")
stack_pointer :: proc(x: ^Runner) -> u64 {
	sp := x.m.arch.stack_pointer
	return sp == REG_NONE ? 0 : ir.read_reg(x.m, sp)
}

@(private = "file")
is_stop :: proc(x: ^Runner, pc: u64) -> bool {
	if pc != x.stop.addr do return false
	sp, given := x.stop.sp.?
	return !given || sp == stack_pointer(x)
}

// Control comes to `pc` from a call, a jump or an exit; the registers are up to date and no frame is running.
// lifted == false: an exit says that there is no code. The function there would only say so again.
@(private = "file")
go_to :: proc(x: ^Runner, pc: u64, lifted := true) {
	x.result.pc = pc
	if is_stop(x, pc) {
		end(x, .Reached_Stop, pc)
		return
	}
	if resume(x, pc) do return
	f := lifted && x.lookup != nil ? x.lookup(x.user, pc) : nil
	if f != nil do enter(x, f)
}

// Ends the wait of the frames whose callee is gone, and goes on with the outermost of them if `pc` is where
// it waits for. The others were called from that callee.
//
// A call that leaves the return address in a register does not move the stack pointer, so its callee may
// come back with the same one. If the only frame below that waits for `pc`, too, that is the one: its callee
// has taken arguments off the stack. With more of them below, something like longjmp has left them all.
@(private = "file")
resume :: proc(x: ^Runner, pc: u64) -> bool {
	sp := stack_pointer(x)
	last: Frame
	popped := 0
	returned := false // to `last`
	for len(x.waiting) > 0 {
		w := x.waiting[len(x.waiting) - 1]
		here := w.returns_to == pc
		if sp <= w.sp {
			unmoved := !w.pushed && sp == w.sp
			if !here || (returned && (!unmoved || popped == 1)) do break
			// If not unmoved, the callee has left something on the stack, or this is no return. Without this
			// frame both are right, but a later jump to here must not find it.
			last = pop(&x.waiting)
			popped += 1
			returned = unmoved
			break
		}
		last = pop(&x.waiting)
		popped += 1
		returned = here
	}
	if popped == 0 do return false
	if !returned || last.f == nil {
		resize(&x.values, last.base)
		return false
	}
	resize(&x.values, last.base + len(last.f.values)) // smaller than it was, so this cannot fail
	x.running = last
	return true
}

@(private = "file")
enter :: proc(x: ^Runner, f: ^Function) {
	base := len(x.values)
	n := base + len(f.values)
	failed := n > x.max_values
	// `resize` alone takes exactly what is needed, which copies everything at every call.
	if !failed && n > cap(x.values) do failed = reserve(&x.values, max(n, min(2 * cap(x.values), x.max_values))) != nil
	if !failed do failed = resize(&x.values, n) != nil
	if failed {
		end(x, .Too_Deep, x.result.pc)
		return
	}
	x.running = {f = f, base = base}
	begin_block(x, 0)
}

// Counts the steps of the block, all at once.
@(private = "file")
begin_block :: proc(x: ^Runner, block: Block_Id) {
	x.running.block, x.running.index = block, 0
	b := &x.running.f.blocks[block]
	n := len(b.phis) + len(b.values) + 1
	if n > x.max_steps - x.result.steps {
		end(x, .Step_Limit, b.addr)
		return
	}
	x.result.steps += n
}

@(private = "file")
get :: #force_inline proc(f: ^Function, env: []u64, id: Value_Id) -> u64 {
	v := &f.values[id]
	return v.kind == .Const ? v.imm : env[id]
}

// From the running frame's position to the end of its block, or to a call.
@(private = "file")
run_block :: proc(x: ^Runner) {
	f, m := x.running.f, x.m
	b := &f.blocks[x.running.block]
	env := x.values[x.running.base:]
	for index in x.running.index ..< len(b.values) {
		id := b.values[index]
		v := &f.values[id]
		switch v.kind {
		case .Op:
			value, err := compute(m, f, env, id)
			if err != .None {
				if err == .Bad_Op do end(x, .Bad_Form, v.addr)
				else do end(x, .Exec_Error, v.addr, err)
				return
			}
			env[id] = value
		case .Entry:
			if v.type == .Bits do env[id] = ir.read_reg(m, f.vars[v.imm].reg)
		case .Result:
			if v.type != .Bits do continue
			// An ordered write does not touch the machine; its register is written where the frame is left.
			of := v.args[0]
			if f.values[of].kind == .Ordered_Write do env[id] = get(f, env, args(f, of)[0])
			else do env[id] = ir.read_reg(m, f.vars[v.imm].reg)
		case .Ordered_Write: // only says where memory accesses must stay, and they are done in their order
		case .Intrinsic:
			m.intrinsics += 1
		case .Call:
			x.running.index = index + 1
			call(x, id)
			return
		case .None, .Removed, .Const, .Phi:
			end(x, .Bad_Form, v.addr)
			return
		}
	}

	if x.at_end != nil do x.at_end(x.at_end_user, f, x.running.block, env[:len(f.values)])
	t := &b.term
	switch t.kind {
	case .Goto:
		take_edge(x, 0)
	case .Branch:
		take_edge(x, get(f, env, t.args[0]) != 0 ? 0 : 1)
	case .Switch:
		target := get(f, env, t.args[0])
		slot := 0
		for slot < len(t.cases) && t.cases[slot] != target do slot += 1
		if slot < len(t.succs) do take_edge(x, slot)
		else {
			end(x, .Unlisted_Target, t.addr)
			x.result.target = target
		}
	case .Exit:
		write_state(x, env, t.args[1:])
		leave(x, get(f, env, t.args[0]), t.exit != .Not_Lifted)
	case .No_Return:
		// It has returned all the same. The registers are still those it left.
		at, _ := blocks.get(x.s, t.addr)
		leave(x, t.addr + u64(blocks.instr(x.s, at).size))
	case .None:
		end(x, .Bad_Form, b.addr)
	}
}

// The registers that a call or exit gives.
@(private = "file")
write_state :: proc(x: ^Runner, env: []u64, list: []Value_Id) {
	f := x.running.f
	for arg, i in list {
		if reg := f.vars[i].reg; reg != REG_NONE do ir.write_reg(x.m, reg, get(f, env, arg))
	}
}

@(private = "file")
leave :: proc(x: ^Runner, to: u64, lifted := true) {
	resize(&x.values, x.running.base)
	x.running = {}
	go_to(x, to, lifted)
}

@(private = "file")
call :: proc(x: ^Runner, id: Value_Id) {
	f := x.running.f
	env := x.values[x.running.base:]
	list := args(f, id)
	write_state(x, env, list[1:])
	target, addr := get(f, env, list[0]), f.values[id].addr

	w := x.running
	x.running = {}
	at, _ := blocks.get(x.s, addr)
	w.returns_to = addr + u64(blocks.instr(x.s, at).size)
	w.sp = stack_pointer(x)
	if sp := f.arch.stack_pointer; sp != REG_NONE do _, w.pushed = find_place(f, .Write, addr, sp)
	if left := drop_left(x, w); left != w.base {
		copy(x.values[left:], env)
		resize(&x.values, left + len(f.values))
		w.base = left
	}
	if _, err := append(&x.waiting, w); err != nil {
		end(x, .Too_Deep, target)
		return
	}
	go_to(x, target)
}

// Before `w` waits: drops the frames of functions that its function has jumped out of, which still wait. A
// callee calls deeper in the stack, or with the same stack pointer if its own call did not move that.
// Returns where the values of `w` belong then.
@(private = "file")
drop_left :: proc(x: ^Runner, w: Frame) -> int {
	left := w.base
	for len(x.waiting) > 0 {
		o := x.waiting[len(x.waiting) - 1]
		if w.sp < o.sp || (w.sp == o.sp && !(w.pushed && o.pushed)) do break
		left = o.base
		pop(&x.waiting)
	}
	return left
}

// The flat IR has made a call while frames wait.
@(private = "file")
call_flat :: proc(x: ^Runner, returns_to: u64, pushed: bool) {
	w := Frame{base = len(x.values), returns_to = returns_to, sp = stack_pointer(x), pushed = pushed}
	w.base = drop_left(x, w)
	resize(&x.values, w.base)
	if len(x.waiting) < x.max_values / (size_of(Frame) / size_of(u64)) {
		if _, err := append(&x.waiting, w); err == nil do return
	}
	// No room. The flat IR can go on without any frame.
	clear(&x.waiting)
	clear(&x.values)
}

// Goes on in the successor `slot` of the running block.
@(private = "file")
take_edge :: proc(x: ^Runner, slot: int) {
	f, from := x.running.f, x.running.block
	to := f.blocks[from].term.succs[slot]
	b := &f.blocks[to]
	if len(b.phis) > 0 {
		edge := 0
		for b.preds[edge] != (Pred{from, u32(slot)}) do edge += 1
		env := x.values[x.running.base:]
		// All arguments are read before any phi changes: one can be the argument of another.
		if resize(&x.phis, len(b.phis)) != nil {
			end(x, .Too_Deep, b.addr)
			return
		}
		for phi, i in b.phis do x.phis[i] = get(f, env, args(f, phi)[edge])
		for phi, i in b.phis do env[phi] = x.phis[i]
	}
	begin_block(x, to)
}

// The value of the operation `id`. `env` has those of its arguments by Value_Id, constants excepted, and for a
// Carry or Overflow also what the add or sub was made from. Of the machine, only a Load and a Store need the memory.
compute :: proc(m: ^ir.Machine, f: ^Function, env: []u64, id: Value_Id) -> (r: u64, err: ir.Exec_Error) {
	v := &f.values[id]
	list := args(f, id)
	#partial switch v.code {
	case .Load:
		return ir.load_value(m, v.space, get(f, env, list[1]), int(v.bits / 8))
	case .Store:
		ir.store_value(m, v.space, get(f, env, list[1]), int(f.values[list[2]].bits / 8), get(f, env, list[2]))
		return
	case .Undefined:
		return
	case .Carry, .Overflow:
		// Its operands still are what they were: they are computed on every way to it, as it is on every
		// way to here.
		sum := &f.values[list[0]]
		of := args(f, list[0])
		c := ir.carries(sum.code, get(f, env, of[0]), get(f, env, of[1]), env[list[0]])
		return v.code == .Carry ? ir.eval_carry(c, v.imm) : ir.eval_overflow(c, sum.bits), .None
	}
	x := get(f, env, list[0])
	y := len(list) > 1 ? get(f, env, list[1]) : v.imm // the offset of an Extract
	carry_in := len(list) > 2 ? get(f, env, list[2]) : 0
	value, e := ir.eval(v.code, x, y, carry_in, f.values[list[0]].bits)
	switch e {
	case .None:
	case .Division_By_Zero: return 0, .Division_By_Zero
	case .Not_A_Value_Op:   return 0, .Bad_Op
	}
	return value & ir.mask(v.bits), .None
}

// Runs instructions up to the first jump.
@(private = "file")
run_flat :: proc(x: ^Runner) {
	pc := x.result.pc
	for {
		if x.result.steps >= x.max_steps {
			end(x, .Step_Limit, pc)
			return
		}
		idx, ok := blocks.get(x.s, pc)
		if !ok {
			end(x, .Lift_Failed, pc)
			return
		}
		next := pc + u64(blocks.instr(x.s, idx).size)
		ops := blocks.instr_ops(x.s, idx)
		sp := stack_pointer(x)
		to, by, err := ir.execute_ops(x.m, ops, next)
		if err != .None {
			end(x, .Exec_Error, pc, err)
			return
		}
		x.result.steps += 1
		x.result.flat_steps += 1
		if len(x.waiting) > 0 && by < len(ops) && ops[by].hint == .Call {
			// A constant one to the next instruction is only to reserve stack or to get the address there.
			if to != next || !ir.is_const(ops[by].a) do call_flat(x, next, sp != stack_pointer(x))
		}
		if to != next {
			go_to(x, to)
			return
		}
		pc = next
		if is_stop(x, pc) {
			end(x, .Reached_Stop, pc)
			return
		}
	}
}
