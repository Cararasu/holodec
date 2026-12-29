package tests

import "core:fmt"
import "core:slice"
import "core:strings"
import "core:testing"
import "../src/facts"
import "../src/functions"
import "../src/ir"
import "../src/simplify"
import "../src/ssa"

// Whether the comparison of two_forms.odin finds anything: a simplified form with one mistake of a kind that a bad
// rule could make, and what is said about it.

@(private = "file")
Mistake :: enum {
	None,
	Place_Skipped,   // gone, but its value is needed
	Place_Offset,    // one bit further
	Place_Value,     // leads to another value
	Load_Removed,
	Store_Order,     // two of them have changed places
	Store_Address,   // that of another one
	Memory_Argument, // a load from an older memory
	Exit_Argument,   // another value in a register
	Phi_Constant,    // another constant from one side
	Condition,       // always the same
	Edges,           // to each other's block
	Through,         // a jump that has run through shared code
	Effect_Site,     // a store that runs for another instruction
	Place_Site,      // the same for a write to a register
	Origin_Moved,    // to another value, though a place leads to this one
	Origin_Lost,     // of an instruction that left nothing
	Origin_Site,     // of the instruction that runs for another one; the right one is with what left nothing
	Origin_Above,    // one bit further up than what the place leads to
	Origin_Below,    // one bit further down
	Unequal_Value,   // `x | y` has been replaced by y
	Unequal_Hidden,  // the same for a value that has no place
	High_Place,      // of a sum of joined parts: the place of the second one leads to one bit further down
}

@(test)
two_forms_find_mistakes :: proc(t: ^testing.T) {
	want := [Mistake]string{
		.None            = "",
		.Place_Skipped   = "gone, but its value is not",
		.Place_Offset    = "the place Write",
		.Place_Value     = "the place Write",
		.Load_Removed    = "has the effects",
		.Store_Order     = "has the effects",
		.Store_Address   = "argument 1 of value",
		.Memory_Argument = "argument 0 is",
		.Exit_Argument   = "of the terminator is",
		.Phi_Constant    = "is 0x",
		.Condition       = "argument 0 of the terminator is",
		.Edges           = "another block, edge or terminator",
		.Through         = "another block, edge or terminator",
		.Effect_Site     = "is another effect",
		.Place_Site      = "another place",
		.Origin_Moved    = "",
		.Origin_Lost     = "",
		.Origin_Site     = "",
		.Origin_Above    = "",
		.Origin_Below    = "",
		.Unequal_Value   = "is 0x",
		.Unequal_Hidden  = "is 0x",
		.High_Place      = "the place Write",
	}
	// What `compare_origins` says, where that is all that finds the mistake.
	want_origins := #partial [Mistake]string{
		.Origin_Moved = "its bits do not come from there any more",
		.Origin_Lost  = "the origin 0x",
		.Origin_Site  = "its bits do not come from there any more",
		.Origin_Above = "its bits do not come from there any more",
		.Origin_Below = "its bits do not come from there any more",
	}
	x: Fixture
	defer fixture_destroy(&x)
	if !testing.expect(t, fixture_init_hex(&x, FIBSEQ_HEX)) do return
	for mistake in Mistake {
		sound := want[mistake] == ""
		forms: [Ssa_Version]Ssa_Functions
		defer for &form in forms do ssa_functions_destroy(&form)
		// Without chains each byte is a value of its own, which can be damaged.
		if !build_two(t, &x, FIB_ENTRY, &forms, mistake == .High_Place || mistake == .Origin_Below ? ~{} : ~{.Chain}) do return
		if !testing.expectf(t, make_mistake(forms[.Simplified].built[FIB_ENTRY], mistake), "%v: nothing to damage", mistake) do return

		if sound {
			found := compare_origins(forms[.Plain].built[FIB_ENTRY], forms[.Simplified].built[FIB_ENTRY])
			testing.expectf(t, (found == "") == (mistake == .None) && strings.contains(found, want_origins[mistake]), "%v: found in the origins %q", mistake, found)
		}

		pair := Two_Forms{forms = &forms}
		defer two_forms_destroy(&pair)
		memory: Avr_Memory
		defer x.m.backing_user = nil
		found := ""
		for n in 0 ..< 15 {
			stop := random_avr_call(&x, &memory)
			for i in 0 ..< 4 do set_r(&x, u8(22 + i), i == 0 ? u64(n) : 0) // so that it returns soon
			_, found = run_two_forms(&pair, &x.m, FIB_ENTRY, stop, 2000)
			if found != "" do break
		}
		testing.expectf(t, (found == "") == sound && strings.contains(found, want[mistake]), "%v: found %q", mistake, found)
		walk: Two_Forms_Walk
		found = walk_two_forms(&pair, &walk, FIB_ENTRY, 20, 50)
		testing.expectf(t, (found == "") == sound, "%v: found on random paths %q", mistake, found)
		if mistake == .None do testing.expect(t, walk.reached == walk.reachable && walk.reached > 5, fmt.tprint(walk))
	}
	free_all(context.temp_allocator)
}

// The plain form is at its step limit and the simplified one goes further, where it ends with an error.
@(test)
two_forms_find_a_wrong_end_behind_the_limit :: proc(t: ^testing.T) {
	x: Fixture
	defer fixture_destroy(&x)
	if !testing.expect(t, fixture_init_hex(&x, FIBSEQ_HEX)) do return
	forms: [Ssa_Version]Ssa_Functions
	defer for &form in forms do ssa_functions_destroy(&form)
	if !build_two(t, &x, FIB_ENTRY, &forms) do return
	pair := Two_Forms{forms = &forms}
	defer two_forms_destroy(&pair)
	memory: Avr_Memory
	defer x.m.backing_user = nil
	stop := random_avr_call(&x, &memory)
	for i in 0 ..< 4 do set_r(&x, u8(22 + i), 0)
	_, difference := two_forms_checks(&pair, FIB_ENTRY)
	testing.expect_value(t, difference, "")
	// A right one has the same end, whatever the limit.
	behind := 0
	for wrong in ([]bool{false, true}) {
		if wrong do for &b in forms[.Simplified].built[FIB_ENTRY].blocks do if b.term.kind == .Exit do b.term.kind = .None
		for limit in 1 ..< 200 {
			r, found := run_two_forms(&pair, &x.m, FIB_ENTRY, stop, limit)
			m := x.m
			m.regs = slice.clone(x.m.regs, context.temp_allocator)
			m.written = make(map[ir.Mem_Key]u8, context.temp_allocator)
			for key, v in x.m.written do m.written[key] = v
			alone := ssa.run(&x.store, &m, ssa_functions_lookup, &forms[.Simplified], FIB_ENTRY, stop, limit)
			testing.expectf(t, (found == "") == !(wrong && alone.end == .Bad_Form), "limit %d: %v, the simplified form %v, found %q", limit, r, alone, found)
			plain := ssa.run(&x.store, &m, ssa_functions_lookup, &forms[.Plain], FIB_ENTRY, stop, limit)
			if alone.end == .Bad_Form && plain.end == .Step_Limit do behind += 1
		}
	}
	testing.expect(t, behind > 0, "the limit is nowhere between the two")
	free_all(context.temp_allocator)
}

// Nothing may rest on an assumption.
@(test)
two_forms_find_a_basis :: proc(t: ^testing.T) {
	x: Fixture
	defer fixture_destroy(&x)
	fixture_init(&x, {enc_ri(LDI, 24, 5), 0x9508}) // ldi r24, 5; ret
	forms: [Ssa_Version]Ssa_Functions
	defer for &form in forms do ssa_functions_destroy(&form)
	if !build_two(t, &x, BASE, &forms) do return
	plain, simplified := forms[.Plain].built[BASE], forms[.Simplified].built[BASE]
	basis := facts.basis_of(&simplified.bases, {{key = facts.make_key(.Stack_Delta, facts.function(BASE)), source = .Heuristic}})
	for at in ([]^facts.Basis_Id{&simplified.uses[len(simplified.uses) - 1].basis, &simplified.places[1].basis, &simplified.meta[1].basis}) {
		at^ = basis
		_, difference := same_effects(plain, simplified, context.temp_allocator)
		testing.expectf(t, strings.contains(difference, "a basis"), "found %q", difference)
		at^ = 0
	}
	_, difference := same_effects(plain, simplified, context.temp_allocator)
	testing.expect_value(t, difference, "")
	free_all(context.temp_allocator)
}

// A constant must stay the same also where no run comes to.
@(test)
two_forms_compare_constants :: proc(t: ^testing.T) {
	x: Fixture
	defer fixture_destroy(&x)
	fixture_init(&x, {enc_ri(LDI, 24, 5), 0x9508}) // ldi r24, 5; ret
	forms: [Ssa_Version]Ssa_Functions
	defer for &form in forms do ssa_functions_destroy(&form)
	if !build_two(t, &x, BASE, &forms) do return
	plain, simplified := forms[.Plain].built[BASE], forms[.Simplified].built[BASE]
	_, difference := same_effects(plain, simplified, context.temp_allocator)
	testing.expect_value(t, difference, "")
	five, six := ssa.constant(simplified, 5, 8), ssa.constant(simplified, 6, 8)
	p, _ := ssa.find_place(simplified, .Write, BASE, 24)
	testing.expect_value(t, p.value, five)
	p.value = six
	_, difference = same_effects(plain, simplified, context.temp_allocator)
	testing.expectf(t, strings.contains(difference, "no longer the constant 0x5"), "found %q", difference)
	p.value = five
	for &arg in simplified.blocks[0].term.args do if arg == five do arg = six
	_, difference = same_effects(plain, simplified, context.temp_allocator)
	testing.expectf(t, strings.contains(difference, "no longer the constant 0x5"), "found %q", difference)
	free_all(context.temp_allocator)
}

// Both forms of the function at `entry`.
@(private = "file")
build_two :: proc(t: ^testing.T, x: ^Fixture, entry: u64, forms: ^[Ssa_Version]Ssa_Functions, rules := ~bit_set[simplify.Rule]{}) -> bool {
	fs: facts.Store
	facts.store_init(&fs)
	defer facts.store_destroy(&fs)
	entries := make(map[u64]bool, context.temp_allocator)
	rs: facts.Read_Set
	facts.read_set_init(&rs)
	fn := functions.build(&x.store, &fs, entry, entries, &rs)
	fn.reads = rs
	defer functions.function_destroy(&fn)
	for &form in forms {
		form.s = &x.store
		f, err := ssa.build(&x.store, &fn)
		form.built[entry] = f
		testing.expect_value(t, err.kind, ssa.Build_Error_Kind.None) or_return
	}
	_, ok := simplify_form(t, forms[.Simplified].built[entry], rules)
	return ok
}

// Damages the simplified form of the iterative Fibonacci function. False if there is nothing to damage.
@(private = "file")
make_mistake :: proc(f: ^ssa.Function, mistake: Mistake) -> bool {
	nth :: proc(f: ^ssa.Function, code: ir.Op_Code, n: int) -> ssa.Value_Id {
		n := n
		for b in f.blocks do for id in b.values do if v := f.values[id]; v.kind == .Op && v.code == code {
			if n == 0 do return id
			n -= 1
		}
		return ssa.NO_VALUE
	}
	// The origin of a value that has the same bits, from `offset` on, as a place of the same instruction. 0 if there is none.
	origin_at_place :: proc(f: ^ssa.Function, id: ssa.Value_Id, offset: u8) -> u32 {
		for i := f.meta[id].places; i != 0; i = f.places[i].next {
			p := f.places[i]
			if p.kind != .Write || p.offset != offset do continue
			for at := f.meta[id].origins; at != 0; at = f.origins[at].next {
				if o := f.origins[at]; o.addr == p.addr && o.site == p.site && o.offset == offset && o.bits == p.bits do return at
			}
		}
		return 0
	}
	sum := nth(f, .Add, 0) // the lowest of the four in the loop, or that of all
	place := &f.places[f.meta[sum].places]
	for mistake == .High_Place && place.offset != 8 && place.next != 0 do place = &f.places[place.next]
	if place.value != sum || (mistake == .High_Place && place.offset != 8) do return false
	branch, exit: ^ssa.Terminator
	for &b in f.blocks {
		if b.term.kind == .Branch && branch == nil do branch = &b.term
		if b.term.kind == .Exit do exit = &b.term
	}
	switch mistake {
	case .None:
	case .Place_Skipped:
		place.value, place.gone = ssa.NO_VALUE, .Unused
	case .Place_Offset:
		place.offset = 1
	case .Place_Value:
		place.value = nth(f, .Add, 1)
	case .Load_Removed:
		load := nth(f, .Load, 0)
		list := &f.blocks[f.values[load].block].values
		for id, i in list do if id == load {
			ordered_remove(list, i)
			return true
		}
		return false
	case .Store_Order:
		first, second := nth(f, .Store, 0), nth(f, .Store, 1)
		for &id in f.blocks[f.values[first].block].values {
			if id == first do id = second
			else if id == second do id = first
		}
	case .Store_Address:
		ssa.args(f, nth(f, .Store, 1))[1] = ssa.args(f, nth(f, .Store, 0))[1]
	case .Memory_Argument:
		ssa.args(f, nth(f, .Load, 1))[0] = ssa.args(f, nth(f, .Store, 0))[0]
	case .Exit_Argument:
		for &arg in exit.args do if v := f.values[arg]; v.kind == .Phi && v.bits == 8 {
			arg = nth(f, .Load, 0)
			return true
		}
		return false
	case .Phi_Constant:
		for b in f.blocks do for phi in b.phis do for &arg in ssa.args(f, phi) do if v := f.values[arg]; v.kind == .Const {
			arg = ssa.constant(f, v.imm + 1, v.bits)
			return true
		}
		return false
	case .Condition:
		branch.args[0] = ssa.constant(f, 1, 1)
	case .Edges:
		branch.succs[0], branch.succs[1] = branch.succs[1], branch.succs[0]
	case .Through:
		exit.through = exit.addr
	case .Effect_Site:
		f.values[nth(f, .Store, 0)].site = exit.addr
	case .Place_Site:
		place.site = exit.addr
	case .Origin_Moved:
		other := nth(f, .Add, 1)
		if f.meta[sum].origins == 0 || other == ssa.NO_VALUE do return false
		f.meta[sum].origins, f.meta[other].origins = f.meta[other].origins, f.meta[sum].origins
	case .Origin_Lost:
		if f.meta[ssa.NO_VALUE].origins == 0 do return false
		f.meta[ssa.NO_VALUE].origins = f.origins[f.meta[ssa.NO_VALUE].origins].next
	case .Origin_Site:
		origin := origin_at_place(f, sum, 0)
		if origin == 0 do return false
		right := f.origins[origin]
		right.next = f.meta[ssa.NO_VALUE].origins
		f.meta[ssa.NO_VALUE].origins = u32(len(f.origins))
		append(&f.origins, right)
		f.origins[origin].site = exit.addr
	case .Origin_Above:
		origin := origin_at_place(f, sum, 0)
		if origin == 0 do return false
		f.origins[origin].offset += 1
	case .Origin_Below:
		origin := origin_at_place(f, sum, 8)
		if origin == 0 do return false
		f.origins[origin].offset -= 1
	case .Unequal_Value:
		id := nth(f, .Or, 0)
		return ssa.replace(f, id, ssa.args(f, id)[1]) == .None
	case .High_Place:
		place.offset -= 1
	case .Unequal_Hidden:
		// The second byte of a comparison is 0, for the flag of both.
		id := ssa.args(f, nth(f, .And, 0))[0]
		return f.meta[id].places == 0 && ssa.replace(f, id, ssa.constant(f, 1, 1)) == .None
	}
	return true
}
