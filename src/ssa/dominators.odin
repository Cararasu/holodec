package ssa

import "core:mem"
import "core:slice"

// Which block is on every way from the first block to which other one. The algorithm is that of Cooper,
// Harvey and Kennedy, "A Simple, Fast Dominance Algorithm". Nothing here recurses.
//
// Blocks are numbered by their rank, their place in reverse postorder from 1 on.
Dominators :: struct {
	rank:  []u32, // per block, 0 if it cannot be reached
	first: []u32, // per rank, from 1 on. The blocks that r dominates are those with a `first` in
	size:  []u32, // [first[r], first[r] + size[r])
}

// The edges must be in order. Allocates with context.allocator, and only an arena can do without `dominators_destroy`. After an
// error there is nothing to free.
find_dominators :: proc(f: ^Function) -> (d: Dominators, err: mem.Allocator_Error) #optional_allocator_error {
	ok := false
	defer if !ok do dominators_destroy(&d)
	order := reverse_postorder(f) or_return
	defer delete(order)
	n := u32(len(order))
	d.rank = make([]u32, len(f.blocks)) or_return
	for b, i in order do d.rank[b] = u32(i) + 1

	// The closest dominator of each, as ranks, 0 as long as it is not known. It has the lower rank.
	above := make([]u32, n + 1) or_return
	defer delete(above)
	above[1] = 1
	// Per rank, those of its predecessors, the highest first, which mostly is the deepest. If every block
	// of a long chain can go to one exit, any other order would walk up the whole chain for each. That still
	// happens, so the time is quadratic, if a side block shares that exit (32000 blocks take 1.2 s), and
	// in a ladder of irreducible loops.
	preds := make([][dynamic]u32, n + 1) or_return
	defer {
		for list in preds do delete(list)
		delete(preds)
	}
	for b, i in order do preds[i + 1] = make([dynamic]u32, 0, len(f.blocks[b].preds)) or_return // room for all
	#reverse for b, i in order {
		for to in f.blocks[b].term.succs do append(&preds[d.rank[to]], u32(i) + 1)
	}
	for changed := true; changed; {
		changed = false
		for r in 2 ..= n {
			best: u32
			for p in preds[r] {
				q := p
				if above[q] == 0 do continue
				if best == 0 do best = q
				for q != best {
					if q > best do q = above[q]
					else do best = above[best]
				}
			}
			if above[r] != best {
				above[r] = best
				changed = true
			}
		}
	}

	// Numbers for the tree, so that a question takes no walk: every subtree is one range.
	d.first = make([]u32, n + 1) or_return
	d.size = make([]u32, n + 1) or_return
	next := make([]u32, n + 1) or_return
	defer delete(next)
	slice.fill(d.size, 1)
	for r := n; r > 1; r -= 1 do d.size[above[r]] += d.size[r]
	d.first[1] = 1
	next[1] = 2
	for r in 2 ..= n {
		d.first[r] = next[above[r]]
		next[above[r]] += d.size[r]
		next[r] = d.first[r] + 1
	}
	ok = true
	return
}

// `allocator` is the one it was made with.
dominators_destroy :: proc(d: ^Dominators, allocator := context.allocator) {
	delete(d.rank, allocator)
	delete(d.first, allocator)
	delete(d.size, allocator)
	d^ = {}
}

// Whether every way from the first block to `b`, which must be reachable, goes through `a`. No if `a`
// cannot be reached: its range is only the number 0, which no reachable block has.
dominates :: proc(d: ^Dominators, a, b: Block_Id) -> bool {
	x, y := d.rank[a], d.rank[b]
	return d.first[x] <= d.first[y] && d.first[y] < d.first[x] + d.size[x]
}

is_reachable :: proc(d: ^Dominators, b: Block_Id) -> bool {
	return d.rank[b] != 0
}

// The edges that every way from the first block to `b`, which must be reachable, goes through, the last one
// first. That the block an edge comes from is on every way is not enough: its other side can lead to `b`, too,
// even by another edge between the same two blocks.
// Allocates with context.allocator, and nothing is freed.
dominating_edges :: proc(f: ^Function, d: ^Dominators, b: Block_Id) -> []Pred {
	Edge :: struct {
		rank: u32, // of the block it goes to
		from: Pred,
	}
	edges := make([dynamic]Edge)
	for to in 0 ..< len(f.blocks) {
		if !is_reachable(d, Block_Id(to)) || !dominates(d, Block_Id(to), b) do continue
		// The one edge into `to` that does not come from behind it. One from behind can only be taken after it.
		only: Pred
		n := 0
		for p in f.blocks[to].preds {
			if !is_reachable(d, p.block) || dominates(d, Block_Id(to), p.block) do continue
			only = p
			n += 1
		}
		if n == 1 do append(&edges, Edge{d.rank[to], only})
	}
	// Blocks that dominate the same one also dominate each other, those with the lower rank the others.
	slice.sort_by(edges[:], proc(x, y: Edge) -> bool { return x.rank > y.rank })
	list := make([]Pred, len(edges))
	for e, i in edges do list[i] = e.from
	return list
}

// The blocks that can be reached from the first one. Allocated with context.allocator.
@(private)
reverse_postorder :: proc(f: ^Function) -> (order: [dynamic]Block_Id, err: mem.Allocator_Error) #optional_allocator_error {
	Frame :: struct {
		block: Block_Id,
		next:  int,
	}
	// There is room for all, as each block is in the two lists only once.
	seen := make([]bool, len(f.blocks)) or_return
	defer delete(seen)
	stack := make([dynamic]Frame, 0, len(f.blocks)) or_return
	defer delete(stack)
	order = make([dynamic]Block_Id, 0, len(f.blocks)) or_return
	append(&stack, Frame{})
	seen[0] = true
	for len(stack) > 0 {
		top := &stack[len(stack) - 1]
		succs := f.blocks[top.block].term.succs[:]
		if top.next == len(succs) {
			append(&order, top.block)
			pop(&stack)
			continue
		}
		to := succs[top.next]
		top.next += 1
		if seen[to] do continue
		seen[to] = true
		append(&stack, Frame{block = to})
	}
	slice.reverse(order[:])
	return
}
