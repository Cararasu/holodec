package functions

import "core:slice"

// One call or tail call. The ends are indices in Program.list.
Edge :: struct {
	from, to: u32,
	site:     u64,  // address of the call or jump instruction
	tail:     bool,
}

// A strongly connected component: functions that can all reach each other through calls, or a
// single function.
Scc :: struct {
	first, count: u32,  // Graph.members[first:][:count]
	recursive:    bool, // more than one member, or a function that calls itself
}

// The call graph of a Program. The indices stay valid until the list changes, but rebuilding
// a function in place can change its calls: then the edges and SCCs are out of date.
Graph :: struct {
	edges:   [dynamic]Edge, // sorted by (from, to, site, tail)
	first:   [dynamic]u32,  // edges of function i: edges[first[i]:first[i + 1]]
	scc_of:  [dynamic]u32,  // per function, index in sccs
	sccs:    [dynamic]Scc,  // bottom-up: every SCC comes after the SCCs it calls
	members: [dynamic]u32,  // function indices by SCC; each SCC's part is sorted by entry
}

graph_destroy :: proc(g: ^Graph) {
	delete(g.edges)
	delete(g.first)
	delete(g.scc_of)
	delete(g.sccs)
	delete(g.members)
	g^ = {}
}

// The edges of function `fn`, a slice of g.edges.
callees :: proc(g: ^Graph, fn: u32) -> []Edge {
	return g.edges[g.first[fn]:g.first[fn + 1]]
}

// The functions in `scc`, a slice of g.members.
scc_members :: proc(g: ^Graph, scc: Scc) -> []u32 {
	return g.members[scc.first:][:scc.count]
}

// The numbering depends only on the entries and calls in `p`.
//
// A call whose target is no function in `p` gets no edge; it stays in Function.calls. That
// happens when a function was built after discovery and the facts changed in between: it then
// reaches a call that discovery has not seen yet. The graph is complete again once discovery
// has run and the new function is in the list.
// So a missing edge proves nothing. The graph gives only the order and the grouping: whether a
// function returns must be decided from Function.calls and the No_Return answers, never from
// `callees`.
// Scratch goes to context.temp_allocator and is not freed here: the caller frees it.
graph_build :: proc(p: ^Program, allocator := context.allocator) -> (g: Graph) {
	n := len(p.list)
	g.edges = make([dynamic]Edge, allocator)
	g.first = make([dynamic]u32, 0, n + 1, allocator)
	g.scc_of = make([dynamic]u32, n, allocator)
	g.sccs = make([dynamic]Scc, 0, n, allocator)
	g.members = make([dynamic]u32, 0, n, allocator)

	append(&g.first, 0)
	for f, fn in p.list {
		start := len(g.edges)
		for c in f.calls {
			to := p.index[c.target] or_continue
			append(&g.edges, Edge{from = u32(fn), to = u32(to), site = c.site, tail = c.tail})
		}
		slice.sort_by(g.edges[start:], proc(a, b: Edge) -> bool {
			if a.to != b.to do return a.to < b.to
			if a.site != b.site do return a.site < b.site
			return !a.tail && b.tail
		})
		append(&g.first, u32(len(g.edges)))
	}
	find_sccs(&g)
	return
}

// Tarjan's algorithm, which finishes an SCC only after all SCCs it reaches. It keeps its own
// stack, because a call chain can be as long as the program has functions.
@(private = "file")
find_sccs :: proc(g: ^Graph) {
	UNASSIGNED :: max(u32)
	Walk :: struct {
		number: []u32,        // order of the first visit, from 1; 0 = not visited
		low:    []u32,        // lowest number known to be in the same SCC
		next:   []u32,        // next edge to follow
		path:   [dynamic]u32, // functions whose edges are being followed, caller first
		open:   [dynamic]u32, // visited functions without an SCC yet, by number
		count:  u32,
	}
	visit :: proc(w: ^Walk, g: ^Graph, fn: u32) {
		w.count += 1
		w.number[fn] = w.count
		w.low[fn] = w.count
		w.next[fn] = g.first[fn]
		append(&w.path, fn)
		append(&w.open, fn)
	}

	n := len(g.scc_of)
	w := Walk{
		number = make([]u32, n, context.temp_allocator),
		low    = make([]u32, n, context.temp_allocator),
		next   = make([]u32, n, context.temp_allocator),
		path   = make([dynamic]u32, 0, n, context.temp_allocator),
		open   = make([dynamic]u32, 0, n, context.temp_allocator),
	}
	for &scc in g.scc_of do scc = UNASSIGNED

	for root in 0 ..< u32(n) {
		if w.number[root] != 0 do continue
		visit(&w, g, root)
		for len(w.path) > 0 {
			fn := w.path[len(w.path) - 1]
			if w.next[fn] < g.first[fn + 1] {
				to := g.edges[w.next[fn]].to
				w.next[fn] += 1
				if w.number[to] == 0 {
					visit(&w, g, to)
				} else if g.scc_of[to] == UNASSIGNED {
					w.low[fn] = min(w.low[fn], w.number[to])
				}
				continue
			}

			pop(&w.path)
			if len(w.path) > 0 {
				caller := w.path[len(w.path) - 1]
				w.low[caller] = min(w.low[caller], w.low[fn])
			}
			if w.low[fn] != w.number[fn] do continue

			// `fn` was the first of its SCC to be visited; the others follow it in w.open.
			scc := Scc{first = u32(len(g.members))}
			for {
				member := pop(&w.open)
				g.scc_of[member] = u32(len(g.sccs))
				append(&g.members, member)
				if member == fn do break
			}
			scc.count = u32(len(g.members)) - scc.first
			slice.sort(scc_members(g, scc)) // p.list is sorted by entry, so indices are too
			scc.recursive = scc.count > 1
			for e in callees(g, fn) do if e.to == fn do scc.recursive = true
			append(&g.sccs, scc)
		}
	}
}
