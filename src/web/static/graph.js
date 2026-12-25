// Where the blocks of a graph go by themselves, and what the lines between them look like. Only numbers: the
// same sizes and edges always give the same picture. drawing.js makes the elements.
//
// Each block is in a row below all blocks that lead to it, not counting edges that go back. A line that passes
// a row has a place of its own there, a "bend", so that it does not run through a block.

const GAP = 44;          // between blocks beside each other
const LINE_GAP = 16;     // between a line and what is beside it
const ROW_GAP = 48;
const TURN = 20;         // how far a line that goes back leaves the blocks
const PASSES = 15;       // the last one goes down
const BENDS_MAX = 20000; // in all; the longest lines have none (null) then, and may run through blocks

// `boxes`: w, h. `edges`: from, to as indices of boxes. Box 0 is the entry. Gives x and y of each box, where x is 0 in
// the middle of the entry, and the line of each edge for lineOf: its bends from its start to its end, and how far down it has
// to go before it can turn (low).
export function arrange(boxes, edges) {
	if (boxes.length === 0) return {boxes: [], edges: []};
	const {row, back} = findRows(boxes.length, edges);
	const nodes = boxes.map((box, i) => ({w: box.w, h: box.h, row: row[i], above: [], below: [], beside: null}));

	const span = i => Math.abs(row[edges[i].to] - row[edges[i].from]);
	const bends = edges.map(() => []);
	let count = 0;
	for (const i of edges.map((_, i) => i).sort((a, b) => span(a) - span(b) || a - b)) {
		const {from, to} = edges[i];
		const [top, bottom] = back[i] ? [row[to], row[from]] : [row[from] + 1, row[to] - 1];
		count += bottom - top + 1;
		if (count > BENDS_MAX) {
			bends[i] = null;
			continue;
		}
		let last = back[i] ? null : nodes[from];
		const join = node => {
			if (last) {
				last.below.push(node);
				node.above.push(last);
			}
			last = node;
		};
		for (let r = top; r <= bottom; r++) {
			const bend = {w: 0, h: 0, row: r, above: [], below: [], beside: null};
			bends[i].push(bend);
			nodes.push(bend);
			join(bend);
		}
		if (back[i]) {
			bends[i].at(-1).beside = nodes[from];
			bends[i][0].beside = nodes[to];
			bends[i].reverse();
		} else join(nodes[to]);
	}

	const rows = [];
	for (const node of nodes) (rows[node.row] ??= []).push(node);
	setAcross(rows);
	let y = 0;
	for (const nodesHere of rows) {
		const h = Math.max(...nodesHere.map(node => node.h));
		for (const node of nodesHere) Object.assign(node, {y, bottom: y + h});
		y += h + ROW_GAP + Math.min(nodesHere.length * 3, 60);
	}
	const middle = nodes[0].x;
	for (const node of nodes) node.x = Math.round(node.x - middle);
	// How far down a line from this box has to go before it can turn: below its row, or, if it goes back, only below
	// what is between the box and its first bend.
	const lowOf = i => {
		const box = nodes[edges[i].from];
		if (!back[i] || !bends[i]) return box.bottom;
		const [left, right] = [box.x, bends[i][0].x].sort((a, b) => a - b);
		return box.y + Math.max(...rows[box.row].filter(node => node.x + node.w / 2 >= left && node.x - node.w / 2 <= right).map(node => node.h));
	};
	return {
		boxes: boxes.map((box, i) => ({x: Math.round(nodes[i].x - box.w / 2), y: nodes[i].y})),
		edges: edges.map((_, i) => ({back: back[i], low: lowOf(i), bends: bends[i]?.map(({x, y, bottom}) => ({x, y, bottom})) ?? null})),
	};
}

// The row of each box is the longest way to it. An edge goes back if it leads to a box on the way from the entry
// to where it starts.
function findRows(count, edges) {
	const out = Array.from({length: count}, () => []);
	edges.forEach((edge, i) => out[edge.from].push(i));
	const back = edges.map(() => false);
	const seen = new Array(count).fill(0); // 1: on the way, 2: done
	const done = [];
	for (let root = 0; root < count; root++) {
		if (seen[root]) continue;
		seen[root] = 1;
		const way = [[root, 0]];
		while (way.length > 0) {
			const step = way.at(-1);
			const i = out[step[0]][step[1]++];
			if (i === undefined) {
				seen[step[0]] = 2;
				done.push(step[0]);
				way.pop();
			} else if (seen[edges[i].to] === 1) back[i] = true;
			else if (seen[edges[i].to] === 0) {
				seen[edges[i].to] = 1;
				way.push([edges[i].to, 0]);
			}
		}
	}
	const row = new Array(count).fill(0);
	for (const from of done.reverse()) {
		for (const i of out[from]) if (!back[i]) row[edges[i].to] = Math.max(row[edges[i].to], row[from] + 1);
	}
	return {row, back};
}

// Order and x of the nodes: each one wants to be in the middle of what it is joined to. Down and up again, a few times.
function setAcross(rows) {
	for (const row of rows) spread(row, row.map(() => 0));
	for (let pass = 0; pass < PASSES; pass++) {
		const down = pass % 2 === 0;
		const last = pass >= PASSES - 4; // the order stays, only the places get better
		for (const row of down ? rows : rows.toReversed()) {
			const want = new Map(row.map(node => {
				let joined = down ? node.above : node.below;
				// Lines go straight down as far as they can, or they would have a small step at each row.
				if (last) joined = node.w === 0 && node.above.length > 0 ? node.above : [...node.above, ...node.below];
				if (node.beside && (last ? node.above : joined).length === 0) return [node, node.beside.x + node.beside.w / 2 + LINE_GAP];
				return [node, joined.length === 0 ? node.x : joined.reduce((sum, other) => sum + other.x, 0) / joined.length];
			}));
			if (!last) row.sort((a, b) => want.get(a) - want.get(b));
			spread(row, row.map(node => want.get(node)));
		}
	}
}

// Puts the nodes of a row as near as possible to where they want to be, in this order and without overlapping.
// Neighbours that would overlap become a group, which goes to the middle of what its members want.
function spread(row, want) {
	const groups = [];
	let offset = 0;
	row.forEach((node, i) => {
		if (i > 0) offset += (row[i - 1].w + node.w) / 2 + (row[i - 1].w && node.w ? GAP : LINE_GAP);
		const weight = node.w ? 1 : 2; // lines are straight rather than boxes centred
		let group = {sum: (want[i] - offset) * weight, weight, members: [[node, offset]]};
		while (groups.length > 0 && groups.at(-1).sum / groups.at(-1).weight >= group.sum / group.weight) {
			const before = groups.pop();
			for (const member of group.members) before.members.push(member);
			group = {sum: before.sum + group.sum, weight: before.weight + group.weight, members: before.members};
		}
		groups.push(group);
	});
	for (const group of groups) for (const [node, at] of group.members) node.x = group.sum / group.weight + at;
}

// The line of an edge as the text of an SVG path, from x, y at the lower edge of one box to those at the upper edge of
// another. The third one is from arrange, or has null as bends, also if one of the boxes was moved: then the line goes straight
// there, or by way of `side`, the x of a line up, if the end is not below the start.
export function lineOf(start, end, {bends, back, low}, side) {
	if (!bends) {
		back = side !== null;
		bends = back ? [{x: side, y: end.y, bottom: start.y}] : [];
		low = start.y;
	}
	let d = `M${start.x} ${start.y}`;
	let {x, y} = start;
	const straight = to => {
		if (to !== y) d += `V${to}`;
		y = to;
	};
	const bow = (toX, toY, c1, c2) => {
		d += toX === x && c1 > 0 === c2 < 0 ? `V${toY}` : `C${x} ${y + c1} ${toX} ${toY + c2} ${toX} ${toY}`;
		x = toX;
		y = toY;
	};
	const on = (toX, toY) => bow(toX, toY, (toY - y) / 2, (y - toY) / 2);
	const down = (toX, toY) => bow(toX, toY, Math.max((toY - y) / 2, TURN), Math.min((y - toY) / 2, -TURN));
	if (!back) {
		if (bends.length > 0 || end.y > low) straight(low);
		for (const bend of bends) {
			on(bend.x, bend.y);
			straight(bend.bottom);
		}
		down(end.x, end.y);
	} else {
		bends.forEach((bend, i) => {
			if (i === 0) {
				straight(low);
				bow(bend.x, y, TURN * 1.4, TURN * 1.4);
			}
			else on(bend.x, bend.bottom);
			straight(bend.y);
		});
		bow(end.x, end.y, -TURN * 1.4, -TURN * 1.4);
	}
	return d;
}
