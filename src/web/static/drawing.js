// A function as a graph: boxes that can be moved, and lines between them. graph.js says where they go by themselves,
// moves.js where the user has put them.

import {byId, el} from "./dom.js";
import {functionHash, link, short} from "./place.js";
import {codeLink, instructionRow, whatNext} from "./code.js";
import {arrange, lineOf} from "./graph.js";
import {move, problemOf, reset} from "./moves.js";

const FAR = 1000000;   // the largest coordinate that can be saved
const MARGIN = 30;     // around everything
const FOOT = 70;       // below it, where the note can be
const THRESHOLD = 4;   // pixels that the pointer may move in a click
const STEP = 10;       // of the arrow keys
const ZOOMS = [0.25, 0.35, 0.5, 0.7, 0.85, 1, 1.2, 1.5];
const HEAD = 7;        // the length of an arrow head

const code = byId("code");
let shown = null; // the graph on the page: f, p (from moves.js), boxes, boxAt (by address), edges, plane, origin, ends
let zoom = 1;
let drag = null;  // the pointer that is down: what it moves, from where. `moving`: it is no click any more
let dropped = Promise.resolve();

export const isGraph = () => shown !== null && shown.root.isConnected;

// Resolves when nothing is being dragged, as the elements must stay there meanwhile.
export const whenDropped = () => dropped;

// --- elements ---------------------------------------------------------------------------

// `p`: what `take` has given. Call showGraph when what it gives is in the page.
export function drawGraph(f, blocks, p) {
	const boxes = blocks.map(block => {
		const grip = el("button", "grip", short(block.start));
		grip.type = "button";
		grip.title = "Drag to move the block, or use the arrow keys, with Shift for small steps";
		grip.setAttribute("aria-label", `Block ${short(block.start)}`);
		const node = el("section", "box", el("h3", "", grip), block.run.map((instr, i) => instructionRow(instr, block, i)));
		node.dataset.block = block.start;
		return {block, node, edges: []};
	});
	const boxAt = new Map(boxes.map(box => [box.block.start, box]));
	const isDrawn = edge => !edge.tail_call && boxAt.has(edge.target);
	for (const {block, node} of boxes) {
		const rest = whatNext(block, codeLink, isDrawn);
		if (rest.length > 0) node.append(el("p", "next", rest));
	}

	const svg = byId("lines").cloneNode();
	svg.removeAttribute("id");
	svg.removeAttribute("hidden");
	const make = (tag, parent) => parent.appendChild(document.createElementNS(svg.namespaceURI, tag));
	const edges = [];
	for (const box of boxes) {
		for (const {kind, target} of box.block.edges.filter(isDrawn)) {
			const group = make("g", svg);
			Object.assign(group.dataset, {from: box.block.start, to: target, kind});
			const edge = {from: box, to: boxAt.get(target), group, line: make("path", group), head: make("path", group)};
			edge.head.setAttribute("class", "head");
			edges.push(edge);
			edge.from.edges.push(edge);
			if (edge.to !== edge.from) edge.to.edges.push(edge);
		}
	}
	const plane = el("div", "plane", svg, boxes.map(box => box.node));
	const root = el("div", "graph", plane);
	root.addEventListener("pointerdown", startDrag);
	root.addEventListener("keydown", moveByKey);
	shown = {f, p, boxes, boxAt, edges, plane, root, origin: null};
	return [root];
}

// Puts everything in its place. The sizes of the boxes are known only now.
export function showGraph() {
	for (const box of shown.boxes) {
		box.w = box.node.offsetWidth;
		box.h = box.node.offsetHeight;
	}
	const entry = shown.boxAt.get(shown.f.entry) ?? shown.boxes[0];
	const order = [entry, ...shown.boxes.filter(box => box !== entry)]; // arrange needs the entry first
	const index = new Map(order.map((box, i) => [box, i]));
	const auto = arrange(order, shown.edges.map(({from, to}) => ({from: index.get(from), to: index.get(to)})));
	order.forEach((box, i) => box.auto = auto.boxes[i]);
	shown.edges.forEach((edge, i) => Object.assign(edge, auto.edges[i]));
	placeAll();
	fit(true);
	showNote();
}

function placeAll() {
	for (const box of shown.boxes) {
		const moved = shown.p.moved.get(box.block.start);
		box.moved = moved !== undefined;
		put(box, moved ?? box.auto);
	}
	drawEdges(shown.boxes);
}

function put(box, {x, y}) {
	box.x = x;
	box.y = y;
	box.node.style.transform = `translate(${x}px, ${y}px)`;
}

// Where a line from or to a moved box goes up, if the end is not below the start: between the boxes, or else to the
// right of both. Null if it goes down.
function sideOf({from, to}) {
	if (to.y >= from.y + from.h) return null;
	const [left, right] = from.x < to.x ? [from, to] : [to, from];
	const end = left.x + left.w;
	return right.x - end >= 20 ? Math.round((end + right.x) / 2) : Math.max(end, right.x + right.w) + 24;
}

// The lines at these boxes. Where they start and end is in the order of where they lead to.
function drawEdges(boxes) {
	const edges = new Set();
	for (const box of boxes) {
		const out = [], into = [];
		const middle = box.x + box.w / 2;
		const right = box.x + box.w;
		for (const edge of box.edges) {
			edges.add(edge);
			const bends = edge.from.moved || edge.to.moved ? null : edge.bends;
			const side = bends ? null : sideOf(edge);
			if (edge.from === box) out.push([edge, bends?.[0]?.x ?? side ?? edge.to.x + edge.to.w / 2]);
			if (edge.to === box) into.push([edge, bends?.at(-1)?.x ?? side ?? edge.from.x + edge.from.w / 2]);
		}
		const spread = (ends, name, widest) => {
			const step = Math.min(widest, (right - box.x) / (ends.length + 1));
			ends.sort((a, b) => a[1] === b[1] ? 0 : a[1] - b[1]);
			ends.forEach(([edge], i) => edge[name] = Math.round(middle + (i - (ends.length - 1) / 2) * step));
		};
		spread(out, "startX", box.w / 3);
		spread(into, "endX", 18);
	}
	for (const edge of edges) {
		const {from, to, startX, endX} = edge;
		if (startX === undefined || endX === undefined) continue; // comes with the box at the other end
		const line = from.moved || to.moved ? {bends: null} : edge;
		edge.line.setAttribute("d", lineOf({x: startX, y: from.y + from.h}, {x: endX, y: to.y - HEAD}, line, sideOf(edge)));
		edge.head.setAttribute("d", `M${endX} ${to.y}l-5 ${-HEAD - 2}h10z`);
	}
}

// Makes the area large enough to scroll to everything. What is on the screen stays there, unless all is drawn
// anew: then it comes to the middle, if there is room.
function fit(anew = false) {
	const {boxes, edges, plane, root} = shown;
	let left = 0, top = 0, right = 0, bottom = 0;
	const reach = (x0, y0, x1, y1) => {
		left = Math.min(left, x0);
		top = Math.min(top, y0);
		right = Math.max(right, x1);
		bottom = Math.max(bottom, y1);
	};
	for (const {x, y, w, h} of boxes) reach(x, y, x + w, y + h);
	for (const {from, to, bends} of edges) {
		if (from.moved || to.moved || !bends) continue;
		for (const {x, y, bottom: end} of bends) reach(x, y, x, end);
	}
	// Too wide for the window: make room to have the entry, which is around x = 0, in the middle all the same.
	const half = (code.clientWidth / 2 - MARGIN) / zoom;
	if (right - left > 2 * half) reach(-half, 0, half, 0);
	const width = (right - left) * zoom;
	const before = shown.origin;
	const origin = {
		x: Math.ceil(Math.max(MARGIN - left * zoom, anew ? (code.clientWidth - width) / 2 - left * zoom : before.x)),
		y: Math.ceil(Math.max(MARGIN - top * zoom, anew ? 0 : before.y)),
	};
	shown.origin = origin;
	plane.style.transform = `translate(${origin.x}px, ${origin.y}px) scale(${zoom})`;
	root.style.width = `${Math.ceil(origin.x + right * zoom + MARGIN)}px`;
	root.style.height = `${Math.ceil(origin.y + bottom * zoom + FOOT)}px`;
	if (!anew) code.scrollBy(origin.x - before.x, origin.y - before.y);
}

// --- what is on the screen --------------------------------------------------------------

// The point of the graph in the middle of the window, and how large it is, for going back to it.
export function getView() {
	const {x, y} = shown.origin;
	return {x: (code.scrollLeft + code.clientWidth / 2 - x) / zoom, y: (code.scrollTop + code.clientHeight / 2 - y) / zoom, zoom};
}

export function setView(view) {
	if (view.zoom !== zoom) {
		zoom = view.zoom;
		fit(true);
	}
	const {x, y} = shown.origin;
	code.scrollTo(view.x * zoom + x - code.clientWidth / 2, view.y * zoom + y - code.clientHeight / 2);
	showZoom();
}

// The part of an element that is in the window. A window that is too low for the page shows only some of it.
export function inSight(element) {
	const {top, bottom, left, right} = element.getBoundingClientRect();
	return {top: Math.max(top, 0), bottom: Math.min(bottom, innerHeight), left, right};
}

// Scrolls to a row, if it is not in sight. `anew`: nobody has scrolled yet, so its block may as well be in the middle.
export function reveal(row, anew) {
	const area = inSight(code);
	let {left, right, top, bottom} = row.getBoundingClientRect();
	if (anew) code.scrollLeft += (left + right - area.left - area.right) / 2;
	({left, right, top, bottom} = row.getBoundingClientRect());
	if (top < area.top || bottom > area.bottom || left < area.left || right > area.right) row.scrollIntoView({block: "center", inline: "center"});
}

function recentre() {
	const view = getView();
	fit(true);
	setView(view);
}

function showZoom() {
	byId("zoom").textContent = `${Math.round(zoom * 100)}%`;
	byId("smaller").disabled = zoom === ZOOMS[0];
	byId("larger").disabled = zoom === ZOOMS.at(-1);
}

function setZoom(to) {
	if (isGraph()) setView({...getView(), zoom: to});
}

// Where the block of a row goes, as text with links.
export function nextOf(row) {
	const {f, boxAt} = shown;
	const {block} = boxAt.get(row.closest(".box").dataset.block);
	const target = to => boxAt.has(to) ? link(functionHash(f.entry, to), to) : codeLink(to);
	return el("p", "", `Block ${short(block.start)}: `, whatNext(block, target), ".");
}

function showNote() {
	const {p} = shown;
	const problem = problemOf(p);
	const note = byId("note");
	const parts = problem ? [el("span", "warn", p.again || p.busy ? `Positions are not saved yet: ${problem}. Trying again.` : `Positions are not saved: ${problem}.`)]
		: p.memory ? ["Positions last as long as the program runs. ", el("code", "", "holodec FILE -save"), " makes a project that keeps them.", p.note && ` Not in the project: ${p.note}.`]
		: [];
	const next = el("span", "", parts);
	if (next.textContent !== note.textContent) note.replaceChildren(...parts.length > 0 ? [next] : []); // or screen readers would read it again
	byId("reset").disabled = p.moved.size === 0 || Boolean(p.unknown);
	showZoom();
}

// Something about these positions has changed, not always here.
export function followMoves(p) {
	if (!isGraph() || shown.p !== p) return;
	if (!drag?.moving) {
		placeAll();
		fit();
	}
	showNote();
}

// --- moving -----------------------------------------------------------------------------

// A mouse can take a box anywhere, and the background to scroll. Fingers and pens scroll by themselves, so for them
// only the heading of a box moves it.
function startDrag(e) {
	if (drag || e.button !== 0) return;
	const node = e.target.closest(".box");
	const mouse = e.pointerType === "mouse";
	if (!(node ? mouse || e.target.closest(".grip") : mouse)) return;
	const box = node && shown.boxAt.get(node.dataset.block);
	drag = {
		id: e.pointerId, box, moving: false, x: e.clientX, y: e.clientY, startX: e.clientX, startY: e.clientY,
		left: code.scrollLeft, top: code.scrollTop, from: box && {x: box.x, y: box.y, moved: box.moved},
	};
}

function follow() {
	const {box, from, x, y, startX, startY, left, top} = drag;
	if (!box) return code.scrollTo(left + startX - x, top + startY - y);
	box.moved = true;
	// The page can have been scrolled meanwhile.
	put(box, place(from.x + (x - startX + code.scrollLeft - left) / zoom, from.y + (y - startY + code.scrollTop - top) / zoom));
	drawEdges(new Set([box, ...box.edges.flatMap(edge => [edge.from, edge.to])]));
}

const clamp = n => Math.min(Math.max(Math.round(n), -FAR), FAR);
const place = (x, y) => ({x: clamp(x), y: clamp(y)});

document.addEventListener("pointermove", e => {
	if (e.pointerId !== drag?.id) return;
	drag.x = e.clientX;
	drag.y = e.clientY;
	if (!drag.moving) {
		const taker = drag.box?.node ?? shown.root;
		if (e.buttons === 0 || !taker.isConnected) return drag = null; // let go outside the window, or drawn anew
		if (Math.hypot(drag.x - drag.startX, drag.y - drag.startY) < THRESHOLD) return;
		drag.moving = true;
		dropped = new Promise(done => drag.done = done);
		// Not earlier, or a click would be one on the box and not on the row.
		taker.setPointerCapture(e.pointerId);
		taker.classList.add("moving");
		drag.taker = taker;
	}
	follow();
});

code.addEventListener("scroll", () => drag?.moving && drag.box && follow(), {passive: true});

function endDrag(e) {
	if (e.pointerId !== drag?.id || e.type === "lostpointercapture" && e.target !== drag.taker) return;
	const {box, from, moving, taker, done} = drag;
	const kept = e.type !== "pointercancel";
	drag = null;
	if (!moving) return;
	taker.classList.remove("moving");
	// The click that comes now selects nothing.
	const noClick = event => event.stopPropagation();
	taker.addEventListener("click", noClick, {capture: true});
	setTimeout(() => taker.removeEventListener("click", noClick, {capture: true}));
	if (box && kept && (box.x !== from.x || box.y !== from.y)) {
		move(shown.p, box.block.start, {x: box.x, y: box.y});
		box.node.querySelector(".grip").focus({preventScroll: true});
	} else if (box) followMoves(shown.p);
	done();
}
for (const type of ["pointerup", "pointercancel", "lostpointercapture"]) document.addEventListener(type, endDrag);

const ARROWS = {ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1]};

function moveByKey(e) {
	const node = e.target.closest(".grip")?.closest(".box");
	if (!node || !(e.key in ARROWS) || e.ctrlKey || e.altKey || e.metaKey) return;
	e.preventDefault();
	if (drag) return;
	const box = shown.boxAt.get(node.dataset.block);
	const [x, y] = ARROWS[e.key].map(n => n * (e.shiftKey ? 1 : STEP));
	move(shown.p, box.block.start, place(box.x + x, box.y + y), true);
	node.scrollIntoView({block: "nearest", inline: "nearest"});
}

byId("reset").addEventListener("click", () => {
	if (!isGraph()) return;
	reset(shown.p);
	recentre();
});
byId("smaller").addEventListener("click", () => setZoom(ZOOMS.findLast(z => z < zoom) ?? zoom));
byId("larger").addEventListener("click", () => setZoom(ZOOMS.find(z => z > zoom) ?? zoom));
byId("zoom").addEventListener("click", () => setZoom(1));
window.addEventListener("resize", () => isGraph() && !drag && recentre());
