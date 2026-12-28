// A function in SSA form: the lines that the server has made, in blocks like those of the listing, and the value that
// the user has marked. Names and numbers are good for one answer only, so they are never kept and never in the address.

import {el, plural} from "./dom.js";
import {functionHash, hashOf, link, listingHash, place, short} from "./place.js";
import {codeRow} from "./code.js";

// The form on the page: f, own (the function's own blocks), blocks and values (from the server), all (the complete text),
// root, sections (one per block, each with `rows` for the lines from the second one on), marked (an index in values).
let shown = null;

export const isSsa = () => shown !== null && shown.root.isConnected;

// `own`: the function's own blocks. `form`: the answer of the server. `all`: it is the complete text.
export function drawSsa(f, own, form, all) {
	shown = null;
	if (!form.blocks) return [el("p", "empty", "This function has no SSA form."), el("p", "warn", form.error)];
	const root = el("div", "ssa");
	shown = {f, own, all, blocks: form.blocks, values: form.values, root, sections: [], marked: null};
	root.style.setProperty("--digits", Math.max(4, ...own.map(block => short(block.end).length)));
	form.blocks.forEach((block, number) => {
		const [head, ...rest] = block.lines;
		const rows = rest.map((line, i) => {
			const row = codeRow(line.addr, drawPieces(line, block, i + 1));
			if (line.addr && line.addr === rest[i - 1]?.addr) row.classList.add("again");
			if (line.site) row.dataset.site = line.site;
			return row;
		});
		const node = el("section", "block", el("h3", "", drawPieces(head, block, 0)), rows);
		node.dataset.number = number;
		root.append(node);
		shown.sections.push({node, rows});
	});
	return [root];
}

// Together they are the text of the line. A name is a button, but not as an element, as text in one cannot be marked and
// copied. app.js goes to it with the arrow keys.
function drawPieces(line, block, at) {
	let defining = true; // a phi can name its own value again
	return line.pieces.map((piece, i) => {
		if (typeof piece === "string") return piece;
		if (piece.block !== undefined) return at === 0 && i === 0 ? el("b", "", piece.text) : linkTo(piece.block, 1, piece.text);
		const {kind, defined} = shown.values[piece.value];
		const node = el("span", `value ${kind}`, piece.text);
		node.dataset.value = piece.value;
		node.tabIndex = -1;
		node.setAttribute("role", "button");
		node.setAttribute("aria-pressed", "false");
		if (defining && defined?.block === block.number && defined.line === at) {
			node.classList.add("defined");
			if (line.value === piece.value) defining = false;
		}
		return node;
	});
}

// A link to a line. The address has only the instruction, but several blocks can start with the same one, for example
// where a branch leaves the function: goalOf knows the line itself.
function linkTo(block, line, text) {
	const {addr, lines} = shown.blocks[block];
	const a = link(functionHash(shown.f.entry, lines[line]?.addr ?? addr), text);
	a.dataset.goal = `${block} ${line}`;
	return a;
}

export function goalOf(a) {
	if (!a.dataset.goal) return null;
	const [block, line] = a.dataset.goal.split(" ").map(Number);
	return shown.sections[block].rows[line - 1];
}

const blockAt = row => shown.blocks[row.closest(".block").dataset.number];

export const startOf = row => blockAt(row).addr;

// The row of every instruction of the function: its first one. One without a line has the row of the nearest
// instruction before it in its block that has one, or else the first row of the block.
export function rowsByInstruction() {
	const found = new Map();
	const starts = new Map();
	const take = ({rows}) => {
		for (const row of rows) if (row.dataset.addr && !found.has(row.dataset.addr)) found.set(row.dataset.addr, row);
	};
	for (const section of shown.sections.filter((_, i) => shown.blocks[i].kind === "Code")) {
		starts.set(startOf(section.rows[0]), section.rows[0]);
		take(section);
	}
	// The other blocks only go on with an instruction or repeat its address.
	for (const section of shown.sections) take(section);
	for (const block of shown.own) {
		let before = null;
		for (const {addr} of block.run) {
			const row = found.get(addr) ?? starts.get(addr) ?? before;
			if (!row) continue;
			found.set(addr, row);
			before = row;
		}
	}
	return found;
}

// --- the marked value -------------------------------------------------------------------

export const isMarked = node => shown.marked === Number(node.dataset.value);

// Marks the value of this name wherever the text has it, or none. Whether that changes anything.
export function mark(node) {
	const value = node ? Number(node.dataset.value) : null;
	if (value === shown.marked) return false;
	for (const old of shown.root.querySelectorAll('.value[aria-pressed="true"]')) old.setAttribute("aria-pressed", "false");
	shown.marked = value;
	if (node) for (const same of shown.root.querySelectorAll(`.value[data-value="${value}"]`)) same.setAttribute("aria-pressed", "true");
	return true;
}

const KINDS = {Const: "a constant", Entry: "at the entry of the function", Phi: "one of several values, by the way that leads to the block"};

// For the right side.
export function drawMarked() {
	if (shown.marked === null) return [];
	const value = shown.values[shown.marked];
	const {defined} = value;
	const isOwn = addr => shown.own.some(block => block.run.some(instr => instr.addr === addr)); // shared code is not
	const from = value.instructions.map(addr => link(isOwn(addr) ? hashOf({...place, f: shown.f.entry, l: null, i: addr, view: "listing"}) : listingHash(addr), addr));
	const facts = [
		["Is", KINDS[value.kind]],
		["Width", value.bits !== null && plural(value.bits, "bit")],
		["Contents of", value.space],
		["Register", value.reg],
		["Defined in", defined && linkTo(defined.block, defined.line, `b${defined.block}`)],
		["Used", `${plural(value.uses, "time")} here${shown.all ? "" : ", the short text can leave out others"}`],
	];
	return [
		el("h3", "", "Marked value"),
		el("p", "", el("code", "", value.name)),
		el("dl", "", facts.filter(([, fact]) => fact).map(([name, fact]) => [el("dt", "", name), el("dd", "", fact)])),
		from.length > 0 && el("div", "long", from.length > 1 ? "From the instructions " : "From the instruction ", from.map((a, i) => [i > 0 && ", ", a])),
	].filter(Boolean);
}

// What the right side has to say if the selected row is not simply one of the instruction at `addr`.
export function noteOf(row, addr) {
	if (row.dataset.addr === addr) return [];
	if (row.dataset.site === addr) return [el("p", "", "The selected line belongs to ", link(listingHash(row.dataset.addr), row.dataset.addr), ", which runs here for this jump.")];
	const has = shown.root.querySelector(`.ins[data-addr="${addr}"]`);
	return [el("p", "", !has && "No line comes from this instruction. ",
		row.dataset.addr ? "The nearest one is selected." : "The selected line belongs to its block and to no instruction.")];
}
