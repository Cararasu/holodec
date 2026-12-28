// The middle of the page: blocks with their instructions, for one function or for the whole program.

import {el, listed} from "./dom.js";
import {address, functionHash, link, listingHash, number, short} from "./place.js";
import {data, isNumber} from "./data.js";

export function functionLink(entry, at = null) {
	const {label} = data.functionAt.get(entry);
	return link(functionHash(entry, at), label, nameClass(label));
}

// Long names are cut by the style sheet. The whole one is in the facts about the function.
const nameClass = name => name.length > 30 ? "name long-name" : "name";

// The function's own blocks. They end only where this function jumps, so one of them can be several blocks
// of the listing, which ends them wherever any code jumps in.
export function drawFunction(f, blocks) {
	if (blocks.length === 0) return [el("p", "empty", "The code at the entry of this function could not be read.")];
	const own = new Set(blocks.map(block => block.start));
	const target = to => own.has(to) ? link(functionHash(f.entry, to), to) : codeLink(to);
	return blocks.map(block => el("section", "block",
		el("h3", "cut", `block ${short(block.start)}`, sharing(f, block)),
		block.run.map((instr, i) => instructionRow(instr, block, i)),
		el("p", "next", whatNext(block, target)),
	));
}

// Blocks of the listing.
export function drawListing(blocks) {
	return blocks.map(block => el("section", "block",
		data.functionAt.has(block.start) && el("h3", "cut entry", functionLink(block.start)),
		el("h3", "cut", `block ${short(block.start)}, in `, block.functions.length > 0 ? fewNames(block.functions) : "no function"),
		block.run.map((instr, i) => instructionRow(instr, block, i)),
		el("p", "next", whatNext(block, to => link(listingHash(to), to))),
	));
}

export function instructionRow(instr, block, i) {
	return codeRow(instr.addr, i === block.run.length - 1 ? withName(instr.text, block) : instr.text,
		instr.ir && el("div", "ir", instr.ir.map(line => el("div", "", line))));
}

// One line, for every view: app.js selects rows and moves between them, and knows their instruction by data-addr.
// `addr` is null for a line of an SSA form without one. The address is the button. The text is beside it, as text in a
// button cannot be marked and copied.
export function codeRow(addr, content, ...more) {
	const text = el("span", "", content);
	const button = el("button", "", addr && short(addr));
	button.type = "button";
	button.tabIndex = -1;
	button.setAttribute("aria-label", `${addr ? short(addr) : ""} ${text.textContent.slice(0, 200)}`.trim());
	const row = el("div", "ins", button, text, more);
	if (addr) row.dataset.addr = addr;
	return row;
}

// "rcall 0x28" as "rcall fibonacci", for the last instruction of the block. Only if the number is where it
// calls or jumps to: "ldi r24, 0x80" before a block at 0x80 has nothing to do with that, and the last number of
// sbic, sbis, sbrc and sbrs is a bit. A name that looks like a number would be read as another address.
function withName(text, block) {
	if (/^sb[ir][cs]\b/.test(text)) return text;
	const operand = text.match(/0x[0-9a-f]+$/)?.[0];
	if (!operand) return text;
	const to = address(number(operand));
	const goes = block.calls.includes(to) || block.through === to || block.edges.some(edge => edge.target === to && (edge.kind === "Jump" || edge.kind === "Branch"));
	const f = goes && data.functionAt.get(to);
	const name = f?.name && !isNumber(f.name) && f.label;
	return name ? [text.slice(0, -operand.length), el("span", nameClass(name), name)] : text;
}

export const codeLink = to => data.functionAt.has(to) ? functionLink(to) : link(listingHash(to), to);

const EDGES = {
	Jump: "jumps to ",
	Branch: "if the condition holds, goes to ",
	Not_Taken: "otherwise goes to ",
	Fallthrough: "continues at ",
	Call_Return: "continues after the call at ",
};

// A sentence about where the block goes. `target` makes the link to an address. With `drawn`, which says whether an
// edge is a line in a graph, only what one cannot see there, which can be nothing.
export function whatNext(block, target, drawn = null) {
	const says = drawn ? [] : block.calls.map(to => ["calls ", codeLink(to)]);
	if (block.through) says.push(["runs through the shared code at ", codeLink(block.through)]);
	const returns = block.edges.some(edge => edge.kind === "Call_Return");
	// Code that is only there for the jumps through it: each of them has its own targets.
	if (block.indirect && block.run_through) says.push(["goes on where the jump to here says"]);
	else if (block.indirect) says.push([returns ? "calls code that is not known" : "goes on at a place that is not known"]);
	for (const edge of block.edges) {
		if (drawn?.(edge)) continue;
		const verb = EDGES[edge.kind] ?? "goes to ";
		if (edge.tail_call || edge.tail_call_in_listing === "yes") says.push([verb, codeLink(edge.target), " (a tail call)"]);
		// For the function that starts at the target it is a loop.
		else if (edge.tail_call_in_listing === "except_target") says.push([verb, target(edge.target), " (a tail call, except in ", codeLink(edge.target), ")"]);
		else says.push([verb, target(edge.target)]);
	}
	if (block.edges.length + block.calls.length === 0 && !block.indirect && !block.is_return && !block.lift_failed) says.push(["has no targets"]);
	if (block.is_return && !drawn) says.push(["returns"]);
	if (block.lift_failed) says.push([el("span", "warn", "runs into code that could not be read")]);
	if (block.calls.length > 0 && !returns && !block.lift_failed) says.push(["does not come back from there"]);
	return says.map((part, i) => [i > 0 ? "; " : "", part]);
}

// Which other functions have the same code: all of the block, or some of it.
function sharing(f, block) {
	const owners = block.run.map(instr => data.blockOf.get(instr.addr)?.functions ?? []);
	const some = [...new Set(owners.flat())].filter(entry => entry !== f.entry);
	const all = some.filter(entry => owners.every(list => list.includes(entry)));
	if (all.length > 0) return [", shared with ", fewNames(all)];
	return some.length > 0 && [", partly shared with ", fewNames(some)];
}

function fewNames(entries) {
	const names = entries.map(entry => data.functionAt.get(entry).label);
	return names.length <= 4 ? listed(names) : `${names.slice(0, 3).join(", ")} and ${names.length - 3} others`;
}
