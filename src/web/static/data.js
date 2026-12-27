// What the server has said. The parts of one state belong together: all of them are replaced at once, and
// an answer from another state is never shown beside them.

import {isBlank} from "./dom.js";
import {address, number, short} from "./place.js";

export let data = null;

const PAGE_MAX = 500; // blocks in one answer, COUNT_MAX in src/web/checks.odin

// An error has `state` and `status` if it is an answer of the server. `options`: as for fetch.
export async function ask(path, options = {}) {
	const answer = await fetch(path, {signal: AbortSignal.timeout(20000), ...options});
	const text = await answer.text();
	let body;
	try {
		body = JSON.parse(text);
	} catch {
		body = {error: `the server has refused the request (${answer.status})`};
	}
	if (body.error !== undefined) throw Object.assign(new Error(body.error), {state: body.state ?? -1, status: answer.status});
	return body;
}

// Fetches everything but the functions' own blocks, the IR and the SSA forms, which come when they are needed.
export async function load() {
	for (let tries = 0; tries < 5; tries++) {
		const [program, facts, first] = await Promise.all(
			["/api/program", "/api/facts", `/api/listing?from=0x0&count=${PAGE_MAX}`].map(ask));
		const pages = [first];
		while (pages.at(-1).next) pages.push(await ask(`/api/listing?from=${pages.at(-1).next}&count=${PAGE_MAX}`));
		if ([facts, ...pages].every(part => part.state === program.state)) {
			data = arrange(program, facts, pages);
			return;
		}
	}
	throw Object.assign(new Error("the project changes all the time"), {state: -1});
}

function arrange(program, facts, pages) {
	const d = {...program, ...facts, answers: new Map()};
	d.recursive = d.call_graph.sccs.filter(scc => scc.recursive);
	for (const f of d.functions) {
		f.label = isBlank(f.name ?? "") ? "fn_" + short(f.entry) : isNumber(f.name) ? `${f.name} (at ${f.entry})` : f.name;
		f.recursive = d.call_graph.sccs[f.scc].recursive;
	}
	d.functionAt = new Map(d.functions.map(f => [f.entry, f]));
	d.blocks = pages.flatMap(page => page.listing.blocks);
	const instructions = byAddress(pages.flatMap(page => page.instructions));
	d.blockOf = new Map(); // the block of the listing that has the instruction
	for (const block of d.blocks) {
		block.run = runOf(block, instructions);
		for (const instr of block.run) d.blockOf.set(instr.addr, block);
	}
	return d;
}

// A name that one could take for an address, or for what `arrange` writes for a function. The page has addresses as 0x010c
// or 010c, so `add`, `f1` and `fn_add` are none. No name in C starts with a digit, so all that do count.
export const isNumber = name => /^\s*([0-9]|(fn_)?[0-9a-f]{4,}\s*$)|\(at\s+0x[0-9a-f]+\)\s*$/i.test(name);

export const byAddress = instructions => new Map(instructions.map(instr => [instr.addr, instr]));

// The instructions of a block: each one starts where the one before it ends.
export function runOf(block, instructions) {
	const run = [];
	let at = number(block.start);
	for (let n = 0; n < block.instructions; n++) {
		const instr = instructions.get(address(at));
		run.push(instr);
		at += BigInt(instr.size);
	}
	return run;
}

// An answer that fits what is shown, kept until the next state. One from another state is an error. `anew`: ask
// again, as the positions of blocks change without a new state.
export async function part(path, anew = false) {
	const d = data;
	if (anew || !d.answers.has(path)) {
		const answer = await ask(path);
		if (answer.state !== d.state) throw Object.assign(new Error("the project has changed"), {state: answer.state});
		d.answers.set(path, answer);
	}
	return d.answers.get(path);
}
