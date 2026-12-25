// Where the page is. All of it is in the address, so that going back, reloading and bookmarks work:
//	#f=0x0610             a function
//	#f=0x0610&i=0x0620    with this instruction selected
//	#l=0x0620             the listing of the whole program, at this instruction
//	&ir=1                 with the IR
//	&view=graph           a function as a graph
// Without f and l it is the first function.

import {el} from "./dom.js";

export let place = {f: null, l: null, i: null, ir: false, graph: false};

export function moveTo(next) {
	place = next;
}

// Addresses have up to 64 bits, so they are BigInt for counting. Everywhere else they are strings as the
// server writes them, "0x0610", which also makes them good keys.
export const number = text => BigInt(text);
export const address = n => "0x" + n.toString(16).padStart(4, "0");
export const short = text => text.slice(2);

function parseAddress(text) {
	return /^0x[0-9a-f]{1,16}$/i.test(text ?? "") ? address(number(text)) : null;
}

export function parsePlace(hash) {
	const q = new URLSearchParams(hash.slice(1));
	const f = parseAddress(q.get("f"));
	return {
		f,
		l: f ? null : parseAddress(q.get("l")),
		i: parseAddress(q.get("i")),
		ir: q.get("ir") === "1",
		graph: q.get("view") === "graph",
	};
}

export function hashOf(p) {
	const parts = [p.f ? `f=${p.f}` : `l=${p.l}`];
	if (p.f && p.i) parts.push(`i=${p.i}`);
	if (p.ir) parts.push("ir=1");
	if (p.graph) parts.push("view=graph");
	return "#" + parts.join("&");
}

// Links keep what is switched on.
export const functionHash = (entry, at = null) => hashOf({...place, f: entry, l: null, i: at});
export const listingHash = at => hashOf({...place, f: null, l: at, i: null});

export function link(hash, text, className = "") {
	const a = el("a", className, text);
	a.href = hash;
	return a;
}
