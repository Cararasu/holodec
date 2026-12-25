// Shows what the address says, notices what the user does, and asks for a new state of the project.
//
//	dom.js      elements and safe text
//	place.js    the address and links
//	data.js     what the server has said
//	code.js     blocks and instructions
//	drawing.js  a function as a graph, with graph.js for where things go
//	moves.js    positions of blocks that the user has moved
//	details.js  the right side

import {byId, el, plural, show} from "./dom.js";
import {functionHash, hashOf, link, listingHash, moveTo, parsePlace, place, short} from "./place.js";
import {ask, byAddress, data, load, part, runOf} from "./data.js";
import {drawFunction, drawListing} from "./code.js";
import {drawGraph, followMoves, getView, inSight, isGraph, nextOf, reveal, setView, showGraph, whenDropped} from "./drawing.js";
import {connect, forgetOthers, lostMoves, savesOf, take, unsavedBeside} from "./moves.js";
import {drawFunctionDetails, drawProgramDetails, drawSelected} from "./details.js";

const PAGE = 100; // blocks of the listing on one page

const code = byId("code");
let state = null;     // the last answer of /api/state
let drawn = {};       // what is in the middle: "of" which data, "key" and "hash"
let rows = [];        // its instructions, from the top
let rowOf = new Map(); // address: index in rows
let selected = null;  // the row
let turns = 0;        // of draw: only the last call may show something
let failed = "";      // why the last call has shown nothing

// --- the middle and the right side ------------------------------------------------------

// Shows what the address says. `stay`: at the same place, as only the contents have changed.
async function draw(stay = false) {
	if (!data) return;
	const turn = ++turns;
	const d = data;
	const next = wantedPlace();
	const plan = next.f ? planFunction(next) : planListing(next);
	if (drawn.of !== d || drawn.key !== plan.key) {
		let content;
		try {
			content = await plan.fetch();
			await whenDropped(); // what is being moved has to stay there
		} catch (e) {
			if (turn !== turns) return;
			// Often because the project has just changed or the server is gone: poll finds out, and tries again.
			failed = e.state === undefined ? "This could not be loaded." : `Error: ${e.message}`;
			poll();
			return;
		}
		if (turn !== turns || d !== data) return;

		const keepFocus = focusKeeper(stay);
		const aside = byId("about").parentElement;
		const open = stay ? [...foldedLists()].filter(([, list]) => list.open).map(([name]) => name) : [];
		const asideTop = stay ? aside.scrollTop : 0;
		const top = stay ? rowToKeep() : null;
		moveTo(next);
		drawn = {of: d, key: plan.key};
		plan.show(content);
		rows = [...code.querySelectorAll(".ins")];
		rowOf = new Map(rows.map((row, i) => [row.dataset.addr, i]));
		selected = null;
		markPlace(stay);
		select(plan.at);
		if (top && rowOf.has(top.addr)) {
			const {x, y} = rows[rowOf.get(top.addr)].getBoundingClientRect();
			code.scrollBy(x - top.x, y - top.y);
		} else if (!stay) {
			code.scrollTop = 0;
			scrollToPlace(true);
		}
		const lists = foldedLists();
		for (const name of open) {
			const list = lists.get(name);
			if (!list) continue;
			list.open = true;
			list.dispatchEvent(new Event("toggle")); // the browser's own comes later, but the list has to be filled now
		}
		aside.scrollTop = asideTop;
		keepFocus();
	} else {
		moveTo(next);
		select(plan.at);
		if (!stay) {
			scrollToPlace();
			if (!document.activeElement.closest("nav, .switches")) focusRow();
		}
	}
	drawn.hash = location.hash;
	failed = "";
}

// The lists on the right that can be opened, by the heading above them and their own text. Numbers in it can change.
function foldedLists() {
	const lists = new Map();
	let heading = "";
	for (const node of [...byId("selected").children, ...byId("about").children]) {
		if (node.tagName === "H3") heading = node.textContent;
		else if (node.tagName === "DETAILS") lists.set(`${heading}: ${node.firstChild.textContent.replace(/\d+/g, "")}`, node);
	}
	return lists;
}

// Whether this is what is drawn, apart from the IR.
const isDrawnPlace = next => hashOf({...next, ir: place.ir}) === hashOf(place);

// Where the address leads. That is ahead of `place` until the answer of the server is there.
function wantedPlace() {
	if (location.hash === drawn.hash && drawn.of === data) return place;
	const next = parsePlace(location.hash);
	if (!next.f && !next.l) {
		if (data.functions.length > 0) next.f = data.functions[0].entry;
		else next.l = firstAddress();
	}
	return next;
}

const firstAddress = () => data.blocks[0]?.start ?? "0x0000";

// Each plan has the key of what is drawn, the instruction to select, and how to get and show the rest.
function planFunction(next) {
	const f = data.functionAt.get(next.f);
	if (!f) {
		return {
			key: `gone ${next.f}`,
			fetch: () => null,
			show() {
				showTitle(`No function at ${next.f}`, "");
				code.replaceChildren(
					el("p", "empty", "There is no function at this address, or not any more."),
					el("p", "", link(listingHash(next.f), "Show the address in the whole program")));
				byId("about").replaceChildren();
			},
		};
	}
	const view = next.graph ? "graph" : "listing";
	const since = savesOf(f.entry);
	return {
		key: `${view} ${f.entry} ${next.ir}`,
		at: next.i ?? (next.graph ? f.entry : null),
		fetch: () => part(`/api/function?entry=${f.entry}${next.ir ? "&ir=1" : ""}`, next.graph),
		show(answer) {
			const instructions = byAddress(answer.instructions);
			const blocks = answer.function.blocks.map(block => ({...block, run: runOf(block, instructions)}));
			const ranges = f.ranges.map(([start, end]) => `${short(start)}-${short(end)}`);
			const some = ranges.length > 4 ? [...ranges.slice(0, 3), `${ranges.length - 3} more ranges`] : ranges;
			showTitle(f.label, [...some, ...f.recursive ? ["recursive"] : [], ...f.no_return?.value ? ["does not return"] : []].join(", "), view);
			if (next.graph && blocks.length > 0) {
				code.replaceChildren(...drawGraph(f, blocks, take(f.entry, answer, since)));
				showGraph();
			} else code.replaceChildren(...drawFunction(f, blocks));
			byId("about").replaceChildren(...drawFunctionDetails(f, blocks));
		},
	};
}

function planListing(next) {
	const all = data.blocks;
	const holds = data.blockOf.get(next.l);
	let index = holds ? all.indexOf(holds) : all.findIndex(block => BigInt(block.start) >= BigInt(next.l));
	if (index < 0) index = Math.max(all.length - 1, 0); // behind the last one
	const page = Math.floor(index / PAGE);
	const blocks = all.slice(page * PAGE, (page + 1) * PAGE);
	return {
		key: `page ${page} ${next.ir}`,
		at: holds ? next.l : all[index]?.start,
		fetch: () => next.ir && blocks.length > 0 ? part(`/api/listing?from=${blocks[0].start}&count=${blocks.length}&ir=1`) : null,
		show(answer) {
			const instructions = answer && byAddress(answer.instructions);
			const last = Math.max(Math.ceil(all.length / PAGE), 1) - 1;
			const pages = () => last === 0 ? [] : [
				page > 0 && link(listingHash(all[(page - 1) * PAGE].start), "Previous"),
				`page ${page + 1} of ${last + 1}`,
				page < last && link(listingHash(all[(page + 1) * PAGE].start), "Next"),
			];
			showTitle("Whole program", plural(all.length, "block"), null, pages());
			code.replaceChildren(
				...drawListing(instructions ? blocks.map(block => ({...block, run: runOf(block, instructions)})) : blocks),
				all.length > 0 ? el("p", "pages", pages()) : el("p", "empty", "holodec has not found any code."));
			byId("about").replaceChildren(...drawProgramDetails(state));
		},
	};
}

// `view` is null where there is no choice.
function showTitle(title, summary, view = null, pages = []) {
	byId("title").replaceChildren(show(title));
	byId("summary").textContent = summary;
	byId("pages").replaceChildren(el("div", "pages", pages));
	byId("views").hidden = view === null;
	byId("graph-bar").hidden = view !== "graph";
	for (const name of ["listing", "graph"]) byId(`view-${name}`).setAttribute("aria-pressed", name === view);
	byId("ir").setAttribute("aria-pressed", place.ir);
	document.title = `${show(title).slice(0, 80)} - ${show(state.binary).slice(0, 80)} - holodec`;
}

// --- the selected instruction -----------------------------------------------------------

// Without a known address it is the first row.
function select(addr) {
	const row = rows[rowOf.get(addr) ?? 0] ?? null;
	if (row && row === selected) return;
	if (selected) {
		selected.removeAttribute("aria-current");
		selected.querySelector("button").tabIndex = -1;
	}
	selected = row;
	if (row) {
		row.setAttribute("aria-current", "true");
		row.querySelector("button").tabIndex = 0;
	}
	const instr = row && data.blockOf.get(row.dataset.addr).run.find(i => i.addr === row.dataset.addr);
	byId("selected").replaceChildren(...drawSelected(instr), ...row && isGraph() ? [nextOf(row)] : []);
}

// By hand: the address follows, but going back does not go through every instruction. `focus` is for the row if not given.
function choose(row, focus = null) {
	select(row.dataset.addr);
	moveTo(place.f ? {...place, i: row.dataset.addr} : {...place, l: row.dataset.addr});
	if (focus) focus.focus({preventScroll: true});
	else focusRow();
	row.scrollIntoView({block: "nearest", inline: "nearest"});
	saveSoon();
}

function focusRow() {
	(selected?.querySelector("button") ?? code.querySelector("a"))?.focus({preventScroll: true});
}

// Called before parts of the page are replaced. What it gives puts the focus back afterwards, if it was in one of
// them: on "Next" again after "Next", on the same link if only the contents have changed, or else on the
// instruction.
function focusKeeper(stay) {
	const old = document.activeElement;
	const grip = stay && old.closest(".grip")?.textContent;
	const box = ["pages", "code", "selected", "about"].map(byId).find(part => part.contains(old));
	if (!box) return () => {};
	const again = old.closest(".pages") ? byId("pages") : stay && box !== code ? box : null;
	return () => {
		const same = grip ? [...code.querySelectorAll(".grip")].find(b => b.textContent === grip)
			: again && [...again.querySelectorAll("a, summary")].find(a => a.textContent === old.textContent);
		if (same) same.focus({preventScroll: true});
		else focusRow();
	};
}

// Going back or reloading comes to where the page was, a link to the instruction it names.
function scrollToPlace(anew = false) {
	const top = history.state?.top;
	if (history.state?.view && isGraph()) setView(history.state.view);
	else if (top !== undefined) code.scrollTop = top;
	else if (selected) {
		if (isGraph()) return reveal(selected, anew);
		if (selected === rows[0]) code.scrollTop = 0;
		if (selected === rows[0] && !location.hash) return; // nobody has asked for it, so the page stays at its top
		const {top, bottom} = selected.getBoundingClientRect();
		const box = inSight(code);
		if (top < box.top || bottom > box.bottom) selected.scrollIntoView({block: "center"});
	}
}

// The row that stays where it is when the contents change: the selected one if it is in sight, or else the first one that
// is, or that would be if the window was higher.
function rowToKeep() {
	for (const {top, bottom, left, right} of [inSight(code), code.getBoundingClientRect()]) {
		for (const row of selected ? [selected, ...rows] : rows) {
			const box = row.getBoundingClientRect();
			if (box.bottom > top && box.top < bottom && box.right > left && box.left < right) return {addr: row.dataset.addr, x: box.x, y: box.y};
		}
	}
	return null;
}

// Not at once: browsers allow only some hundred changes of the address in a few seconds.
let saving = 0;
function saveSoon() {
	clearTimeout(saving);
	saving = setTimeout(save, 200);
}

function save() {
	clearTimeout(saving);
	saving = 0;
	if (location.hash !== drawn.hash) return; // already on the way to somewhere else
	history.replaceState(isGraph() ? {view: getView()} : {top: code.scrollTop}, "", hashOf(place));
	drawn.hash = location.hash;
}

// --- the list of functions --------------------------------------------------------------

function drawFunctions() {
	const list = byId("functions");
	const nav = list.parentElement;
	const top = nav.scrollTop;
	const focused = [...list.children].find(a => a === document.activeElement);
	const item = (hash, name, right, below) => {
		const a = link(hash, "", "fn");
		a.append(el("b", "", name), el("small", "", right), el("small", "", below));
		return a;
	};
	const whole = item(listingHash(firstAddress()), "Whole program", "", plural(data.blocks.length, "block"));
	whole.classList.add("whole");
	list.replaceChildren(whole, ...data.functions.map(f => {
		const a = item(functionHash(f.entry), f.label, short(f.entry), plural(f.block_count, "block") + (f.recursive ? ", recursive" : "") + (f.guessed ? ", guessed" : ""));
		a.dataset.entry = f.entry;
		return a;
	}));
	filterFunctions();
	nav.scrollTop = top;
	if (focused) (shownItems().find(a => a.dataset.entry === focused.dataset.entry) ?? tabStop())?.focus({preventScroll: true});
}

const shownItems = () => [...byId("functions").children].filter(a => !a.hidden);
const tabStop = () => shownItems().find(a => a.tabIndex === 0);

function filterFunctions() {
	const wanted = byId("search").value.trim().toLowerCase();
	let any = false;
	for (const a of byId("functions").children) {
		if (!a.dataset.entry) continue;
		const f = data.functionAt.get(a.dataset.entry);
		a.hidden = !f.entry.includes(wanted) && !show(f.label).toLowerCase().includes(wanted);
		any ||= !a.hidden;
	}
	byId("no-match").hidden = any || data.functions.length === 0;
	markCurrent();
}

// The current one is marked, and it or the first is where the Tab key goes.
function markCurrent() {
	const items = shownItems();
	const current = items.find(a => place.f ? a.dataset.entry === place.f : !a.dataset.entry);
	for (const a of byId("functions").children) {
		if (a === current) a.setAttribute("aria-current", "true");
		else a.removeAttribute("aria-current");
		a.tabIndex = a === (current ?? items[0]) ? 0 : -1;
	}
	return current;
}

// After every change of the place: the links keep what is switched on. `stay`: the list is not scrolled to the current one.
function markPlace(stay) {
	for (const a of byId("functions").children) {
		a.href = a.dataset.entry ? functionHash(a.dataset.entry) : listingHash(firstAddress());
	}
	byId("warnings").href = listingHash(firstAddress());
	const current = markCurrent();
	if (!current || stay) return;
	// scrollIntoView would move the page, too, where it is higher than the window.
	const nav = byId("functions").parentElement;
	const item = current.getBoundingClientRect();
	const area = nav.getBoundingClientRect();
	const top = byId("search").parentElement.getBoundingClientRect().bottom; // it stays at the top
	if (item.top < top) nav.scrollTop += item.top - top;
	else if (item.bottom > area.bottom - 12) nav.scrollTop += item.bottom - area.bottom + 12;
}

// --- the state of the project -----------------------------------------------------------

let timer = 0;
let asking = false;
let lost = false;    // the server has not answered; another one can be there afterwards
let shownState = ""; // what the page was loaded for

// Every 2 seconds while somebody can see the page. The first call loads it.
async function poll() {
	clearTimeout(timer);
	if (asking) return;
	asking = true;
	try {
		const answer = await ask("/api/state");
		const {reload_error, ...rest} = answer;
		const now = JSON.stringify(rest);
		if (lost || now !== shownState) {
			await load();
			forgetOthers();
			state = answer;
			shownState = now;
			lost = false;
			showProgram();
			if (saving) save(); // or the instruction selected last would be lost
			await draw(isDrawnPlace(wantedPlace()));
		} else if (failed) {
			await draw(isDrawnPlace(wantedPlace()));
		}
		const other = unsavedBeside(place.graph ? place.f : null);
		say(failed || (reload_error ? `The project has changed, but cannot be loaded: ${reload_error}`
			: other ? `Positions of blocks in the graph of ${data.functionAt.get(other)?.label ?? other} are not saved.` : lostMoves()));
	} catch (e) {
		if (e.state === undefined) lost = true;
		say(lost ? "The server does not answer." + (data ? " This is what it said last." : "") : `Error: ${e.message}`);
	}
	asking = false;
	if (!document.hidden) timer = setTimeout(poll, 2000);
}

// Only if it is new: screen readers read every change, and marked text would be lost.
function say(text) {
	const message = byId("message");
	if (message.textContent !== show(text)) message.textContent = show(text);
}

function showProgram() {
	const {device} = data.program;
	const from = {elf: " (from ELF)", project: " (from the project)"}[device.from] ?? "";
	byId("file").textContent = show(state.binary);
	byId("device").textContent = show(device.name === "unknown" ? "unknown device" : device.name + from);
	const warnings = byId("warnings");
	warnings.hidden = data.warnings.length === 0;
	warnings.textContent = plural(data.warnings.length, "warning");
	drawFunctions();
}

// --- what the user does -----------------------------------------------------------------

// Before a link leads away, or going back would come to an older place.
document.addEventListener("click", () => saving && save(), {capture: true});

// A link to where the address is already changes nothing, but the place can be out of sight.
document.addEventListener("click", e => {
	const a = e.target.closest("a");
	if (!a || !data || a.hash !== location.hash || e.ctrlKey || e.shiftKey || e.metaKey || e.altKey) return;
	e.preventDefault();
	history.replaceState(null, "", location.hash); // forget how far it was scrolled
	draw();
});

code.addEventListener("click", e => {
	const grip = e.target.closest(".grip"); // the heading of a block in the graph
	const row = grip ? grip.closest(".box").querySelector(".ins") : e.target.closest(".ins");
	// Not after marking text to copy it, which one cannot do in the graph.
	if (row && (isGraph() || getSelection().isCollapsed)) choose(row, grip);
});

const steps = {ArrowDown: 1, ArrowUp: -1, Home: -Infinity, End: Infinity};

function neighbour(list, index, key) {
	return list[Math.min(Math.max(index + steps[key], 0), list.length - 1)];
}

code.addEventListener("keydown", e => {
	const row = e.target.closest(".ins");
	if (!row || !(e.key in steps) || e.ctrlKey || e.altKey || e.metaKey) return;
	e.preventDefault();
	choose(neighbour(rows, rowOf.get(row.dataset.addr), e.key));
});

code.addEventListener("scroll", saveSoon, {passive: true});

byId("functions").addEventListener("keydown", e => {
	if (!(e.key in steps) || e.ctrlKey || e.altKey || e.metaKey) return;
	e.preventDefault();
	const items = shownItems();
	const index = items.indexOf(e.target);
	if (e.key === "ArrowUp" && index === 0) byId("search").focus();
	else neighbour(items, index, e.key).focus();
});

byId("search").addEventListener("input", () => data && filterFunctions());
byId("search").addEventListener("keydown", e => {
	const items = data ? shownItems() : [];
	const match = items.find(a => a.dataset.entry);
	if (e.key === "ArrowDown") (match ?? items[0])?.focus();
	else if (e.key === "Enter" && e.target.value.trim() && match) match.click();
	else return;
	e.preventDefault();
});

byId("ir").addEventListener("click", () => {
	if (!data) return;
	const wanted = wantedPlace();
	history.replaceState(history.state, "", hashOf({...wanted, ir: !wanted.ir}));
	draw(isDrawnPlace(wanted)); // not while another function is on its way
});

for (const name of ["listing", "graph"]) {
	byId(`view-${name}`).addEventListener("click", () => {
		if (data) location.hash = hashOf({...wantedPlace(), graph: name === "graph"});
	});
}

connect({reload: poll, changed: followMoves});

// How large the graph is belongs to the entry in the history, too, and does not always scroll it.
byId("graph-bar").addEventListener("click", () => isGraph() && saveSoon());

window.addEventListener("hashchange", () => draw());
document.addEventListener("visibilitychange", () => document.hidden || poll());

poll();
