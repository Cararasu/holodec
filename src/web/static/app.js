// Shows what the address says, notices what the user does, and asks for a new state of the project.
//
//	dom.js      elements and safe text
//	place.js    the address and links
//	data.js     what the server has said
//	code.js     blocks and instructions
//	drawing.js  a function as a graph, with graph.js for where things go
//	moves.js    positions of blocks that the user has moved
//	ssa.js      a function in SSA form
//	details.js  the right side

import {byId, el, plural, show} from "./dom.js";
import {VIEWS, functionHash, hashOf, keepSwitches, link, listingHash, moveTo, parsePlace, place, short} from "./place.js";
import {ask, byAddress, data, load, part, runOf} from "./data.js";
import {drawFunction, drawListing} from "./code.js";
import {drawGraph, followMoves, getView, inSight, isGraph, nextOf, reveal, setView, showGraph, whenDropped} from "./drawing.js";
import {connect, forgetOthers, lostMoves, savesOf, take, unsavedBeside} from "./moves.js";
import {drawMarked, drawSsa, goalOf, isMarked, isSsa, mark, noteOf, rowsByInstruction, startOf} from "./ssa.js";
import {drawFunctionDetails, drawProgramDetails, drawSelected} from "./details.js";

const PAGE = 100; // blocks of the listing on one page

const code = byId("code");
let state = null;     // the last answer of /api/state
let drawn = {};       // what is in the middle: "of" which data, "key" and "hash"
let rows = [];        // its lines, from the top
let rowOf = new Map(); // address of an instruction: its row. In an SSA form the first of them, or the one that stands for it
let selected = null;  // the row
let selectedAt = null; // the instruction: in an SSA form one without a line can be selected
let turns = 0;        // of draw: only the last call may show something
let followed = null;  // the address of the last link, until it is drawn or something is selected by hand
let failed = "";      // why the last call has shown nothing

// --- the middle and the right side ------------------------------------------------------

// Shows what the address says. `stay`: at the same place, as only the contents have changed.
async function draw(stay = false) {
	if (!data) return;
	if (saving) save(); // a row can have been picked after a link, before the page heard of the new address
	const turn = ++turns;
	const d = data;
	let next = wantedPlace();
	const plan = planOf(next);
	let at = plan.at;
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
		// Another instruction can have been selected in what was there until now.
		if (saving) save();
		next = wantedPlace();
		const now = planOf(next);
		if (now.key !== plan.key) return draw(isDrawnPlace(next)); // in a new state it can be on another page
		at = now.at;

		const keepFocus = focusKeeper(stay);
		const aside = byId("about").parentElement;
		const open = stay ? [...foldedLists()].filter(([, list]) => list.open).map(([name]) => name) : [];
		const asideTop = stay ? aside.scrollTop : 0;
		const top = stay ? rowToKeep() : null;
		moveTo(next);
		drawn = {of: d, key: plan.key};
		plan.show(content);
		rows = [...code.querySelectorAll(".ins")];
		rowOf = isSsa() ? rowsByInstruction() : new Map(rows.map(row => [row.dataset.addr, row]));
		selected = null;
		markPlace(stay);
		select(at);
		if (top && rowOf.has(top.addr)) {
			const {x, y} = rowOf.get(top.addr).getBoundingClientRect();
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
		const same = isDrawnPlace(next);
		const switched = next.ir !== place.ir || next.all !== place.all; // one of them that means nothing here
		moveTo(next);
		if (switched) {
			keepSwitches();
			showSwitches();
		}
		// At the same place what is selected keeps its line, but a link asks for the first one.
		if (!same || location.hash === followed) select(at);
		if (!stay) {
			scrollToPlace();
			if (!document.activeElement.closest("nav, .switches")) focusRow();
		}
	}
	drawn.hash = location.hash;
	followed = null;
	failed = "";
}

// Whether the address is that of what is drawn, and no link has asked for it anew. Then `place` can be ahead of it.
const isAtDrawn = () => location.hash === drawn.hash && location.hash !== followed;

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

// Whether this is what is drawn, apart from the IR and how much of the SSA form is shown.
const isDrawnPlace = next => hashOf({...next, ir: place.ir, all: place.all}) === hashOf(place);

// Where the address leads. That is ahead of `place` until the answer of the server is there.
function wantedPlace() {
	if (isAtDrawn() && drawn.of === data) return place;
	const next = parsePlace(location.hash);
	if (!next.f && !next.l) {
		if (data.functions.length > 0) next.f = data.functions[0].entry;
		else next.l = firstAddress();
	}
	return next;
}

const firstAddress = () => data.blocks[0]?.start ?? "0x0000";

const planOf = next => next.f ? planFunction(next) : planListing(next);

// Each plan has the key of what is drawn, the instruction to select, and how to get and show the rest.
function planFunction(next) {
	const f = data.functionAt.get(next.f);
	if (!f) {
		return {
			key: `gone ${next.f} ${next.view}`,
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
	const {view} = next;
	const graph = view === "graph", ssa = view === "ssa";
	const since = savesOf(f.entry);
	return {
		key: `${view} ${f.entry} ${ssa ? next.all : next.ir}`,
		at: next.i ?? (graph || ssa ? f.entry : null),
		fetch: () => Promise.all([
			part(`/api/function?entry=${f.entry}${next.ir && !ssa ? "&ir=1" : ""}`, graph),
			ssa && part(`/api/ssa?entry=${f.entry}${next.all ? "&detail=complete" : ""}`),
		]),
		show([answer, form]) {
			const instructions = byAddress(answer.instructions);
			const blocks = answer.function.blocks.map(block => ({...block, run: runOf(block, instructions)}));
			const ranges = f.ranges.map(([start, end]) => `${short(start)}-${short(end)}`);
			const some = ranges.length > 4 ? [...ranges.slice(0, 3), `${ranges.length - 3} more ranges`] : ranges;
			showTitle(f.label, [...some, ...f.recursive ? ["recursive"] : [], ...f.no_return?.value ? ["does not return"] : []].join(", "), view);
			if (ssa) code.replaceChildren(...drawSsa(f, blocks, form.ssa, next.all));
			else if (graph && blocks.length > 0) {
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
		key: `page ${page} ${next.ir} ${next.view}`,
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
	for (const name of VIEWS) byId(`view-${name}`).setAttribute("aria-pressed", name === view);
	showSwitches();
	byId("ir").parentElement.hidden = view === "ssa";
	byId("all").parentElement.hidden = view !== "ssa";
	document.title = `${show(title).slice(0, 80)} - ${show(state.binary).slice(0, 80)} - holodec`;
}

function showSwitches() {
	for (const name of ["ir", "all"]) byId(name).setAttribute("aria-pressed", place[name]);
}

// --- the selected instruction -----------------------------------------------------------

// The instruction of a row. A line of an SSA form without one stands at the start of its block, and one of shared code is
// there for the jump that runs through it, which is part of the function.
const addrOf = row => row.dataset.site ?? row.dataset.addr ?? startOf(row);

// Without a known address it is the first row. `row`: a certain one of the instruction.
function select(addr, row = rowOf.get(addr) ?? rows[0] ?? null) {
	const at = rowOf.has(addr) ? addr : row && addrOf(row);
	if (row && row === selected && at === selectedAt) return;
	for (const old of code.querySelectorAll(".ins.also")) old.classList.remove("also");
	if (selected) {
		selected.removeAttribute("aria-current");
		selected.querySelector("button").tabIndex = -1;
	}
	selected = row;
	selectedAt = at;
	if (row) {
		row.setAttribute("aria-current", "true");
		row.querySelector("button").tabIndex = 0;
		if (isSsa() && row.dataset.addr) for (const other of rows) other.classList.toggle("also", other !== row && other.dataset.addr === row.dataset.addr);
	}
	showSelected();
}

function showSelected() {
	const instr = selected && data.blockOf.get(selectedAt)?.run.find(i => i.addr === selectedAt);
	byId("selected").replaceChildren(
		...isSsa() ? drawMarked() : [],
		...drawSelected(instr),
		...instr && isSsa() ? noteOf(selected, selectedAt) : [],
		...selected && isGraph() ? [nextOf(selected)] : []);
}

// By hand: the address follows, but going back does not go through every instruction. `focus` is for the row if not given.
function choose(row, focus = null) {
	const at = addrOf(row);
	select(at, row);
	moveTo(place.f ? {...place, i: at} : {...place, l: at});
	if (focus) focus.focus({preventScroll: true});
	else focusRow();
	row.scrollIntoView({block: "nearest", inline: "nearest"});
	picked = location.hash;
	followed = null;
	saveSoon();
}

// Along a link to a row. The address names only its instruction, as numbers of blocks and lines are not made to last.
function goTo(row) {
	const next = {...place, i: addrOf(row)};
	const hash = hashOf(next);
	if (hash === location.hash) history.replaceState(null, "", hash); // forget how far it was scrolled
	else history.pushState(null, "", hash);
	moveTo(next);
	drawn.hash = location.hash;
	select(next.i, row);
	scrollToPlace();
	focusRow();
}

function markValue(value) {
	const keepFocus = byId("selected").contains(document.activeElement) ? focusKeeper(true) : null;
	if (!mark(value)) return;
	showSelected();
	keepFocus?.();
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
			if (box.bottom <= top || box.top >= bottom || box.right <= left || box.left >= right) continue;
			const addr = addrOf(row);
			const {x, y} = (rowOf.get(addr) ?? row).getBoundingClientRect(); // which other lines there are can change
			return {addr, x, y};
		}
	}
	return null;
}

// Not at once: browsers allow only some hundred changes of the address in a few seconds.
let saving = 0;
let picked = null; // the address when an instruction was last selected by hand: a newer one says itself what to select
function saveSoon() {
	clearTimeout(saving);
	saving = setTimeout(save, 200);
}

function save() {
	clearTimeout(saving);
	saving = 0;
	const byHand = picked === location.hash;
	picked = null;
	if (!isAtDrawn()) { // already on the way to somewhere else
		if (byHand) takeAlong();
		return;
	}
	history.replaceState(isGraph() ? {view: getView()} : {top: code.scrollTop}, "", hashOf(place));
	drawn.hash = location.hash;
}

// The instruction selected last is also the one to select in what is on its way, if that has it: the same function in
// another view, or the same page of the listing with the IR.
function takeAlong() {
	const next = wantedPlace();
	if (next.f !== place.f) return;
	const wanted = {...next, i: place.i, l: place.l};
	if (planOf(wanted).key !== planOf(next).key) return;
	history.replaceState(null, "", hashOf(wanted));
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
		const changed = lost || now !== shownState;
		if (changed) {
			await load();
			forgetOthers();
			state = answer;
			shownState = now;
			lost = false;
			showProgram();
		}
		if (changed || failed) {
			if (saving) save(); // or the instruction selected last would be lost
			await draw(isDrawnPlace(wantedPlace()));
		}
		const other = unsavedBeside(place.view === "graph" ? place.f : null);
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
	if (!a || !data || e.ctrlKey || e.shiftKey || e.metaKey || e.altKey) return;
	const goal = isSsa() && isAtDrawn() && goalOf(a);
	if (goal) {
		e.preventDefault();
		return goTo(goal);
	}
	// A link to what is shown leads to what it says, not to the row that was selected since.
	followed = a.hash;
	if (a.hash !== location.hash) return;
	e.preventDefault();
	history.replaceState(null, "", location.hash); // forget how far it was scrolled
	draw();
});

code.addEventListener("click", e => {
	if (e.target.closest("a")) return;
	const grip = e.target.closest(".grip"); // the heading of a block in the graph
	const row = grip ? grip.closest(".box").querySelector(".ins") : e.target.closest(".ins");
	// Not after marking text to copy it, which one cannot do in the graph.
	if (!isGraph() && !getSelection().isCollapsed) return;
	const value = e.target.closest(".value");
	if (row) choose(row, grip ?? value);
	if (isSsa()) markValue(value && !isMarked(value) ? value : null);
});

const steps = {ArrowDown: 1, ArrowUp: -1, Home: -Infinity, End: Infinity};

function neighbour(list, index, key) {
	return list[Math.min(Math.max(index + steps[key], 0), list.length - 1)];
}

code.addEventListener("keydown", e => {
	const row = e.target.closest(".ins");
	if (!row || e.ctrlKey || e.altKey || e.metaKey) return;
	const value = e.target.closest(".value");
	if (e.key in steps) choose(neighbour(rows, rows.indexOf(row), e.key));
	else if (isSsa() && (e.key === "ArrowLeft" || e.key === "ArrowRight")) {
		const stops = [...row.querySelectorAll("button, .value, a")];
		stops[stops.indexOf(e.target) + (e.key === "ArrowRight" ? 1 : -1)]?.focus();
	} else if (value && (e.key === "Enter" || e.key === " ")) markValue(isMarked(value) ? null : value);
	else return;
	e.preventDefault();
});

document.addEventListener("keydown", e => {
	if (e.key === "Escape" && isSsa() && !e.target.closest("nav")) markValue(null);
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

for (const name of ["ir", "all"]) {
	byId(name).addEventListener("click", () => {
		if (!data) return;
		const wanted = wantedPlace();
		history.replaceState(history.state, "", hashOf({...wanted, [name]: !wanted[name]}));
		draw(isDrawnPlace(wanted)); // not while another function is on its way
	});
}

for (const view of VIEWS) {
	byId(`view-${view}`).addEventListener("click", () => {
		if (data) location.hash = hashOf({...wantedPlace(), view});
	});
}

connect({reload: poll, changed: followMoves});

// How large the graph is belongs to the entry in the history, too, and does not always scroll it.
byId("graph-bar").addEventListener("click", () => isGraph() && saveSoon());

window.addEventListener("hashchange", () => {
	// Back at what is still shown, as the answer for somewhere else has not come: it stays as it is now, and the address follows.
	if (isAtDrawn()) save();
	draw();
});
document.addEventListener("visibilitychange", () => document.hidden || poll());

poll();
