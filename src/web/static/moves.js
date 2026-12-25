// Where the user has put blocks, and saving that. What was moved stays here until the server has it, whatever the
// page shows meanwhile.

import {ask, data, part} from "./data.js";

const BUSY = "another program is using the project";
const KEEPALIVE_MAX = 60000; // browsers send at most 64 KiB after the page is closed
const ANSWER_WAIT = 8000;    // milliseconds; saving in a very large project takes about 4 s

// By the entry of the function:
//	of               the program and project, as in `program`
//	moved            start of a block: {x, y}, only those that were moved
//	version          the number of changes
//	changes, cleared what the server does not have yet: start of a block: the version of its last move, and the version
//	                 of the last reset, or 0
//	saves            how often the server has taken something
//	sending          which one is on its way, or null
//	state, own       the function's blocks in that state; the server takes no others
//	unknown, busy    why the server cannot say the positions now, or ""; then nothing is saved. busy: that is only for a
//	                 moment, so it is asked again
//	memory, note     whether positions are in no project, and why not in the one that there is
//	error, again     why the last try to save has failed, and whether there will be another one
const kept = new Map();
let program = null; // the one that is shown: sha256, name, and project, the last id that was known, or null
let lost = "";    // what is to say about moves that cannot be saved any more
let told = false; // whether the page has shown it

let reload = null;  // loads a new state if there is one
let changed = null; // called when there is something else to say about a function

export function connect(callbacks) {
	({reload, changed} = callbacks);
}

const unsaved = p => p.changes.size > 0 || p.cleared > 0;

// To be called when `data` is new. Another program or project can be at the same address, as the server was started
// again with another file. What was moved in the old one must never come to it, even where their entries are the same.
// Without a project there is no id: one that comes later, as after `holodec FILE -save`, gets the moves.
export function forgetOthers() {
	const {sha256, name} = data.program.binary;
	const project = data.project_id;
	if (program?.sha256 !== sha256 || program.project && project && program.project !== project) {
		program = {sha256, name, project};
	}
	program.project ??= project;
	for (const p of kept.values()) {
		if (p.of === program && data.functionAt.has(p.entry)) continue;
		clearTimeout(p.timer);
		kept.delete(p.entry);
		if (unsaved(p)) setLost(p);
	}
}

// In the past tense, as it can stay there when the program or the blocks are back.
function setLost(p) {
	told = false;
	lost = p.of.sha256 !== program.sha256 ? `Positions of blocks of ${p.of.name} were not saved, as another program or version was here.`
		: p.of !== program ? `Positions of blocks were not saved, as another project of ${program.name} was here.`
		: `Positions of blocks of the function at ${p.entry} were not saved, as the blocks were gone.`;
}

// If not, it must not be sent any more.
const isKept = p => kept.get(p.entry) === p;

// "" if there is nothing to say. Only to be called to show it: from then on the next move or reset ends it.
export function lostMoves() {
	told = true;
	return lost;
}

// The user goes on. What nobody has seen yet, as something else was shown or the page was hidden, still has to be said.
function goOn() {
	if (told) lost = "";
}

// To be asked before asking the server: if it has taken something since, the answer may be older than that.
export const savesOf = entry => kept.get(entry)?.saves ?? 0;

// The positions of a function from an answer of /api/function, and on top of them only what is not saved yet: the others
// can be new, as from another page or a project that has just come.
export function take(entry, answer, since) {
	let p = kept.get(entry);
	const {blocks, error, busy, only_in_memory, note} = answer.layout;
	const theirs = blocks?.map(({start, x, y}) => [start, {x, y}]);
	if (!p) {
		p = {entry, of: program, moved: new Map(), version: 0, changes: new Map(), cleared: 0, saves: 0, error: "", again: false, sending: null, timer: 0, tries: 0};
		kept.set(entry, p);
	} else if (p.saves !== since) return p; // if the state is another one, too, `send` asks again
	if (theirs) p.moved = new Map([...p.cleared ? [] : theirs, ...[...p.moved].filter(([start]) => p.changes.has(start))]);
	Object.assign(p, {state: answer.state, memory: only_in_memory, note, busy, unknown: theirs ? "" : error, own: new Set(answer.function.blocks.map(block => block.start))});
	for (const start of p.moved.keys()) if (!p.own.has(start)) p.moved.delete(start);
	for (const start of p.changes.keys()) {
		if (p.own.has(start)) continue;
		p.changes.delete(start);
		setLost(p);
	}
	if (busy) sendSoon(p, 2000);
	else if (unsaved(p) && !p.unknown) sendSoon(p, 0);
	return p;
}

// `soon`: more will follow, so it is collected for half a second.
export function move(p, start, place, soon = false) {
	if (!isKept(p)) return setLost(p); // was being dragged when the other program came, or the function went
	goOn();
	p.moved.set(start, place);
	p.changes.set(start, ++p.version);
	sendSoon(p, soon ? 500 : 0);
	changed(p);
}

export function reset(p) {
	if (!isKept(p)) return;
	goOn();
	p.moved.clear();
	p.changes.clear();
	p.cleared = ++p.version;
	sendSoon(p, 0);
	changed(p);
}

function sendSoon(p, ms) {
	clearTimeout(p.timer);
	if (!isKept(p)) return;
	p.timer = setTimeout(() => send(p), ms);
}

function post(p, moved = p.moved) {
	const body = JSON.stringify({state: p.state, entry: p.entry, blocks: [...moved].map(([start, {x, y}]) => ({start, x, y}))});
	return ask("/api/layout", {
		method: "POST",
		headers: {"Content-Type": "application/json", "X-Holodec": "1"},
		body,
		keepalive: body.length <= KEEPALIVE_MAX,
		signal: AbortSignal.timeout(ANSWER_WAIT),
	});
}

// Always all positions of the function, and never two at once: what changes meanwhile is sent after the answer.
async function send(p) {
	clearTimeout(p.timer);
	if (p.sending !== null || !unsaved(p) && !p.busy) return;
	let version = p.version;
	p.sending = -1; // nothing yet
	try {
		if (p.state !== data.state || p.busy) {
			const since = p.saves;
			const answer = await part(`/api/function?entry=${p.entry}`, true);
			if (!isKept(p)) return;
			take(p.entry, answer, since);
			version = p.version;
		}
		if (p.unknown || !unsaved(p)) return; // unknown: what is there would be lost
		clearTimeout(p.timer);
		if (p.cleared && p.moved.size) {
			// The reset by itself first: with other positions, the server keeps those of blocks that are gone.
			const cleared = p.cleared;
			p.memory = (await post(p, [])).only_in_memory;
			if (p.cleared === cleared) p.cleared = 0;
			p.saves++;
			if (!isKept(p)) return;
			version = p.version;
		}
		p.sending = version;
		p.memory = (await post(p)).only_in_memory;
		for (const [start, change] of p.changes) if (change <= version) p.changes.delete(start);
		if (p.cleared <= version) p.cleared = 0;
		p.saves++;
		Object.assign(p, {error: "", again: false, tries: 0});
	} catch (e) {
		// Another state (409, or no status from part), a busy project (503) or no answer: that can change.
		p.again = [undefined, 409, 503].includes(e.status);
		p.error = e.state === undefined ? "the server does not answer" : e.status === 503 ? BUSY : e.message;
		if (p.again) sendSoon(p, Math.min(300 * 2 ** p.tries, 8000));
		p.tries = p.again ? p.tries + 1 : 0;
		if (e.state !== undefined && p.again && e.status !== 503) reload();
	} finally {
		p.sending = null;
		if (p.version !== version) sendSoon(p, 0);
		changed(p);
	}
}

// The page may be gone in a moment, so nothing can be waited for.
window.addEventListener("pagehide", () => {
	for (const p of kept.values()) {
		if (!unsaved(p) || p.sending === p.version || p.unknown) continue;
		p.sending = p.version;
		post(p).catch(() => {}).finally(() => {
			p.sending = null;
			sendSoon(p, 0); // it is still there after all
		});
	}
});
document.addEventListener("visibilitychange", () => {
	if (document.hidden) for (const p of kept.values()) if (p.timer) send(p);
});

// Why positions are not saved, "" if they are or soon will be. The first try does not count, if there will be another one.
export function problemOf(p) {
	if (p.busy) return BUSY;
	if (p.unknown) return `the saved ones cannot be read: ${p.unknown}`;
	return unsaved(p) && !(p.again && p.tries === 1) ? p.error : "";
}

// The entry of a function other than this one whose changes are lost if nothing happens.
export const unsavedBeside = entry => [...kept.values()].find(p => p.entry !== entry && unsaved(p) && problemOf(p))?.entry;
