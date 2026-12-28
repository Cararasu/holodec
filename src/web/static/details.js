// The right side: the selected instruction, and what is known about the function or the program.

import {el, folded, listed, plural} from "./dom.js";
import {functionHash, link, listingHash, number, short} from "./place.js";
import {data} from "./data.js";
import {functionLink} from "./code.js";

const heading = text => el("h3", "", text);

export function drawSelected(instr) {
	if (!instr) return [];
	const block = data.blockOf.get(instr.addr);
	const calls = block.run.at(-1).addr === instr.addr ? block.calls : [];
	const owners = block.functions.map(entry => functionLink(entry, instr.addr));
	return [
		heading("Selected instruction"),
		el("p", "", el("code", "", `${instr.addr} ${instr.text}`)),
		...calls.map(to => data.functionAt.has(to)
			? el("p", "", "Calls ", functionLink(to), data.functionAt.get(to).returns ? ", which returns." : ", which does not return.")
			: el("p", "", `Calls ${to}.`)),
		...owners.length === 0 ? [el("p", "", "Belongs to no function.", block.run_through && " Others only run through it, each to its own targets.")]
			: owners.length <= 6 ? [el("p", "", "Belongs to ", listed(owners), ".")]
			: [el("p", "", `Belongs to ${owners.length} functions:`), ...folded(owners.map(a => el("p", "", a)), 4)],
	];
}

// `blocks`: the function's own.
export function drawFunctionDetails(f, blocks) {
	const inRanges = rangeSearch(f.ranges);
	const inside = addr => addr && (addr === f.entry || inRanges(number(addr)));
	// Code that could not be read is not in the ranges, but the function runs into it or jumps there.
	const reached = new Set(blocks.flatMap(block => [
		...block.lift_failed ? [block.end] : [],
		...block.edges.filter(edge => !edge.tail_call).map(edge => edge.target),
	]));
	const warnings = data.warnings.filter(w => inside(w.addr) || reached.has(w.addr));
	const groups = data.facts.filter(group => inside(group.addr));
	const denied = groups.some(group => group.kind === "Function_Entry" && group.addr === f.entry);
	const because = kind => f.reasons.some(reason => reason.kind === kind);
	return [
		...warnings.length > 0 ? [heading("Warnings"), ...folded(warnings.map(drawWarning), 10)] : [],
		heading("Called by"),
		...drawCalls(f, f.callers.map(c => [c.function, c.site]), functionHash, "No direct call found."),
		heading("Calls"),
		...drawCalls(f, f.calls.map(c => [c.target, c.site]), (_, site) => functionHash(f.entry, site), "Nothing."),
		heading("Facts about this function"),
		...because("Fact") ? [] : [el("div", "fact", denied ? "A function all the same" : "Function entry",
			el("small", "", because("Call_Target") ? "found: other code calls it" : "named by the facts below"))],
		...folded(groups.map(group => drawFacts(group, f.entry)), 20),
		...f.guessed ? [el("p", "warn", "Only guessed to be a function: other code jumps here.")] : [],
		...f.unknown_exit ? [el("p", "warn", "May continue in code that holodec has not found.")] : [],
	];
}

// Whether an address is in one of the ranges, which are sorted and apart. There can be thousands of both.
function rangeSearch(ranges) {
	const starts = ranges.map(([start]) => number(start));
	const ends = ranges.map(([, end]) => number(end));
	return at => {
		let low = 0;
		let high = starts.length; // the first range that starts behind `at` is in low..high
		while (low < high) {
			const middle = (low + high) >> 1;
			if (starts[middle] <= at) low = middle + 1;
			else high = middle;
		}
		return low > 0 && at < ends[low - 1];
	};
}

// One line for each function, with links to the places of the calls.
function drawCalls(f, calls, siteHash, none) {
	if (calls.length === 0) return [el("p", "", none)];
	const sites = new Map();
	for (const [entry, site] of calls) sites.set(entry, [...sites.get(entry) ?? [], site]);
	return folded([...sites].map(([entry, list]) => el("p", "",
		functionLink(entry), entry === f.entry && " (itself)",
		el("small", "", " at ", list.slice(0, 8).map((site, i) => [i > 0 && ", ", link(siteHash(entry, site), short(site))]),
			list.length > 8 && ` and ${list.length - 8} more`),
	)), 12);
}

const SOURCES = {
	Binary_Metadata: "from the file",
	Proven: "proven",
	Heuristic: "guess",
	Calling_Convention: "calling convention",
	User: "set by the user",
};
const sourceName = source => SOURCES[source] ?? source;

// All facts on one key. `entry`: the function that is shown, whose address need not be said.
function drawFacts(group, entry) {
	const plain = group.facts.length === 1 && group.facts[0].wins;
	return el("div", "fact",
		group.addr && group.addr !== entry && el("p", "", link(listingHash(group.addr), group.addr)),
		group.facts.map(fact => el("div", fact.wins ? "" : "lost",
			el("div", "long", factText(group, fact)),
			el("small", "long", sourceName(fact.source), fact.note && `: ${fact.note}`, !plain && `, ${factState(fact)}`),
		)),
	);
}

function factText(group, fact) {
	switch (group.kind) {
	case "Function_Entry": return fact.text.replace(/^entry/, "Function entry").replace(/^not an entry/, "No function entry");
	case "No_Return":      return fact.value.no_return ? "Does not return" : "Returns";
	case "Jump_Targets":   return `Jump ${fact.text}`;
	case "Call_Target":    return `Call ${fact.text}`;
	case "Location_Value":
		return `${group.reg ?? `${group.space} ${group.loc_addr} (${plural(group.loc_size, "byte")})`}: ${fact.text}${group.addr ? "" : ", everywhere"}`;
	}
	return `${group.kind}: ${fact.text}`;
}

const STATES = {active: "overridden", disabled: "switched off", retracted: "taken back", source_disabled: "source switched off"};
const factState = fact => fact.wins ? "this one is used" : STATES[fact.state] ?? fact.state;

function drawWarning(warning) {
	return el("p", "warn long", warning.text, warning.addr && [" (", link(listingHash(warning.addr), "show"), ")"]);
}

const DEVICE_FROM = {elf: "from the ELF file", project: "from the project", given: "given at the start"};
const REGIONS = {Register_Alias: "registers", Io: "I/O", Ext_Io: "extended I/O", Ram: "RAM"};

// `state`: the last answer of /api/state.
export function drawProgramDetails(state) {
	const {binary, device, counts, elf} = data.program;
	const rows = [
		["File", `${binary.name} (${binary.format})`],
		["Project", state.project && `${state.project}, revision ${state.revision}`],
		["Device", device.name + (device.core !== device.name ? ` (${device.core})` : "") + (device.from ? `, ${DEVICE_FROM[device.from]}` : "")],
		["Changed", device.overrides.map(o => `${o.flag}, ${DEVICE_FROM[o.from]}`).join("; ")],
		["Options", data.program.options.join(", ")],
		["Functions", counts.functions + (counts.guessed ? `, ${counts.guessed} of them guessed` : "")],
		["Blocks", `${counts.listing_blocks} in the listing`],
		["Instructions", String(counts.instructions)],
		["ELF", elf && `machine ${elf.machine}, flags ${elf.flags}`],
		["SHA-256", el("code", "", binary.sha256)],
	];
	const area = (m, what) => el("p", "", el("code", "", `${m.space} ${short(m.start)}-${short(m.end)}`), ` ${what}`);
	return [
		...data.warnings.length > 0 ? [heading("Warnings"), ...folded(data.warnings.map(drawWarning), 20)] : [],
		heading("Program"),
		el("dl", "", rows.filter(([, value]) => value).map(([name, value]) => [el("dt", "", name), el("dd", "", value)])),
		heading("Memory in the file"),
		...folded(data.program.memory.map(m => area(m, m.perms.join(", ").toLowerCase())), 12),
		heading("Data memory of the device"),
		...data.program.regions.map(r => area(r, REGIONS[r.kind] ?? r.kind)),
		heading("Recursion"),
		...data.recursive.length === 0 ? [el("p", "", "None found.")] : folded(data.recursive.map(drawRecursion), 12),
		heading("Facts"),
		...data.disabled_sources.map(source => el("p", "warn", `Source switched off: ${sourceName(source)}`)),
		...folded(data.suppressed.map(s => el("p", "", `Suppressed: ${s.kind}${s.addr ? ` at ${s.addr}` : ""}, ${sourceName(s.source)}`)), 12),
		...data.facts.filter(group => !group.addr).map(group => drawFacts(group)),
		allFacts(),
	];
}

function drawRecursion({functions}) {
	if (functions.length === 1) return el("p", "", functionLink(functions[0]), " calls itself");
	if (functions.length > 8) return el("p", "", functions.slice(0, 7).map(entry => [functionLink(entry), ", "]), `and ${functions.length - 7} more reach each other`);
	return el("p", "", listed(functions.map(entry => functionLink(entry))), " reach each other");
}

// Can be thousands, so they are made when somebody looks.
function allFacts() {
	const groups = data.facts.filter(group => group.addr);
	const all = el("details", "", el("summary", "", `By address (${groups.length})`));
	all.addEventListener("toggle", () => all.append(...groups.map(group => drawFacts(group))), {once: true});
	return groups.length > 0 ? all : el("p", "", "None.");
}
