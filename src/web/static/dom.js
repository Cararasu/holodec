// Making elements. All text comes to the page through el and show, never as markup.

// Names and notes from a binary can hold anything. Control characters and those that change the direction
// of the text are shown as \x01 and \u202e, or a name could look like another one; the backslash is doubled
// for the same reason. The rules of write_decision in src/session/decisions.odin, and the characters
// that cannot be seen, too.
const HIDDEN = /[\\\u0000-\u001f\u007f-\u009f\u2028-\u202e\u2066-\u2069\ufff9-\ufffb\p{Default_Ignorable_Code_Point}]/gu;

export function show(text) {
	return String(text).replace(HIDDEN, c => {
		const code = c.codePointAt(0);
		if (c === "\\") return "\\\\";
		const [letter, digits] = code < 0x80 ? ["x", 2] : code < 0x10000 ? ["u", 4] : ["U", 8];
		return "\\" + letter + code.toString(16).padStart(digits, "0");
	});
}

// Nothing to see or to click on, like a name of spaces.
export const isBlank = text => /^[\s\p{Z}\p{M}\u2800]*$/u.test(show(text));

// el("p", "note", "Calls ", link, "."): strings become text, null and false are left out, lists are
// taken apart.
export function el(tag, className, ...children) {
	const node = document.createElement(tag);
	if (className) node.className = className;
	for (const child of children.flat(Infinity)) {
		if (child != null && child !== false) node.append(child instanceof Node ? child : show(child));
	}
	return node;
}

export const byId = id => document.getElementById(id);

// a, b and c
export function listed(items) {
	return items.map((item, i) => [i === 0 ? "" : i === items.length - 1 ? " and " : ", ", item]);
}

// The first `max` elements, and the others behind something to open.
export function folded(nodes, max) {
	if (nodes.length <= max + 2) return nodes;
	return [...nodes.slice(0, max), el("details", "", el("summary", "", `${nodes.length - max} more`), nodes.slice(max))];
}

export const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
