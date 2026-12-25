"use strict";

async function load() {
	const status = document.getElementById("status");
	try {
		const answer = await (await fetch("/api/program")).json();
		status.textContent = answer.error ?? `${answer.program.counts.functions} functions`;
	} catch {
		status.textContent = "The server does not answer.";
	}
}

load();
