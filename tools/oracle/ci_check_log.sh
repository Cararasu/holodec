#!/usr/bin/env bash
# Checks the log of `HOLODEC_ORACLE=... odin test tests` on CI (oracle plan,
# step 10): the oracle and corpus tests must have run, not skipped. A green
# test run alone does not show this, because those tests pass when they skip.
# The discovery-recall evaluation (recall plan, step 4) must have scored every
# corpus build in both configurations, function boundaries included, and
# compared every .hex with its .elf.
#
#   tools/oracle/ci_check_log.sh <test log>
#
# Run from the repository root after corpus/build.sh; the expected listing and
# .hex counts and the .elf count of the recall lines are taken from corpus/out.
# Exits non-zero on any failure.
set -euo pipefail
export LC_ALL=C

[[ $# == 1 ]] || { echo "usage: tools/oracle/ci_check_log.sh <test log>" >&2; exit 2; }
LOG=$1
[[ -f $LOG ]] || { echo "ci_check_log: $LOG not found" >&2; exit 2; }
[[ -d corpus/out ]] || { echo "ci_check_log: corpus/out is absent" >&2; exit 2; }

fail=0
bad() {
	echo "ci_check_log: FAIL: $*" >&2
	fail=1
}

# need <description> <extended regex>: the log has a matching line; prints it.
# -a: a stray NUL byte must not turn the log into "binary file matches".
need() {
	local line
	if line=$(grep -a -m1 -E -e "$2" "$LOG"); then
		echo "ok: $1: $line"
	else
		bad "no line matching '$2' ($1)"
	fi
}

# Skip messages of tests/oracle_client.odin and the corpus tests. Any message
# that starts with "skip" (after the logger's "[file:line:proc()] " prefix,
# any case) counts, so a reworded skip message is caught too.
if line=$(grep -a -m1 -i -E -e '\] +skip' "$LOG"); then
	bad "a test skipped: $line"
fi

listings=$(find corpus/out -type f -name '*.lst' | wc -l)
hexes=$(find corpus/out -type f -name '*.hex' | wc -l)
elfs=$(find corpus/out -type f -name '*.elf' | wc -l)
((listings > 0)) || bad "corpus/out has no .lst files"
((elfs > 0)) || bad "corpus/out has no .elf files"

# Single step and the pointer probe (tests/oracle_step_test.odin) and call
# mode (tests/oracle_call_test.odin): a nonzero count per device. The single
# step also needs N >= 1000 states per class (the roadmap's exit criterion),
# and logs the exclusions of the live init reply (plan decision 10).
# oracle_client_init_and_step logs nothing when it passes; only its skip
# message (above) shows that it did not run.
for mcu in atmega328p atmega2560; do
	need "single step $mcu" "$mcu: [1-9][0-9]* states, [0-9]+ mismatches, .*, N [1-9][0-9]{3,}([^0-9]|\$)"
	need "exclusions $mcu" "$mcu: live init reply, excluded first words: not lifted [0-9]+, hooked I/O [1-9][0-9]*, no RAMPZ/EIND [0-9]+:"
	need "pointer probe $mcu" "$mcu: [1-9][0-9]* pointer probe states"
done
for mcu in atmega328p atmega2560 attiny85; do
	need "call mode $mcu" "$mcu: [0-9]+ functions in [1-9][0-9]* binaries .*, [1-9][0-9]* calls compared"
	for version in Plain Simplified; do
		need "calls in SSA form $mcu $version" "$mcu in SSA form: $version: .* calls compared with the flat IR, [1-9][0-9]* with simavr, 0 differ"
	done
	# tests/simplify_test.odin
	need "random paths $mcu" "$mcu: random paths through both SSA forms: [1-9][0-9]* of [1-9][0-9]* blocks reached"
done
# tests/objdump_test.odin and tests/corpus_test.odin: every built file checked.
need "objdump" "objdump: $listings listings, [1-9][0-9]* instructions"
need "corpus" "corpus: $hexes builds, $hexes \\.hex files loaded"
# tests/recall_test.odin: the totals of both configurations over every build,
# with a nonzero function count, the boundaries over every build with a nonzero
# number of exact functions, and the .hex check over every build.
for config in device elf; do
	need "recall $config" "recall $config: $elfs builds, [1-9]"
	need "boundaries $config" "recall $config: .*; boundaries in $elfs builds: [1-9][0-9]*/[1-9][0-9]* functions exact"
done
need "recall hex" "recall: \\.hex matches \\.elf without symbols in $elfs builds([^0-9]|\$)"
need "result" "All tests were successful"

((fail == 0)) || exit 1
echo "ci_check_log: the oracle, corpus and recall tests ran ($listings listings, $hexes .hex files, $elfs .elf files)"
