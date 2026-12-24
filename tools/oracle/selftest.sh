#!/usr/bin/env bash
# Self-test of the simavr harness: pipes canned requests into
# build/oracle/avr_oracle and checks the responses. Build it first with
# `make -C tools/oracle`. Exits non-zero on any failure.
set -u

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
BIN=${AVR_ORACLE:-$ROOT/build/oracle/avr_oracle}
if [[ ! -x $BIN ]]; then
	echo "selftest: $BIN not found; run make -C tools/oracle" >&2
	exit 2
fi
# In /tmp, not $TMPDIR: mkfifo below fails on drvfs (/mnt/... under WSL), and
# TMPDIR may point there.
TMP=$(mktemp -d -p /tmp)
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0

ok() { pass=$((pass + 1)); }
bad() {
	fail=$((fail + 1))
	echo "FAIL: $*"
}

# 64 hex digits for r0..r31, all zero except the given reg=hex pairs.
regs() {
	local -a r
	local i kv
	for i in {0..31}; do r[i]=00; done
	for kv in "$@"; do r[${kv%%=*}]=${kv#*=}; done
	printf %s "${r[@]}"
}

# step <id> <pc> <regs> <sreg> <sp> <flash windows> [data windows]
step() {
	printf '{"op":"step","id":%s,"pc":%s,"regs":"%s","sreg":%s,"sp":%s,"rampz":0,"eind":0,"flash":%s,"data":%s}\n' \
		"$1" "$2" "$3" "$4" "$5" "$6" "${7:-[]}"
}

# Runs the harness on stdin; responses in $TMP/out, stderr in $TMP/err, exit
# status in $status, response lines in the array R (R[1] is the first).
status=0
run() {
	"$@" "$BIN" >"$TMP/out" 2>"$TMP/err"
	status=$?
	mapfile -t R < <(printf '\n'; cat "$TMP/out")
}

# has <name> <line> <substring>...: the response line contains every substring.
has() {
	local name=$1 line=$2 s
	shift 2
	for s in "$@"; do
		if [[ $line != *"$s"* ]]; then
			bad "$name: missing $s in: $line"
			return
		fi
	done
	ok
}

hasnt() {
	local name=$1 line=$2 s
	shift 2
	for s in "$@"; do
		if [[ $line == *"$s"* ]]; then
			bad "$name: unexpected $s in: $line"
			return
		fi
	done
	ok
}

# Every stdout line must be a protocol line.
protocol_only() {
	local name=$1 line
	while IFS= read -r line; do
		if [[ ! $line =~ ^\{\"(id|ok|op|error)\" ]]; then
			bad "$name: stray stdout line: $line"
			return
		fi
	done <"$TMP/out"
	ok
}

INIT328='{"op":"init","mcu":"atmega328p"}'
INIT2560='{"op":"init","mcu":"atmega2560"}'
FLUSH='{"op":"flush"}'
NOP16='[{"addr":4096,"hex":"00000000000000000000000000000000"}]'

# --- add r24, r22 (0x0f86): 0x7f + 0x01 = 0x80, H V N set, S = N^V = 0 --------
run < <(echo "$INIT328"
	step 1 4096 "$(regs 24=7f 22=01)" 0 2288 '[{"addr":4096,"hex":"860f0000"}]'
	echo "$FLUSH")
has "add: init" "${R[1]}" '"ok":true' '"mcu":"atmega328p"' '"flashend":32767' '"ramend":2303' \
	'"ioend":255' '"ramstart":256' '"pc_bytes":2' '"rampz_addr":0' '"eind_addr":0' '"hooked_io":['
has "add" "${R[2]}" '{"id":1,"pc":4098,' "\"regs\":\"$(regs 24=80 22=01)\"" '"sreg":44,' '"sp":2288,' \
	'"data":[]' '"other_writes":[]' '"state":"running"' '"log":[]'
has "add: flushed" "${R[3]}" '{"op":"flushed","n":2}'
[[ $status == 0 ]] && ok || bad "add: exit status $status at end of input"

# --- push r16 (0x930f), then pop r17 (0x911f) -----------------------------------
run < <(echo "$INIT328"
	step 1 4096 "$(regs 16=a5)" 0 2288 '[{"addr":4096,"hex":"0f930000"}]' '[{"addr":2288,"hex":"00"}]'
	step 2 4096 "$(regs)" 0 2287 '[{"addr":4096,"hex":"1f910000"}]' '[{"addr":2288,"hex":"5a"}]'
	echo "$FLUSH")
has "push" "${R[2]}" '"pc":4098,' "\"regs\":\"$(regs 16=a5)\"" '"sp":2287,' \
	'"data":[{"addr":2288,"hex":"a5"}]' '"other_writes":[]' '"log":[]'
has "pop" "${R[3]}" '"pc":4098,' "\"regs\":\"$(regs 17=5a)\"" '"sp":2288,' '"data":[{"addr":2288,"hex":"5a"}]'

# --- a write outside the windows shows in other_writes --------------------------
# st X, r5 (0x925c) with X = 0x0300 and no window there.
run < <(echo "$INIT328"
	step 1 4096 "$(regs 5=42 26=00 27=03)" 0 2288 '[{"addr":4096,"hex":"5c920000"}]'
	echo "$FLUSH")
has "other_writes" "${R[2]}" '"pc":4098,' '"other_writes":[{"addr":768,"val":66}]'

# --- sei (0x9478) and sleep (0x9588) do not stop later steps ---------------------
run < <(echo "$INIT328"
	step 1 4096 "$(regs)" 0 2288 '[{"addr":4096,"hex":"78948895"}]'
	step 2 4098 "$(regs)" 128 2288 '[{"addr":4096,"hex":"78948895"}]'
	step 3 4096 "$(regs 24=7f 22=01)" 128 2288 '[{"addr":4096,"hex":"860f0000"}]'
	step 4 4098 "$(regs)" 0 2288 '[{"addr":4096,"hex":"78948895"}]'
	step 5 4096 "$(regs 24=7f 22=01)" 0 2288 '[{"addr":4096,"hex":"860f0000"}]'
	echo "$FLUSH")
has "sei" "${R[2]}" '"pc":4098,' '"sreg":128,' '"state":"running"'
has "sleep with I" "${R[3]}" '"pc":4100,' '"state":"sleeping"'
has "step after sleep" "${R[4]}" '"pc":4098,' "\"regs\":\"$(regs 24=80 22=01)\"" '"sreg":172,' '"state":"running"'
has "sleep without I" "${R[5]}" '"pc":4100,' '"state":"sleeping"'
has "step after sleep without I" "${R[6]}" '"pc":4098,' '"sreg":44,' '"state":"running"'

# --- run_cycle_count guard ------------------------------------------------------
# The knob leaves 1000 cycles in run_cycle_count after init and each step, as a
# simavr run would; without the per-step reset, avr_run_one would run on through
# the nops.
run env AVR_ORACLE_STALE_RUN_CYCLES=1000 < <(echo "$INIT328"
	step 1 4096 "$(regs)" 0 2288 "$NOP16"
	step 2 4098 "$(regs)" 0 2288 "$NOP16"
	echo "$FLUSH")
has "nop guard 1" "${R[2]}" '"pc":4098,' '"cycles":1,'
has "nop guard 2" "${R[3]}" '"pc":4100,' '"cycles":1,'

# --- library messages land in log, not on stdout --------------------------------
# eijmp (0x9419) on atmega328p: simavr logs "Invalid Opcode" and jumps to Z.
run < <(echo "$INIT328"
	step 1 4096 "$(regs 30=00 31=08)" 0 2288 '[{"addr":4096,"hex":"19940000"}]'
	step 2 4096 "$(regs 24=7f 22=01)" 0 2288 '[{"addr":4096,"hex":"860f0000"}]'
	echo "$FLUSH")
has "eijmp log" "${R[2]}" '"pc":4096,' '"log":["CORE: *** 1000: Invalid Opcode SP=08f0 O=9419"]'
has "clean log after" "${R[3]}" '"log":[]'
protocol_only "log"
grep -q 'Invalid Opcode' "$TMP/err" && ok || bad "log: message missing on stderr"
if grep -v '"log":\["' "$TMP/out" | grep -q 'Invalid'; then bad "log: message outside log on stdout"; else ok; fi

# --- errors are responses; the harness carries on --------------------------------
run < <(echo "$INIT328"
	echo '{"op":"step","id":5,'
	echo 'not json'
	echo '{"op":"bogus","id":6}'
	step 7 32768 "$(regs)" 0 2288 '[]'
	step 8 4097 "$(regs)" 0 2288 '[]'
	step 9 4096 "$(regs)" 0 2288 '[]' '[{"addr":2303,"hex":"0000"}]'
	step 10 4096 "$(regs)" 0 2288 '[{"addr":32766,"hex":"000000"}]'
	step 11 4096 "$(regs 30=00 31=90)" 0 2288 '[{"addr":4096,"hex":"c8950000"}]'
	step 12 4096 "$(regs 26=00 27=09)" 0 2288 '[{"addr":4096,"hex":"0c900000"}]'
	step 13 4096 "$(regs)" 0 2304 '[{"addr":4096,"hex":"0f930000"}]'
	echo '{"op":"step","id":14,"pc":4096,"regs":"00","sreg":0,"sp":2288,"flash":[],"data":[]}'
	echo '{"op":"step","id":15,"pc":4096}'
	step 16 4096 "$(regs)" 0 2288 '[]' '[{"addr":300,"hex":"0g"}]'
	step 17 4096 "$(regs 30=00 31=01)" 0 2288 '[{"addr":4096,"hex":"c8950000"},{"addr":256,"hex":"ab"}]'
	step 18 4096 "$(regs 30=00 31=08)" 0 2288 '[{"addr":4096,"hex":"d8950000"}]'
	echo "$FLUSH")
has "bad json" "${R[2]}" '{"id":5,"error":"bad json'
has "not json" "${R[3]}" '{"error":"bad json'
has "unknown op" "${R[4]}" '{"id":6,"error":"unknown op bogus"}'
has "pc outside flash" "${R[5]}" '{"id":7,"error":"pc 32768 outside flash'
has "odd pc" "${R[6]}" '{"id":8,"error":"pc 4097 outside flash or odd"}'
has "data window" "${R[7]}" '{"id":9,"error":"data window at 2303'
has "flash window" "${R[8]}" '{"id":10,"error":"flash window at 32766'
has "lpm outside flash" "${R[9]}" '{"id":11,"error":"lpm address 0x9000 outside flash"}'
has "ld outside ram" "${R[10]}" '{"id":12,"error":"data address 0x900 outside ram'
has "push outside ram" "${R[11]}" '{"id":13,"error":"data address 0x900 outside ram'
has "short regs" "${R[12]}" '{"id":14,"error":"bad json' 'regs must be 64 hex digits'
has "missing fields" "${R[13]}" '{"id":15,"error":"step needs pc, regs, sreg and sp"}'
has "bad hex" "${R[14]}" '{"id":16,"error":"bad json' 'bad hex digit'
has "lpm inside flash" "${R[15]}" '{"id":17,"pc":4098,' "\"regs\":\"$(regs 0=ab 30=00 31=01)\""
has "elpm without RAMPZ" "${R[16]}" '{"id":18,"pc":4098,' 'Invalid Opcode'
has "errors: flushed" "${R[17]}" '{"op":"flushed","n":16}'
[[ $((${#R[@]} - 1)) == 17 ]] && ok || bad "errors: $((${#R[@]} - 1)) lines, want 16 responses and the marker"

run < <(step 1 4096 "$(regs)" 0 2288 '[]'; echo "$FLUSH")
has "step before init" "${R[1]}" '{"id":1,"error":"no device: send init first"}'

# --- the parser is strict about numbers and NULs ----------------------------------
# Unknown keys are skipped, but their values must still be valid JSON.
Z=$(regs)
run < <(echo "$INIT328"
	echo '{"op":"step","id":1,"x":-}'
	echo '{"op":"step","id":2,"x":1-2}'
	echo '{"op":"step","id":3,"x":1e}'
	echo '{"op":"step","id":4,"x":1.}'
	echo '{"op":"st\u0000ep","id":5}'
	echo "{\"op\":\"step\",\"id\":6,\"x\":-1.5e+3,\"y\":[0,{\"z\":null}],\"pc\":4096,\"regs\":\"$Z\",\"sreg\":0,\"sp\":2288,\"flash\":[{\"addr\":4096,\"hex\":\"0000\"}],\"data\":[]}"
	echo "$FLUSH")
has "number -" "${R[2]}" '{"id":1,"error":"bad json' 'bad number'
has "number 1-2" "${R[3]}" '{"id":2,"error":"bad json'
has "number 1e" "${R[4]}" '{"id":3,"error":"bad json' 'bad number'
has "number 1." "${R[5]}" '{"id":4,"error":"bad json' 'bad number'
has "NUL in op" "${R[6]}" '"error":"bad json' 'NUL (\\u0000) in string'
has "valid extra keys" "${R[7]}" '{"id":6,"pc":4098,'

# --- rampz and eind are required where the device has them -------------------------
# A step that omits them must not inherit the previous step's values.
run < <(echo "$INIT2560"
	echo "{\"op\":\"step\",\"id\":1,\"pc\":16384,\"regs\":\"$Z\",\"sreg\":0,\"sp\":8448,\"rampz\":7,\"eind\":5,\"flash\":[{\"addr\":16384,\"hex\":\"0000\"}],\"data\":[]}"
	echo "{\"op\":\"step\",\"id\":2,\"pc\":16384,\"regs\":\"$Z\",\"sreg\":0,\"sp\":8448,\"flash\":[{\"addr\":16384,\"hex\":\"0000\"}],\"data\":[]}"
	echo "{\"op\":\"step\",\"id\":3,\"pc\":16384,\"regs\":\"$Z\",\"sreg\":0,\"sp\":8448,\"rampz\":0,\"flash\":[{\"addr\":16384,\"hex\":\"0000\"}],\"data\":[]}"
	echo "$INIT328"
	echo "{\"op\":\"step\",\"id\":4,\"pc\":4096,\"regs\":\"$Z\",\"sreg\":0,\"sp\":2288,\"flash\":[{\"addr\":4096,\"hex\":\"0000\"}],\"data\":[]}"
	echo "$FLUSH")
has "rampz given" "${R[2]}" '{"id":1,"pc":16386,' '"rampz":7,' '"eind":5,'
has "rampz missing" "${R[3]}" '{"id":2,"error":"step needs rampz and eind on this device"}'
hasnt "rampz missing" "${R[3]}" '"rampz":7'
has "eind missing" "${R[4]}" '{"id":3,"error":"step needs rampz and eind on this device"}'
has "no rampz on 328p" "${R[6]}" '{"id":4,"pc":4098,' '"rampz":0,' '"eind":0,'

# --- pointer and stack accesses to hooked I/O are refused --------------------------
# 0xc6 (198) is UDR0 on atmega328p, hooked by the UART; 0x3e (62) is GPIOR0, not
# hooked. Registers and unhooked I/O stay allowed.
run < <(echo "$INIT328"
	step 1 4096 "$(regs 26=c6 27=00)" 0 2288 '[{"addr":4096,"hex":"0c900000"}]'
	step 2 4096 "$(regs 16=a5)" 0 198 '[{"addr":4096,"hex":"0f930000"}]'
	step 3 4096 "$(regs)" 0 199 '[{"addr":4096,"hex":"00d00000"}]'
	step 4 4096 "$(regs 28=c0 29=00 5=11)" 0 2288 '[{"addr":4096,"hex":"5e820000"}]'
	step 5 4096 "$(regs 26=3e 27=00)" 0 2288 '[{"addr":4096,"hex":"0c900000"}]' '[{"addr":62,"hex":"5a"}]'
	step 6 4096 "$(regs 5=77 26=05 27=00)" 0 2288 '[{"addr":4096,"hex":"0c900000"}]'
	echo "$FLUSH")
has "init hooks UDR0" "${R[1]}" ',198]}'
has "ld from hooked" "${R[2]}" '{"id":1,"error":"pointer or stack access to hooked i/o 0xc6"}'
has "push to hooked" "${R[3]}" '{"id":2,"error":"pointer or stack access to hooked i/o 0xc6"}'
has "rcall to hooked" "${R[4]}" '{"id":3,"error":"pointer or stack access to hooked i/o 0xc6"}'
has "std to hooked" "${R[5]}" '{"id":4,"error":"pointer or stack access to hooked i/o 0xc6"}'
has "ld from unhooked i/o" "${R[6]}" '{"id":5,"pc":4098,' "\"regs\":\"$(regs 0=5a 26=3e 27=00)\""
has "ld from a register" "${R[7]}" '{"id":6,"pc":4098,' "\"regs\":\"$(regs 0=77 5=77 26=05 27=00)\""

# --- a library printf() during a step stays off the protocol ----------------------
run env AVR_ORACLE_STDOUT_NOISE=1 < <(echo "$INIT328"
	step 1 4096 "$(regs 24=7f 22=01)" 0 2288 '[{"addr":4096,"hex":"860f0000"}]'
	echo "$FLUSH"
	step 2 4096 "$(regs 24=7f 22=01)" 0 2288 '[{"addr":4096,"hex":"860f0000"}]'
	echo "$FLUSH")
has "noise: step" "${R[2]}" '{"id":1,"pc":4098,'
protocol_only "noise"
grep -q 'test noise on stdout' "$TMP/err" && ok || bad "noise: printf output missing on stderr"

# --- init twice, a failed init keeps the device ----------------------------------
# call 0x2000 (0x940e 0x1000) at 0x4000 on atmega2560 pushes 3 bytes, low first
# at SP: return word 0x002002.
run < <(echo "$INIT328"
	echo "$INIT2560"
	echo '{"op":"init","mcu":"atmega9"}'
	step 1 16384 "$(regs)" 0 8448 '[{"addr":16384,"hex":"0e940010"}]' '[{"addr":8446,"hex":"000000"}]'
	echo "$FLUSH")
has "init 328p" "${R[1]}" '"ok":true' '"mcu":"atmega328p"'
has "init 2560" "${R[2]}" '"ok":true' '"mcu":"atmega2560"' '"flashend":262143' '"ramend":8703' \
	'"ioend":511' '"ramstart":512' '"pc_bytes":3' '"rampz_addr":91' '"eind_addr":92'
has "init unknown" "${R[3]}" '{"ok":false,"error":"unknown mcu atmega9"}'
has "call on 2560" "${R[4]}" '"pc":8192,' '"sp":8445,' '"data":[{"addr":8446,"hex":"002002"}]' '"log":[]'

# --- call: whole functions of a small program -----------------------------------
# Built here with avr-gcc, so the selftest needs no corpus. Paths in call
# requests are relative to the harness's current directory, so it runs in $TMP.

# bytes <line> <first reg> <count>: regs[first..first+count) of a response, hex.
bytes() {
	local r=${1#*\"regs\":\"}
	printf %s "${r:$((2 * $2)):$((2 * $3))}"
}

# field <line> <name>: a numeric or string field's raw value.
field() {
	local v=${1#*\"$2\":}
	v=${v%%[,\}]*}
	printf %s "${v//\"/}"
}

# sym <elf> <name>: the symbol's address in decimal, without avr-gcc's data offset.
sym() {
	local a
	a=$(avr-nm "$1" | while read -r addr kind name; do [[ $name == "$2" ]] && echo "$addr"; done)
	printf %d $((0x$a & 0xFFFF))
}

# call <id> <elf> <mcu> <entry symbol> <sentinel> <max steps> <args> [stack]
call() {
	local elf=$2 f
	f='{"op":"call","id":%s,"elf":"%s","mcu":"%s","init_until":%s,"entry":%s,'
	f+='"sentinel":%s,"max_steps":%s,"args":%s,"stack":"%s","dump_lo":%s,"dump_hi":%s}\n'
	printf "$f" "$1" "$elf" "$3" "$(sym "$TMP/$elf" main)" "$(sym "$TMP/$elf" "$4")" "$5" "$6" \
		"$7" "${8:-}" "$(sym "$TMP/$elf" __data_start)" "$(sym "$TMP/$elf" __bss_end)"
}

# callraw <id> <file> [mcu]: a call with fixed addresses, for files without symbols.
callraw() {
	printf '{"op":"call","id":%s,"elf":"%s","mcu":"%s","init_until":0,"entry":0,%s}\n' \
		"$1" "$2" "${3:-atmega328p}" '"sentinel":32766,"max_steps":100'
}

if command -v avr-gcc >/dev/null && command -v avr-nm >/dev/null; then
	cat >"$TMP/t.c" <<'EOF'
#include <stdint.h>
#include <avr/io.h>
#define T __attribute__((noinline, noclone))
uint8_t counter = 5;
uint8_t last;
volatile uint16_t in_a = 1, in_b = 2, in_c = 3;
volatile uint64_t out_q;
T uint16_t add3(uint16_t a, uint16_t b, uint16_t c) { return a + b + c; }
T void bump(uint8_t v) { counter += v; last = counter; }
T uint64_t third(uint64_t a, uint64_t b, uint64_t c) { return (a ^ b) + c; }
T uint16_t spin(uint16_t n) { volatile uint16_t i; for (i = 0; i < n; i++) ; return i; }
#ifdef UDR0
T void send(uint8_t v) { UDR0 = v; }
#endif
int main(void)
{
	in_a = add3(in_a, in_b, in_c);
	bump((uint8_t)in_a);
	out_q = third(in_a, in_b, in_c);
	in_a = spin(in_b);
#ifdef UDR0
	send((uint8_t)in_c);
#endif
	return 0;
}
EOF
	built=1
	for mcu in atmega328p atmega2560 attiny85; do
		avr-gcc -std=c99 -mmcu=$mcu -O1 -o "$TMP/t-$mcu.elf" "$TMP/t.c" || built=0
	done
	if [[ $built == 0 ]]; then
		bad "call: avr-gcc failed"
	else
		E=t-atmega328p.elf
		# add3(1000, 2000, 3000) = 6000 = 0x1770 in r25:r24; a in r25:r24, b in
		# r23:r22, c in r21:r20 (avr-gcc ABI).
		A3='[{"addr":20,"hex":"b80bd007e803"}]'
		# third(1, 2, 0x0102030405060708): a in r25..r18, b in r17..r10, c on the
		# stack, low byte first at the lowest address. Result (1^2)+c in r25..r18.
		T3='[{"addr":10,"hex":"0200000000000000"},{"addr":18,"hex":"0100000000000000"}]'
		# run_in [env ...]: run, but in $TMP.
		run_in() {
			(cd "$TMP" && "$@" "$BIN" >"$TMP/out" 2>"$TMP/err")
			status=$?
			mapfile -t R < <(printf '\n'; cat "$TMP/out")
		}
		run_in < <(call 1 $E atmega328p add3 32766 100000 "$A3"
			call 2 $E atmega328p bump 32766 100000 '[{"addr":24,"hex":"07"}]'
			call 3 $E atmega328p bump 32766 100000 '[{"addr":24,"hex":"07"}]'
			call 4 $E atmega328p third 32766 100000 "$T3" 0807060504030201
			call 5 $E atmega328p spin 32766 50 '[{"addr":24,"hex":"e803"}]'
			call 6 $E atmega328p send 32766 100000 '[{"addr":24,"hex":"41"}]'
			call 7 t-atmega2560.elf atmega2560 add3 262142 100000 "$A3"
			call 8 t-attiny85.elf attiny85 add3 8190 100000 "$A3"
			echo "$FLUSH")
		has "call add3" "${R[1]}" '{"id":1,"result":"returned",' '"pc":32766,' '"sp":2301,' '"log":[]'
		hasnt "call add3" "${R[1]}" '"reason"'
		[[ $(bytes "${R[1]}" 24 2) == 7017 && $(bytes "${R[1]}" 1 1) == 00 ]] && ok ||
			bad "call add3: r25:r24 $(bytes "${R[1]}" 24 2), r1 $(bytes "${R[1]}" 1 1)"
		[[ $(field "${R[1]}" init_steps) -gt 0 && $(field "${R[1]}" steps) -gt 0 ]] && ok ||
			bad "call add3: no steps in ${R[1]}"
		# The stack window starts at the lowest SP + 1: add3 pushes nothing, so it
		# holds the sentinel (16383, high byte first) and main's return address.
		has "call add3: stack" "${R[1]}" '},{"addr":2300,"hex":"3fff'
		# bump twice: each call starts from the state at main, so both give 5 + 7.
		off=$(($(sym "$TMP/$E" counter) - $(sym "$TMP/$E" __data_start)))
		d2=$(field "${R[2]}" hex)
		has "call bump" "${R[2]}" '{"id":2,"result":"returned",' \
			"\"data\":[{\"addr\":$(sym "$TMP/$E" __data_start),\"hex\":\""
		[[ ${d2:$((2 * off)):2} == 0c ]] && ok ||
			bad "call bump: counter ${d2:$((2 * off)):2} in $d2, want 0c"
		[[ ${R[2]#*\"init_steps\"} == "${R[3]#*\"init_steps\"}" ]] && ok ||
			bad "call bump twice: ${R[2]} vs ${R[3]}"
		# The caller pops stack arguments: SP is 8 below its value at main. The stack
		# window has the sentinel below the stack arguments.
		has "call third" "${R[4]}" '{"id":4,"result":"returned",' '"sp":2293,' '3fff0807060504030201'
		[[ $(bytes "${R[4]}" 18 8) == 0b07060504030201 ]] && ok ||
			bad "call third: r18..r25 $(bytes "${R[4]}" 18 8)"
		has "call step limit" "${R[5]}" '{"id":5,"result":"step_limit",' '"steps":50,'
		has "call hooked i/o" "${R[6]}" \
			'{"id":6,"result":"crashed","reason":"constant-address access to hooked i/o 0xc6"'
		# main was called with a 3-byte return address.
		has "call 2560" "${R[7]}" '{"id":7,"result":"returned",' '"pc":262142,' '"sp":8700,'
		[[ $(bytes "${R[7]}" 24 2) == 7017 ]] && ok ||
			bad "call 2560: r25:r24 $(bytes "${R[7]}" 24 2)"
		has "call tiny85" "${R[8]}" '{"id":8,"result":"returned",' '"pc":8190,' '"sp":605,'
		[[ $(bytes "${R[8]}" 24 2) == 7017 ]] && ok ||
			bad "call tiny85: r25:r24 $(bytes "${R[8]}" 24 2)"
		has "call: flushed" "${R[9]}" '{"op":"flushed","n":8}'
		protocol_only "call"

		# A crash in a step is not counted and leaves PC at its instruction: the same
		# PC and step count as a step limit just before it.
		spin_call() { call 1 $E atmega328p spin 32766 "$1" '[{"addr":24,"hex":"e803"}]'; }
		run_in < <(spin_call 7; echo "$FLUSH")
		limit=${R[1]}
		run_in env AVR_ORACLE_CRASH_STEP=7 < <(spin_call 100000; echo "$FLUSH")
		pc=$(field "$limit" pc)
		has "call crash" "${R[1]}" '{"id":1,"result":"crashed",' \
			"\"reason\":\"simavr crashed at pc 0x$(printf %x "$pc") (see log)\"" \
			'"steps":7,' "\"pc\":$pc,"
		has "call crash: limit" "$limit" '"result":"step_limit",' '"steps":7,'
		hasnt "call crash: log" "${R[1]}" '"log":[]'

		# Bad call requests are error responses. The file must be an AVR ELF with
		# code, built for the mcu.
		avr-objcopy -O ihex "$TMP/$E" "$TMP/t.hex"
		mkdir "$TMP/dir"
		cp "$BIN" "$TMP/host.elf"
		cp "$TMP/$E" "$TMP/t-machine.elf"
		printf '\003\000' | dd of="$TMP/t-machine.elf" bs=1 seek=18 conv=notrunc status=none
		avr-gcc -mmcu=atmega328p -c -x c /dev/null -o "$TMP/empty.o"
		run_in < <(callraw 1 missing.elf
			echo '{"op":"call","id":2,"elf":"t-atmega328p.elf","mcu":"atmega328p"}'
			call 3 $E atmega9 add3 32766 100 '[]'
			call 4 $E atmega328p add3 32767 100 '[]'
			call 5 $E atmega328p add3 32766 100 '[{"addr":30,"hex":"000000"}]'
			call 6 $E atmega328p add3 32766 100 '[]' | sed 's/"init_until":[0-9]*/"init_until":2/'
			callraw 7 t.hex
			callraw 8 dir
			callraw 9 /dev/zero
			callraw 10 host.elf
			callraw 11 t-machine.elf
			callraw 12 t-attiny85.elf atmega328p
			callraw 13 t-atmega2560.elf attiny85
			callraw 14 empty.o
			echo "$FLUSH")
		has "call missing elf" "${R[1]}" '{"id":1,"error":"cannot read missing.elf'
		has "call missing fields" "${R[2]}" \
			'{"id":2,"error":"call needs elf, mcu, init_until, entry, sentinel and max_steps"}'
		has "call unknown mcu" "${R[3]}" '{"id":3,"error":"unknown mcu atmega9"}'
		has "call odd sentinel" "${R[4]}" \
			'{"id":4,"error":"entry, init_until and sentinel must be even'
		has "call args outside" "${R[5]}" \
			'{"id":5,"error":"args window at r30 (3 bytes) outside the registers"}'
		has "call init never reached" "${R[6]}" '{"id":6,"error":"init '
		has "call hex file" "${R[7]}" '{"id":7,"error":"t.hex is not an ELF file"}'
		has "call directory" "${R[8]}" '{"id":8,"error":"dir is not an ELF file"}'
		has "call /dev/zero" "${R[9]}" '{"id":9,"error":"/dev/zero is not an ELF file"}'
		has "call host elf" "${R[10]}" \
			'{"id":10,"error":"host.elf is not a 32-bit little-endian ELF"}'
		has "call e_machine" "${R[11]}" \
			'{"id":11,"error":"t-machine.elf is not an AVR ELF (e_machine 3)"}'
		has "call avr25 on avr5" "${R[12]}" \
			'{"id":12,"error":"t-attiny85.elf is built for avr25, atmega328p is avr5"}'
		has "call avr6 on avr25" "${R[13]}" \
			'{"id":13,"error":"t-atmega2560.elf is built for avr6, attiny85 is avr25"}'
		has "call no code" "${R[14]}" '{"id":14,"error":"cannot load empty.o, or it has no code"}'
		has "call errors: flushed" "${R[15]}" '{"op":"flushed","n":14}'
	fi
else
	echo "selftest: avr-gcc or avr-nm not found, call cases skipped"
fi

# --- nothing is written before the flush; quit exits 0 ---------------------------
# Both FIFOs are opened read-write here, so no open blocks even if the harness
# never starts; every read has a timeout, and `timeout` bounds the harness.
mkfifo "$TMP/in" "$TMP/outp"
exec 3<>"$TMP/in" 4<>"$TMP/outp"
timeout 20 "$BIN" <"$TMP/in" >"$TMP/outp" 2>"$TMP/err" 3>&- 4>&- &
pid=$!
echo "$INIT328" >&3
# A line here would be output before the flush. Only a slow harness could hide
# one, never fake one, so this check cannot fail spuriously.
if IFS= read -r -t 1 -u 4 line; then bad "output before flush: $line"; else ok; fi
echo "$FLUSH" >&3
if IFS= read -r -t 10 -u 4 line; then
	has "fifo: init after flush" "$line" '"ok":true'
else
	bad "fifo: no init response within 10 s of the flush"
fi
if IFS= read -r -t 10 -u 4 line; then
	has "fifo: marker" "$line" '{"op":"flushed","n":1}'
else
	bad "fifo: no flushed marker within 10 s"
fi
echo '{"op":"quit"}' >&3
wait "$pid"
status=$?
exec 3>&- 4<&-
[[ $status == 0 ]] && ok || bad "quit: exit status $status (124: timed out)"

echo "selftest: $pass passed, $fail failed"
[[ $fail == 0 ]]
