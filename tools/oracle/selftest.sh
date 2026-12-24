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
