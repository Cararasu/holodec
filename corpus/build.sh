#!/usr/bin/env bash
# Builds the AVR corpus (oracle plan, decisions 14-16) from corpus/src/*.c into
# corpus/out/<mcu>/<prog>-O<lvl>.{elf,hex,lst,sym} plus corpus/out/TOOLCHAIN.txt.
# corpus/out/ is git-ignored: the outputs are rebuilt on each machine and on CI.
#
#   corpus/build.sh           build corpus/out
#   corpus/build.sh --check   build corpus/out, build again into a temporary
#                             directory, and require byte-identical outputs
#
# Runs on Linux/WSL from any directory. Refuses to run with other tool versions
# than the pinned ones below unless HOLODEC_CORPUS_ANY_TOOLCHAIN=1. Exits
# non-zero on any failure.
#
#   .elf  avr-gcc output with symbols and DWARF 4 (build path mapped to ".").
#         -gdwarf-4, not -g: this avr-gcc emits stabs for a bare -g.
#   .hex  avr-objcopy -O ihex -R .eeprom of the stripped .elf
#   .lst  avr-objdump -d -z (-z: runs of zeros are listed, not "...")
#   .sym  avr-nm -n --defined-only
#
# A program that does not fit a device (flash: .text + .data, RAM: .data +
# .bss) at some level is skipped for that device at every level, with a
# "skip <mcu> <prog> ..." line in TOOLCHAIN.txt.
set -euo pipefail
export LC_ALL=C TZ=UTC

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

LEVELS=(0 1 2 3 s)
DEVICES=(atmega328p atmega2560 attiny85)
declare -A FLASH=([atmega328p]=32768 [atmega2560]=262144 [attiny85]=8192)
declare -A RAM=([atmega328p]=2048 [atmega2560]=8192 [attiny85]=512)

# Ubuntu 24.04 package versions (dpkg-query -W). libsimavr-dev records the
# simavr version the oracle links against; the simavr runtime package is not
# needed (CI does not install it, plan decision 18).
PINNED_PACKAGES=(
	"gcc-avr 1:7.3.0+Atmel3.7.0-1"
	"binutils-avr 2.26.20160125+Atmel3.7.0-2"
	"avr-libc 1:2.0.0+Atmel3.7.0-1"
	"libsimavr-dev 1.6+dfsg-3build2"
)
PINNED_GCC="avr-gcc (GCC) 7.3.0"
PINNED_BINUTILS="GNU objdump (GNU Binutils) 2.26.20160125"

# Besides these: -O<lvl> -mmcu=<mcu> -fdebug-prefix-map=$PWD=. ($PWD is the
# repository root), which keeps the build path out of the DWARF.
CFLAGS=(-std=c99 -Wall -Wextra -Werror -gdwarf-4)
# Written literally into TOOLCHAIN.txt, so the file holds no build path.
CFLAGS_TEXT="${CFLAGS[*]} -O<lvl> -mmcu=<mcu> -fdebug-prefix-map=\$PWD=."

die() {
	echo "corpus/build.sh: $*" >&2
	exit 1
}

check=0
case $# in
0) ;;
1) [[ $1 == --check ]] || die "usage: corpus/build.sh [--check]"; check=1 ;;
*) die "usage: corpus/build.sh [--check]" ;;
esac

for tool in avr-gcc avr-objcopy avr-objdump avr-nm avr-strip avr-size; do
	command -v "$tool" >/dev/null || die "$tool not found (apt packages gcc-avr binutils-avr avr-libc)"
done

package_version() {
	local v
	if command -v dpkg-query >/dev/null && v=$(dpkg-query -W -f='${Version}' "$1" 2>/dev/null) && [[ -n $v ]]; then
		echo "$v"
	else
		echo "not-installed"
	fi
}

# The toolchain section of TOOLCHAIN.txt; also checks the pins.
toolchain_text() {
	local entry name want have gcc binutils mismatch=0
	echo "# AVR corpus toolchain, written by corpus/build.sh"
	for entry in "${PINNED_PACKAGES[@]}"; do
		name=${entry%% *}
		want=${entry#* }
		have=$(package_version "$name")
		echo "package $name $have"
		if [[ $have != "$want" ]]; then
			echo "corpus/build.sh: $name is $have, pinned $want" >&2
			mismatch=1
		fi
	done
	# First lines, without a pipe into head (which could fail under pipefail).
	gcc=$(avr-gcc --version)
	gcc=${gcc%%$'\n'*}
	binutils=$(avr-objdump --version)
	binutils=${binutils%%$'\n'*}
	echo "avr-gcc --version: $gcc"
	echo "avr-objdump --version: $binutils"
	[[ $gcc == "$PINNED_GCC" ]] || { echo "corpus/build.sh: avr-gcc is '$gcc', pinned '$PINNED_GCC'" >&2; mismatch=1; }
	[[ $binutils == "$PINNED_BINUTILS" ]] || { echo "corpus/build.sh: avr-objdump is '$binutils', pinned '$PINNED_BINUTILS'" >&2; mismatch=1; }
	if ((mismatch)); then
		if [[ ${HOLODEC_CORPUS_ANY_TOOLCHAIN:-} == 1 ]]; then
			echo "corpus/build.sh: HOLODEC_CORPUS_ANY_TOOLCHAIN=1, building anyway" >&2
			echo "pins not met (HOLODEC_CORPUS_ANY_TOOLCHAIN=1)"
		else
			echo "corpus/build.sh: toolchain differs from the pinned one; set HOLODEC_CORPUS_ANY_TOOLCHAIN=1 to build anyway" >&2
			return 1
		fi
	else
		echo "pins met"
	fi
	echo "flags $CFLAGS_TEXT"
	echo "levels ${LEVELS[*]/#/O}"
	echo "devices ${DEVICES[*]}"
}

PROGRAMS=()
# nullglob: an empty corpus/src gives no iterations, not a literal "*.c".
shopt -s nullglob
for src in corpus/src/*.c; do
	PROGRAMS+=("$(basename "$src" .c)")
done
shopt -u nullglob
((${#PROGRAMS[@]} > 0)) || die "no programs in corpus/src"

# Prints "<flash> <ram>" bytes used by an ELF.
elf_usage() {
	avr-size -A "$1" | awk '
		$1 == ".text" { t = $2 }
		$1 == ".data" { d = $2 }
		$1 == ".bss" { b = $2 }
		END { print t + d, d + b }'
}

# build_into <out dir>: builds every (program, level, device) into <out dir>.
# Counters for the summary are left in BUILT and SKIPPED.
build_into() {
	local out=$1 tmp dev prog lvl base usage flash ram reason
	tmp=$(mktemp -d "$STAGE/tmp.XXXXXX")
	BUILT=0
	SKIPPED=()
	toolchain_text >"$tmp/TOOLCHAIN.txt"
	for dev in "${DEVICES[@]}"; do
		mkdir -p "$out/$dev"
		for prog in "${PROGRAMS[@]}"; do
			reason=
			for lvl in "${LEVELS[@]}"; do
				base=$out/$dev/$prog-O$lvl
				avr-gcc "${CFLAGS[@]}" "-O$lvl" "-mmcu=$dev" "-fdebug-prefix-map=$PWD=." \
					-o "$base.elf" "corpus/src/$prog.c" || die "avr-gcc failed: $prog -O$lvl -mmcu=$dev"
				usage=$(elf_usage "$base.elf")
				flash=${usage% *}
				ram=${usage#* }
				if ((flash > FLASH[$dev] || ram > RAM[$dev])); then
					reason="O$lvl needs $flash bytes flash, $ram bytes RAM; $dev has ${FLASH[$dev]}, ${RAM[$dev]}"
					break
				fi
				avr-strip -o "$tmp/stripped.elf" "$base.elf"
				avr-objcopy -O ihex -R .eeprom "$tmp/stripped.elf" "$base.hex"
				# Run in the output directory: objdump prints the file name in its header.
				(cd "$out/$dev" && avr-objdump -d -z "$prog-O$lvl.elf") >"$base.lst"
				avr-nm -n --defined-only "$base.elf" >"$base.sym"
			done
			if [[ -n $reason ]]; then
				rm -f "$out/$dev/$prog"-O*.{elf,hex,lst,sym}
				SKIPPED+=("$dev $prog")
				echo "skip $dev $prog: $reason" >>"$tmp/TOOLCHAIN.txt"
				echo "corpus/build.sh: skipped $prog on $dev: $reason" >&2
			else
				BUILT=$((BUILT + ${#LEVELS[@]}))
			fi
		done
	done
	mv "$tmp/TOOLCHAIN.txt" "$out/TOOLCHAIN.txt"
	rm -rf "$tmp"
	# Reproducibility across machines: no build path may end up in an output.
	# grep exits 0 on a match, 1 on none and 2 on an error.
	local status=0
	grep -rlF -e "$ROOT" -e "$out" "$out" >&2 || status=$?
	case $status in
	0) die "the files above contain a build path" ;;
	1) ;;
	*) die "grep for build paths failed (exit $status)" ;;
	esac
}

total_files=0
total_bytes=0
count_outputs() {
	total_files=$(find "$1" -type f | wc -l)
	total_bytes=$(find "$1" -type f -printf '%s\n' | awk '{ s += $1 } END { print s + 0 }')
}

OUT=$ROOT/corpus/out
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

# Build into a staging directory first, so a failed build leaves no partial
# corpus/out behind.
build_into "$STAGE/a"
rm -rf "$OUT"
cp -r "$STAGE/a" "$OUT"
count_outputs "$OUT"
echo "corpus: ${#PROGRAMS[@]} programs, ${#LEVELS[@]} levels, ${#DEVICES[@]} devices:" \
	"$BUILT builds, ${#SKIPPED[@]} (device, program) pairs skipped, $total_files files, $total_bytes bytes in corpus/out"
for s in "${SKIPPED[@]}"; do
	echo "  skipped: $s"
done

if ((check)); then
	build_into "$STAGE/b"
	(cd "$OUT" && find . -type f | sort) >"$STAGE/files-a"
	(cd "$STAGE/b" && find . -type f | sort) >"$STAGE/files-b"
	diff "$STAGE/files-a" "$STAGE/files-b" >&2 || die "check: the two builds produced different file lists"
	differ=0
	while IFS= read -r f; do
		if ! cmp -s "$OUT/$f" "$STAGE/b/$f"; then
			echo "check: differs: $f" >&2
			differ=$((differ + 1))
		fi
	done <"$STAGE/files-a"
	((differ == 0)) || die "check: $differ files differ between two builds"
	echo "check: $total_files files byte-identical in two builds"
fi
