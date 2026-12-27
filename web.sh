#!/bin/sh
# Builds the website and starts it:
#   ./web.sh fw.hex              or an ELF file, or a project: fw.hex.holodec
#   ./web.sh fw.hex -port=8020   all options go to holodec-web; without any it lists them
# Ctrl-C stops it.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

if ! command -v odin > /dev/null; then
	echo "web.sh: odin is not on the PATH, see README.md for the release that is needed" >&2
	exit 1
fi

mkdir -p "$root/build"
if ! odin build "$root/holodec-web" -out:"$root/build/holodec-web" -vet -strict-style; then
	echo "web.sh: the build failed." >&2
	exit 1
fi
exec "$root/build/holodec-web" "$@"
