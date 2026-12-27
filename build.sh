#!/bin/sh
# Builds build/holodec, the command line tool, and build/holodec-web, the website.
# Options go to odin: ./build.sh -o:speed makes faster programs, but takes longer.
# web.sh builds only the website and starts it.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

if ! command -v odin > /dev/null; then
	echo "build.sh: odin is not on the PATH, see README.md for the release that is needed" >&2
	exit 1
fi

mkdir -p "$root/build"
odin build "$root/src" -out:"$root/build/holodec" -vet -strict-style "$@"
odin build "$root/holodec-web" -out:"$root/build/holodec-web" -vet -strict-style "$@"
echo "built build/holodec and build/holodec-web"
