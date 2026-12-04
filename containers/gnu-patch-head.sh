#!/bin/sh
# Clone GNU patch's public git repository read only and build that head
# with the same sanitizer flags as the 2.8.1 release build in
# containers/Containerfile.gnu-patch-fuzz. Never pushes.
#
# This script runs on GitHub Actions only. The fuzz run image stays
# network-none; this clone is the separate head build.
#
# Usage: gnu-patch-head.sh OUT_DIR
set -eu

if [ "${GITHUB_ACTIONS:-}" != "true" ] && [ "${DARKCOMB_ONE_OFF_PROOF:-}" != "1" ]; then
	echo "githead: heavy work runs on GitHub Actions, never on the maintainer's laptop" >&2
	exit 2
fi

OUT=${1:?output directory}
URL="https://git.savannah.gnu.org/git/patch.git"
TREE=${DARKCOMB_PATCH_HEAD_TREE:-/tmp/darkcomb-patch-head}

if [ ! -d "$TREE/.git" ]; then
	git clone --depth 1 "$URL" "$TREE"
else
	git -C "$TREE" fetch --depth 1 origin
	git -C "$TREE" checkout --detach FETCH_HEAD
fi

COMMIT=$(git -C "$TREE" rev-parse HEAD)
mkdir -p "$OUT"
printf '%s\n' "$COMMIT" > "$OUT/commit"

(
	cd "$TREE"
	if [ ! -f configure ]; then
		if [ -f bootstrap ]; then
			./bootstrap
		else
			autoreconf -fi
		fi
	fi
	export AFL_USE_ASAN=1
	export AFL_USE_UBSAN=1
	./configure CC=clang CFLAGS="-O1 -g -fsanitize=address,undefined"
	make -j"$(nproc)"
)
