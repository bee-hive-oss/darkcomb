#!/bin/sh
# Build GNU patch with --coverage if needed, run its own tests, write gcov JSON
# and an lcov summary into the directory named by $1.
#
# The tarball is downloaded only when the tree is not already built. A container
# build does that download; the test run itself does not use the network.
set -eu

OUT=${1:?output directory}
VERSION=2.8.1
SHA256=0f7b43c7ea450c5d3e9eaf8301177628bc0171d580b2bd6a72822409767144ff
URL="https://ftpmirror.gnu.org/gnu/patch/patch-${VERSION}.tar.gz"

if [ -n "${PATCH_TREE:-}" ]; then
	TREE=$PATCH_TREE
elif [ -x /opt/src/patch-${VERSION}/src/patch ]; then
	TREE=/opt/src/patch-${VERSION}
else
	TREE=${DARKCOMB_PATCH_TREE:-/tmp/darkcomb-patch-${VERSION}}
fi

mkdir -p "$OUT"

if [ ! -x "$TREE/src/patch" ]; then
	parent=$(dirname "$TREE")
	mkdir -p "$parent"
	if [ -n "${DARKCOMB_PATCH_TARBALL:-}" ]; then
		tarball=$DARKCOMB_PATCH_TARBALL
		owned_tarball=0
	else
		tarball=$(mktemp)
		owned_tarball=1
		curl -fsSL -o "$tarball" "$URL" \
			|| curl -fsSL -o "$tarball" "https://ftp.gnu.org/gnu/patch/patch-${VERSION}.tar.gz"
	fi
	echo "${SHA256}  ${tarball}" | sha256sum -c
	rm -rf "$TREE"
	mkdir -p "$parent"
	tar -xzf "$tarball" -C "$parent"
	if [ "$owned_tarball" -eq 1 ]; then
		rm -f "$tarball"
	fi
	extracted="$parent/patch-${VERSION}"
	if [ "$extracted" != "$TREE" ]; then
		rm -rf "$TREE"
		mv "$extracted" "$TREE"
	fi
	(
		cd "$TREE"
		./configure --prefix="/opt/gnu/patch-${VERSION}" CFLAGS="--coverage -O0 -g"
		make -j"$(nproc)"
	)
fi

(
	cd "$TREE"
	set +e
	make check
	status=$?
	set -e
	printf '%s\n' "$status" > "$OUT/make-check-status.txt"
)

# gcov JSON for the program sources, not the gnulib copy under lib/.
(
	cd "$OUT"
	for src in "$TREE"/src/*.c; do
		[ -f "$src" ] || continue
		gcov --json-format --branch-probabilities -o "$TREE/src" "$src" >/dev/null || continue
	done
)

if command -v lcov >/dev/null 2>&1; then
	info="$OUT/coverage.info"
	if lcov --help 2>&1 | grep -q -- '--branch-coverage'; then
		rc="--branch-coverage"
	elif lcov --help 2>&1 | grep -q lcov_branch_coverage; then
		rc="--rc lcov_branch_coverage=1"
	else
		rc="--rc branch_coverage=1"
	fi
	# shellcheck disable=SC2086
	lcov --capture --directory "$TREE/src" --output-file "$info" $rc \
		--ignore-errors empty,mismatch,unused >/dev/null 2>&1 \
		|| lcov --capture --directory "$TREE/src" --output-file "$info" $rc >/dev/null
	lcov --summary "$info" $rc > "$OUT/lcov-summary.txt" 2>&1 || true
fi
