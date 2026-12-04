#!/bin/sh
# Build an AddressSanitizer plus UndefinedBehaviorSanitizer AFL++ binary of
# GNU patch 2.8.1 when it is not already installed, then run one chunk.
#
# The tarball pin matches containers/gnu-patch-coverage.sh. A container build
# does the download. `podman run --network=none` does not fetch and reads no
# tokens.
#
# Usage: gnu-patch-fuzz.sh OUT_DIR SEEDS_DIR MINUTES
set -eu

OUT=${1:?output directory}
SEEDS=${2:?seeds directory}
MINUTES=${3:?chunk minutes}

VERSION=2.8.1
SHA256=0f7b43c7ea450c5d3e9eaf8301177628bc0171d580b2bd6a72822409767144ff
URL="https://ftpmirror.gnu.org/gnu/patch/patch-${VERSION}.tar.gz"
PREFIX="/opt/gnu/patch-${VERSION}"
BINARY="${PREFIX}/bin/patch"

case $MINUTES in
	''|*[!0-9]*)
		echo "minutes must be a positive integer" >&2
		exit 2
		;;
esac
if [ "$MINUTES" -lt 1 ]; then
	echo "minutes must be at least 1" >&2
	exit 2
fi

if [ ! -x "$BINARY" ]; then
	TREE=${DARKCOMB_PATCH_TREE:-/tmp/darkcomb-patch-${VERSION}}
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
		export AFL_USE_ASAN=1
		export AFL_USE_UBSAN=1
		./configure --prefix="$PREFIX" CC="${CC:-afl-clang-fast}" CFLAGS="-O1 -g"
		make -j"$(nproc)"
		make install
	)
fi

mkdir -p "$OUT"
export AFL_SKIP_CPUFREQ=1
export AFL_NO_AFFINITY=1
export ASAN_OPTIONS="${ASAN_OPTIONS:-abort_on_error=1:symbolize=0}"
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}"
LIMIT=$((MINUTES * 60))
set +e
afl-fuzz -i "$SEEDS" -o "$OUT/afl" -V "$LIMIT" -m none -- "$BINARY" -p0
status=$?
set -e

mkdir -p "$OUT/crashes"
# Prefix with the instance and the kind so a hang and a crash that share
# an AFL id both survive. The differential harness reads this flat folder.
for dir in "$OUT/afl"/*/crashes "$OUT/afl"/*/hangs "$OUT/afl"/crashes "$OUT/afl"/hangs; do
	[ -d "$dir" ] || continue
	label=$(basename "$(dirname "$dir")")-$(basename "$dir")
	for input in "$dir"/id:*; do
		[ -f "$input" ] || continue
		cp "$input" "$OUT/crashes/${label}-$(basename "$input")"
	done
done
exit "$status"
