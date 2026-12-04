#!/bin/sh
# Build an AddressSanitizer plus UndefinedBehaviorSanitizer AFL++ binary of
# GNU patch 2.8.1 when it is not already installed, then run one chunk.
#
# The tarball pin matches containers/gnu-patch-coverage.sh. A container build
# does the download. `podman run --network=none` does not fetch and reads no
# tokens.
#
# Usage: gnu-patch-fuzz.sh OUT_DIR SEEDS_DIR MINUTES
#
# The checked-in corpus is containers/gnu-patch-seeds/: unified, context,
# and ed diffs, plus matching originals under orig/. The repo is mounted
# read-only at run time, so this script copies those files under OUT.
# A caller directory that is missing, empty, or only an empty or one-line
# fallback does not replace that corpus. Originals are staged in the work
# directory so `patch -p0` can open them.
#
# After the chunk, the queue is unioned with the corpus the run started
# from and written to OUT/corpus. A result that drops a starting file is
# refused. The helper is darkcomb.corpus.grow. The fuzz image has no
# Python, so the same rule is also written in shell below.
set -eu

# True for an empty file or one line that is not a diff header.
one_line_fallback() {
	file=$1
	if [ ! -s "$file" ]; then
		return 0
	fi
	newlines=$(tr -cd '\n' < "$file" | wc -c)
	newlines=$(printf '%s' "$newlines" | tr -d ' ')
	if [ "$newlines" -gt 1 ]; then
		return 1
	fi
	if grep -q -e '^--- ' -e '^\*\*\* ' -e '^Index:' -e '^@@ ' -e '^[0-9][0-9]*[acd]' "$file"; then
		return 1
	fi
	return 0
}

# Union START with queue files. Keep every starting file. Refuse a shrink.
publish_corpus() {
	start=$1
	queue=$2
	dest=$3
	repo=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
	if command -v python3 >/dev/null 2>&1; then
		PYTHONPATH="$repo${PYTHONPATH:+:$PYTHONPATH}" \
			python3 -m darkcomb.corpus.grow "$start" "$queue" "$dest"
		return
	fi
	mkdir -p "$dest"
	start_n=0
	for input in "$start"/*; do
		[ -f "$input" ] || continue
		cp -a "$input" "$dest/$(basename "$input")"
		start_n=$((start_n + 1))
	done
	for dir in "$queue/queue" "$queue"/*/queue; do
		[ -d "$dir" ] || continue
		for input in "$dir"/*; do
			[ -f "$input" ] || continue
			base=$(basename "$input")
			if [ ! -e "$dest/$base" ]; then
				cp -a "$input" "$dest/$base"
			fi
		done
	done
	dest_n=0
	for input in "$dest"/*; do
		[ -f "$input" ] || continue
		dest_n=$((dest_n + 1))
	done
	if [ "$dest_n" -lt "$start_n" ]; then
		echo "corpus shrink refused" >&2
		exit 2
	fi
}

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
OUT=$(CDPATH= cd -- "$OUT" && pwd)
if [ -d "$SEEDS" ]; then
	SEEDS=$(CDPATH= cd -- "$SEEDS" && pwd)
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
CORPUS=$SCRIPT_DIR/gnu-patch-seeds
WORK=$OUT/work
INPUTS=$OUT/afl-seeds
rm -rf "$WORK" "$INPUTS"
mkdir -p "$WORK" "$INPUTS"
if [ ! -d "$CORPUS/orig" ]; then
	echo "missing seed originals: $CORPUS/orig" >&2
	exit 2
fi
cp -a "$CORPUS/orig/." "$WORK/"
found=0
for input in "$CORPUS"/*; do
	[ -f "$input" ] || continue
	cp -a "$input" "$INPUTS/"
	found=$((found + 1))
done
if [ "$found" -lt 1 ]; then
	echo "missing seed diffs: $CORPUS" >&2
	exit 2
fi
# Keep a real caller corpus. Skip a lone empty or one-line fallback.
if [ -d "$SEEDS" ] && [ "$SEEDS" != "$INPUTS" ] && [ "$SEEDS" != "$CORPUS" ]; then
	real_n=0
	for input in "$SEEDS"/*; do
		[ -f "$input" ] || continue
		if ! one_line_fallback "$input"; then
			real_n=$((real_n + 1))
		fi
	done
	if [ "$real_n" -gt 0 ]; then
		for input in "$SEEDS"/*; do
			[ -f "$input" ] || continue
			base=$(basename "$input")
			if [ -e "$INPUTS/$base" ]; then
				base=caller-$base
			fi
			cp -a "$input" "$INPUTS/$base"
		done
	fi
fi

export AFL_SKIP_CPUFREQ=1
export AFL_NO_AFFINITY=1
export ASAN_OPTIONS="${ASAN_OPTIONS:-abort_on_error=1:symbolize=0}"
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}"
LIMIT=$((MINUTES * 60))
cd "$WORK"
LOG=$OUT/afl-fuzz.log
set +e
afl-fuzz -i "$INPUTS" -o "$OUT/afl" -V "$LIMIT" -m none -- "$BINARY" -p0 >"$LOG" 2>&1
status=$?
set -e
# The full AFL log stays in the file. The run log prints it once, but
# repeated calibration warnings are counted instead of copied. Errors,
# crashes, hangs, and sanitizer lines are not matched by that pattern,
# so they still print. fuzzer_stats is the short summary.
awk '
	/\[!\] WARNING: instability detected during calibration/ {
		count++
		if (count == 1) print
		next
	}
	{ print }
	END {
		if (count > 1)
			printf "suppressed %d repeated instability calibration warnings\n", count - 1
	}
' "$LOG"
echo "afl-fuzz exit $status"
for stats in "$OUT/afl"/*/fuzzer_stats "$OUT/afl"/fuzzer_stats; do
	[ -f "$stats" ] || continue
	echo "fuzzer_stats $stats"
	cat "$stats"
done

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
publish_corpus "$INPUTS" "$OUT/afl" "$OUT/corpus"
exit "$status"
