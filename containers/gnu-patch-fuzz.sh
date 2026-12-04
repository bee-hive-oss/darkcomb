#!/bin/sh
# Build GNU patch 2.8.1 when the binaries are not already installed, then
# run one chunk. The main instance is an AddressSanitizer plus
# UndefinedBehaviorSanitizer AFL++ build. One plain build, from the same
# tarball pin, feeds one secondary per remaining core.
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

# mode is san or plain. san keeps ASan and UBSan. plain clears them.
build_patch() {
	tree=$1
	prefix=$2
	mode=$3
	(
		cd "$tree"
		if [ "$mode" = san ]; then
			export AFL_USE_ASAN=1
			export AFL_USE_UBSAN=1
		else
			unset AFL_USE_ASAN
			unset AFL_USE_UBSAN
		fi
		./configure --prefix="$prefix" CC="${CC:-afl-clang-fast}" CFLAGS="-O1 -g"
		make -j"$(nproc)"
		make install
	)
}

# Print one AFL log. The first calibration warning stays. Repeats are counted.
# Errors, crashes, hangs, and sanitizer lines are not that pattern.
show_fuzz_log() {
	log=$1
	[ -f "$log" ] || return 0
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
	' "$log"
}

OUT=${1:?output directory}
SEEDS=${2:?seeds directory}
MINUTES=${3:?chunk minutes}

VERSION=2.8.1
SHA256=0f7b43c7ea450c5d3e9eaf8301177628bc0171d580b2bd6a72822409767144ff
URL="https://ftpmirror.gnu.org/gnu/patch/patch-${VERSION}.tar.gz"
PREFIX="/opt/gnu/patch-${VERSION}"
PLAIN_PREFIX="/opt/gnu/patch-${VERSION}-plain"
BINARY="${PREFIX}/bin/patch"
PLAIN_BINARY="${PLAIN_PREFIX}/bin/patch"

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

if [ ! -x "$BINARY" ] || [ ! -x "$PLAIN_BINARY" ]; then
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
	if [ ! -x "$BINARY" ]; then
		rm -rf "${TREE}-san"
		cp -a "$TREE" "${TREE}-san"
		build_patch "${TREE}-san" "$PREFIX" san
	fi
	if [ ! -x "$PLAIN_BINARY" ]; then
		rm -rf "${TREE}-plain"
		cp -a "$TREE" "${TREE}-plain"
		build_patch "${TREE}-plain" "$PLAIN_PREFIX" plain
	fi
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
# GitHub runners often cannot bind a core. Keep affinity off so that miss
# does not abort the run. Instances still start.
export AFL_NO_AFFINITY=1
# A core_pattern pipe aborts AFL before the first exec. GitHub runners use
# that pattern. Keep the run going.
export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export ASAN_OPTIONS="${ASAN_OPTIONS:-abort_on_error=1:symbolize=0}"
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}"
LIMIT=$((MINUTES * 60))
cores=$(nproc)
if [ "$cores" -lt 1 ]; then
	cores=1
fi
secondaries=$((cores - 1))
cd "$WORK"
# One -M main on the sanitizer binary. One -S secondary per remaining core
# on the plain binary. nproc 1 starts only the main. Every instance shares
# -o "$OUT/afl" and still passes -p0 and -m none.
echo "afl main plus $secondaries secondaries"
set +e
afl-fuzz -i "$INPUTS" -o "$OUT/afl" -M main -V "$LIMIT" -m none -- "$BINARY" -p0 \
	>"$OUT/afl-fuzz.log" 2>&1 &
main_pid=$!
sec_pids=""
# Give the main instance a moment to create the shared sync dir. A missing
# directory does not abort the run; the secondaries still start.
if [ "$secondaries" -gt 0 ]; then
	waited=0
	while [ "$waited" -lt 10 ] && [ ! -d "$OUT/afl/main" ]; do
		sleep 1
		waited=$((waited + 1))
	done
fi
i=1
while [ "$i" -le "$secondaries" ]; do
	env -u AFL_USE_ASAN -u AFL_USE_UBSAN \
		afl-fuzz -i "$INPUTS" -o "$OUT/afl" -S "secondary$i" -V "$LIMIT" -m none \
		-- "$PLAIN_BINARY" -p0 \
		>"$OUT/afl-fuzz-secondary$i.log" 2>&1 &
	sec_pids="$sec_pids $!"
	i=$((i + 1))
done
wait "$main_pid"
status=$?
for pid in $sec_pids; do
	wait "$pid"
	sec_status=$?
	if [ "$status" -eq 0 ]; then
		status=$sec_status
	fi
done
set -e
# The full AFL log stays in the file. The run log prints it once, but
# repeated calibration warnings are counted instead of copied.
for log in "$OUT/afl-fuzz.log" "$OUT"/afl-fuzz-secondary*.log; do
	[ -f "$log" ] || continue
	echo "afl log $log"
	show_fuzz_log "$log"
done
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
