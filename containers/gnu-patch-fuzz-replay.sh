#!/bin/sh
# Replay a GNU patch fuzz corpus through the plain --coverage build and write
# gcov JSON. This is not gnu-patch-coverage.sh: that script runs `make check`,
# which would hide dark spots the test suite already covers.
#
# Usage: gnu-patch-fuzz-replay.sh CORPUS_DIR OUT_DIR
#
# The coverage-instrumented binary must already exist (the coverage image at
# /opt/src/patch-2.8.1, or $PATCH_TREE). This script does not download or
# configure GNU patch. Originals are staged once from
# containers/gnu-patch-seeds/orig. GNU patch 2.8.1 --dry-run does not write
# those files, so this replay does not restage them per input. A later mode
# that applies for real should call fresh_work before that input.
# Every exec is `patch --dry-run -p0` with a timeout (default 2 seconds,
# override with REPLAY_TIMEOUT). stdin is the corpus file, same as AFL.
# PATCH_BIN, if set, replaces $TREE/src/patch for those execs only (proof
# stubs). gcov still reads $TREE.
# A hang, timeout, or crash is copied to OUT/findings and skipped; it does
# not fail the script. After the corpus, gcov --json-format is run on src/*.c.
# The lines-found and branches-found totals must match the committed coverage
# summary (4058 and 3363). A mismatch exits non-zero so a bad build cannot be
# treated as hits. No Python is used.
set -eu

VERSION=2.8.1
WANT_LINES=4058
WANT_BRANCHES=3363

CORPUS=${1:?corpus directory}
OUT=${2:?output directory}

TIMEOUT=${REPLAY_TIMEOUT:-2}
case $TIMEOUT in
	''|*[!0-9]*)
		echo "REPLAY_TIMEOUT must be a positive integer" >&2
		exit 2
		;;
esac
if [ "$TIMEOUT" -lt 1 ]; then
	echo "REPLAY_TIMEOUT must be a positive integer" >&2
	exit 2
fi

if [ ! -d "$CORPUS" ]; then
	echo "missing corpus: $CORPUS" >&2
	exit 2
fi
mkdir -p "$OUT"
CORPUS=$(CDPATH= cd -- "$CORPUS" && pwd)
OUT=$(CDPATH= cd -- "$OUT" && pwd)

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
ORIG=$SCRIPT_DIR/gnu-patch-seeds/orig
if [ ! -d "$ORIG" ] || [ -z "$(find "$ORIG" -maxdepth 1 -type f -print -quit)" ]; then
	echo "missing seed originals: $ORIG" >&2
	exit 2
fi

if [ -n "${PATCH_TREE:-}" ]; then
	TREE=$PATCH_TREE
elif [ -x /opt/src/patch-${VERSION}/src/patch ]; then
	TREE=/opt/src/patch-${VERSION}
else
	echo "missing coverage build of GNU patch ${VERSION}" >&2
	exit 2
fi
if [ ! -x "$TREE/src/patch" ]; then
	echo "missing coverage-instrumented patch: $TREE/src/patch" >&2
	exit 2
fi
PATCH=${PATCH_BIN:-$TREE/src/patch}
if [ ! -x "$PATCH" ]; then
	echo "missing coverage-instrumented patch: $PATCH" >&2
	exit 2
fi
# gcc writes each .gcda next to its .gcno, at the absolute path recorded at
# build time. The coverage image builds GNU patch as root, and the merge job
# runs the replay as the runner user (docker run --user), so $TREE/src is not
# writable there and the replay stopped with
# "coverage tree is not writable for .gcda".
# Point GCOV_PREFIX at a writable directory under OUT and strip the build
# directory from the recorded path, so the counters land in
# $OUT/gcov-tree/src instead. The matching .gcno files are copied next to
# them, because gcov reads both from the same directory. This does not depend
# on who owns $TREE/src, so it also works on a read-only container.
#
# The directory the counters are recorded under: read it from the
# instrumented binary, and fall back to $TREE when it is not found.
BUILT=$(grep -a -o '/[^[:cntrl:]]*/src/patch\.gcda' "$TREE/src/patch" 2>/dev/null | head -n 1 || true)
if [ -n "$BUILT" ]; then
	BUILT=${BUILT%/src/patch.gcda}
else
	BUILT=$(CDPATH= cd -- "$TREE" && pwd)
fi
GCOV_ROOT=$OUT/gcov-tree
# Start empty so this replay is the only source of hits.
rm -rf "$GCOV_ROOT"
mkdir -p "$GCOV_ROOT/src"
if ! cp -p "$TREE/src"/*.gcno "$GCOV_ROOT/src/"; then
	echo "could not copy the .gcno files from $TREE/src to $GCOV_ROOT/src" >&2
	exit 2
fi
GCOV_PREFIX=$GCOV_ROOT
GCOV_PREFIX_STRIP=$(printf '%s\n' "$BUILT" | awk -F/ '{ n = 0; for (i = 1; i <= NF; i++) if ($i != "") n++; print n }')
export GCOV_PREFIX GCOV_PREFIX_STRIP
# Where gcov reads the .gcno notes and the .gcda counters from.
OBJDIR=$GCOV_ROOT/src

WORK=$OUT/work
fresh_work() {
	rm -rf "$WORK"
	mkdir -p "$WORK"
	cp -a "$ORIG/." "$WORK/"
}

# This replay always passes --dry-run, so the originals are staged once.
# A mode that is not dry-run restages before each input.
replay_mode=dry-run
fresh_work
ran=0
hangs=0
crashes=0
for input in "$CORPUS"/*; do
	[ -f "$input" ] || continue
	if [ "$replay_mode" != dry-run ]; then
		fresh_work
	fi
	set +e
	(
		cd "$WORK"
		timeout -k 1 "$TIMEOUT" "$PATCH" --dry-run -p0 < "$input" >/dev/null 2>&1
	)
	code=$?
	set -e
	case $code in
		0|1|2)
			ran=$((ran + 1))
			;;
		124)
			hangs=$((hangs + 1))
			mkdir -p "$OUT/findings/hangs"
			cp "$input" "$OUT/findings/hangs/$(basename "$input")"
			;;
		*)
			crashes=$((crashes + 1))
			mkdir -p "$OUT/findings/crashes"
			cp "$input" "$OUT/findings/crashes/$(basename "$input")"
			;;
	esac
done
rm -rf "$WORK"

# gcov JSON for the program sources, not the gnulib copy under lib/.
(
	cd "$OUT"
	for src in "$TREE"/src/*.c; do
		[ -f "$src" ] || continue
		gcov --json-format --branch-probabilities -o "$OBJDIR" "$src" >/dev/null || continue
	done
)

# Text summaries for the found-totals check. The coverage image has no Python
# and no jq. Only program src/*.c files are counted (headers, gnulib, and
# /usr/include are skipped), matching darkcomb.coverage.c_side.
text=$(
	cd "$OUT"
	for src in "$TREE"/src/*.c; do
		[ -f "$src" ] || continue
		gcov --branch-probabilities -o "$OBJDIR" "$src" || true
	done
	for f in *.gcov; do
		[ -f "$f" ] || continue
		rm -f "$f"
	done
)
counts=$(printf '%s\n' "$text" | awk '
	function program_c(name,    base) {
		base = name
		gsub(/^.*\//, "", base)
		if (base !~ /\.c$/) return 0
		if (name ~ /^\.\.\//) return 0
		if (index(name, "/usr/include/") > 0) return 0
		return 1
	}
	function found_of(line,    n) {
		if (line !~ / of /) return -1
		n = line
		sub(/.* of /, "", n)
		sub(/[^0-9].*$/, "", n)
		if (n ~ /^[0-9]+$/) return n + 0
		return -1
	}
	/^File / {
		if (keep && lines_of >= 0) {
			lines += lines_of
			if (branches_of >= 0) branches += branches_of
		}
		path = $0
		sub(/^File[ \t]+/, "", path)
		gsub(/['\''"]/, "", path)
		keep = program_c(path)
		lines_of = -1
		branches_of = -1
		next
	}
	keep && /Lines executed:/ {
		lines_of = found_of($0)
		next
	}
	keep && /Taken at least once:/ {
		branches_of = found_of($0)
		next
	}
	keep && /Branches executed:/ {
		if (branches_of < 0) branches_of = found_of($0)
		next
	}
	END {
		if (keep && lines_of >= 0) {
			lines += lines_of
			if (branches_of >= 0) branches += branches_of
		}
		printf "%d %d\n", lines, branches
	}
')
lines_found=${counts% *}
branches_found=${counts#* }

if [ "$lines_found" -ne "$WANT_LINES" ] || [ "$branches_found" -ne "$WANT_BRANCHES" ]; then
	echo "replay: ran $ran, skipped hangs $hangs, skipped crashes $crashes, lines found $lines_found (want $WANT_LINES), branches found $branches_found (want $WANT_BRANCHES)" >&2
	exit 1
fi

echo "replay: ran $ran, skipped hangs $hangs, skipped crashes $crashes, lines found $lines_found, branches found $branches_found"
