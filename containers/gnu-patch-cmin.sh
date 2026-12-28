#!/bin/sh
# Minimize a copy of a GNU patch corpus with afl-cmin and afl-tmin, then
# record what GNU patch 2.8.1 prints and which files it leaves behind.
#
# The corpus directory is only read. afl-cmin and afl-tmin write under a
# temp directory, and locked cases are written under LOCKED_DIR. The live
# corpus is not shrunk in place.
#
# Usage: gnu-patch-cmin.sh CORPUS_DIR LOCKED_DIR [cmin-only]
#
# With cmin-only, the afl-cmin result is copied flat into LOCKED_DIR and
# the script stops: no afl-tmin and no locked cases. gnu-patch-fuzz.sh
# uses that to shrink the saved fuzz corpus.
set -eu

CORPUS=${1:?corpus directory}
LOCKED=${2:?locked cases directory}
ONLY=${3:-}
case $ONLY in
	''|cmin-only) ;;
	*)
		echo "third argument must be cmin-only" >&2
		exit 2
		;;
esac

VERSION=2.8.1
BINARY="/opt/gnu/patch-${VERSION}/bin/patch"

if [ ! -d "$CORPUS" ]; then
	echo "missing corpus: $CORPUS" >&2
	exit 2
fi
if [ ! -x "$BINARY" ]; then
	echo "missing $BINARY" >&2
	exit 2
fi

CORPUS=$(CDPATH= cd -- "$CORPUS" && pwd)
mkdir -p "$LOCKED"
LOCKED=$(CDPATH= cd -- "$LOCKED" && pwd)

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/in" "$STAGE/cmin" "$STAGE/tmin" "$STAGE/orig" "$STAGE/work"

if [ -d "$CORPUS/orig" ]; then
	cp -a "$CORPUS/orig/." "$STAGE/orig/"
fi
found=0
for input in "$CORPUS"/*; do
	[ -f "$input" ] || continue
	cp -a "$input" "$STAGE/in/"
	found=$((found + 1))
done
if [ "$found" -lt 1 ]; then
	echo "corpus has no files: $CORPUS" >&2
	exit 2
fi

fresh_work() {
	rm -rf "$STAGE/work"
	mkdir -p "$STAGE/work"
	if [ -d "$CORPUS/orig" ]; then
		cp -a "$STAGE/orig/." "$STAGE/work/"
	fi
}

# Saved-corpus cmin uses the fuzzer command on the plain binary, one task
# per core. The locked-case path below still does a real apply with the
# sanitizer binary. A failure exits, and the caller keeps the whole union.
cmin_saved() {
	plain="/opt/gnu/patch-${VERSION}-plain/bin/patch"
	if [ ! -x "$plain" ]; then
		echo "missing $plain" >&2
		exit 2
	fi
	fresh_work
	(
		cd "$STAGE/work"
		afl-cmin -i "$STAGE/in" -o "$STAGE/cmin" -m none -T all -- "$plain" --dry-run -p0
	)
}

if [ "$ONLY" = cmin-only ]; then
	cmin_started=$(date +%s)
	cmin_saved
	echo "cmin seconds: $(( $(date +%s) - cmin_started ))" >&2
	kept=0
	for input in "$STAGE/cmin"/*; do
		[ -f "$input" ] || continue
		cp -a "$input" "$LOCKED/"
		kept=$((kept + 1))
	done
	if [ "$kept" -lt 1 ]; then
		echo "afl-cmin kept no files" >&2
		exit 2
	fi
	exit 0
fi

fresh_work
(
	cd "$STAGE/work"
	afl-cmin -i "$STAGE/in" -o "$STAGE/cmin" -m none -- "$BINARY" -p0
)

kept=0
for input in "$STAGE/cmin"/*; do
	[ -f "$input" ] || continue
	base=$(basename "$input")
	fresh_work
	(
		cd "$STAGE/work"
		afl-tmin -i "$input" -o "$STAGE/tmin/$base" -m none -- "$BINARY" -p0
	)
	kept=$((kept + 1))
done
if [ "$kept" -lt 1 ]; then
	echo "afl-cmin kept no files" >&2
	exit 2
fi

for input in "$STAGE/tmin"/*; do
	[ -f "$input" ] || continue
	base=$(basename "$input")
	case_dir=$LOCKED/$base
	rm -rf "$case_dir"
	mkdir -p "$case_dir/files"
	fresh_work
	set +e
	(
		cd "$STAGE/work"
		"$BINARY" -p0 < "$input" >"$case_dir/stdout" 2>"$case_dir/stderr"
	)
	code=$?
	set -e
	printf '%s\n' "$code" > "$case_dir/exit_code"
	for result in "$STAGE/work"/*; do
		[ -f "$result" ] || continue
		cp -a "$result" "$case_dir/files/"
	done
done
