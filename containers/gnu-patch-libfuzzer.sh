#!/bin/sh
# Compile hooks/patch_parse.c against the GNU patch tree in the fuzz image
# and run one libFuzzer chunk. The image is containers/Containerfile.gnu-patch-fuzz.
# This file does not change that image.
#
# The source tree is already in the image. `podman run --network=none` does
# not fetch and reads no tokens. This script never pushes.
#
# Usage: gnu-patch-libfuzzer.sh OUT_DIR SEEDS_DIR MINUTES HOOK TIMEOUT_SECONDS
set -eu

OUT=${1:?output directory}
SEEDS=${2:?seeds directory}
MINUTES=${3:?chunk minutes}
HOOK=${4:?hook source}
TIMEOUT=${5:?per input seconds}

VERSION=2.8.1
TREE=${DARKCOMB_PATCH_TREE:-/opt/src/patch-${VERSION}}

positive_int() {
	label=$1
	value=$2
	case $value in
		''|*[!0-9]*)
			echo "$label must be a positive integer" >&2
			exit 2
			;;
	esac
	if [ "$value" -lt 1 ]; then
		echo "$label must be at least 1" >&2
		exit 2
	fi
}

positive_int minutes "$MINUTES"
positive_int timeout "$TIMEOUT"

if [ ! -f "$TREE/src/pch.c" ] || [ ! -f "$TREE/config.h" ]; then
	echo "configured patch tree not found: $TREE" >&2
	exit 2
fi
if [ ! -f "$HOOK" ]; then
	echo "missing hook: $HOOK" >&2
	exit 2
fi

mkdir -p "$OUT/crashes" "$OUT/libfuzzer-build"
BINARY="$OUT/libfuzzer-build/patch-parse-fuzzer"

if [ ! -x "$BINARY" ]; then
	(
		cd "$TREE"
		make -C lib clean
		make -C lib CC=clang \
			CFLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer" \
			-j"$(nproc)"
	)
	# Same argv as darkcomb.fuzz.libfuzzer.compile_command.
	clang \
		-fsanitize=fuzzer,address,undefined \
		-O1 \
		-g \
		-I "$TREE" \
		-I "$TREE/lib" \
		-I "$TREE/src" \
		-Dmain=unused_patch_main \
		-o "$BINARY" \
		"$HOOK" \
		"$TREE/src/inp.c" \
		"$TREE/src/pch.c" \
		"$TREE/src/safe.c" \
		"$TREE/src/util.c" \
		"$TREE/src/version.c" \
		"$TREE/src/patch.c" \
		"$TREE/lib/libpatch.a"
fi

export ASAN_OPTIONS="${ASAN_OPTIONS:-abort_on_error=1:symbolize=0}"
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}"
LIMIT=$((MINUTES * 60))
set +e
"$BINARY" \
	-max_total_time="$LIMIT" \
	-timeout="$TIMEOUT" \
	-rss_limit_mb=0 \
	-artifact_prefix="$OUT/crashes/" \
	"$SEEDS"
status=$?
set -e
exit "$status"
