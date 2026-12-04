#!/bin/sh
# Single entry point for darkcomb proofs.
#
# Runs, in order:
#   1) ruff check .
#   2) python3 -m pytest (once a tests/ folder exists)
#
# Usage:
#   ./check.sh              lint and test
#
# If ruff or pytest is not on PATH, everything runs in a rootless podman
# container built from ./Containerfile. No root needed.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
cd "$ROOT"

IN_CONTAINER=0

usage() {
	sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
}

for arg in "$@"; do
	case "$arg" in
		--in-container) IN_CONTAINER=1 ;;
		-h|--help) usage; exit 0 ;;
		*)
			echo "unknown option: $arg" >&2
			usage >&2
			exit 2
			;;
	esac
done

log() {
	printf '==> %s\n' "$*"
}

have_cmd() {
	command -v "$1" >/dev/null 2>&1
}

IMAGE_NAME="localhost/darkcomb-check:latest"

if { ! have_cmd ruff || ! have_cmd pytest; } && [ "$IN_CONTAINER" -eq 0 ]; then
	if ! have_cmd podman; then
		echo "ruff or pytest is not on PATH, and podman is not available to run ./Containerfile" >&2
		exit 2
	fi
	log "building rootless podman image ${IMAGE_NAME} from Containerfile"
	podman build -t "$IMAGE_NAME" -f "$ROOT/Containerfile" "$ROOT"
	exec podman run --rm --network=none --userns=keep-id \
		-e HOME=/tmp \
		-v "$ROOT:/work:rw" -w /work \
		"$IMAGE_NAME" ./check.sh --in-container
fi
for tool in ruff pytest; do
	if ! have_cmd "$tool"; then
		echo "$tool is not on PATH inside the container" >&2
		exit 2
	fi
done

# Caches go to a temp folder, never into the tree.
export PYTHONDONTWRITEBYTECODE=1
RUFF_CACHE_DIR=$(mktemp -d)
export RUFF_CACHE_DIR

log "darkcomb check in $ROOT"
log "ruff check ."
ruff check .
if [ -d tests ]; then
	log "python3 -m pytest"
	python3 -m pytest -q -p no:cacheprovider tests
else
	log "no tests/ folder yet; skipping pytest"
fi
rm -rf "$RUFF_CACHE_DIR"
log "all checks passed"
