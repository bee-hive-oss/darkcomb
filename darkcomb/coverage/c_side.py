"""Coverage map for GNU patch: gcov and lcov, no network after the tarball."""

from __future__ import annotations

import gzip
import json
import os
import shutil
import subprocess
from pathlib import Path

from darkcomb.coverage.shape import (
    close_to,
    merge_counts,
    parse_gcov_document,
    percent,
    spot_document,
    summary_document,
    write_json,
)

SIDE = "c"
GNU_VERSION = "2.8.1"
TARBALL_SHA256 = "0f7b43c7ea450c5d3e9eaf8301177628bc0171d580b2bd6a72822409767144ff"
SCOREBOARD_LINES = 76.4
SCOREBOARD_BRANCHES = 65.3
SOURCE_FILTER = "src/*.c (headers, gnulib, and system includes excluded)"


def run(root: Path, target: str) -> int:
    if target != "patch":
        raise SystemExit(f"unknown target: {target}")
    script = root / "containers" / "gnu-patch-coverage.sh"
    if not script.is_file():
        raise SystemExit(f"missing {script}")
    raw = Path(os.environ.get("DARKCOMB_GCOV_DIR", "")) if os.environ.get("DARKCOMB_GCOV_DIR") else None
    owned = raw is None
    if raw is None:
        raw = Path(subprocess.check_output(["mktemp", "-d"], text=True).strip())
    try:
        if owned:
            _produce(root, script, raw)
        spots, counts = read_gcov_dir(raw, keep=_program_c)
        spots = [_with_src_prefix(spot) for spot in spots]
        summary_text = (raw / "lcov-summary.txt").read_text(encoding="utf-8") if (raw / "lcov-summary.txt").is_file() else ""
        lcov_lines, lcov_branches = _parse_lcov_summary(summary_text)
        lines_hit = counts["lines_hit"]
        lines_found = counts["lines_found"]
        branches_hit = counts["branches_hit"]
        branches_found = counts["branches_found"]
        gap = _gap(lines_hit, lines_found, branches_hit, branches_found, summary_text)
        results = root / "results" / target
        write_json(results / "c-dark-spots.json", spot_document(target, SIDE, spots))
        extra = {
            "gnu_version": GNU_VERSION,
            "tarball_sha256": TARBALL_SHA256,
            "source_filter": SOURCE_FILTER,
            "tool": "gcov+lcov" if summary_text else "gcov",
            "lcov_unfiltered": _lcov_extra(lcov_lines, lcov_branches),
            "runner": (raw / "runner.txt").read_text(encoding="utf-8").strip() if (raw / "runner.txt").is_file() else "host",
        }
        status = raw / "make-check-status.txt"
        if status.is_file():
            extra["make_check_exit"] = int(status.read_text(encoding="utf-8").strip() or "0")
        document = summary_document(
            target=target,
            side=SIDE,
            lines_hit=lines_hit,
            lines_found=lines_found,
            branches_hit=branches_hit,
            branches_found=branches_found,
            scoreboard_lines=SCOREBOARD_LINES,
            scoreboard_branches=SCOREBOARD_BRANCHES,
            dark_spots=len(spots),
            extra=extra,
            gap=gap,
        )
        if document["matches_scoreboard"]:
            document["gap"] = None
        elif not document["gap"]:
            raise SystemExit("coverage does not match the scoreboard and no gap was recorded")
        write_json(results / "c-coverage-summary.json", document)
        print(
            f"c coverage: lines {document['lines']['percent']}% "
            f"branches {document['branches']['percent']}% "
            f"dark {document['dark_spots']}",
            flush=True,
        )
        return 0
    finally:
        if owned:
            shutil.rmtree(raw, ignore_errors=True)


def _program_c(name: str) -> bool:
    """Program sources only. Headers, gnulib, and system includes stay out."""
    base = name.rsplit("/", 1)[-1]
    if not base.endswith(".c"):
        return False
    return not (name.startswith("../") or "/usr/include/" in name)


def _with_src_prefix(spot: dict) -> dict:
    file_name = spot["file"]
    if "/" not in file_name:
        copied = dict(spot)
        copied["file"] = f"src/{file_name}"
        return copied
    return spot


def read_gcov_dir(directory: Path, keep=None) -> tuple[list[dict], dict[str, int]]:
    spots: list[dict] = []
    parts: list[dict[str, int]] = []
    paths = sorted(directory.glob("*.gcov.json")) + sorted(directory.glob("*.gcov.json.gz"))
    if not paths:
        raise SystemExit(f"no gcov json in {directory}")
    for path in paths:
        payload = path.read_bytes()
        if path.suffix == ".gz" or payload[:2] == b"\x1f\x8b":
            payload = gzip.decompress(payload)
        data = json.loads(payload)
        found, counts = parse_gcov_document(data, keep=keep)
        spots.extend(found)
        parts.append(counts)
    return spots, merge_counts(parts)


def _lcov_extra(lines, branches) -> dict | None:
    if lines is None and branches is None:
        return None
    extra: dict = {}
    if lines is not None:
        extra["lines_hit"] = lines[0]
        extra["lines_found"] = lines[1]
        extra["lines_percent"] = percent(lines[0], lines[1])
    if branches is not None:
        extra["branches_hit"] = branches[0]
        extra["branches_found"] = branches[1]
        extra["branches_percent"] = percent(branches[0], branches[1])
    return extra


def _produce(root: Path, script: Path, raw: Path) -> None:
    image = "localhost/darkcomb-gnu-patch:2.8.1"
    container = root / "containers" / "Containerfile.gnu-patch"
    if shutil.which("podman") and container.is_file() and os.environ.get("DARKCOMB_COVERAGE_HOST") != "1":
        built = subprocess.run(
            ["podman", "build", "--network=host", "-t", image, "-f", str(container), str(root / "containers")],
            check=False,
        )
        if built.returncode == 0:
            ran = subprocess.run(
                [
                    "podman", "run", "--rm", "--network=none",
                    "-v", f"{raw}:/out:rw",
                    "-v", f"{script}:/gnu-patch-coverage.sh:ro",
                    image,
                    "/gnu-patch-coverage.sh", "/out",
                ],
                check=False,
            )
            if ran.returncode == 0:
                (raw / "runner.txt").write_text("container\n", encoding="utf-8")
                return
            print("container coverage run failed; trying the host script", flush=True)
    env = os.environ.copy()
    env["DARKCOMB_COVERAGE_INSIDE"] = "1"
    subprocess.run([str(script), str(raw)], check=True, env=env)
    (raw / "runner.txt").write_text("host\n", encoding="utf-8")


def _parse_lcov_summary(text: str) -> tuple[tuple[int, int] | None, tuple[int, int] | None]:
    lines = _pair(text, "lines")
    branches = _pair(text, "branches")
    return lines, branches


def _pair(text: str, label: str) -> tuple[int, int] | None:
    # lcov: "lines......: 76.4% (123 of 456 lines)"
    for raw in text.splitlines():
        if label not in raw.lower():
            continue
        if "(" not in raw or " of " not in raw:
            continue
        inside = raw.split("(", 1)[1].split(")", 1)[0]
        hit_s, found_s = inside.split(" of ", 1)
        hit = int(hit_s.strip().split()[0])
        found = int(found_s.strip().split()[0])
        return hit, found
    return None


def _gap(lines_hit: int, lines_found: int, branches_hit: int, branches_found: int, lcov_text: str) -> str:
    lines_pct = percent(lines_hit, lines_found)
    branches_pct = percent(branches_hit, branches_found)
    if close_to(lines_pct, SCOREBOARD_LINES) and close_to(branches_pct, SCOREBOARD_BRANCHES):
        return ""
    tool = "gcov, cross-checked with lcov" if lcov_text else "gcov"
    line_delta = abs(lines_pct - SCOREBOARD_LINES)
    branch_delta = abs(branches_pct - SCOREBOARD_BRANCHES)
    return (
        f"This run measured {lines_pct}% lines ({lines_hit} of {lines_found}) and "
        f"{branches_pct}% branches ({branches_hit} of {branches_found}) with {tool} "
        f"on {SOURCE_FILTER} of GNU patch {GNU_VERSION} (tarball {TARBALL_SHA256}). "
        f"patch-rs SCOREBOARD.md quotes 76.4% lines and 65.3% branches for the GNU original, "
        f"from that repo's GitHub coverage run. This run is GNU patch {GNU_VERSION}'s own "
        f"test suite (2 expected failures, which still execute) after a --coverage build. "
        f"Headers, gnulib, and system includes are not in the percentage. The GitHub "
        f"run's compiler and file filter are not the same: lines differ by {line_delta:.1f} "
        f"points and branches by {branch_delta:.1f} points. The scoreboard figures stay "
        f"in this summary so the gap stays visible."
    )
