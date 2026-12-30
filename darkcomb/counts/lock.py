"""Lock corpus, coverage path, and test counts. A count may stay or rise, never fall.

The fuzz corpus size is the checked-in seed files plus the locked GNU cases
from the minimizer, once those exist. Path totals come from ``lines.found``
in the coverage summaries, or from ``dark_spots`` when a summary has no line
total. Missing files and missing fields fail. They are not treated as zero.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from darkcomb import repo_root

FIELDS = ("corpus", "paths", "tests")
_SUMMARIES = ("c-coverage-summary.json", "rust-coverage-summary.json")


def measure(root: Path) -> dict[str, int]:
    """Return the corpus, path, and test counts for one tree."""
    if not isinstance(root, Path):
        raise TypeError("root must be a Path")
    return {
        "corpus": _corpus(root),
        "paths": _paths(root),
        "tests": _tests(root),
    }


def check_counts(measured: dict[str, Any], locked: dict[str, Any]) -> None:
    """Fail when a count dropped, rose without a new lock, or a field is missing."""
    if not isinstance(measured, dict) or not isinstance(locked, dict):
        raise TypeError("counts must be dicts")
    for name in FIELDS:
        got = _field(measured, name, "measured")
        want = _field(locked, name, "lock")
        if got < want:
            raise SystemExit(f"count dropped: {name} {got} < {want}")
        if got > want:
            raise SystemExit(
                f"count rose: {name} {got} > {want}; "
                "update the lock in the same change"
            )


def update_lock(locked: dict[str, Any], measured: dict[str, Any]) -> dict[str, Any]:
    """Return a lock that records ``measured``. A lower count is refused."""
    if not isinstance(locked, dict) or not isinstance(measured, dict):
        raise TypeError("counts must be dicts")
    updated = dict(locked)
    for name in FIELDS:
        got = _field(measured, name, "measured")
        want = _field(locked, name, "lock")
        if got < want:
            raise SystemExit(f"count dropped: {name} {got} < {want}")
        updated[name] = got
    return updated


def check_repo(root: Path) -> None:
    """Compare one tree with ``results/patch/counts-lock.json``."""
    if not isinstance(root, Path):
        raise TypeError("root must be a Path")
    path = root / "results" / "patch" / "counts-lock.json"
    if not path.is_file():
        raise SystemExit(f"missing count lock: {path}")
    try:
        locked = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"not json: {path}") from exc
    if not isinstance(locked, dict):
        raise SystemExit(f"missing count lock: {path}")
    check_counts(measure(root), locked)


def register(subparsers) -> None:
    command = subparsers.add_parser(
        "counts",
        help="fail when corpus, path, or test counts drop",
    )
    nested = command.add_subparsers(dest="counts_command", required=True)
    check = nested.add_parser("check", help="compare the tree with the count lock")
    check.set_defaults(func=_run)
    # pytest builds this parser, so ./check.sh fails when a locked count drops.
    check_repo(repo_root())


def _run(_args) -> int:
    check_repo(repo_root())
    return 0


def _field(document: dict[str, Any], name: str, kind: str) -> int:
    if name not in document or type(document[name]) is not int:
        raise SystemExit(f"missing {kind} field: {name}")
    return document[name]


def _corpus(root: Path) -> int:
    seeds = root / "containers" / "gnu-patch-seeds"
    if not seeds.is_dir():
        raise SystemExit(f"missing fuzz corpus: {seeds}")
    seed_n = sum(1 for path in seeds.iterdir() if path.is_file())
    locked = root / "results" / "patch" / "locked"
    locked_n = 0
    if locked.is_dir():
        locked_n = sum(
            1
            for path in locked.iterdir()
            if path.is_dir() and (path / "exit_code").is_file()
        )
    total = seed_n + locked_n
    if total == 0:
        raise SystemExit(f"missing fuzz corpus: {seeds}")
    return total


def _paths(root: Path) -> int:
    folder = root / "results" / "patch"
    total = 0
    for name in _SUMMARIES:
        path = folder / name
        if not path.is_file():
            raise SystemExit(f"missing coverage summary: {path}")
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"not json: {path}") from exc
        total += _path_total(document, path)
    return total


def _path_total(document: object, path: Path) -> int:
    if isinstance(document, dict):
        lines = document.get("lines")
        if isinstance(lines, dict) and type(lines.get("found")) is int:
            return lines["found"]
        spots = document.get("dark_spots")
        if type(spots) is int:
            return spots
    raise SystemExit(f"missing path count: {path}")


_COLLECT = """
import sys

import pytest


class _Collected:
    def __init__(self):
        self.nodeids = []

    def pytest_collection_finish(self, session):
        self.nodeids = [item.nodeid for item in session.items]


collected = _Collected()
code = pytest.main(
    ["--collect-only", "-q", "-p", "no:cacheprovider", "tests"],
    plugins=[collected],
)
if code != 0:
    print(f"pytest collection exit code {int(code)}", file=sys.stderr)
    sys.exit(1)
print(len(collected.nodeids))
"""


def _tests(root: Path) -> int:
    """Return the number of tests pytest collects from tests/."""
    folder = root / "tests"
    if not folder.is_dir():
        raise SystemExit(f"missing tests directory: {folder}")
    env = dict(os.environ)
    env.pop("PYTEST_ADDOPTS", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        done = subprocess.run(
            [sys.executable, "-c", _COLLECT],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise SystemExit(f"test collection failed: {folder}: {exc}") from exc
    if done.returncode != 0:
        detail = (done.stderr.strip() or done.stdout.strip()).splitlines()
        tail = detail[-1] if detail else f"exit code {done.returncode}"
        raise SystemExit(f"test collection failed: {folder}: {tail}")
    lines = done.stdout.strip().splitlines()
    if not lines or not lines[-1].isdigit():
        raise SystemExit(f"test collection failed: {folder}: no collected count")
    total = int(lines[-1])
    if total == 0:
        raise SystemExit(f"missing tests: {folder}")
    return total
