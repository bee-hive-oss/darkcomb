"""Skip corpus inputs that were already compared, and shard the rest by hash.

The ledger is a list of sha256 hex lines in the private corpus checkout
(after #122, ``targets/patch/compared-hashes``). It is not written into
this public repo. Agrees are recorded in the ledger and left out of the
report. Only divergences are written, in the #106 triage shape.
"""

from __future__ import annotations

import hashlib
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from darkcomb.config import load_target, require_role, string_map, text_setting
from darkcomb.crashes.triage import refuse_inside_repo
from darkcomb.diff.compare import clustered_drafts, load_divergences
from darkcomb.diff.corpus import (
    _input_files,
    _write_divergences,
    bucket_new_divergences,
    candidate_replay,
    corpus_plan,
    known_label,
    mode_argv,
    seed_originals,
)
from darkcomb.diff.runner import run_planned


def content_hash(data: bytes) -> str:
    """sha256 hex of one input's bytes."""
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    return hashlib.sha256(data).hexdigest()


def load_ledger(path: Path) -> set[str]:
    """Hashes already compared. A missing file is an empty ledger."""
    if not isinstance(path, Path):
        raise TypeError("path must be a Path")
    if not path.is_file():
        return set()
    found: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        item = line.strip()
        if item:
            found.add(item)
    return found


def save_ledger(path: Path, hashes: set[str]) -> None:
    """Write the ledger outside this repo. One hash per line."""
    if not isinstance(path, Path) or not isinstance(hashes, set):
        raise TypeError("ledger must be a Path and a set")
    refuse_inside_repo(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = "".join(item + "\n" for item in sorted(hashes))
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def shard_slice(paths: list[Path], count: int, index: int) -> list[Path]:
    """The ``index`` slice of ``count`` slices, by content hash.

    The slices do not overlap and together they hold every path.
    """
    if not isinstance(paths, list):
        raise TypeError("paths must be a list")
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise SystemExit("shard count must be a positive integer")
    if (
        isinstance(index, bool)
        or not isinstance(index, int)
        or index < 0
        or index >= count
    ):
        raise SystemExit("shard index out of range")
    chosen: list[Path] = []
    for path in paths:
        if not isinstance(path, Path):
            raise TypeError("paths must contain Paths")
        digest = content_hash(path.read_bytes())
        if int(digest[:8], 16) % count == index:
            chosen.append(path)
    return chosen


def compare_unseen(
    root: Path,
    target: str,
    folder: Path,
    ledger: Path,
    *,
    jobs: int = 1,
    mode: str = "dry-run",
    divergences: Path | None = None,
    timeout: float | None = None,
    gnu_binary: str | None = None,
    port_binary: str | None = None,
    shrink_and_dedupe: bool = False,
    shrink_max_calls: int = 300,
) -> dict[str, Any]:
    """Compare inputs whose hash is not in the ledger. Write divergences only."""
    if isinstance(jobs, bool) or not isinstance(jobs, int) or jobs < 1:
        raise SystemExit("jobs must be a positive integer")
    if not folder.is_dir():
        raise SystemExit(f"inputs directory is missing: {folder}")
    refuse_inside_repo(ledger)
    if divergences is not None:
        refuse_inside_repo(divergences)
    config = load_target(root, target)
    require_role(config, "compare")
    gnu = gnu_binary or os.environ.get("DARKCOMB_GNU_BINARY") or config["gnu_binary"]
    port = (
        port_binary or os.environ.get("DARKCOMB_PORT_BINARY") or config["port_binary"]
    )
    limit = float(config["timeout_seconds"] if timeout is None else timeout)
    originals = seed_originals(root, text_setting(config, "stage", "originals"))
    approved = load_divergences(root, target)
    names = string_map(config, "known")
    argv = mode_argv(config, mode)
    seen = load_ledger(ledger)
    pending: list[tuple[Path, bytes, str]] = []
    skipped = 0
    for path in _input_files(folder):
        data = path.read_bytes()
        digest = content_hash(data)
        if digest in seen:
            skipped += 1
            continue
        pending.append((path, data, digest))

    def one(item: tuple[Path, bytes, str]) -> tuple[str, bytes, dict[str, Any]]:
        path, data, digest = item
        plan = corpus_plan(path, originals, mode, argv)
        case = run_planned(path.name, plan, gnu, port, limit, approved)
        return digest, data, case

    if jobs == 1:
        ran = [one(item) for item in pending]
    else:
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            ran = list(pool.map(one, pending))
    fresh: list[tuple[dict[str, Any], bytes]] = []
    for digest, data, case in ran:
        label = known_label(root, target, case["input"], data, case, approved, names)
        if label is None and not case["agree"]:
            fresh.append((case, data))
            if divergences is None:
                # Written nowhere, so the next run has to find it again.
                continue
        seen.add(digest)
    drafts = clustered_drafts(fresh)
    if divergences is not None and drafts:
        _write_divergences(divergences, drafts)
    report: dict[str, Any] = {
        "schema": "darkcomb.diff.v1",
        "target": target,
        "mode": mode,
        "skipped": skipped,
        "compared": len(ran),
        "divergences": len(drafts),
        "ledger_hashes": len(seen),
    }
    if shrink_and_dedupe and divergences is not None:
        replay = candidate_replay(originals, mode, argv, gnu, port, limit, approved)
        report["buckets"] = bucket_new_divergences(
            divergences, fresh, replay, shrink_max_calls
        )
    # Last: an input in the ledger is never looked at again.
    save_ledger(ledger, seen)
    return report
