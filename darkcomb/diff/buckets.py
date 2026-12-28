"""One shrunk reproducer per C versus Rust divergence signature.

`clustered_drafts` already groups diverging inputs by signature, but its
repro is the first input of the group. A bucket keeps the smallest member
of the group, shrunk while the replay still diverges with the same
signature, under `<divergences>/buckets/<fp>/`. The draft files are not
changed. Nothing is written inside this repo.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from darkcomb.crashes.triage import refuse_inside_repo
from darkcomb.findings.fingerprint import fingerprint
from darkcomb.shrink.shrink import shrink

SCHEMA = "darkcomb.diff-bucket.v1"
Replay = Callable[[bytes], dict[str, Any]]


def group_key(case: dict[str, Any]) -> str:
    """The same grouping key `clustered_drafts` uses."""
    return str(case.get("signature") or case.get("class") or "diff")


def bucket_fingerprint(sig: str, failure: str) -> str:
    """The same fingerprint `clustered_drafts` computes for one signature."""
    location = "sig:" + hashlib.sha256(sig.encode()).hexdigest()[:16]
    return fingerprint(location, failure)


def _same_signature(case: dict[str, Any], sig: str) -> bool:
    if case.get("agree"):
        return False
    return group_key(case) == sig


def build_buckets(
    fresh: list[tuple[dict[str, Any], bytes]],
    replay: Replay,
    *,
    max_calls: int = 300,
    deadline: float | None = None,
) -> list[dict[str, Any]]:
    """One bucket per signature, holding the smallest reproducer found.

    `replay(candidate)` returns the case record for those bytes, planned
    from the candidate itself. The shrink start is the smallest input in
    the group; ties go to the smallest sha256, so order does not matter.
    """
    groups: dict[str, list[tuple[dict[str, Any], bytes]]] = {}
    order: list[str] = []
    for case, data in fresh:
        sig = group_key(case)
        if sig not in groups:
            order.append(sig)
            groups[sig] = []
        groups[sig].append((case, data))
    buckets: list[dict[str, Any]] = []
    for sig in order:
        buckets.append(
            _one_bucket(sig, groups[sig], replay, max_calls=max_calls, deadline=deadline)
        )
    return buckets


def _one_bucket(
    sig: str,
    group: list[tuple[dict[str, Any], bytes]],
    replay: Replay,
    *,
    max_calls: int,
    deadline: float | None,
) -> dict[str, Any]:
    start_case, start = min(
        group, key=lambda item: (len(item[1]), hashlib.sha256(item[1]).hexdigest())
    )
    failure = str(group[0][0].get("class") or "diff")

    def still_same(candidate: bytes) -> bool:
        return _same_signature(replay(candidate), sig)

    shrunk = shrink(start, still_same, max_calls=max_calls, deadline=deadline)
    best = shrunk["data"]
    repro = start
    if best != start and len(best) <= len(start) and still_same(best):
        repro = best
    return {
        "schema": SCHEMA,
        "fingerprint": bucket_fingerprint(sig, failure),
        "signature": sig,
        "failure_type": failure,
        "differences": list(start_case.get("differences") or []),
        "count": len(group),
        "total_count": len(group),
        "start_size": len(start),
        "repro_size": len(repro),
        "repro_sha256": hashlib.sha256(repro).hexdigest(),
        "shrink_calls": shrunk["calls"],
        "shrink_limited": bool(shrunk["limited"]),
        "examples": [item[0]["input"] for item in group[:2]],
        "repro": repro,
    }


def write_buckets(folder: Path, buckets: list[dict[str, Any]]) -> int:
    """Write `<folder>/buckets/<fp>/` for each bucket. Return how many.

    An existing bucket keeps the smaller repro and adds this run's count
    to its `total_count`. An empty list writes nothing.
    """
    if not isinstance(folder, Path):
        raise TypeError("folder must be a Path")
    refuse_inside_repo(folder)
    if not buckets:
        return 0
    root = folder / "buckets"
    refuse_inside_repo(root)
    written = 0
    for bucket in buckets:
        target = root / bucket["fingerprint"]
        refuse_inside_repo(target)
        target.mkdir(parents=True, exist_ok=True)
        meta = {key: value for key, value in bucket.items() if key != "repro"}
        repro = bucket["repro"]
        old_meta_path = target / "bucket.json"
        old_repro_path = target / "repro"
        if old_meta_path.is_file():
            old = json.loads(old_meta_path.read_text(encoding="utf-8"))
            earlier = old.get("total_count", 0)
            if isinstance(earlier, bool) or not isinstance(earlier, int):
                earlier = 0
            meta["total_count"] = bucket["count"] + earlier
            if old_repro_path.is_file():
                old_repro = old_repro_path.read_bytes()
                if len(old_repro) <= len(repro):
                    repro = old_repro
        meta["repro_size"] = len(repro)
        meta["repro_sha256"] = hashlib.sha256(repro).hexdigest()
        old_repro_path.write_bytes(repro)
        old_meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        written += 1
    return written
