"""Shared shape of a dark-spot list and a coverage summary.

Both sides (C and Rust) write the same keys. A spot always has ``file``,
``line``, and ``kind``. ``function`` and ``branch`` are present too:
``branch`` is null on a line spot and an index on a branch spot.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SPOT_SCHEMA = "darkcomb.dark-spots.v1"
SUMMARY_SCHEMA = "darkcomb.coverage-summary.v1"


def percent(hit: int, found: int) -> float:
    """One decimal place, half away from zero."""
    if found <= 0:
        return 0.0
    scaled = hit * 1000 / found
    whole = int(scaled)
    if scaled - whole >= 0.5:
        whole += 1
    return whole / 10


def close_to(measured: float, expected: float) -> bool:
    return abs(measured - expected) < 0.05


def make_spot(
    *,
    file: str,
    line: int,
    kind: str,
    function: str,
    branch: int | None,
) -> dict[str, Any]:
    if kind not in {"line", "branch"}:
        raise ValueError(f"bad kind: {kind}")
    if kind == "line" and branch is not None:
        raise ValueError("a line spot has no branch index")
    if kind == "branch" and branch is None:
        raise ValueError("a branch spot needs a branch index")
    return {
        "file": file.replace("\\", "/"),
        "line": int(line),
        "kind": kind,
        "function": function,
        "branch": branch,
    }


def spot_document(target: str, side: str, spots: list[dict[str, Any]]) -> dict[str, Any]:
    def sort_key(spot: dict[str, Any]) -> tuple:
        return (spot["file"], spot["line"], spot["kind"], spot["branch"] if spot["branch"] is not None else -1)

    ordered = sorted(spots, key=sort_key)
    return {
        "schema": SPOT_SCHEMA,
        "target": target,
        "side": side,
        "spots": ordered,
    }


def summary_document(
    *,
    target: str,
    side: str,
    lines_hit: int,
    lines_found: int,
    branches_hit: int,
    branches_found: int,
    scoreboard_lines: float,
    scoreboard_branches: float,
    dark_spots: int,
    extra: dict[str, Any] | None = None,
    gap: str | None = None,
) -> dict[str, Any]:
    lines_pct = percent(lines_hit, lines_found)
    branches_pct = percent(branches_hit, branches_found)
    matches = close_to(lines_pct, scoreboard_lines) and close_to(branches_pct, scoreboard_branches)
    document: dict[str, Any] = {
        "schema": SUMMARY_SCHEMA,
        "target": target,
        "side": side,
        "lines": {"hit": lines_hit, "found": lines_found, "percent": lines_pct},
        "branches": {"hit": branches_hit, "found": branches_found, "percent": branches_pct},
        "scoreboard": {
            "lines_percent": scoreboard_lines,
            "branches_percent": scoreboard_branches,
        },
        "matches_scoreboard": matches,
        "gap": None if matches else gap,
        "dark_spots": dark_spots,
    }
    if extra:
        document.update(extra)
    return document


def write_json(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def parse_gcov_document(
    data: dict[str, Any],
    *,
    path_prefix: str = "",
    keep=None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Dark spots and hit/found counts from one ``gcov --json-format`` document."""
    spots: list[dict[str, Any]] = []
    lines_hit = 0
    lines_found = 0
    branches_hit = 0
    branches_found = 0
    for entry in data.get("files", []):
        raw_name = str(entry.get("file", ""))
        file_name = _relative_source(raw_name, path_prefix)
        if keep is not None and not keep(file_name):
            continue
        by_line: dict[int, dict[str, Any]] = {}
        for line in entry.get("lines", []):
            number = int(line["line_number"])
            slot = by_line.setdefault(
                number,
                {"count": 0, "function": str(line.get("function_name") or ""), "branches": []},
            )
            slot["count"] += int(line.get("count") or 0)
            if not slot["function"]:
                slot["function"] = str(line.get("function_name") or "")
            slot["branches"].extend(line.get("branches") or [])
        for number, slot in by_line.items():
            lines_found += 1
            if slot["count"] > 0:
                lines_hit += 1
            else:
                spots.append(
                    make_spot(
                        file=file_name,
                        line=number,
                        kind="line",
                        function=slot["function"],
                        branch=None,
                    )
                )
            for index, branch in enumerate(slot["branches"]):
                branches_found += 1
                if int(branch.get("count") or 0) > 0:
                    branches_hit += 1
                else:
                    spots.append(
                        make_spot(
                            file=file_name,
                            line=number,
                            kind="branch",
                            function=slot["function"],
                            branch=index,
                        )
                    )
    counts = {
        "lines_hit": lines_hit,
        "lines_found": lines_found,
        "branches_hit": branches_hit,
        "branches_found": branches_found,
    }
    return spots, counts


def merge_counts(parts: list[dict[str, int]]) -> dict[str, int]:
    total = {"lines_hit": 0, "lines_found": 0, "branches_hit": 0, "branches_found": 0}
    for part in parts:
        for key in total:
            total[key] += part[key]
    return total


def _relative_source(raw_name: str, path_prefix: str) -> str:
    name = raw_name.replace("\\", "/")
    if path_prefix:
        prefix = path_prefix.replace("\\", "/").rstrip("/") + "/"
        name = name.removeprefix(prefix)
    marker = "/src/"
    if "/src/" in f"/{name}" and not name.startswith("src/"):
        index = name.rfind(marker)
        if index != -1:
            name = name[index + 1 :]
    return name
