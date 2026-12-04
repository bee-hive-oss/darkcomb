"""Report GNU patch spots the fuzzer still does not hit, and draft seed tickets.

The GNU dark-spot map and the existing ranking are read. They are not
rewritten, and rank numbers are copied rather than recalculated. Draft
text is returned to the caller. Nothing is filed or opened.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from darkcomb import repo_root

HIGHEST = 12
DRAFTS = 3
CORPUS = "containers/gnu-patch-seeds/"


def unhit_spots(
    dark_spots: list[dict[str, Any]],
    ranked_spots: list[dict[str, Any]],
    fuzz_hits: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Return GNU dark spots absent from ``fuzz_hits``, in ranked order.

    ``fuzz_hits`` of None means no fuzz coverage was recorded, so every
    dark spot stays. A hit matches file, line, kind, and branch. Rust
    ranked spots are ignored. Rank and reason are copied from the rank file.
    """
    if not isinstance(dark_spots, list) or not isinstance(ranked_spots, list):
        raise TypeError("spots must be lists")
    if fuzz_hits is not None and not isinstance(fuzz_hits, list):
        raise TypeError("fuzz hits must be a list or None")
    ranks: dict[tuple, dict[str, Any]] = {}
    order: list[tuple] = []
    for spot in ranked_spots:
        if not isinstance(spot, dict):
            raise TypeError("spot must be a dict")
        if spot.get("side") not in (None, "c"):
            continue
        key = _key(spot)
        if key not in ranks:
            ranks[key] = spot
            order.append(key)
    dark_by: dict[tuple, dict[str, Any]] = {}
    dark_order: list[tuple] = []
    for spot in dark_spots:
        key = _key(spot)
        if key not in dark_by:
            dark_by[key] = spot
            dark_order.append(key)
    hit_keys = set()
    if fuzz_hits is not None:
        for spot in fuzz_hits:
            hit_keys.add(_key(spot))
    chosen: list[dict[str, Any]] = []
    seen: set[tuple] = set()
    for key in order + [key for key in dark_order if key not in ranks]:
        if key in seen or key not in dark_by or key in hit_keys:
            continue
        seen.add(key)
        chosen.append(_public_spot(dark_by[key], ranks.get(key)))
    return chosen


def draft_seed_ticket(spot: dict[str, Any]) -> str:
    """Return one seed ticket. The text is not filed or sent."""
    if not isinstance(spot, dict):
        raise TypeError("spot must be a dict")
    where = _where_plain(spot)
    kind = spot.get("kind") if isinstance(spot.get("kind"), str) else "not recorded"
    lines = [
        "# Seed ticket",
        "",
        "## Goal",
        "",
        f"Add a seed under {CORPUS} that reaches {where} ({kind}).",
        "Build it on the checked-in GNU patch corpus.",
        "",
        "## Stack on",
        "",
        "main",
        "",
        "## Scope",
        "",
        "Allowed files:",
        "",
        f"- `{CORPUS}`",
        "",
        "## Proof",
        "",
        "The new seed is in the corpus and this spot is no longer blind.",
        "Nothing is filed.",
        "",
        "## Done when",
        "",
        "1. The seed is added under the corpus directory.",
        "",
    ]
    text = "\n".join(lines)
    if "\u2014" in text or "\u2013" in text:
        raise ValueError("draft text contains a non-ascii dash")
    return text


def build_report(
    root: Path,
    fuzz_hits: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Read the GNU map and the rank file. Do not write either one."""
    if not isinstance(root, Path):
        raise TypeError("root must be a Path")
    dark = _load_spots(root / "results" / "patch" / "c-dark-spots.json")
    ranked = _load_spots(root / "results" / "patch" / "ranked.json")
    spots = unhit_spots(dark, ranked, fuzz_hits)
    hits: str | int = "not recorded" if fuzz_hits is None else len(fuzz_hits)
    return {
        "schema": "darkcomb.fuzz-blind-spots.v1",
        "target": "patch",
        "gnu_version": _gnu_version(root),
        "dark_spots": "results/patch/c-dark-spots.json",
        "ranked": "results/patch/ranked.json",
        "corpus": CORPUS,
        "fuzz_hits": hits,
        "blind_count": len(spots),
        "spots": spots,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Plain-text report. Draft tickets sit in fences and are not filed."""
    if not isinstance(report, dict):
        raise TypeError("report must be a dict")
    spots = report.get("spots")
    if not isinstance(spots, list):
        raise TypeError("spots must be a list")
    hits = report.get("fuzz_hits")
    if hits == "not recorded":
        hit_line = "Fuzz coverage is not recorded, so every GNU dark spot stays blind."
    else:
        hit_line = f"Fuzz coverage recorded {hits} hit(s)."
    lines = [
        "# GNU patch fuzz blind spots",
        "",
        f"GNU patch {report.get('gnu_version', 'not recorded')}.",
        hit_line,
        "The GNU dark-spot map and the rank file are read and not rewritten.",
        "Rank numbers are copied from that ranking.",
        "Nothing is filed.",
        "",
        f"- Blind spots: {report.get('blind_count', len(spots))}",
        f"- Corpus: `{CORPUS}`",
        "",
        "## Highest",
        "",
    ]
    shown = spots[:HIGHEST]
    if not shown:
        lines.append("No blind spots.")
    for spot in shown:
        lines.append(f"- {_where(spot)}")
    lines.extend(["", "## Draft seed tickets", "", "A person files these. Nothing here was opened.", ""])
    drafts = spots[:DRAFTS]
    if not drafts:
        lines.append("No draft.")
    for spot in drafts:
        lines.append(f"### {_where_plain(spot)}")
        lines.append("")
        lines.append("```text")
        lines.append(draft_seed_ticket(spot).rstrip("\n"))
        lines.append("```")
        lines.append("")
    text = "\n".join(lines)
    if not text.endswith("\n"):
        text += "\n"
    return text


def write_report(
    root: Path,
    fuzz_hits: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Write the blind-spot json and markdown. Source maps stay untouched."""
    report = build_report(root, fuzz_hits)
    folder = root / "results" / "patch"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "fuzz-blind-spots.json").write_text(
        json.dumps(report, indent=2) + "\n",
        encoding="utf-8",
    )
    (folder / "fuzz-blind-spots.md").write_text(
        render_markdown(report),
        encoding="utf-8",
    )
    return report


def register(subparsers) -> None:
    command = subparsers.add_parser(
        "fuzzcov",
        help="report GNU code the fuzzer still misses",
    )
    nested = command.add_subparsers(dest="fuzzcov_command", required=True)
    report = nested.add_parser("report", help="write the fuzz blind-spot report")
    report.set_defaults(func=_run)


def _run(_args) -> int:
    write_report(repo_root(), None)
    return 0


def _key(spot: dict[str, Any]) -> tuple:
    if not isinstance(spot, dict):
        raise TypeError("spot must be a dict")
    file_name = spot.get("file")
    line = spot.get("line")
    kind = spot.get("kind")
    if not isinstance(file_name, str) or type(line) is not int or not isinstance(kind, str):
        raise TypeError("spot needs file, line, and kind")
    branch = spot.get("branch", None)
    if branch is not None and type(branch) is not int:
        raise TypeError("branch must be an int or null")
    return (file_name, line, kind, branch)


def _public_spot(dark: dict[str, Any], ranked: dict[str, Any] | None) -> dict[str, Any]:
    function = dark.get("function")
    if not isinstance(function, str) or function == "":
        function = "not recorded"
    rank = None
    reason = "not recorded"
    if ranked is not None:
        if type(ranked.get("rank")) is int:
            rank = ranked["rank"]
        if isinstance(ranked.get("reason"), str) and ranked["reason"] != "":
            reason = ranked["reason"]
    return {
        "file": dark["file"],
        "line": dark["line"],
        "kind": dark["kind"],
        "function": function,
        "branch": dark.get("branch"),
        "rank": rank,
        "reason": reason,
    }


def _where(spot: dict[str, Any]) -> str:
    return f"`{_where_plain(spot)} - {spot['reason']}`"


def _where_plain(spot: dict[str, Any]) -> str:
    file_name = spot.get("file") if isinstance(spot.get("file"), str) else "not recorded"
    line = spot.get("line")
    line_text = str(line) if type(line) is int else "not recorded"
    if spot.get("kind") == "branch" and type(spot.get("branch")) is int:
        kind = f"branch {spot['branch']}"
    else:
        kind = spot.get("kind") if isinstance(spot.get("kind"), str) else "spot"
    rank = spot.get("rank")
    rank_text = f"rank {rank}" if type(rank) is int else "rank not recorded"
    return f"{file_name}:{line_text} {kind} {rank_text}"


def _load_spots(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise SystemExit(f"missing {path}")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"not json: {path}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("spots"), list):
        raise SystemExit(f"missing spots: {path}")
    return document["spots"]


def _gnu_version(root: Path) -> str:
    path = root / "results" / "patch" / "c-coverage-summary.json"
    if not path.is_file():
        return "not recorded"
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"not json: {path}") from exc
    version = document.get("gnu_version") if isinstance(document, dict) else None
    if isinstance(version, str) and version != "":
        return version
    return "not recorded"
