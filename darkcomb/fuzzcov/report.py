"""Report GNU patch spots the fuzzer still does not hit, and draft seed tickets.

The GNU dark-spot map and the existing ranking are read. They are not
rewritten, and rank numbers are copied rather than recalculated. Draft
text is returned to the caller. Nothing is filed or opened.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from darkcomb import private_corpus, repo_root
from darkcomb.coverage.c_side import _program_c, _with_src_prefix, read_gcov_dir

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


def load_replay(
    path: Path,
    summary: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Load replay dark spots and found totals from a document or gcov dir.

    A v1 document must carry found totals. Missing or mismatched totals
    are refused. The caller subtracts these dark spots from the GNU map
    to get fuzz hits.
    """
    if not isinstance(path, Path):
        raise TypeError("path must be a Path")
    if not isinstance(summary, dict):
        raise TypeError("summary must be a dict")
    expected_lines, expected_branches = _found_totals(summary)
    if path.is_dir():
        spots, counts = read_gcov_dir(path, keep=_program_c)
        spots = [_with_src_prefix(spot) for spot in spots]
        found = {
            "lines_found": counts["lines_found"],
            "branches_found": counts["branches_found"],
            "lines_hit": counts["lines_hit"],
            "branches_hit": counts["branches_hit"],
        }
    elif path.is_file():
        spots, found = _load_replay_document(path)
    else:
        raise SystemExit(f"missing {path}")
    if (
        found["lines_found"] != expected_lines
        or found["branches_found"] != expected_branches
    ):
        raise SystemExit(
            f"replay totals {found['lines_found']} lines, "
            f"{found['branches_found']} branches do not match the coverage "
            f"summary ({expected_lines} lines, {expected_branches} branches)"
        )
    return spots, found


def group_spots(spots: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per file, function, and rank, with compact line and branch lists."""
    if not isinstance(spots, list):
        raise TypeError("spots must be a list")
    groups: dict[tuple, list[dict[str, Any]]] = {}
    order: list[tuple] = []
    for spot in spots:
        if not isinstance(spot, dict):
            raise TypeError("spot must be a dict")
        file_name = spot.get("file")
        function = spot.get("function")
        if not isinstance(file_name, str) or not isinstance(function, str):
            raise TypeError("spot needs file and function")
        rank = spot.get("rank")
        if rank is not None and type(rank) is not int:
            raise TypeError("rank must be an int or null")
        key = (file_name, function, rank)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(spot)
    rows: list[dict[str, Any]] = []
    for key in order:
        items = groups[key]
        items.sort(key=_spot_sort)
        file_name, function, rank = key
        line_numbers = [item["line"] for item in items if item.get("kind") == "line"]
        branch_items = [
            (item["line"], item["branch"])
            for item in items
            if item.get("kind") == "branch" and type(item.get("branch")) is int
        ]
        first_line = min(item["line"] for item in items)
        reason = "not recorded"
        for item in items:
            if isinstance(item.get("reason"), str) and item["reason"] != "":
                reason = item["reason"]
                break
        rows.append(
            {
                "rank": rank,
                "file": file_name,
                "function": function,
                "n": len(items),
                "lines": _compact_lines(line_numbers),
                "branches": _compact_branches(branch_items),
                "reason": reason,
                "_first": first_line,
            }
        )
    rows.sort(
        key=lambda row: (
            row["rank"] if type(row["rank"]) is int else 10**9,
            row["file"],
            row["_first"],
        )
    )
    for row in rows:
        row.pop("_first", None)
    return rows


def build_report(
    root: Path,
    fuzz_hits: list[dict[str, Any]] | None = None,
    *,
    replay: Path | None = None,
) -> dict[str, Any]:
    """Read the GNU map and the rank file. Do not write either one."""
    if not isinstance(root, Path):
        raise TypeError("root must be a Path")
    if replay is not None and fuzz_hits is not None:
        raise TypeError("pass replay or fuzz_hits, not both")
    dark_path = _spot_path(root, "c-dark-spots.json")
    ranked_path = _spot_path(root, "ranked.json")
    # Absence is not a failed report: the lists live in the private corpus,
    # and a merge without that checkout still publishes gcov (#170).
    dark = _load_spots(dark_path) if dark_path is not None else []
    ranked = _load_spots(ranked_path) if ranked_path is not None else []
    summary = _load_summary(root)
    if replay is not None:
        replay_dark, _counts = load_replay(replay, summary)
        fuzz_hits = _hits_from_replay(dark, replay_dark)
    spots = unhit_spots(dark, ranked, fuzz_hits)
    hits: str | int = "not recorded" if fuzz_hits is None else len(fuzz_hits)
    lines_found, branches_found = _found_totals(summary)
    report = {
        "schema": "darkcomb.fuzz-blind-spots.v2",
        "target": "patch",
        "gnu_version": _version_of(summary),
        "dark_spots": "results/patch/c-dark-spots.json",
        "ranked": "results/patch/ranked.json",
        "corpus": CORPUS,
        "dark_count": len(dark),
        "fuzz_hits": hits,
        "blind_count": len(spots),
        "build": {
            "lines_found": lines_found,
            "branches_found": branches_found,
        },
        "rows": group_spots(spots),
    }
    report["_drafts"] = spots[:DRAFTS]
    return report


def render_markdown(
    report: dict[str, Any],
    drafts: list[dict[str, Any]] | None = None,
) -> str:
    """Plain-text report. Draft tickets sit in fences and are not filed."""
    if not isinstance(report, dict):
        raise TypeError("report must be a dict")
    rows = report.get("rows")
    if not isinstance(rows, list):
        raise TypeError("rows must be a list")
    if drafts is None:
        stored = report.get("_drafts")
        drafts = stored if isinstance(stored, list) else []
    elif not isinstance(drafts, list):
        raise TypeError("drafts must be a list")
    hits = report.get("fuzz_hits")
    if hits == "not recorded":
        hit_line = (
            "Fuzz coverage is not recorded, so every GNU dark spot stays blind."
        )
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
        f"- Dark spots: {report.get('dark_count', 'not recorded')}",
        f"- Fuzz hits: {report.get('fuzz_hits', 'not recorded')}",
        f"- Blind spots: {report.get('blind_count', 0)}",
        f"- Corpus: `{CORPUS}`",
        _build_totals_line(report),
        "",
        "## Rank 1",
        "",
    ]
    rank_one = [row for row in rows if row.get("rank") == 1]
    if not rank_one:
        lines.append("No rank 1 blind spots.")
    else:
        lines.append("```text")
        for row in rank_one:
            lines.append(_row_text(row))
        lines.append("```")
    lines.extend(
        [
            "",
            "## Draft seed tickets",
            "",
            "A person files these. Nothing here was opened.",
            "",
        ]
    )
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
    *,
    replay: Path | None = None,
    out: Path | None = None,
) -> dict[str, Any]:
    """Write the blind-spot json and markdown. Source maps stay untouched."""
    report = build_report(root, fuzz_hits, replay=replay)
    drafts = report.pop("_drafts", [])
    folder = out if out is not None else root / "results" / "patch"
    if not isinstance(folder, Path):
        raise TypeError("out must be a Path")
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "fuzz-blind-spots.json").write_text(
        json.dumps(report, indent=2) + "\n",
        encoding="utf-8",
    )
    (folder / "fuzz-blind-spots.md").write_text(
        render_markdown(report, drafts),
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
    report.add_argument(
        "--replay",
        type=Path,
        help="gcov directory or dark-spots document from a corpus replay",
    )
    report.add_argument(
        "--out",
        type=Path,
        help="folder for the report (default: results/patch/)",
    )
    report.set_defaults(func=_run)


def _run(args) -> int:
    write_report(repo_root(), replay=args.replay, out=args.out)
    return 0


def _hits_from_replay(
    dark: list[dict[str, Any]],
    replay_dark: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    replay_keys = {_key(spot) for spot in replay_dark}
    hits: list[dict[str, Any]] = []
    seen: set[tuple] = set()
    for spot in dark:
        key = _key(spot)
        if key in seen or key in replay_keys:
            continue
        seen.add(key)
        hits.append(spot)
    return hits


def _key(spot: dict[str, Any]) -> tuple:
    if not isinstance(spot, dict):
        raise TypeError("spot must be a dict")
    file_name = spot.get("file")
    line = spot.get("line")
    kind = spot.get("kind")
    if (
        not isinstance(file_name, str)
        or type(line) is not int
        or not isinstance(kind, str)
    ):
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

def _where_plain(spot: dict[str, Any]) -> str:
    file_name = (
        spot.get("file") if isinstance(spot.get("file"), str) else "not recorded"
    )
    line = spot.get("line")
    line_text = str(line) if type(line) is int else "not recorded"
    if spot.get("kind") == "branch" and type(spot.get("branch")) is int:
        kind = f"branch {spot['branch']}"
    else:
        kind = spot.get("kind") if isinstance(spot.get("kind"), str) else "spot"
    rank = spot.get("rank")
    rank_text = f"rank {rank}" if type(rank) is int else "rank not recorded"
    return f"{file_name}:{line_text} {kind} {rank_text}"


def _row_text(row: dict[str, Any]) -> str:
    rank = row.get("rank")
    rank_text = f"r{rank}" if type(rank) is int else "r?"
    return (
        f"{rank_text} {row['file']} {row['function']} n={row['n']} "
        f"L:{row['lines']} B:{row['branches']}"
    )


def _compact_lines(numbers: list[int]) -> str:
    unique = sorted(set(numbers))
    if not unique:
        return ""
    parts: list[str] = []
    start = prev = unique[0]
    for number in unique[1:]:
        if number == prev + 1:
            prev = number
            continue
        parts.append(_span(start, prev))
        start = prev = number
    parts.append(_span(start, prev))
    return ",".join(parts)


def _compact_branches(items: list[tuple[int, int]]) -> str:
    by_line: dict[int, list[int]] = {}
    for line, branch in items:
        by_line.setdefault(line, []).append(branch)
    parts: list[str] = []
    for line in sorted(by_line):
        branches = "|".join(str(branch) for branch in sorted(set(by_line[line])))
        parts.append(f"{line}:{branches}")
    return " ".join(parts)


def _span(start: int, end: int) -> str:
    if start == end:
        return str(start)
    return f"{start}-{end}"


def _spot_sort(spot: dict[str, Any]) -> tuple:
    branch = spot.get("branch")
    return (
        spot.get("line") if type(spot.get("line")) is int else 10**9,
        spot.get("kind") if isinstance(spot.get("kind"), str) else "",
        branch if type(branch) is int else -1,
    )


def _spot_path(root: Path, name: str) -> Path | None:
    """Public results file, else the private corpus copy (darkcomb #123, #170)."""
    public = root / "results" / "patch" / name
    if public.is_file():
        return public
    found = private_corpus.find("targets", "patch", "results", name)
    if found is not None:
        return found
    # The merge job moves the private checkout to $RUNNER_TEMP/corpus-repo.
    runner_temp = os.environ.get("RUNNER_TEMP", "").strip()
    if runner_temp:
        moved = Path(runner_temp) / "corpus-repo" / "targets" / "patch" / "results" / name
        if moved.is_file():
            return moved
    return None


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


def _load_summary(root: Path) -> dict[str, Any]:
    path = root / "results" / "patch" / "c-coverage-summary.json"
    if not path.is_file():
        raise SystemExit(f"missing {path}")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"not json: {path}") from exc
    if not isinstance(document, dict):
        raise SystemExit(f"missing coverage summary: {path}")
    return document


def _load_replay_document(path: Path) -> tuple[list[dict[str, Any]], dict[str, int]]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"not json: {path}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("spots"), list):
        raise SystemExit(f"missing spots: {path}")
    schema = document.get("schema")
    if schema is not None and schema != "darkcomb.dark-spots.v1":
        raise SystemExit(f"not a dark-spots document: {path}")
    found = _replay_found(document)
    if found is None:
        raise SystemExit(f"replay document is missing found totals: {path}")
    return document["spots"], found


def _replay_found(document: dict[str, Any]) -> dict[str, int] | None:
    if (
        type(document.get("lines_found")) is int
        and type(document.get("branches_found")) is int
    ):
        return {
            "lines_found": document["lines_found"],
            "branches_found": document["branches_found"],
        }
    counts = document.get("counts")
    if (
        isinstance(counts, dict)
        and type(counts.get("lines_found")) is int
        and type(counts.get("branches_found")) is int
    ):
        return {
            "lines_found": counts["lines_found"],
            "branches_found": counts["branches_found"],
        }
    lines = document.get("lines")
    branches = document.get("branches")
    if (
        isinstance(lines, dict)
        and isinstance(branches, dict)
        and type(lines.get("found")) is int
        and type(branches.get("found")) is int
    ):
        return {
            "lines_found": lines["found"],
            "branches_found": branches["found"],
        }
    return None


def _found_totals(summary: dict[str, Any]) -> tuple[int, int]:
    lines = summary.get("lines")
    branches = summary.get("branches")
    if not isinstance(lines, dict) or not isinstance(branches, dict):
        raise SystemExit("coverage summary is missing line or branch totals")
    if type(lines.get("found")) is not int or type(branches.get("found")) is not int:
        raise SystemExit("coverage summary is missing line or branch totals")
    return lines["found"], branches["found"]


def _version_of(summary: dict[str, Any]) -> str:
    version = summary.get("gnu_version")
    if isinstance(version, str) and version != "":
        return version
    return "not recorded"


def _build_totals_line(report: dict[str, Any]) -> str:
    build = report.get("build")
    if (
        isinstance(build, dict)
        and type(build.get("lines_found")) is int
        and type(build.get("branches_found")) is int
    ):
        return (
            f"- Build totals: {build['lines_found']} lines, "
            f"{build['branches_found']} branches"
        )
    return "- Build totals: not recorded"

