"""Choose the next night's 18 jobs from piece-summary JSON.

The starting split is the written cap: 8 C, 4 Rust, and 6 compare, with
2 jobs left free. A role with no new paths and no new crashes for
``plateau_nights`` summaries (default 3) gives some jobs to a role that
is still finding paths. That night count is a starting default, not a
measured optimum. This module does not start jobs and does not write
``runs.jsonl``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import NamedTuple

SCHEMA = "darkcomb.plan.v1"
PIECE_SCHEMA = "darkcomb.fuzz-piece.v1"
ROLES = ("c", "rust", "compare")
START = {"c": 8, "rust": 4, "compare": 6}
JOBS = 18
FREE = 2
DEFAULT_PLATEAU = 3
PLATEAU_RULE = "starting default, not a measured optimum"


class Night(NamedTuple):
    """One night for one role: new paths and saved crashes."""

    role: str
    paths: int
    crashes: int


def _as_count(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{label} must be an int")
    if value < 0:
        raise SystemExit(f"{label} must be zero or more")
    return value


def night_from(data: object) -> Night:
    """Read one piece summary or one runs.jsonl object."""
    if not isinstance(data, dict):
        raise TypeError("piece summary must be an object")
    schema = data.get("schema")
    if schema is not None and schema != PIECE_SCHEMA:
        raise SystemExit(f"piece summary schema must be {PIECE_SCHEMA}")
    role = data.get("role", "c")
    if not isinstance(role, str) or role not in ROLES:
        raise SystemExit("role must be c, rust, or compare")
    paths = _as_count(data.get("new_coverage_inputs", 0), "new_coverage_inputs")
    totals = data.get("totals", {})
    if totals is None:
        totals = {}
    if not isinstance(totals, dict):
        raise TypeError("totals must be an object")
    crashes = totals.get("saved_crashes", data.get("saved_crashes", 0))
    return Night(role, paths, _as_count(crashes, "saved_crashes"))


def load_summary(path: Path) -> Night:
    """Load one piece-summary.json file."""
    if not isinstance(path, Path):
        raise TypeError("summary path must be a Path")
    if not path.is_file():
        raise SystemExit(f"missing piece summary: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"piece summary is not JSON: {path}") from exc
    return night_from(data)


def load_runs(path: Path) -> list[Night]:
    """Read runs.jsonl. The file is not created or rewritten."""
    if not isinstance(path, Path):
        raise TypeError("runs path must be a Path")
    if not path.is_file():
        raise SystemExit(f"missing runs log: {path}")
    nights: list[Night] = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"runs log line {line_no} is not JSON: {path}") from exc
        nights.append(night_from(data))
    return nights


def _recent(nights: list[Night], role: str, width: int) -> list[Night]:
    rows = [item for item in nights if item.role == role]
    if len(rows) < width:
        return []
    return rows[-width:]


def _plateau(nights: list[Night], role: str, width: int) -> bool:
    recent = _recent(nights, role, width)
    if not recent:
        return False
    return all(item.paths == 0 and item.crashes == 0 for item in recent)


def _paths(nights: list[Night], role: str) -> int:
    return sum(item.paths for item in nights if item.role == role)


def _shift(jobs: int) -> int:
    """Half the jobs, at least one. A role with 2 or more keeps at least one."""
    if jobs <= 0:
        return 0
    if jobs == 1:
        return 1
    return min(max(1, jobs // 2), jobs - 1)


def _reason(moves: list[dict[str, object]], width: int) -> str:
    rule = (
        f"A role gives up jobs after {width} nights with no new paths "
        "and no new crashes. That count is a starting default, not a "
        "measured optimum. This plan does not start extra jobs."
    )
    if not moves:
        return (
            "Starting split is 8 C, 4 Rust, and 6 compare "
            "(18 jobs, 2 free). No role lost jobs. " + rule
        )
    bits = [
        (
            f"{move['from']} had no new paths and no new crashes, "
            f"so {move['jobs']} jobs moved to {move['to']}, "
            "which is still finding paths."
        )
        for move in moves
    ]
    return " ".join(bits) + " 18 jobs, 2 free. " + rule


def build_plan(
    nights: list[Night], plateau_nights: int = DEFAULT_PLATEAU
) -> dict[str, object]:
    """Return the next-night plan. Job total stays 18 and roles stay three."""
    if isinstance(plateau_nights, bool) or not isinstance(plateau_nights, int):
        raise TypeError("plateau nights must be an int")
    if plateau_nights < 1:
        raise SystemExit("plateau nights must be a positive integer")
    if not isinstance(nights, list):
        raise TypeError("nights must be a list of Night")
    if any(not isinstance(item, Night) for item in nights):
        raise TypeError("nights must be a list of Night")
    counts = dict(START)
    moves: list[dict[str, object]] = []
    for role in ROLES:
        if not _plateau(nights, role, plateau_nights):
            continue
        recipients = [
            other
            for other in ROLES
            if other != role
            and not _plateau(nights, other, plateau_nights)
            and _paths(nights, other) > 0
        ]
        if not recipients:
            continue

        def rank(name: str) -> tuple[int, int]:
            return (_paths(nights, name), -ROLES.index(name))

        dest = max(recipients, key=rank)
        amount = _shift(counts[role])
        if amount < 1:
            continue
        counts[role] -= amount
        counts[dest] += amount
        moves.append({"from": role, "to": dest, "jobs": amount})
    if sum(counts.values()) != JOBS:
        raise SystemExit("plan drifted off 18 jobs")
    if set(counts) != set(ROLES):
        raise SystemExit("plan invented a role")
    return {
        "schema": SCHEMA,
        "jobs": JOBS,
        "free": FREE,
        "roles": {name: counts[name] for name in ROLES},
        "plateau_nights": plateau_nights,
        "plateau_rule": PLATEAU_RULE,
        "moves": moves,
        "reason": _reason(moves, plateau_nights),
    }


def _load_nights(args: argparse.Namespace) -> list[Night]:
    nights = [load_summary(Path(path)) for path in args.summaries]
    if args.runs:
        nights.extend(load_runs(Path(args.runs)))
    return nights


def _cmd(args: argparse.Namespace) -> int:
    plan = build_plan(_load_nights(args), args.plateau_nights)
    text = json.dumps(plan, indent=2) + "\n"
    if args.out:
        dest = Path(args.out)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


def _add_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "summaries",
        nargs="*",
        help="piece-summary.json files, oldest first",
    )
    parser.add_argument(
        "--runs",
        default="",
        help="optional runs.jsonl to read; this command does not write it",
    )
    parser.add_argument(
        "--plateau-nights",
        type=int,
        default=DEFAULT_PLATEAU,
        help="quiet nights before a role gives up jobs (starting default 3)",
    )
    parser.add_argument("--out", default="", help="write the plan JSON here, or stdout")
    parser.set_defaults(func=_cmd)


def register(subparsers) -> None:
    """Register ``darkcomb plan``."""
    command = subparsers.add_parser("plan", help="plan the next night of 18 jobs")
    _add_args(command)


def main(argv: list[str] | None = None) -> int:
    """``python3 -m darkcomb.plan``."""
    parser = argparse.ArgumentParser(prog="darkcomb.plan")
    _add_args(parser)
    args = parser.parse_args(argv)
    return int(_cmd(args) or 0)
