"""Per tool scoreboard. The command writes only the path it is given."""

from __future__ import annotations

import json
from pathlib import Path

from darkcomb import repo_root
from darkcomb.scoreboard.render import render


def register(subparsers) -> None:
    command = subparsers.add_parser("scoreboard", help="write a per tool scoreboard")
    command.add_argument("target")
    command.add_argument("--out", required=True)
    command.set_defaults(func=_run)


def _run(args) -> int:
    out = Path(args.out)
    if out.name == "SCOREBOARD.md":
        raise SystemExit("refusing to write SCOREBOARD.md")
    root = repo_root()
    text = render(args.target, _summaries(root, args.target), _findings(root, args.target))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    return 0


def _summaries(root: Path, target: str) -> list[dict] | None:
    folder = root / "results" / target
    found = []
    for name in ("c-coverage-summary.json", "rust-coverage-summary.json"):
        path = folder / name
        if path.is_file():
            found.append(_read_json(path))
    if not found:
        return None
    return found


def _findings(root: Path, target: str) -> list | None:
    path = root / "results" / target / "findings.json"
    if not path.is_file():
        return None
    document = _read_json(path)
    if isinstance(document, dict):
        rows = document.get("findings", [])
    elif isinstance(document, list):
        rows = document
    else:
        return None
    if not isinstance(rows, list):
        return None
    return rows


def _read_json(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"not json: {path}") from exc
