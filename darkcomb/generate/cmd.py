"""``darkcomb generate <format>``.

Format modules live in this directory and set ``FORMAT``. Each defines
``generate(seed, count, spots)`` and returns the file bytes. Adding a format
is a new module; this file stays as it is.
"""

from __future__ import annotations

import importlib
import json
from pathlib import Path

from darkcomb import repo_root


def _modules() -> list[object]:
    found = []
    package = Path(__file__).resolve().parent
    for path in sorted(package.glob("*.py")):
        if path.stem in {"__init__", "cmd"}:
            continue
        module = importlib.import_module(f"darkcomb.generate.{path.stem}")
        if getattr(module, "FORMAT", None):
            found.append(module)
    return found


def format_names() -> list[str]:
    return [str(module.FORMAT) for module in _modules()]


def format_module(name: str):
    for module in _modules():
        if module.FORMAT == name:
            return module
    raise SystemExit(f"unknown format: {name}")


def register(subparsers) -> None:
    command = subparsers.add_parser("generate", help="write seed inputs for one format")
    command.add_argument("format", choices=format_names() or None)
    command.add_argument("--out", required=True, help="directory for one file per input")
    command.add_argument("--seed", required=True, type=int)
    command.add_argument("--count", required=True, type=int)
    command.add_argument(
        "--aim",
        nargs="?",
        const="",
        default=None,
        help="ranked json that favors themes; default is results/<format>/ranked.json",
    )
    command.set_defaults(func=_run)


def _run(args) -> int:
    module = format_module(args.format)
    spots = None if args.aim is None else _load_aim(args.format, args.aim)
    blobs = module.generate(args.seed, args.count, spots)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for index, blob in enumerate(blobs):
        (out / f"{index:04d}.patch").write_bytes(blob)
    return 0


def _load_aim(format_name: str, aim: str) -> list[tuple[str, int]]:
    if aim == "":
        path = repo_root() / "results" / format_name / "ranked.json"
    else:
        path = Path(aim)
    if not path.is_file():
        raise SystemExit(f"ranked file not found: {path}")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"ranked file is not json: {path}") from exc
    return _spots(document)


def _spots(document: object) -> list[tuple[str, int]]:
    if isinstance(document, dict):
        entries = document.get("spots", [])
    elif isinstance(document, list):
        entries = document
    else:
        raise SystemExit("ranked file has no spot list")
    if not isinstance(entries, list):
        raise SystemExit("ranked file has no spot list")
    kept: list[tuple[str, int]] = []
    for entry in entries:
        spot = _one_spot(entry)
        if spot is not None:
            kept.append(spot)
    return kept


def _one_spot(entry: object) -> tuple[str, int] | None:
    """Keep an entry only when both file and line are present and usable."""
    if not isinstance(entry, dict):
        return None
    if "file" not in entry or "line" not in entry:
        return None
    file_name = entry["file"]
    line = entry["line"]
    if not isinstance(file_name, str) or file_name == "":
        return None
    if isinstance(line, bool) or not isinstance(line, int):
        return None
    return file_name, line
