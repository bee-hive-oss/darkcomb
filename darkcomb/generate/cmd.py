"""``darkcomb generate <format>``.

Format modules live in this directory and set ``FORMAT``. Each defines
``generate(seed, count, spots)`` and returns the file bytes. Adding a format
is a new module; this file stays as it is.
"""

from __future__ import annotations

import importlib
import json
import os
from pathlib import Path

from darkcomb import private_corpus, repo_root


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
        help="ranked json that favors themes; default is results/<format>/ranked.json, else the private corpus copy",
    )
    command.add_argument(
        "--touched",
        action="append",
        default=[],
        help="changed path; keep only ranked spots in that file (repeatable, needs --aim)",
    )
    command.add_argument(
        "--touched-file",
        default=None,
        help="file with one changed path per line, same as --touched",
    )
    command.set_defaults(func=_run)


def _run(args) -> int:
    module = format_module(args.format)
    spots = None if args.aim is None else _load_aim(args.format, args.aim)
    touched = _touched(args)
    if touched is not None:
        if spots is None:
            raise SystemExit("--touched needs --aim")
        spots = touched_spots(spots, touched)
        print(f"{len(spots)} spots matched")
    blobs = module.generate(args.seed, args.count, spots)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for index, blob in enumerate(blobs):
        (out / f"{index:04d}.patch").write_bytes(blob)
    return 0


def _default_ranked(format_name: str) -> Path:
    """Ranked list for bare `--aim` (darkcomb #174).

    The local `results/<format>/ranked.json` first, then the private corpus
    copy under `targets/<format>/results/` (darkcomb #123), then the copy the
    GitHub Fuzz workflow moves to `$RUNNER_TEMP/corpus-repo` before it seeds
    a targeted run. Returns the local path when none exists, so the error
    names it.
    """
    local = repo_root() / "results" / format_name / "ranked.json"
    if local.is_file():
        return local
    parts = ("targets", format_name, "results", "ranked.json")
    private = private_corpus.find(*parts)
    if private is not None:
        return private
    runner_temp = os.environ.get("RUNNER_TEMP", "").strip()
    if runner_temp:
        moved = Path(runner_temp).joinpath("corpus-repo", *parts)
        if moved.is_file():
            return moved
    return local


def _load_aim(format_name: str, aim: str) -> list[tuple[str, int]]:
    if aim == "":
        path = _default_ranked(format_name)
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


def _touched(args) -> list[str] | None:
    """None when no touched paths were given at all."""
    paths = [path for path in getattr(args, "touched", []) or [] if path]
    name = getattr(args, "touched_file", None)
    if name is None and not paths:
        return None
    if name:
        path = Path(name)
        if not path.is_file():
            raise SystemExit(f"touched file not found: {path}")
        lines = path.read_text(encoding="utf-8").splitlines()
        paths.extend(line.strip() for line in lines if line.strip())
    return paths


def touched_spots(
    spots: list[tuple[str, int]], touched: list[str]
) -> list[tuple[str, int]]:
    """Keep spots whose file is a touched path, or the tail of one.

    ``src/inp.c`` matches ``src/inp.c`` and ``ports/patch/src/inp.c``.
    """
    kept = []
    for file_name, line in spots:
        for path in touched:
            if path == file_name or path.endswith("/" + file_name):
                kept.append((file_name, line))
                break
    return kept
