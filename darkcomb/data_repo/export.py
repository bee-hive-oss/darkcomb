"""Copy lasting results into a checkout of one target's data repo.

Coverage summaries are the ``*-coverage-summary.json`` files in
``results/<target>/``. Minimized reproducers are the files in
``results/<target>/reproducers/`` whose names are fingerprints. ``--confirmed``
lists the fingerprints a person accepted, one per line. Files that are not
listed stay where they are.

The destination is a folder a person already created. No repo address is
stored here. Nothing in Darkcomb or in that folder is deleted. This module
does not run git and does not push.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from darkcomb import repo_root


def export_results(root: Path, target: str, dest: Path, confirmed: Path) -> None:
    """Copy summaries and confirmed reproducers under ``dest/<target>/``."""
    if not isinstance(root, Path):
        raise TypeError("root must be a Path")
    name = _target(target)
    _no_dotdot(dest, "--to")
    _no_dotdot(confirmed, "--confirmed")
    if not root.is_dir():
        raise SystemExit(f"missing repo: {root}")
    if not dest.is_dir():
        raise SystemExit(f"missing data folder: {dest}")
    if not confirmed.is_file():
        raise SystemExit(f"missing confirmed file: {confirmed}")
    staging = root / "results" / name
    wanted = _fingerprints(confirmed)
    summaries = _summaries(staging)
    reproducers = _reproducers(staging, wanted)
    for src in summaries:
        _copy_inside(dest, src, dest / name / "coverage" / src.name)
    for src in reproducers:
        _copy_inside(dest, src, dest / name / "reproducers" / src.name)


def register(subparsers) -> None:
    command = subparsers.add_parser(
        "data-repo",
        help="copy lasting results into a per tool data repo checkout",
    )
    nested = command.add_subparsers(dest="data_repo_command", required=True)
    export = nested.add_parser(
        "export",
        help="copy coverage summaries and confirmed reproducers",
    )
    export.add_argument("target")
    export.add_argument("--to", required=True, help="data repo checkout")
    export.add_argument(
        "--confirmed",
        required=True,
        help="file of confirmed fingerprints, one per line",
    )
    export.set_defaults(func=_run)


def _run(args: argparse.Namespace) -> int:
    export_results(repo_root(), args.target, Path(args.to), Path(args.confirmed))
    return 0


def _target(target: str) -> str:
    if not isinstance(target, str):
        raise TypeError("target must be a str")
    if target in {"", ".", ".."} or "/" in target or "\\" in target:
        raise SystemExit("refusing target path")
    return target


def _no_dotdot(path: Path, label: str) -> None:
    if not isinstance(path, Path):
        raise TypeError(f"{label} must be a Path")
    if ".." in path.parts:
        raise SystemExit(f"refusing path with ..: {label}")


def _fingerprints(path: Path) -> set[str]:
    found: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line == "":
            continue
        if line in {".", ".."} or "/" in line or "\\" in line:
            raise SystemExit("refusing fingerprint path")
        found.add(line)
    return found


def _summaries(folder: Path) -> list[Path]:
    if not folder.is_dir():
        raise SystemExit(f"missing results: {folder}")
    found: list[Path] = []
    for path in sorted(folder.iterdir()):
        if path.is_file() and path.name.endswith("-coverage-summary.json"):
            _source_inside(folder, path)
            found.append(path)
    return found


def _reproducers(folder: Path, wanted: set[str]) -> list[Path]:
    if not wanted:
        return []
    repro = folder / "reproducers"
    if not repro.is_dir():
        raise SystemExit(f"missing reproducers: {repro}")
    by_name: dict[str, Path] = {}
    for path in repro.iterdir():
        if not path.is_file():
            continue
        _source_inside(repro, path)
        by_name[path.name] = path
    missing = sorted(wanted - by_name.keys())
    if missing:
        raise SystemExit(f"missing reproducer: {missing[0]}")
    return [by_name[name] for name in sorted(wanted)]


def _source_inside(folder: Path, src: Path) -> None:
    folder_r = folder.resolve()
    src_r = src.resolve()
    if src_r != folder_r and folder_r not in src_r.parents:
        raise SystemExit(f"refusing source outside {folder}")


def _copy_inside(root: Path, src: Path, dest: Path) -> None:
    _inside(root, dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    _inside(root, dest)
    dest.write_bytes(src.read_bytes())


def _inside(root: Path, dest: Path) -> None:
    root_r = root.resolve()
    dest_r = dest.resolve()
    if dest_r != root_r and root_r not in dest_r.parents:
        raise SystemExit(f"refusing write outside {root}")
