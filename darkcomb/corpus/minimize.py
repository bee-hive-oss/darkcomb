"""Minimize a corpus, then lock what GNU patch did with each kept input.

``covering_set`` is the pure stand-in for ``afl-cmin``: it keeps a smaller
set of inputs that still cover every edge. The real minimizers run in
``containers/gnu-patch-cmin.sh`` on GitHub Actions. This module does not
call ``darkcomb/shrink``.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from darkcomb import repo_root
from darkcomb.guard import require_actions


def covering_set(items: list[tuple[str, set[str] | frozenset[str]]]) -> list[str]:
    """Return a smaller list of names that still covers every edge.

    Among inputs that add the same number of new edges, the earlier one wins.
    An input that adds nothing is left out.
    """
    if not isinstance(items, list):
        raise TypeError("items must be a list")
    pending: list[tuple[str, set[str]]] = []
    for pair in items:
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise TypeError("each item must be a (name, edges) pair")
        name, edges = pair
        if not isinstance(name, str):
            raise TypeError("name must be a str")
        if not isinstance(edges, (set, frozenset)):
            raise TypeError("edges must be a set")
        pending.append((name, set(edges)))
    uncovered: set[str] = set()
    for _, edges in pending:
        uncovered |= edges
    kept: list[str] = []
    while uncovered:
        best_at = None
        best_gain = 0
        for index, (_, edges) in enumerate(pending):
            gain = len(edges & uncovered)
            if gain > best_gain:
                best_gain = gain
                best_at = index
        if best_at is None:
            break
        name, edges = pending.pop(best_at)
        kept.append(name)
        uncovered -= edges
    return kept


def write_lock(
    folder: Path,
    *,
    stdout: bytes,
    stderr: bytes,
    exit_code: int,
    files: dict[str, bytes],
) -> Path:
    """Write one locked GNU case: stdout, stderr, exit code, and files."""
    if isinstance(stdout, str) or not isinstance(stdout, bytes):
        raise TypeError("stdout must be bytes")
    if isinstance(stderr, str) or not isinstance(stderr, bytes):
        raise TypeError("stderr must be bytes")
    if isinstance(exit_code, bool) or not isinstance(exit_code, int):
        raise TypeError("exit_code must be an int")
    if not isinstance(files, dict):
        raise TypeError("files must be a dict")
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "stdout").write_bytes(stdout)
    (folder / "stderr").write_bytes(stderr)
    (folder / "exit_code").write_text(f"{exit_code}\n", encoding="utf-8")
    files_dir = folder / "files"
    files_dir.mkdir(exist_ok=True)
    for name, data in files.items():
        if not isinstance(name, str) or "/" in name or name in {"", ".", ".."}:
            raise TypeError("file name must be a single path segment")
        if not isinstance(data, bytes):
            raise TypeError("file contents must be bytes")
        (files_dir / name).write_bytes(data)
    return folder


def read_lock(folder: Path) -> dict[str, object]:
    """Read a locked case written by ``write_lock`` or the cmin script."""
    exit_text = (folder / "exit_code").read_text(encoding="utf-8").strip()
    if not exit_text.lstrip("-").isdigit():
        raise ValueError(f"exit_code is not an integer: {folder}")
    files: dict[str, bytes] = {}
    files_dir = folder / "files"
    if files_dir.is_dir():
        for path in sorted(files_dir.iterdir()):
            if path.is_file():
                files[path.name] = path.read_bytes()
    return {
        "stdout": (folder / "stdout").read_bytes(),
        "stderr": (folder / "stderr").read_bytes(),
        "exit_code": int(exit_text),
        "files": files,
    }


def register(subparsers) -> None:
    command = subparsers.add_parser(
        "corpus", help="minimize a fuzz corpus and lock GNU patch results"
    )
    nested = command.add_subparsers(dest="corpus_command", required=True)
    minimize = nested.add_parser(
        "minimize", help="run afl-cmin and afl-tmin, then lock GNU results"
    )
    minimize.add_argument("--corpus", required=True, help="directory of seed files")
    minimize.add_argument("--locked", required=True, help="directory for locked GNU cases")
    minimize.set_defaults(func=_run)


def _run(args) -> int:
    require_actions("corpus")
    script = repo_root() / "containers" / "gnu-patch-cmin.sh"
    if not script.is_file():
        raise SystemExit(f"missing {script}")
    completed = subprocess.run(
        [str(script), str(args.corpus), str(args.locked)],
        check=False,
    )
    return int(completed.returncode)
