"""Find bug-finding files that live in the private corpus checkout (darkcomb #123).

The hang and dry-run inputs, the findings, the ranked and dark-spot lists, the
blind-spot lists, and the approved divergences are kept in the private corpus
repo under ``targets/patch/``, not in this repo, because this repo is mirrored
to a public one. A private checkout is looked for in ``$DARKCOMB_CORPUS``, then
in ``_corpus/`` beside this repo, then in ``$RUNNER_TEMP/_corpus`` (where the
fuzz workflow checks it out).
"""

from __future__ import annotations

import os
from pathlib import Path

from darkcomb import repo_root

TOOL_DIR = Path("targets") / "patch"
INPUTS = TOOL_DIR / "inputs"
RESULTS = TOOL_DIR / "results"
KNOWN = TOOL_DIR / "known.toml"


def checkout() -> Path | None:
    """Root of a private corpus checkout, or None when there is none."""
    candidates: list[Path] = []
    env = os.environ.get("DARKCOMB_CORPUS", "").strip()
    if env:
        candidates.append(Path(env).expanduser())
    candidates.append(repo_root() / "_corpus")
    runner_temp = os.environ.get("RUNNER_TEMP", "").strip()
    if runner_temp:
        candidates.append(Path(runner_temp) / "_corpus")
    for base in candidates:
        if (base / TOOL_DIR).is_dir():
            return base
    return None


def find(*parts: str) -> Path | None:
    """A file under the private checkout, or None when it is not there."""
    base = checkout()
    if base is None:
        return None
    path = base.joinpath(*parts)
    return path if path.is_file() else None


def locate(public: Path, *parts: str) -> Path | None:
    """The private copy when a checkout has it, else the old public path, else None."""
    private = find(*parts)
    if private is not None:
        return private
    return public if public.is_file() else None
