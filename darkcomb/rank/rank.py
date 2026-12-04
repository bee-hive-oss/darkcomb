"""Ranking rules from the design: never reported, then fixed or reported, then not chased."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

PLATFORM_RE = re.compile(
    r"WIN32|_WIN32|__WIN32__|MSDOS|__MSDOS__|VMS|__VMS|OS2|__OS2__|DJGPP|"
    r"__EMX__|MINGW|_MSC_VER|HAVE_SETMODE_DOS|target_os|cfg\(windows"
)
OOM_RE = re.compile(r"memory exhausted|out of memory|xalloc_die", re.IGNORECASE)
HIGH = 1
LOWER = 2
LOWEST = 3


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def rank_target(root: Path, target: str) -> tuple[dict[str, Any], dict[int, int], dict[str, dict]]:
    results = root / "results" / target
    c_spots = _load(results / "c-dark-spots.json")["spots"]
    rust_spots = _load(results / "rust-dark-spots.json")["spots"]
    git_spots = _load(results / "history-git.json")["spots"]
    list_spots = _load(results / "history-list.json")["spots"]
    summaries = {
        "c": _load(results / "c-coverage-summary.json"),
        "rust": _load(results / "rust-coverage-summary.json"),
    }
    fixed = {
        (spot["file"], spot["line"], spot["kind"], spot.get("branch"))
        for spot in git_spots
        if spot.get("touched_by_fix")
    }
    reported = {
        (spot["file"], spot["line"], spot["kind"], spot.get("branch"))
        for spot in list_spots
        if spot.get("reported")
    }
    c_source = _c_sources()
    rust_source = _rust_sources()
    c_marks = {name: line_marks(text) for name, text in c_source.items()}
    rust_marks = {name: line_marks(text) for name, text in rust_source.items()}
    ranked = []
    ranked.extend(_rank_side(c_spots, "c", c_marks, fixed, reported))
    # Rust has no git or mailing-list history in this ticket. Only source marks apply.
    ranked.extend(_rank_side(rust_spots, "rust", rust_marks, set(), set()))
    ranked.sort(
        key=lambda spot: (
            spot["rank"],
            spot["side"],
            spot["file"],
            spot["line"],
            spot["kind"],
            spot["branch"] if spot["branch"] is not None else -1,
        )
    )
    counts = {HIGH: 0, LOWER: 0, LOWEST: 0}
    for spot in ranked:
        counts[spot["rank"]] += 1
    document = {"schema": "darkcomb.ranked.v1", "target": target, "spots": ranked}
    return document, counts, summaries


def rank_spot(
    *,
    chased: str,
    fixed: bool,
    reported: bool,
) -> tuple[int, str]:
    """chased is '' , 'other-system', or 'out-of-memory'."""
    if chased == "out-of-memory":
        return LOWEST, "out of memory, not chased"
    if chased == "other-system":
        return LOWEST, "other system, not chased"
    if fixed and reported:
        return LOWER, "untested, but a fix commit touched it and a bug-patch report names it"
    if fixed:
        return LOWER, "untested, but a fix commit touched it"
    if reported:
        return LOWER, "untested, but a bug-patch report names it"
    return HIGH, "untested and never reported"


def line_marks(text: str) -> dict[int, str]:
    """Line number to 'other-system' or 'out-of-memory' when the source says so."""
    marks: dict[int, str] = {}
    # Each frame is (body_is_platform, else_is_platform).
    stack: list[tuple[bool, bool]] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if stripped.startswith("#"):
            _update_stack(stack, stripped)
        elif stack and stack[-1][0]:
            marks[number] = "other-system"
        if OOM_RE.search(raw):
            marks[number] = "out-of-memory"
    return marks


def _update_stack(stack: list[tuple[bool, bool]], stripped: str) -> None:
    directive = stripped[1:].strip()
    if directive.startswith(("if ", "ifdef ", "ifndef ")):
        parent = stack[-1][0] if stack else False
        mentions = PLATFORM_RE.search(directive) is not None
        negated = directive.startswith("ifndef")
        if parent:
            stack.append((True, True))
        elif mentions and negated:
            stack.append((False, True))
        elif mentions:
            stack.append((True, False))
        else:
            stack.append((False, False))
        return
    if directive.startswith("else") and stack:
        _body, else_is = stack[-1]
        # The parent is the frame under this one, not this frame's own body.
        outer = stack[-2][0] if len(stack) > 1 else False
        stack[-1] = (else_is or outer, else_is)
        return
    if directive.startswith("endif") and stack:
        stack.pop()


def _rank_side(spots, side: str, marks: dict[str, dict[int, str]], fixed: set, reported: set) -> list[dict]:
    ranked = []
    for spot in spots:
        key = (spot["file"], spot["line"], spot["kind"], spot.get("branch"))
        chased = marks.get(spot["file"], {}).get(int(spot["line"]), "")
        rank, reason = rank_spot(
            chased=chased,
            fixed=key in fixed,
            reported=key in reported,
        )
        ranked.append(
            {
                "file": spot["file"],
                "line": int(spot["line"]),
                "kind": spot["kind"],
                "side": side,
                "function": spot.get("function", ""),
                "branch": spot.get("branch"),
                "rank": rank,
                "reason": reason,
            }
        )
    return ranked


def _c_sources() -> dict[str, str]:
    repo = Path(os.environ.get("DARKCOMB_PATCH_GIT", "/tmp/darkcomb-src/patch-full.git"))
    if not repo.exists():
        return {}
    listing = _git(repo, "ls-tree", "-r", "--name-only", "v2.8.1", "src")
    sources = {}
    for name in listing.splitlines():
        if name.endswith(".c"):
            sources[name] = _git(repo, "show", f"v2.8.1:{name}")
    return sources


def _rust_sources() -> dict[str, str]:
    root = Path(os.environ.get("DARKCOMB_PATCH_RS", "/tmp/darkcomb-src/patch-rs"))
    sources = {}
    src = root / "src"
    if not src.is_dir():
        return sources
    for path in sorted(src.glob("*.rs")):
        sources[f"src/{path.name}"] = path.read_text(encoding="utf-8", errors="replace")
    return sources


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        text=True,
        capture_output=True,
    )
    return completed.stdout
