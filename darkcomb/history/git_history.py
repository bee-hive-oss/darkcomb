"""Map GNU patch fix commits onto the C dark spots. Read only."""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

SOURCE = "git"
UPSTREAM = "git://git.savannah.gnu.org/patch.git"
RELEASE = "v2.8.1"
SCHEMA = "darkcomb.history-git.v1"
# A fix is a commit whose subject or body says so. Author lines are not kept.
FIX_RE = re.compile(
    r"\b(fix(?:e[ds])?|bug|cve|crash|hang|overflow|vulnerab\w*|incorrect|regression|infloop|leak)\b",
    re.IGNORECASE,
)
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def run(root: Path, target: str) -> int:
    if target != "patch":
        raise SystemExit(f"unknown target: {target}")
    spots_path = root / "results" / target / "c-dark-spots.json"
    if not spots_path.is_file():
        raise SystemExit(f"missing {spots_path}")
    spots = json.loads(spots_path.read_text(encoding="utf-8"))["spots"]
    repo = _ensure_repo()
    _refuse_push(repo)
    document = map_repository(repo, release=RELEASE, spots=spots)
    output = root / "results" / target / "history-git.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    marked = sum(1 for spot in document["spots"] if spot["touched_by_fix"])
    print(
        f"git history: {len(document['fixes'])} fix commits, "
        f"{marked} of {len(document['spots'])} dark spots touched",
        flush=True,
    )
    return 0


def map_repository(repo: Path, *, release: str, spots: list[dict[str, Any]]) -> dict[str, Any]:
    """Walk first-parent history and mark each dark spot the fixes touched."""
    release_commit = _git(repo, "rev-parse", f"{release}^{{}}").strip()
    head = _git(repo, "rev-parse", "HEAD").strip()
    order = [
        commit
        for commit in _git(repo, "rev-list", "--reverse", "--first-parent", "HEAD").split()
        if commit
    ]
    log = _git(
        repo,
        "log",
        "--reverse",
        "--first-parent",
        "-U0",
        "--format=%x1e%H%x1f%s%x1f%b",
        "--",
        "src",
    )
    return map_commits(
        _parse_log(log),
        order,
        release=release,
        release_commit=release_commit,
        head=head,
        spots=spots,
        read_release=lambda name: _git(repo, "show", f"{release}:{name}"),
    )


def map_commits(
    parsed: list[dict[str, str]],
    order: list[str],
    *,
    release: str,
    release_commit: str,
    head: str,
    spots: list[dict[str, Any]],
    read_release: Callable[[str], str],
) -> dict[str, Any]:
    """Mark spots from commits that are already parsed. No git binary."""
    by_commit = {commit["commit"]: commit for commit in parsed}
    files: dict[str, list[int]] = {}
    touched: dict[int, list[str]] = {}
    fixes: list[dict[str, Any]] = []
    snapshot: dict[str, list[int]] | None = None
    next_token = 1

    def fresh() -> int:
        nonlocal next_token
        token = next_token
        next_token += 1
        return token

    for commit_id in order:
        commit = by_commit.get(commit_id)
        if commit is None:
            if commit_id == release_commit:
                snapshot = {name: list(lines) for name, lines in files.items()}
            continue
        fix = is_fix(commit["subject"], commit["body"])
        changes = changed_lines(commit["diff"])
        if fix and changes:
            fixes.append(
                {
                    "commit": commit["commit"],
                    "subject": commit["subject"],
                    "changes": changes,
                }
            )
        mark = commit["commit"] if fix else None
        for file_name, file_diff in _per_file(commit["diff"]):
            if not file_name.startswith("src/") or not file_name.endswith(".c"):
                continue
            updated = apply_unified(
                files.get(file_name, []),
                file_diff,
                mark,
                touched,
                fresh,
            )
            if updated:
                files[file_name] = updated
            else:
                files.pop(file_name, None)
        if commit["commit"] == release_commit:
            snapshot = {name: list(lines) for name, lines in files.items()}
    if snapshot is None:
        raise SystemExit(f"{release} ({release_commit}) was not in the first-parent history")
    for name, lines in snapshot.items():
        expected = len(read_release(name).splitlines())
        if len(lines) != expected:
            raise SystemExit(
                f"{name}: tracker has {len(lines)} lines, {release} has {expected}"
            )
    marked_spots = [_mark_spot(spot, snapshot, touched) for spot in spots]
    return {
        "schema": SCHEMA,
        "target": "patch",
        "source": SOURCE,
        "upstream": UPSTREAM,
        "read_only": True,
        "release": release,
        "release_commit": release_commit,
        "head": head,
        "fixes": fixes,
        "spots": marked_spots,
    }


def is_fix(subject: str, body: str) -> bool:
    return FIX_RE.search(f"{subject}\n{body}") is not None


def require_public_fetch_url(url: str) -> None:
    """Refuse a remote that is not a public clone URL."""
    if not url.startswith(("git://", "http://", "https://", "/")):
        raise SystemExit(f"refusing to read a remote that is not a public clone: {url}")


def changed_lines(diff: str) -> list[dict[str, Any]]:
    """Lines a diff removes or adds, in that diff's own coordinates."""
    found: list[dict[str, Any]] = []
    for file_name, file_diff in _per_file(diff):
        removed: list[int] = []
        added: list[int] = []
        for hunk in _hunks(file_diff):
            old_line = hunk["old_start"]
            new_line = hunk["new_start"]
            for kind in hunk["rows"]:
                if kind == "-":
                    removed.append(old_line)
                    old_line += 1
                elif kind == "+":
                    added.append(new_line)
                    new_line += 1
                else:
                    old_line += 1
                    new_line += 1
        if removed or added:
            found.append({"file": file_name, "removed": removed, "added": added})
    return found


def apply_unified(
    tokens: list[int],
    diff: str,
    mark: str | None,
    touched: dict[int, list[str]],
    fresh,
) -> list[int]:
    """Replay one file diff. A replaced line keeps its id so later history matches."""
    result: list[int] = []
    parent = 0
    for hunk in _hunks(diff):
        copy_until = hunk["old_start"] if hunk["old_count"] == 0 else hunk["old_start"] - 1
        while parent < copy_until:
            result.append(tokens[parent])
            parent += 1
        pending_minus: list[int] = []
        pending_plus = 0
        for kind in hunk["rows"]:
            if kind == "+":
                pending_plus += 1
                continue
            if kind == "-":
                if pending_plus:
                    pending_plus = _flush(result, pending_minus, pending_plus, mark, touched, fresh)
                pending_minus.append(tokens[parent])
                parent += 1
                continue
            pending_plus = _flush(result, pending_minus, pending_plus, mark, touched, fresh)
            result.append(tokens[parent])
            parent += 1
        _flush(result, pending_minus, pending_plus, mark, touched, fresh)
    result.extend(tokens[parent:])
    return result


def _flush(result, pending_minus, pending_plus, mark, touched, fresh) -> int:
    pair = min(len(pending_minus), pending_plus)
    for token in pending_minus[:pair]:
        _remember(touched, mark, token)
        result.append(token)
    for token in pending_minus[pair:]:
        _remember(touched, mark, token)
    for _extra in range(pending_plus - pair):
        result.append(fresh())
    pending_minus.clear()
    return 0


def _remember(touched: dict[int, list[str]], mark: str | None, token: int) -> None:
    if mark is None:
        return
    commits = touched.setdefault(token, [])
    if mark not in commits:
        commits.append(mark)


def _hunks(diff: str) -> list[dict[str, Any]]:
    rows = [line for line in diff.splitlines() if not line.startswith("\\")]
    hunks: list[dict[str, Any]] = []
    index = 0
    while index < len(rows):
        match = HUNK_RE.match(rows[index])
        if not match:
            index += 1
            continue
        old_count = int(match.group(2)) if match.group(2) is not None else 1
        new_count = int(match.group(4)) if match.group(4) is not None else 1
        index += 1
        body: list[str] = []
        while index < len(rows) and not rows[index].startswith("@@"):
            text = rows[index]
            index += 1
            if text.startswith(("+", "-", " ")):
                body.append(text[0])
        hunks.append(
            {
                "old_start": int(match.group(1)),
                "old_count": old_count,
                "new_start": int(match.group(3)),
                "new_count": new_count,
                "rows": body,
            }
        )
    return hunks


def _per_file(diff: str) -> list[tuple[str, str]]:
    if "diff --git " not in diff:
        return []
    parts = re.split(r"(?m)^diff --git ", diff)
    found = []
    for part in parts[1:]:
        header, _, rest = part.partition("\n")
        match = re.search(r"b/(.+)$", header)
        if not match:
            continue
        found.append((match.group(1).strip(), rest))
    return found


def _parse_log(text: str) -> list[dict[str, str]]:
    commits = []
    for piece in text.split("\x1e"):
        piece = piece.strip("\n")
        if not piece.strip():
            continue
        header, sep, rest = piece.partition("\x1f")
        if not sep:
            continue
        subject, sep, tail = rest.partition("\x1f")
        if not sep:
            continue
        diff_at = tail.find("\ndiff --git ")
        if tail.startswith("diff --git "):
            body, diff = "", tail
        elif diff_at == -1:
            body, diff = tail.strip(), ""
        else:
            body, diff = tail[:diff_at].strip(), tail[diff_at + 1 :]
        commits.append(
            {
                "commit": header.strip(),
                "subject": subject.strip(),
                "body": body,
                "diff": diff,
            }
        )
    return commits


def _mark_spot(
    spot: dict[str, Any],
    snapshot: dict[str, list[int]],
    touched: dict[int, list[str]],
) -> dict[str, Any]:
    tokens = snapshot.get(spot["file"], [])
    line = int(spot["line"])
    token = tokens[line - 1] if 1 <= line <= len(tokens) else None
    commits = list(touched.get(token, [])) if token is not None else []
    return {
        "file": spot["file"],
        "line": line,
        "kind": spot["kind"],
        "function": spot.get("function", ""),
        "branch": spot.get("branch"),
        "touched_by_fix": bool(commits),
        "commits": commits,
    }


def _ensure_repo() -> Path:
    repo = Path(os.environ.get("DARKCOMB_PATCH_GIT", "/tmp/darkcomb-src/patch-full.git"))
    if not (repo / ".git").exists() and not (repo / "HEAD").exists():
        repo.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", UPSTREAM, str(repo)], check=True)
    return repo


def _refuse_push(repo: Path) -> None:
    """The upstream clone is read only. A push URL is disabled before we read."""
    remotes = [name for name in _git(repo, "remote").split() if name]
    for remote in remotes:
        url = _git(repo, "remote", "get-url", remote).strip()
        require_public_fetch_url(url)
        subprocess.run(
            ["git", "-C", str(repo), "remote", "set-url", "--push", remote, "DISABLED"],
            check=True,
        )


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        text=True,
        capture_output=True,
    )
    return completed.stdout
