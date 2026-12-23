"""Show, or open, Forgejo tickets for crash drafts. Opens nothing by default.

Run this on Levo when Forgejo is up. The Forgejo API is reached through an
``api`` function so tests never touch a network. A draft that already has an
issue in the index is skipped, and Forgejo is asked for the fingerprint tag
before a ticket is created, so nothing is filed twice.
"""

from __future__ import annotations

import json
import sys
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

from darkcomb.crashes.triage import TAG_LEN, load_index, refuse_inside_repo, save_index

Api = Callable[[str, str, "dict[str, Any] | None"], Any]


def make_api(base: str, token_file: str) -> Api:
    """An ``Api`` for one Forgejo. The token is read here and never printed."""
    token = Path(token_file).expanduser().read_text(encoding="utf-8").strip()

    def api(method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        data = None if payload is None else json.dumps(payload).encode()
        request = urllib.request.Request(
            base.rstrip("/") + path,
            data=data,
            method=method,
            headers={"Authorization": f"token {token}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read()
        return json.loads(body) if body else None

    return api


def load_drafts(folder: Path) -> list[dict[str, Any]]:
    if not folder.is_dir():
        raise SystemExit(f"missing drafts folder: {folder}")
    return [json.loads(path.read_text(encoding="utf-8")) for path in sorted(folder.glob("*.json"))]


def file_drafts(
    drafts: list[dict[str, Any]],
    index_path: Path,
    repo: str,
    api: Api,
    *,
    do_file: bool,
    out: TextIO | None = None,
    tool: str = "patch",
) -> list[int]:
    """Print each unfiled draft. With ``do_file``, open it and record the number."""
    out = out or sys.stdout
    index = load_index(index_path, tool)
    opened: list[int] = []
    for draft in drafts:
        fp = draft["fingerprint"]
        finding = _finding(index, draft)
        if finding.get("issue"):
            print(f"skip {fp[:TAG_LEN]}: already filed as #{finding['issue']}", file=out)
            continue
        if not do_file:
            print(f"would open on {repo}: {draft['title']}\n\n{draft['body']}\n", file=out)
            continue
        number = _existing(api, repo, fp) or api(
            "POST", f"/repos/{repo}/issues", {"title": draft["title"], "body": draft["body"]}
        )["number"]
        finding["issue"] = number
        save_index(index_path, index)
        opened.append(number)
        print(f"opened #{number} for {fp[:TAG_LEN]}", file=out)
    return opened


def sync_mirror(repo: str, api: Api, *, do_sync: bool, out: TextIO | None = None) -> None:
    out = out or sys.stdout
    if not do_sync:
        print(f"would ask Forgejo to pull the mirror {repo} (add --go)", file=out)
        return
    api("POST", f"/repos/{repo}/mirror-sync", None)
    print(f"asked Forgejo to pull {repo}", file=out)


def run_file(args) -> int:
    from darkcomb.crashes import memory

    drafts = load_drafts(Path(args.drafts).expanduser())
    tool = memory.check_tool(args.tool)
    corpus = Path(args.corpus).expanduser() if args.corpus else None
    if args.index:
        index_path = Path(args.index).expanduser()
    elif corpus is not None:
        index_path = memory.index_path(corpus, tool)
    else:
        raise SystemExit(
            "give the private corpus checkout (the crash index is "
            "targets/<tool>/crashes/index.json there) or --index"
        )
    refuse_inside_repo(index_path)
    api = make_api(args.api, args.token_file) if args.file else _no_api
    file_drafts(drafts, index_path, args.repo, api, do_file=args.file, tool=tool)
    if args.push and args.file and corpus is not None:
        pushed = memory.push_memory(corpus, [index_path], f"crash tickets recorded for {tool} (#125)")
        print(f"private corpus memory {'pushed' if pushed else 'unchanged'}", file=sys.stderr)
    return 0


def run_sync(args) -> int:
    api = make_api(args.api, args.token_file) if args.go else _no_api
    sync_mirror(args.repo, api, do_sync=args.go)
    return 0


def _no_api(method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
    raise SystemExit(f"dry run must not call Forgejo: {method} {path}")


def _finding(index: dict[str, Any], draft: dict[str, Any]) -> dict[str, Any]:
    for item in index["findings"]:
        if item["fingerprint"] == draft["fingerprint"]:
            return item
    item = {
        "fingerprint": draft["fingerprint"],
        "location": draft["location"],
        "failure_type": draft["failure_type"],
        "count": 1,
    }
    index["findings"].append(item)
    return item


def _existing(api: Api, repo: str, fp: str) -> int | None:
    tag = f"[fp:{fp[:TAG_LEN]}]"
    query = urllib.parse.quote(fp[:TAG_LEN])
    for issue in api("GET", f"/repos/{repo}/issues?state=all&type=issues&q={query}&limit=50", None):
        if tag in issue["title"]:
            return issue["number"]
    return None
