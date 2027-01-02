"""Savannah bug list for GNU patch. Subject, date, and link only.

The tracker has hung before, so this source is optional. One fetch, ten
seconds, and any failure exits 0. It leaves a stored file alone, and writes
``status: unreachable`` with an empty report list when there is none. A
failure here never blocks a run. This package is not a ``history`` source,
so ``source_names()`` stays ``["git"]``.
"""

from __future__ import annotations

import json
import re
from html import unescape
from pathlib import Path
from typing import Any

from darkcomb.history.keep import stored

SCHEMA = "darkcomb.history-savannah.v1"
TIMEOUT = 10.0
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
LINE_RE = re.compile(r"(?<![\w.-])([A-Za-z0-9_./-]+\.c):(\d+)\b")
DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_READ_ERRORS = (OSError, ValueError, TypeError, KeyError)
URL = "https://savannah.gnu.org/bugs/?group=patch&func=browse&set=open"
SKIP_FUNCTIONS = {
    "strcmp",
    "strncmp",
    "strlen",
    "strcpy",
    "memcpy",
    "memcmp",
    "malloc",
    "calloc",
    "realloc",
    "printf",
    "fprintf",
    "sprintf",
    "assert",
    "sizeof",
    "main",
    "usage",
    "version",
    "error",
}


def run(root: Path, target: str, fetch=None) -> int:
    """Write the Savannah history file. Fetch failures still return 0."""
    if target != "patch":
        raise SystemExit(f"unknown target: {target}")
    spots_path = root / "results" / target / "c-dark-spots.json"
    if not spots_path.is_file():
        raise SystemExit(f"missing {spots_path}")
    spots = json.loads(spots_path.read_text(encoding="utf-8"))["spots"]
    fetcher = fetch or fetch_text
    try:
        # One try. A timeout or a bad page becomes unreachable.
        payload = fetcher(URL, timeout=TIMEOUT)
        drafts = parse_savannah(payload)
        status = "ok"
    except _READ_ERRORS:
        drafts = []
        status = "unreachable"
    output = root / "results" / target / "history-savannah.json"
    if status == "unreachable" and stored(output, "reports") is not None:
        print("savannah: unreachable, stored reports kept", flush=True)
        return 0
    document = build_document(spots, status, drafts)
    _refuse_personal_data(document)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(
        f"savannah: {status}, {len(document['reports'])} reports",
        flush=True,
    )
    return 0


def fetch_text(url: str, timeout: float = TIMEOUT, opener=None) -> str:
    """GET one public URL. ``opener`` lets tests raise a timeout."""
    import urllib.request

    request = urllib.request.Request(url, headers={"User-Agent": "hive-runner/0"})
    if opener is not None:
        return opener(request, timeout)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read()
        charset = response.headers.get_content_charset() or "utf-8"
        return raw.decode(charset, errors="replace")


def parse_savannah(text: str) -> list[dict[str, Any]]:
    """Savannah browse-items HTML. Submitter cells are not read."""
    has_box = "class='box'" in text or 'class="box"' in text
    if "Savannah" not in text or not has_box:
        raise ValueError("not a savannah bug list")
    found: dict[str, dict[str, str]] = {}
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", text, re.DOTALL | re.IGNORECASE):
        id_match = re.search(r'href="\?(\d+)"', row)
        if not id_match:
            continue
        bug_id = id_match.group(1)
        if bug_id in found:
            continue
        subject, date = _subject_and_date(row, bug_id)
        if not subject or not date:
            continue
        found[bug_id] = {
            "subject": subject,
            "date": date,
            "link": f"https://savannah.gnu.org/bugs/?{bug_id}",
        }
    return list(found.values())


def scrub(text: str) -> str:
    """Drop addresses and unicode dashes."""
    cleaned = EMAIL_RE.sub("", text)
    cleaned = cleaned.replace("\u2014", "-").replace("\u2013", "-")
    cleaned = cleaned.replace("\n", " ")
    return re.sub(r"\s+", " ", cleaned).strip()


def build_document(
    spots: list[dict[str, Any]],
    status: str,
    drafts: list[dict[str, Any]],
) -> dict[str, Any]:
    files, functions = _vocabulary(spots)
    kept = []
    if status == "ok":
        for draft in drafts:
            public = _keep(draft, files, functions)
            if public is not None:
                kept.append(public)
        kept.sort(key=lambda item: item["link"])
    return {
        "schema": SCHEMA,
        "target": "patch",
        "source": "savannah",
        "read_only": True,
        "status": status,
        "reports": [_public_report(item) for item in kept],
        "spots": [_mark_spot(spot, kept) for spot in spots],
    }


def _subject_and_date(row: str, bug_id: str) -> tuple[str, str]:
    subject = ""
    date = ""
    cells = re.findall(r"<td[^>]*>(.*?)</td>", row, re.DOTALL | re.IGNORECASE)
    for cell in cells:
        plain = unescape(re.sub(r"<[^>]+>", " ", cell))
        plain = re.sub(r"\s+", " ", plain).strip()
        if not plain or plain in {bug_id, f"#{bug_id}"}:
            continue
        if DATE_RE.fullmatch(plain):
            if not date:
                date = plain
            continue
        if not subject:
            subject = plain
    return subject, date


def _vocabulary(spots: list[dict[str, Any]]) -> tuple[set[str], set[str]]:
    files = {spot["file"] for spot in spots}
    files.update(spot["file"].rsplit("/", 1)[-1] for spot in spots)
    functions = set()
    for spot in spots:
        name = spot.get("function") or ""
        if len(name) >= 6 and name not in SKIP_FUNCTIONS:
            functions.add(name)
    return files, functions


def _keep(
    draft: dict[str, Any],
    files: set[str],
    functions: set[str],
) -> dict[str, Any] | None:
    text = f"{draft.get('subject', '')}\n{draft.get('text', '')}"
    named_functions = set()
    named_lines = []
    named_files = set()
    for name in files:
        if re.search(rf"(?<![\w.-]){re.escape(name)}\b", text):
            named_files.add(name)
    for name in functions:
        if re.search(rf"(?<![\w-]){re.escape(name)}\b", text):
            named_functions.add(name)
    for base, number in LINE_RE.findall(text):
        leaf = base.rsplit("/", 1)[-1]
        full = base if base.startswith("src/") else f"src/{leaf}"
        if leaf in files or full in files or base in files:
            named_lines.append((full, int(number)))
            named_files.add(leaf)
    if not named_files and not named_functions and not named_lines:
        return None
    subject = scrub(str(draft.get("subject") or ""))
    date = scrub(str(draft.get("date") or ""))
    link = str(draft.get("link") or "").strip()
    if not subject or not DATE_RE.fullmatch(date) or not link.startswith("https://"):
        return None
    if EMAIL_RE.search(link):
        return None
    return {
        "subject": subject,
        "date": date,
        "link": link,
        "functions": named_functions,
        "lines": named_lines,
        "files": named_files,
    }


def _mark_spot(spot: dict[str, Any], reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Mark a spot when the report names its file, its function, or its line."""
    links = []
    function = spot.get("function") or ""
    leaf = spot["file"].rsplit("/", 1)[-1]
    line_key = (spot["file"], int(spot["line"]))
    for report in reports:
        hit = function in report["functions"] and function not in SKIP_FUNCTIONS
        if spot["file"] in report["files"] or leaf in report["files"]:
            hit = True
        if line_key in report["lines"]:
            hit = True
        if hit and report["link"] not in links:
            links.append(report["link"])
    return {
        "file": spot["file"],
        "line": int(spot["line"]),
        "kind": spot["kind"],
        "function": function,
        "branch": spot.get("branch"),
        "reported": bool(links),
        "links": links,
    }


def _public_report(report: dict[str, Any]) -> dict[str, str]:
    return {
        "subject": report["subject"],
        "date": report["date"],
        "link": report["link"],
    }


def _refuse_personal_data(document: dict[str, Any]) -> None:
    found = EMAIL_RE.search(json.dumps(document))
    if found:
        raise SystemExit("refusing to store an email address")
