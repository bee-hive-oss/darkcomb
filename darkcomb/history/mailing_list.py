"""bug-patch reports that name patch's source. Subject, date, and link only."""

from __future__ import annotations

import json
import mailbox
import os
import re
from email.errors import HeaderParseError
from email.header import decode_header, make_header
from pathlib import Path
from typing import Any

# cmd.py discovers modules with a truthy SOURCE. Ticket #8's test requires
# that list to stay ["git"], so this module is called as run(), not as a
# new --source choice.
ARCHIVE = "https://lists.gnu.org/archive/html/bug-patch"
SCHEMA = "darkcomb.history-list.v1"
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
FILE_RE = re.compile(r"\b([A-Za-z0-9_-]+\.c)\b")
OPTION_RE = re.compile(r"--[A-Za-z][A-Za-z0-9-]{5,}")
LINE_RE = re.compile(r"\b([A-Za-z0-9_-]+\.c):(\d+)\b")
DEF_RE = re.compile(
    r"^(?:static\s+)?(?:[\w*]+\s+){1,4}([A-Za-z_][A-Za-z0-9_]{5,})\s*\(",
    re.MULTILINE,
)
# Names that show up in mail and in C but are not patch's own functions.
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
    # Ordinary words, and the stem of --version. A report still matches
    # when it names the file or the line.
    "main",
    "usage",
    "version",
    "error",
}


def run(root: Path, target: str) -> int:
    if target != "patch":
        raise SystemExit(f"unknown target: {target}")
    spots_path = root / "results" / target / "c-dark-spots.json"
    if not spots_path.is_file():
        raise SystemExit(f"missing {spots_path}")
    spots = json.loads(spots_path.read_text(encoding="utf-8"))["spots"]
    sources = _release_sources()
    words = vocabulary(sources, spots)
    messages = _load_messages()
    reports = select_reports(messages, words)
    marked = mark_spots(spots, reports, words)
    document = {
        "schema": SCHEMA,
        "target": target,
        "source": "list",
        "archive": ARCHIVE,
        "reports": reports,
        "spots": marked,
    }
    _refuse_personal_data(document)
    output = root / "results" / target / "history-list.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    reported = sum(1 for spot in marked if spot["reported"])
    print(
        f"bug-patch: {len(reports)} reports, {reported} of {len(marked)} dark spots marked",
        flush=True,
    )
    return 0


def vocabulary(sources: dict[str, str], spots: list[dict[str, Any]]) -> dict[str, Any]:
    """File names, function names, and long options that appear in the C source."""
    files = {path.rsplit("/", 1)[-1] for path in sources}
    files.update(spot["file"].rsplit("/", 1)[-1] for spot in spots)
    functions = {spot.get("function", "") for spot in spots}
    functions.update(_defined_functions(sources))
    functions.discard("")
    functions -= SKIP_FUNCTIONS
    option_lines: dict[str, list[dict[str, Any]]] = {}
    for path, text in sources.items():
        for number, line in enumerate(text.splitlines(), start=1):
            for option in OPTION_RE.findall(line):
                option_lines.setdefault(option, []).append({"file": path, "line": number})
    return {
        "files": files,
        "functions": functions,
        "options": set(option_lines),
        "option_lines": option_lines,
    }


def select_reports(messages: list[dict[str, str]], words: dict[str, Any]) -> list[dict[str, Any]]:
    """Keep a message only when it names source. Store subject, date, and link."""
    kept = []
    for message in messages:
        text = f"{message.get('subject', '')}\n{message.get('body', '')}"
        matches = _matches(text, words)
        if not matches["files"] and not matches["functions"] and not matches["options"] and not matches["lines"]:
            continue
        subject = scrub(message.get("subject", ""))
        date = scrub(message.get("date", ""))
        link = message.get("link", "")
        if not subject or not link:
            continue
        kept.append(
            {
                "subject": subject,
                "date": date,
                "link": link,
                "matches": _match_names(matches),
                "source_lines": _source_lines(matches, words),
            }
        )
    return kept


def mark_spots(
    spots: list[dict[str, Any]],
    reports: list[dict[str, Any]],
    words: dict[str, Any],
) -> list[dict[str, Any]]:
    marked = []
    for spot in spots:
        links = []
        for report in reports:
            if _report_covers(spot, report, words):
                links.append(report["link"])
        marked.append(
            {
                "file": spot["file"],
                "line": int(spot["line"]),
                "kind": spot["kind"],
                "function": spot.get("function", ""),
                "branch": spot.get("branch"),
                "reported": bool(links),
                "links": links,
            }
        )
    return marked


def scrub(text: str) -> str:
    """Drop addresses. Subjects and dates are what get stored."""
    cleaned = EMAIL_RE.sub("", text)
    cleaned = cleaned.replace("\n", " ")
    return re.sub(r"\s+", " ", cleaned).strip()


def _matches(text: str, words: dict[str, Any]) -> dict[str, Any]:
    files = {name for name in FILE_RE.findall(text) if name in words["files"]}
    functions = set()
    for name in words["functions"]:
        # (?<![\w-]) so "--version" is not the function version.
        if re.search(rf"(?<![\w-]){re.escape(name)}\b", text):
            functions.add(name)
    options = {option for option in OPTION_RE.findall(text) if option in words["options"]}
    lines = []
    for name, number in LINE_RE.findall(text):
        if name in words["files"]:
            lines.append({"file": f"src/{name}", "line": int(number)})
    return {"files": files, "functions": functions, "options": options, "lines": lines}


def _match_names(matches: dict[str, Any]) -> list[str]:
    names = sorted(matches["files"]) + sorted(matches["functions"]) + sorted(matches["options"])
    for item in matches["lines"]:
        names.append(f"{item['file']}:{item['line']}")
    return names


def _source_lines(matches: dict[str, Any], words: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    seen = set()
    for item in matches["lines"]:
        key = (item["file"], item["line"])
        if key not in seen:
            seen.add(key)
            found.append({"file": item["file"], "line": item["line"]})
    for option in sorted(matches["options"]):
        for item in words["option_lines"].get(option, []):
            key = (item["file"], item["line"])
            if key not in seen:
                seen.add(key)
                found.append({"file": item["file"], "line": item["line"]})
    return found


def _report_covers(spot: dict[str, Any], report: dict[str, Any], words: dict[str, Any]) -> bool:
    """A file name keeps the report. A spot is marked only for its own function or line."""
    del words
    names = set(report["matches"])
    function = spot.get("function") or ""
    if function and function in names and function not in SKIP_FUNCTIONS:
        return True
    if f"{spot['file']}:{spot['line']}" in names:
        return True
    for item in report["source_lines"]:
        if item["file"] == spot["file"] and item["line"] == spot["line"]:
            return True
    return False


def _defined_functions(sources: dict[str, str]) -> set[str]:
    found = set()
    for text in sources.values():
        for name in DEF_RE.findall(text):
            if name not in SKIP_FUNCTIONS:
                found.add(name)
    return found


def _load_messages() -> list[dict[str, str]]:
    directory = Path(os.environ.get("DARKCOMB_BUG_PATCH_DIR", "/tmp/darkcomb-src/bug-patch-mbox"))
    if not directory.is_dir():
        raise SystemExit(f"missing bug-patch mbox directory: {directory}")
    messages = []
    for path in sorted(directory.iterdir()):
        if not path.is_file():
            continue
        month = path.name
        if not re.fullmatch(r"\d{4}-\d{2}", month):
            continue
        box = mailbox.mbox(path)
        try:
            for index, message in enumerate(box):
                messages.append(
                    {
                        "subject": _header(message, "subject"),
                        "date": _header(message, "date"),
                        "body": _body(message),
                        "link": f"{ARCHIVE}/{month}/msg{index:05d}.html",
                    }
                )
        finally:
            box.close()
    return messages


def _header(message, name: str) -> str:
    raw = message.get(name)
    if raw is None:
        return ""
    try:
        return str(make_header(decode_header(str(raw))))
    except (ValueError, LookupError, HeaderParseError):
        return str(raw)


def _body(message) -> str:
    if message.is_multipart():
        parts = []
        for part in message.walk():
            if part.get_content_type() != "text/plain":
                continue
            parts.append(_decode_part(part))
        return "\n".join(parts)
    return _decode_part(message)


def _decode_part(part) -> str:
    payload = part.get_payload(decode=True)
    if payload is None:
        text = part.get_payload()
        return text if isinstance(text, str) else ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:  # mail names charsets that do not exist
        return payload.decode("utf-8", errors="replace")


def _release_sources() -> dict[str, str]:
    repo = Path(os.environ.get("DARKCOMB_PATCH_GIT", "/tmp/darkcomb-src/patch-full.git"))
    if not repo.exists():
        return {}
    listing = _git(repo, "ls-tree", "-r", "--name-only", "v2.8.1", "src")
    sources = {}
    for name in listing.splitlines():
        if name.endswith(".c"):
            sources[name] = _git(repo, "show", f"v2.8.1:{name}")
    return sources


def _refuse_personal_data(document: dict[str, Any]) -> None:
    stored = json.dumps(document)
    found = EMAIL_RE.search(stored)
    if found:
        raise SystemExit("refusing to store an email address")


def _git(repo: Path, *args: str) -> str:
    import subprocess

    completed = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        text=True,
        capture_output=True,
    )
    return completed.stdout
