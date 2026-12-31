"""Debian, Ubuntu, Fedora, and Red Hat reports. Subject, date, tracker, link.

Parsers take the tracker payload as text and return reports. The network
fetch is one function with a timeout. A tracker that cannot be reached is
recorded as unreachable, keeps its stored reports, and the other three still
run. No names or addresses are stored. This package is not a ``history`` source, so
``source_names()`` stays ``["git"]``.
"""

from __future__ import annotations

import json
import re
from html import unescape
from pathlib import Path
from typing import Any

from darkcomb.history.keep import keep_unread

SCHEMA = "darkcomb.history-distro.v1"
# A timeout, a transport error, or a payload we cannot parse.
_READ_ERRORS = (OSError, ValueError, TypeError, KeyError)
TIMEOUT = 10.0
TRACKER_ORDER = ("debian", "ubuntu", "fedora", "redhat")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
LINE_RE = re.compile(r"(?<![\w.-])([A-Za-z0-9_./-]+\.c):(\d+)\b")
# Same ordinary names the mailing-list source skips. A report still matches
# when it names the file or the line.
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

INDEX = {
    "debian": "https://bugs.debian.org/cgi-bin/pkgreport.cgi?pkg=patch;archive=both",
    "ubuntu": (
        "https://api.launchpad.net/1.0/ubuntu/+source/patch"
        "?ws.op=searchTasks&ws.size=300"
    ),
    "fedora": (
        "https://bugzilla.redhat.com/rest/bug?product=Fedora&component=patch"
        "&include_fields=id,summary,creation_time&limit=20"
    ),
    "redhat": (
        "https://bugzilla.redhat.com/rest/bug?component=patch"
        "&include_fields=id,summary,creation_time,product&limit=20"
    ),
}


def run(root: Path, target: str) -> int:
    if target != "patch":
        raise SystemExit(f"unknown target: {target}")
    spots_path = root / "results" / target / "c-dark-spots.json"
    if not spots_path.is_file():
        raise SystemExit(f"missing {spots_path}")
    spots = json.loads(spots_path.read_text(encoding="utf-8"))["spots"]
    document = collect(spots, fetch_text, verbose=True)
    output = root / "results" / target / "history-distro.json"
    keep_unread(
        document, output, sources="trackers", items="reports", owner="tracker", flag="reported"
    )
    _refuse_personal_data(document)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    reports = document["reports"]
    marked = document["spots"]
    reported = sum(1 for spot in marked if spot["reported"])
    print(
        f"distro: {len(reports)} reports, {reported} of {len(marked)} dark spots marked",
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


def collect(spots: list[dict[str, Any]], fetch, *, verbose: bool = False) -> dict[str, Any]:
    """Fold tracker payloads into the history document. ``fetch`` does I/O."""
    statuses = []
    drafts: list[dict[str, Any]] = []
    for name in TRACKER_ORDER:
        try:
            payload = _index_text(name, fetch)
            parsed = _PARSERS[name](payload)
        except _READ_ERRORS as exc:
            statuses.append({"name": name, "status": "unreachable"})
            if verbose:
                print(f"distro: {name} unreachable ({exc.__class__.__name__})", flush=True)
            continue
        statuses.append({"name": name, "status": "ok"})
        for index, draft in enumerate(parsed, start=1):
            drafts.append(_with_body(draft, fetch))
            if "text" not in drafts[-1]:
                # Its file and function names may be in the text we could not read.
                statuses[-1]["status"] = "partial"
            if verbose and index % 25 == 0:
                print(f"distro: {name} {index}/{len(parsed)}", flush=True)
        if verbose:
            print(f"distro: {name} ok ({len(parsed)} candidates)", flush=True)
    return _document(spots, statuses, drafts)


def parse_debian(text: str) -> list[dict[str, Any]]:
    """Debian package bug list HTML. One report per bug number."""
    if "bugreport.cgi?bug=" not in text:
        raise ValueError("not a debian bug list")
    found: dict[str, dict[str, Any]] = {}
    for bug_id, raw in re.findall(
        r'href="(?:https://bugs\.debian\.org/cgi-bin/)?'
        r'bugreport\.cgi\?bug=(\d+)">([^<]*)</a>',
        text,
    ):
        label = unescape(raw).strip()
        if not label or label.startswith("#") or label == bug_id or bug_id in found:
            continue
        date_match = re.search(
            rf'id="extra_status_{bug_id}".*?Date:\s*([^;<]+)',
            text,
            re.DOTALL,
        )
        date = date_match.group(1).strip() if date_match else ""
        found[bug_id] = {
            "tracker": "debian",
            "subject": label,
            "date": date,
            "link": f"https://bugs.debian.org/cgi-bin/bugreport.cgi?bug={bug_id}",
            "body_url": (
                "https://bugs.debian.org/cgi-bin/bugreport.cgi"
                f"?bug={bug_id};mbox=yes"
            ),
            "body_kind": "debian",
        }
    return list(found.values())


def parse_ubuntu(text: str) -> list[dict[str, Any]]:
    """Launchpad ``searchTasks`` JSON. Owner links are ignored."""
    data = _object(text, "entries", "ubuntu")
    reports = []
    for entry in data["entries"]:
        if not isinstance(entry, dict):
            continue
        link = str(entry.get("web_link") or "")
        bug_id = _ubuntu_id(entry)
        subject = _ubuntu_subject(str(entry.get("title") or ""))
        date = str(entry.get("date_created") or "")
        if not bug_id or not link or not subject:
            continue
        reports.append(
            {
                "tracker": "ubuntu",
                "subject": subject,
                "date": date,
                "link": link,
                "body_url": f"https://api.launchpad.net/1.0/bugs/{bug_id}",
                "body_kind": "ubuntu",
            }
        )
    return reports


def parse_fedora(text: str) -> list[dict[str, Any]]:
    """Fedora bugs from the Red Hat Bugzilla JSON search."""
    return _parse_bugzilla(text, tracker="fedora", redhat_only=False)


def parse_redhat(text: str) -> list[dict[str, Any]]:
    """Red Hat product bugs. Fedora rows in the same feed are left out."""
    return _parse_bugzilla(text, tracker="redhat", redhat_only=True)


def scrub(text: str) -> str:
    """Drop addresses and unicode dashes. Subjects and dates are stored."""
    cleaned = EMAIL_RE.sub("", text)
    cleaned = cleaned.replace("\u2014", "-").replace("\u2013", "-")
    cleaned = cleaned.replace("\n", " ")
    return re.sub(r"\s+", " ", cleaned).strip()


def _parse_bugzilla(text: str, *, tracker: str, redhat_only: bool) -> list[dict[str, Any]]:
    data = _object(text, "bugs", tracker)
    reports = []
    for bug in data["bugs"]:
        if not isinstance(bug, dict):
            continue
        if redhat_only and not _redhat_product(bug.get("product")):
            continue
        bug_id = bug.get("id")
        subject = str(bug.get("summary") or "")
        date = str(bug.get("creation_time") or "")
        if bug_id in (None, "") or not subject:
            continue
        reports.append(
            {
                "tracker": tracker,
                "subject": subject,
                "date": date,
                "link": f"https://bugzilla.redhat.com/show_bug.cgi?id={bug_id}",
                "body_url": (
                    f"https://bugzilla.redhat.com/rest/bug/{bug_id}/comment"
                    "?include_fields=text"
                ),
                "body_kind": "bugzilla",
            }
        )
    return reports


def _redhat_product(product: Any) -> bool:
    if isinstance(product, list):
        text = " ".join(str(item) for item in product)
    else:
        text = str(product or "")
    return "Red Hat" in text and "Fedora" not in text


def _ubuntu_subject(title: str) -> str:
    match = re.search(r'"([^"]+)"\s*$', title)
    if match:
        return match.group(1)
    return title.strip()


def _ubuntu_id(entry: dict[str, Any]) -> str:
    for key in ("web_link", "self_link"):
        match = re.search(r"(?:\+bug|bugs)/(\d+)", str(entry.get(key) or ""))
        if match:
            return match.group(1)
    return ""


def _index_text(name: str, fetch) -> str:
    first = fetch(INDEX[name])
    if name == "debian":
        return first
    if name == "ubuntu":
        return _ubuntu_all(first, fetch)
    return _bugzilla_all(first, fetch, INDEX[name])


def _ubuntu_all(first: str, fetch) -> str:
    data = _object(first, "entries", "ubuntu")
    entries = [item for item in data["entries"] if isinstance(item, dict)]
    total = int(data.get("total_size") or len(entries))
    nxt = data.get("next_collection_link")
    seen = set()
    while nxt and len(entries) < total and nxt not in seen and len(seen) < 20:
        seen.add(nxt)
        page = _object(fetch(nxt), "entries", "ubuntu")
        entries.extend(item for item in page["entries"] if isinstance(item, dict))
        nxt = page.get("next_collection_link")
    return json.dumps({"total_size": total, "entries": entries})


def _bugzilla_all(first: str, fetch, url: str) -> str:
    data = _object(first, "bugs", "bugzilla")
    bugs = [item for item in data["bugs"] if isinstance(item, dict)]
    total = int(data.get("total_matches") or len(bugs))
    seen = {item.get("id") for item in bugs}
    offset = len(bugs)
    while offset < total and offset < 400:
        page = _object(fetch(f"{url}&offset={offset}"), "bugs", "bugzilla")
        more = [item for item in page["bugs"] if isinstance(item, dict)]
        if not more:
            break
        fresh = [item for item in more if item.get("id") not in seen]
        if not fresh:
            break
        for item in fresh:
            seen.add(item.get("id"))
        bugs.extend(fresh)
        offset += len(more)
    return json.dumps({"bugs": bugs, "total_matches": total})


def _object(text: str, key: str, tracker: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{tracker} payload is not JSON") from exc
    if not isinstance(data, dict) or key not in data:
        raise ValueError(f"{tracker} payload has no {key}")
    if not isinstance(data[key], list):
        raise TypeError(f"{tracker} {key} is not a list")
    return data


def _with_body(draft: dict[str, Any], fetch) -> dict[str, Any]:
    text = draft["subject"]
    body_url = draft.get("body_url") or ""
    if body_url:
        try:
            extra = _body_text(draft.get("body_kind") or "", fetch(body_url))
        except _READ_ERRORS:
            return dict(draft)
        if extra:
            text = text + "\n" + extra
    copy = dict(draft)
    copy["text"] = text
    return copy


def _body_text(kind: str, payload: str) -> str:
    if not payload.strip():
        return ""
    if kind == "debian":
        parts = re.split(r"\n\n", payload, maxsplit=1)
        return parts[-1]
    if kind == "ubuntu":
        try:
            data = json.loads(payload)
        except json.JSONDecodeError:
            return ""
        if isinstance(data, dict):
            return str(data.get("description") or "")
        return ""
    if kind == "bugzilla":
        try:
            data = json.loads(payload)
        except json.JSONDecodeError:
            return ""
        chunks = []
        bugs = data.get("bugs") if isinstance(data, dict) else None
        if isinstance(bugs, dict):
            for item in bugs.values():
                if not isinstance(item, dict):
                    continue
                for comment in item.get("comments") or []:
                    if isinstance(comment, dict):
                        chunks.append(str(comment.get("text") or ""))
        return "\n".join(chunks)
    return ""


def _document(
    spots: list[dict[str, Any]],
    statuses: list[dict[str, str]],
    drafts: list[dict[str, Any]],
) -> dict[str, Any]:
    files, functions = _vocabulary(spots)
    kept = []
    for draft in drafts:
        public = _keep(draft, files, functions)
        if public is not None:
            kept.append(public)
    kept.sort(key=lambda item: (TRACKER_ORDER.index(item["tracker"]), item["link"]))
    marked = [_mark_spot(spot, kept) for spot in spots]
    reports = [_public_report(item) for item in kept]
    return {
        "schema": SCHEMA,
        "target": "patch",
        "source": "distro",
        "read_only": True,
        "trackers": statuses,
        "reports": reports,
        "spots": marked,
    }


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
    """Keep a report that names a file or function. Store four fields only."""
    text = draft.get("text") or draft.get("subject") or ""
    named_functions = set()
    named_lines = []
    named_file = False
    for name in files:
        if re.search(rf"(?<![\w.-]){re.escape(name)}\b", text):
            named_file = True
    for name in functions:
        if re.search(rf"(?<![\w-]){re.escape(name)}\b", text):
            named_functions.add(name)
    for base, number in LINE_RE.findall(text):
        leaf = base.rsplit("/", 1)[-1]
        full = base if base.startswith("src/") else f"src/{leaf}"
        known = leaf in files or full in files or base in files
        if not known:
            continue
        named_lines.append((full, int(number)))
        named_file = True
    if not named_file and not named_functions and not named_lines:
        return None
    subject = scrub(str(draft.get("subject") or ""))
    date = scrub(str(draft.get("date") or ""))
    link = str(draft.get("link") or "").strip()
    tracker = str(draft.get("tracker") or "")
    if not subject or not date or not link.startswith("https://"):
        return None
    if tracker not in TRACKER_ORDER:
        return None
    if EMAIL_RE.search(link):
        return None
    return {
        "subject": subject,
        "date": date,
        "tracker": tracker,
        "link": link,
        "functions": named_functions,
        "lines": named_lines,
    }


def _mark_spot(spot: dict[str, Any], reports: list[dict[str, Any]]) -> dict[str, Any]:
    """A file name keeps the report. A spot is marked for its function or line."""
    links = []
    function = spot.get("function") or ""
    line_key = (spot["file"], int(spot["line"]))
    for report in reports:
        hit = function in report["functions"] and function not in SKIP_FUNCTIONS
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
        "tracker": report["tracker"],
        "link": report["link"],
    }


def _refuse_personal_data(document: dict[str, Any]) -> None:
    found = EMAIL_RE.search(json.dumps(document))
    if found:
        raise SystemExit("refusing to store an email address")


_PARSERS = {
    "debian": parse_debian,
    "ubuntu": parse_ubuntu,
    "fedora": parse_fedora,
    "redhat": parse_redhat,
}
