"""NVD and OSV records for GNU patch. CVE id, date, source, and link only.

Parsers take JSON text and return records. The fetch is one function with a
timeout. A source that cannot be reached is recorded as unreachable, keeps its
stored records, and the other still runs. Descriptions are used to match file and function names,
then dropped. This package is not a ``history`` source, so ``source_names()``
stays ``["git"]``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from darkcomb.history.keep import keep_unread

SCHEMA = "darkcomb.history-cve.v1"
TIMEOUT = 20.0
SOURCE_ORDER = ("nvd", "osv")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
COMMIT_RE = re.compile(r"\b([0-9a-fA-F]{40})\b")
LINE_RE = re.compile(r"(?<![\w.-])([A-Za-z0-9_./-]+\.c):(\d+)\b")
_READ_ERRORS = (OSError, ValueError, TypeError, KeyError)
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

NVD_URL = (
    "https://services.nvd.nist.gov/rest/json/cves/2.0"
    "?virtualMatchString=cpe:2.3:a:gnu:patch&resultsPerPage=200"
)
OSV_URL = "https://api.osv.dev/v1/query"
OSV_QUERY = json.dumps({"package": {"ecosystem": "Debian", "name": "patch"}})


def run(root: Path, target: str) -> int:
    if target != "patch":
        raise SystemExit(f"unknown target: {target}")
    spots_path = root / "results" / target / "c-dark-spots.json"
    history_path = root / "results" / target / "history-git.json"
    if not spots_path.is_file():
        raise SystemExit(f"missing {spots_path}")
    if not history_path.is_file():
        raise SystemExit(f"missing {history_path}")
    spots = json.loads(spots_path.read_text(encoding="utf-8"))["spots"]
    history = json.loads(history_path.read_text(encoding="utf-8"))["spots"]
    document = collect(spots, history, fetch_text, verbose=True)
    output = root / "results" / target / "history-cve.json"
    keep_unread(
        document,
        output,
        sources="sources",
        items="records",
        owner="source",
        flag="security_reported",
    )
    _refuse_personal_data(document)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    records = document["records"]
    marked = document["spots"]
    reported = sum(1 for spot in marked if spot["security_reported"])
    print(
        f"cve: {len(records)} records, {reported} of {len(marked)} dark spots marked",
        flush=True,
    )
    return 0


def fetch_text(url: str, timeout: float = TIMEOUT, opener=None, data: str | None = None) -> str:
    """GET or POST one public URL. ``opener`` lets tests raise a timeout."""
    import urllib.request

    payload = None if data is None else data.encode("utf-8")
    headers = {"User-Agent": "hive-runner/0"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=payload, headers=headers)
    if opener is not None:
        return opener(request, timeout)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read()
        charset = response.headers.get_content_charset() or "utf-8"
        return raw.decode(charset, errors="replace")


def collect(
    spots: list[dict[str, Any]],
    history_spots: list[dict[str, Any]],
    fetch,
    *,
    verbose: bool = False,
) -> dict[str, Any]:
    """Fold NVD and OSV payloads into the history document."""
    statuses = []
    drafts: list[dict[str, Any]] = []
    for name in SOURCE_ORDER:
        try:
            payload = _index_text(name, fetch)
            parsed = _PARSERS[name](payload)
        except _READ_ERRORS as exc:
            statuses.append({"name": name, "status": "unreachable"})
            if verbose:
                print(f"cve: {name} unreachable ({exc.__class__.__name__})", flush=True)
            continue
        statuses.append({"name": name, "status": "ok"})
        drafts.extend(parsed)
        if verbose:
            print(f"cve: {name} ok ({len(parsed)} records)", flush=True)
    return _document(spots, history_spots, statuses, drafts)


def parse_nvd(text: str) -> list[dict[str, Any]]:
    """NVD CVE 2.0 JSON. The source identifier address is ignored."""
    data = _object(text, "vulnerabilities", "nvd")
    records = []
    for item in data["vulnerabilities"]:
        if not isinstance(item, dict):
            continue
        cve = item.get("cve")
        if not isinstance(cve, dict):
            continue
        cve_id = str(cve.get("id") or "")
        if not CVE_RE.fullmatch(cve_id):
            continue
        date = str(cve.get("published") or "")
        parts = []
        for desc in cve.get("descriptions") or []:
            if isinstance(desc, dict) and desc.get("lang") == "en":
                parts.append(str(desc.get("value") or ""))
        commits = _commits_in(cve.get("references"))
        records.append(
            {
                "cve": cve_id,
                "date": date,
                "source": "nvd",
                "link": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "text": "\n".join(parts),
                "commits": commits,
            }
        )
    return records


def parse_osv(text: str) -> list[dict[str, Any]]:
    """OSV query JSON. Only records that carry a CVE id are kept."""
    data = _object(text, "vulns", "osv")
    records = []
    for vuln in data["vulns"]:
        if not isinstance(vuln, dict):
            continue
        cve_id = _osv_cve(vuln)
        if not cve_id:
            continue
        date = str(vuln.get("published") or vuln.get("modified") or "")
        text_parts = [str(vuln.get("summary") or ""), str(vuln.get("details") or "")]
        osv_id = str(vuln.get("id") or cve_id)
        records.append(
            {
                "cve": cve_id,
                "date": date,
                "source": "osv",
                "link": f"https://osv.dev/vulnerability/{osv_id}",
                "text": "\n".join(text_parts),
                "commits": _commits_in(vuln.get("references")),
            }
        )
    return records


def scrub(text: str) -> str:
    """Drop addresses and unicode dashes."""
    cleaned = EMAIL_RE.sub("", text)
    cleaned = cleaned.replace("\u2014", "-").replace("\u2013", "-")
    cleaned = cleaned.replace("\n", " ")
    return re.sub(r"\s+", " ", cleaned).strip()


def _osv_cve(vuln: dict[str, Any]) -> str:
    for item in vuln.get("upstream") or []:
        if isinstance(item, str) and CVE_RE.fullmatch(item):
            return item
    own = str(vuln.get("id") or "")
    if CVE_RE.fullmatch(own):
        return own
    return ""


def _commits_in(references: Any) -> list[str]:
    found = []
    if not isinstance(references, list):
        return found
    for ref in references:
        url = ref.get("url") if isinstance(ref, dict) else ""
        for digest in COMMIT_RE.findall(str(url or "")):
            lowered = digest.lower()
            if lowered not in found:
                found.append(lowered)
    return found


def _index_text(name: str, fetch) -> str:
    if name == "nvd":
        first = fetch(NVD_URL)
        return _nvd_all(first, fetch, NVD_URL)
    return fetch(OSV_URL, data=OSV_QUERY)


def _nvd_all(first: str, fetch, url: str) -> str:
    data = _object(first, "vulnerabilities", "nvd")
    vulns = [item for item in data["vulnerabilities"] if isinstance(item, dict)]
    total = int(data.get("totalResults") or len(vulns))
    start = len(vulns)
    while start < total and start < 500:
        page_url = f"{url}&startIndex={start}"
        page = _object(fetch(page_url), "vulnerabilities", "nvd")
        more = [item for item in page["vulnerabilities"] if isinstance(item, dict)]
        if not more:
            break
        vulns.extend(more)
        start += len(more)
    return json.dumps({"vulnerabilities": vulns, "totalResults": total})


def _object(text: str, key: str, source: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{source} payload is not JSON") from exc
    if not isinstance(data, dict) or key not in data:
        raise ValueError(f"{source} payload has no {key}")
    if not isinstance(data[key], list):
        raise TypeError(f"{source} {key} is not a list")
    return data


def _document(
    spots: list[dict[str, Any]],
    history_spots: list[dict[str, Any]],
    statuses: list[dict[str, str]],
    drafts: list[dict[str, Any]],
) -> dict[str, Any]:
    files, functions = _vocabulary(spots)
    by_commit = _commits_from_history(history_spots)
    kept = []
    for draft in drafts:
        public = _keep(draft, files, functions, by_commit)
        if public is not None:
            kept.append(public)
    kept.sort(key=lambda item: (SOURCE_ORDER.index(item["source"]), item["cve"], item["link"]))
    marked = [_mark_spot(spot, kept) for spot in spots]
    return {
        "schema": SCHEMA,
        "target": "patch",
        "source": "cve",
        "read_only": True,
        "sources": statuses,
        "records": [_public_record(item) for item in kept],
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


def _commits_from_history(history_spots: list[dict[str, Any]]) -> dict[str, set[tuple]]:
    found: dict[str, set[tuple]] = {}
    for spot in history_spots:
        key = _spot_key(spot)
        for commit in spot.get("commits") or []:
            found.setdefault(str(commit).lower(), set()).add(key)
    return found


def _spot_key(spot: dict[str, Any]) -> tuple:
    return (
        spot["file"],
        int(spot["line"]),
        spot["kind"],
        spot.get("function") or "",
        spot.get("branch"),
    )


def _keep(
    draft: dict[str, Any],
    files: set[str],
    functions: set[str],
    by_commit: dict[str, set[tuple]],
) -> dict[str, Any] | None:
    """Keep a record that names a file, a function, or a mapped fix commit."""
    text = draft.get("text") or ""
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
        if leaf in files or full in files or base in files:
            named_lines.append((full, int(number)))
            named_file = True
    commit_keys: set[tuple] = set()
    for commit in draft.get("commits") or []:
        commit_keys.update(by_commit.get(str(commit).lower(), set()))
    if not named_file and not named_functions and not named_lines and not commit_keys:
        return None
    cve_id = str(draft.get("cve") or "")
    date = scrub(str(draft.get("date") or ""))
    link = str(draft.get("link") or "").strip()
    source = str(draft.get("source") or "")
    if not CVE_RE.fullmatch(cve_id) or not date or not link.startswith("https://"):
        return None
    if source not in SOURCE_ORDER or EMAIL_RE.search(link) or EMAIL_RE.search(cve_id):
        return None
    return {
        "cve": cve_id,
        "date": date,
        "source": source,
        "link": link,
        "functions": named_functions,
        "lines": named_lines,
        "commit_keys": commit_keys,
    }


def _mark_spot(spot: dict[str, Any], records: list[dict[str, Any]]) -> dict[str, Any]:
    """A file name keeps the record. A spot is marked for its function, line, or commit."""
    links = []
    function = spot.get("function") or ""
    key = _spot_key(spot)
    line_key = (spot["file"], int(spot["line"]))
    for record in records:
        hit = function in record["functions"] and function not in SKIP_FUNCTIONS
        if line_key in record["lines"] or key in record["commit_keys"]:
            hit = True
        if hit and record["link"] not in links:
            links.append(record["link"])
    return {
        "file": spot["file"],
        "line": int(spot["line"]),
        "kind": spot["kind"],
        "function": function,
        "branch": spot.get("branch"),
        "security_reported": bool(links),
        "links": links,
    }


def _public_record(record: dict[str, Any]) -> dict[str, str]:
    return {
        "cve": record["cve"],
        "date": record["date"],
        "source": record["source"],
        "link": record["link"],
    }


def _refuse_personal_data(document: dict[str, Any]) -> None:
    found = EMAIL_RE.search(json.dumps(document))
    if found:
        raise SystemExit("refusing to store an email address")


_PARSERS = {"nvd": parse_nvd, "osv": parse_osv}
