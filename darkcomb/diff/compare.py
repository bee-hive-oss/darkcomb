"""Compare one GNU run with one port run and suggest a class.

The suggestion is not a report. A hang or a crash is evidence. Any other
disagreement is a port bug unless ``targets/<name>-divergences.toml`` names
that input as an intended divergence.
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from pathlib import Path
from typing import Any

from darkcomb import private_corpus, repo_root


def load_divergences(root: Path, target: str) -> dict[str, str]:
    """Map an input file name to the reason a person approved."""
    path = root / "targets" / f"{target}-divergences.toml"
    if not path.is_file() and root.resolve() == repo_root().resolve():
        # Moved into targets/<tool>/known.toml in the private corpus (darkcomb #123).
        private = private_corpus.find("targets", target, "known.toml")
        if private is not None:
            path = private
    if not path.is_file():
        return {}
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    rows = data.get("divergence", [])
    if type(rows) is not list:
        raise SystemExit(f"bad divergences file: {path}")
    approved: dict[str, str] = {}
    for row in rows:
        if type(row) is not dict or type(row.get("input")) is not str:
            raise SystemExit(f"bad divergences file: {path}")
        reason = row.get("reason", "")
        if type(reason) is not str:
            raise SystemExit(f"bad divergences file: {path}")
        approved[row["input"]] = reason
    return approved


# GNU patch names a temp file /tmp/p<letter><6> (or the same under /var/tmp)
# and, next to the target, <name>.<letter><6>. The letter is p, e, o, or r.
# The harness work directory is darkcomb-diff-<random>. Those names and
# wall-clock timestamps are not port bugs. Patched file bytes are not rewritten.
_TEMP_DIR = re.compile(rb"(?:/tmp|/var/tmp)/p([peor])[A-Za-z0-9]{6}(?![A-Za-z0-9])")
_TEMP_SUFFIX = re.compile(rb"\.([peor])[A-Za-z0-9]{6}(?![A-Za-z0-9])")
_WORK_DIR = re.compile(rb"darkcomb-diff-[A-Za-z0-9_]+")
_ISO_TIME = re.compile(
    rb"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?: ?[+-]\d{2}:?\d{2})?"
)
_CTIME = re.compile(
    rb"(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat) "
    rb"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +"
    rb"\d{1,2} \d{2}:\d{2}:\d{2} \d{4}"
)
# Absolute paths that end in the patch binary. argv[0] is already "patch"
# for both sides. A leftover tool path is not a port bug.
_TOOL_PATH = re.compile(rb"(?:/[\w.+@=-]+)+/patch\b")
_DIGITS = re.compile(r"\d+")


def differences(gnu: dict[str, Any], port: dict[str, Any]) -> list[str]:
    """Names of the fields that are not the same after temp names and timestamps.

    The caller's dicts are not modified. File contents are compared raw.
    """
    left = _normalize_run(gnu)
    right = _normalize_run(port)
    found: list[str] = []
    if left["timeout"] or right["timeout"]:
        found.append("timeout")
    if left["exit_code"] != right["exit_code"]:
        found.append("exit_code")
    if left["stdout"] != right["stdout"]:
        found.append("stdout")
    if left["stderr"] != right["stderr"]:
        found.append("stderr")
    if _files_differ(left["files"], right["files"]):
        found.append("files")
    return found


def _normalize_run(run: dict[str, Any]) -> dict[str, Any]:
    return {
        "timeout": run["timeout"],
        "exit_code": run["exit_code"],
        "stdout": _normalize_field(run["stdout"]),
        "stderr": _normalize_field(run["stderr"]),
        "files": run["files"],
    }


def _normalize_field(value: Any) -> Any:
    if isinstance(value, bytes):
        return _normalize_bytes(value)
    if isinstance(value, str):
        # File names from os.walk keep non-UTF-8 bytes as surrogates.
        raw = value.encode("utf-8", "surrogateescape")
        return _normalize_bytes(raw).decode("utf-8", "surrogateescape")
    return value


def _normalize_bytes(data: bytes) -> bytes:
    data = _TOOL_PATH.sub(b"patch", data)
    data = _TEMP_DIR.sub(_temp_dir, data)
    data = _TEMP_SUFFIX.sub(_temp_suffix, data)
    data = _WORK_DIR.sub(b"darkcomb-diff-XXXX", data)
    data = _ISO_TIME.sub(b"TIMESTAMP", data)
    return _CTIME.sub(b"TIMESTAMP", data)


def _temp_dir(match: re.Match[bytes]) -> bytes:
    return b"/tmp/p" + match.group(1) + b"XXXXXX"


def _temp_suffix(match: re.Match[bytes]) -> bytes:
    return b"." + match.group(1) + b"XXXXXX"


def _files_differ(left: Any, right: Any) -> bool:
    if isinstance(left, dict) and isinstance(right, dict):
        return _file_pairs(left) != _file_pairs(right)
    return left != right


def _file_pairs(files: dict[Any, Any]) -> list[tuple[Any, Any]]:
    pairs: list[tuple[Any, Any]] = []
    for name, data in files.items():
        key = _normalize_field(name)
        pairs.append((key, data))
    return sorted(pairs, key=_pair_key)


def _pair_key(pair: tuple[Any, Any]) -> tuple[str, bytes]:
    name, data = pair
    if isinstance(data, bytes):
        blob = data
    else:
        blob = repr(data).encode("utf-8", errors="replace")
    return (str(name), blob)


def divergence_signature(gnu: dict[str, Any], port: dict[str, Any]) -> str:
    """Exit codes, differing fields, and a digit-stripped message line.

    The key does not include the input file name, so the same root cause
    clusters across AFL queue names and across nights.
    """
    fields = differences(gnu, port)
    gnu_exit = "timeout" if gnu.get("timeout") else str(gnu.get("exit_code"))
    port_exit = "timeout" if port.get("timeout") else str(port.get("exit_code"))
    template = _message_template(gnu) or _message_template(port)
    field_key = ",".join(fields) if fields else "none"
    return f"gnu={gnu_exit}|port={port_exit}|fields={field_key}|msg={template}"


def clustered_drafts(items: list[tuple[dict[str, Any], bytes]]) -> list[dict[str, Any]]:
    """One draft per signature, with a count and up to two example inputs."""
    from darkcomb.findings.fingerprint import fingerprint

    groups: dict[str, list[tuple[dict[str, Any], bytes]]] = {}
    order: list[str] = []
    for case, data in items:
        sig = str(case.get("signature") or case.get("class") or "diff")
        if sig not in groups:
            order.append(sig)
            groups[sig] = []
        groups[sig].append((case, data))
    drafts: list[dict[str, Any]] = []
    for sig in order:
        group = groups[sig]
        case, data = group[0]
        failure = str(case.get("class") or "diff")
        location = "sig:" + hashlib.sha256(sig.encode()).hexdigest()[:16]
        fp = fingerprint(location, failure)
        examples = [item[0]["input"] for item in group[:2]]
        shown = ", ".join(examples)
        body = "\n".join(
            [
                "## Goal",
                "",
                "GNU patch and the port disagree. Same-signature inputs are one draft.",
                "Nothing is reported upstream from here.",
                "",
                f"- Count: {len(group)}",
                f"- Examples: {shown}",
                f"- Signature: {sig}",
                f"- Fingerprint: `{fp}`",
                "",
            ]
        )
        title = f"Fuzz {failure} at {location} [fp:{fp[:16]}]"
        drafts.append(
            {
                "fingerprint": fp,
                "location": location,
                "failure_type": failure,
                "title": title,
                "body": body,
                "repro": data,
                "count": len(group),
                "examples": examples,
                "signature": sig,
            }
        )
    return drafts


def _message_template(run: dict[str, Any]) -> str:
    text = run.get("stderr") or run.get("stdout") or b""
    if isinstance(text, str):
        raw = text.encode("utf-8")
    elif isinstance(text, bytes):
        raw = text
    else:
        return ""
    normalized = _normalize_bytes(raw).decode("utf-8", "replace")
    for line in normalized.splitlines():
        stripped = line.strip()
        if stripped:
            return _DIGITS.sub("N", stripped)[:160]
    return ""


def suggest_class(
    name: str,
    gnu: dict[str, Any],
    port: dict[str, Any],
    approved: dict[str, str],
) -> str:
    """Return ``GNU bug``, ``port bug``, ``intended divergence``, or ``agree``."""
    if port["timeout"]:
        return "port bug"
    if gnu["timeout"]:
        return "GNU bug"
    gnu_crash = _crashed(gnu)
    port_crash = _crashed(port)
    if gnu_crash and not port_crash:
        return "GNU bug"
    if port_crash and not gnu_crash:
        return "port bug"
    changed = [item for item in differences(gnu, port) if item != "timeout"]
    if not changed and not gnu_crash and not port_crash:
        return "agree"
    if name in approved:
        return "intended divergence"
    return "port bug"


def _crashed(run: dict[str, Any]) -> bool:
    code = run["exit_code"]
    return type(code) is int and code < 0
