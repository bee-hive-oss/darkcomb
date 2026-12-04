"""Compare one GNU run with one port run and suggest a class.

The suggestion is not a report. A hang or a crash is evidence. Any other
disagreement is a port bug unless ``targets/<name>-divergences.toml`` names
that input as an intended divergence.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any


def load_divergences(root: Path, target: str) -> dict[str, str]:
    """Map an input file name to the reason a person approved."""
    path = root / "targets" / f"{target}-divergences.toml"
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
        return _normalize_bytes(value.encode("utf-8")).decode("utf-8")
    return value


def _normalize_bytes(data: bytes) -> bytes:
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
