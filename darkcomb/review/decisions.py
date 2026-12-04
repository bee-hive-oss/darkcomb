"""A person's send, edit, or drop decision. Nothing is sent or filed.

The caller passes the JSON path. This module has no default path and does
not create a file on import.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

_DECISIONS = ("send", "edit", "drop")


def record(path: Path, fingerprint: str, report_text: str, decision: str, when: str) -> None:
    """Append one decision and the sha256 of the exact report text."""
    if decision not in _DECISIONS:
        raise ValueError(f"unknown decision: {decision}")
    if not isinstance(fingerprint, str) or fingerprint == "":
        raise ValueError("fingerprint is not recorded")
    if not isinstance(report_text, str):
        raise TypeError("report_text must be a str")
    if not isinstance(when, str) or when == "":
        raise ValueError("when is not recorded")
    document = _load(path)
    document["decisions"].append(
        {
            "fingerprint": fingerprint,
            "decision": decision,
            "when": when,
            "report_sha256": _sha256(report_text),
        }
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def is_released(path: Path, fingerprint: str, report_text: str) -> bool:
    """True only for a latest ``send`` whose stored hash matches this text."""
    if not isinstance(path, Path):
        path = Path(path)
    if not path.is_file():
        return False
    if not isinstance(report_text, str):
        raise TypeError("report_text must be a str")
    rows = [row for row in _load(path)["decisions"] if row.get("fingerprint") == fingerprint]
    if not rows:
        return False
    latest = rows[-1]
    return latest.get("decision") == "send" and latest.get("report_sha256") == _sha256(report_text)


def _sha256(report_text: str) -> str:
    return hashlib.sha256(report_text.encode("utf-8")).hexdigest()


def _load(path: Path) -> dict:
    if not path.is_file():
        return {"decisions": []}
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or not isinstance(document.get("decisions"), list):
        raise TypeError(f"decision file is not a list: {path}")
    return document
