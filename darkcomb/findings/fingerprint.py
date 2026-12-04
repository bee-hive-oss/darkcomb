"""Fingerprints are the crash location and the failure type, not the input bytes.

Junk appended to an input must not open a second finding. A different failure
type at the same location stays its own finding.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

SCHEMA = "darkcomb.findings.v1"


def fingerprint(location: str, failure_type: str) -> str:
    """sha256 of ``location``, a newline, and ``failure_type``."""
    if location == "" or failure_type == "" or "\n" in location or "\n" in failure_type:
        raise SystemExit("fingerprint fields must be single non-empty lines")
    payload = f"{location}\n{failure_type}".encode()
    return hashlib.sha256(payload).hexdigest()


def empty_document(target: str) -> dict[str, Any]:
    return {"schema": SCHEMA, "target": target, "findings": []}


def observe(
    document: dict[str, Any],
    *,
    location: str,
    failure_type: str,
    input_bytes: bytes,
) -> dict[str, Any]:
    """Fold one input into ``document``. ``input_bytes`` is not part of the hash."""
    digest = fingerprint(location, failure_type)
    for finding in document["findings"]:
        if finding["fingerprint"] == digest:
            finding["count"] += 1
            return document
    document["findings"].append(
        {
            "fingerprint": digest,
            "location": location,
            "failure_type": failure_type,
            "count": 1,
            "example_sha256": hashlib.sha256(input_bytes).hexdigest(),
        }
    )
    document["findings"].sort(key=lambda item: (item["location"], item["failure_type"]))
    return document


def record(root: Path, target: str, events: list[dict[str, Any]]) -> dict[str, Any]:
    """Fold ``events`` into ``results/<target>/findings.json`` and return it."""
    path = root / "results" / target / "findings.json"
    if path.is_file():
        document = json.loads(path.read_text(encoding="utf-8"))
    else:
        document = empty_document(target)
    if document.get("schema") != SCHEMA or document.get("target") != target:
        raise SystemExit(f"unexpected findings file: {path}")
    for event in events:
        observe(
            document,
            location=event["location"],
            failure_type=event["failure_type"],
            input_bytes=_event_bytes(event),
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return document


def _event_bytes(event: dict[str, Any]) -> bytes:
    if "input_hex" in event:
        try:
            return bytes.fromhex(event["input_hex"])
        except ValueError as exc:
            raise SystemExit("bad input_hex") from exc
    if type(event.get("input")) is str:
        return event["input"].encode()
    raise SystemExit("event needs input_hex or input")
