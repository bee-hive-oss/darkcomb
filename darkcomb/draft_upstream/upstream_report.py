"""Draft an upstream GNU bug report. The text is returned. Nothing is sent."""

from __future__ import annotations

from typing import Any

LISTS = {"patch": "bug-patch@gnu.org"}

_DRAFT = "DRAFT, NOT SENT. A person must review this first."


def render_email(finding: dict[str, Any]) -> str:
    """Plain text for the bug list. The address comes only from ``LISTS``."""
    tool = _require(finding)
    subject = _subject(finding, tool)
    return f"{_DRAFT}\nTo: {LISTS[tool]}\nSubject: {subject}\n\n{_body(finding)}"


def render_tracker(finding: dict[str, Any]) -> str:
    """The same body, formatted for the Savannah tracker."""
    tool = _require(finding)
    return f"{_DRAFT}\nTracker: Savannah {tool}\n\n{_body(finding)}"


def _require(finding: dict[str, Any]) -> str:
    if not isinstance(finding, dict):
        raise TypeError("finding must be a dict")
    if finding.get("class") != "GNU bug":
        raise ValueError("refusing the draft: this is not a GNU bug")
    checks = finding.get("checks")
    ready = isinstance(checks, dict) and checks.get("ready_for_report") is True
    if not ready:
        raise ValueError("refusing the draft: the automatic checks did not pass")
    tool = finding.get("tool")
    if tool not in LISTS:
        raise ValueError("no bug list is recorded for this tool")
    return str(tool)


def _subject(finding: dict[str, Any], tool: str) -> str:
    summary = _text(finding, "summary").split("\n", 1)[0]
    return f"{tool}: {summary}"


def _body(finding: dict[str, Any]) -> str:
    return "\n".join(
        [
            f"GNU release tested: {_text(finding, 'gnu_version')}",
            "",
            _text(finding, "summary"),
            "",
            "Steps to reproduce:",
            _text(finding, "reproducer"),
            "",
            f"Expected: {_text(finding, 'expected')}",
            f"What happened: {_text(finding, 'actual')}",
            f"Sanitizer or crash: {_text(finding, 'sanitizer')}",
            "",
        ]
    )


def _text(finding: dict[str, Any], key: str) -> str:
    if key not in finding or finding[key] is None:
        return "not recorded"
    value = finding[key]
    if not isinstance(value, str) or value == "":
        return "not recorded"
    return value
