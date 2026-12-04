"""Draft a port fix ticket. The text is returned. Nothing is filed or sent."""

from __future__ import annotations

from typing import Any


def render(finding: dict[str, Any], allowed_files: list[str], needs: list[str] | None) -> str:
    """Return a hive-runner ticket. ``allowed_files`` must be real file paths."""
    if not isinstance(finding, dict):
        raise TypeError("finding must be a dict")
    paths = _paths(allowed_files)
    lines = [
        "# Port fix ticket",
        "",
        "## Goal",
        "",
        _goal(finding),
        "",
        "## Stack on",
        "",
        "main",
        "",
        "## Needs",
        "",
        _needs(needs),
        "",
        "## Scope",
        "",
        "Allowed files:",
        "",
    ]
    lines.extend(f"- `{path}`" for path in paths)
    lines.extend(
        [
            "",
            "## Proof",
            "",
            "Run the minimized reproducer:",
            "",
            _text(finding, "reproducer"),
            "",
            "## Done when",
            "",
            "1. The port matches GNU on the minimized reproducer.",
            "",
        ]
    )
    text = "\n".join(lines)
    if "\u2014" in text or "\u2013" in text:
        raise ValueError("draft text contains a non-ascii dash")
    return text


def _paths(allowed_files: list[str]) -> list[str]:
    if not isinstance(allowed_files, list) or not allowed_files:
        raise ValueError("allowed files are required")
    checked = []
    for path in allowed_files:
        checked.append(_one_path(path))
    return checked


def _one_path(path: object) -> str:
    if not isinstance(path, str) or path == "":
        raise ValueError("allowed file is empty")
    if path.startswith(("/", "\\")):
        raise ValueError("allowed file has a leading slash")
    parts = path.replace("\\", "/").split("/")
    if any(part == ".." for part in parts):
        raise ValueError("allowed file walks upward")
    if any(char in path for char in "*?[]"):
        raise ValueError("allowed file is a glob")
    leaf = parts[-1]
    if leaf == "" or "." not in leaf:
        raise ValueError("allowed file is a bare folder")
    return path


def _needs(needs: list[str] | None) -> str:
    if needs is None:
        return "Needs: none"
    if not isinstance(needs, list):
        raise TypeError("needs must be a list")
    items = []
    for item in needs:
        if not isinstance(item, str) or item.strip() == "":
            continue
        text = item.strip()
        if text == "none":
            continue
        if text.isdigit():
            text = f"#{text}"
        items.append(text)
    if not items:
        return "Needs: none"
    return "Needs: " + ", ".join(items)


def _goal(finding: dict[str, Any]) -> str:
    summary = _text(finding, "summary")
    return f"Fix the port bug. {summary}"


def _text(finding: dict[str, Any], key: str) -> str:
    if key not in finding or finding[key] is None:
        return "not recorded"
    value = finding[key]
    if not isinstance(value, str) or value == "":
        return "not recorded"
    return value
