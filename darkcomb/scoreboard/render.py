"""A short per tool scoreboard. Missing keys stay ``not recorded``, never zero."""

from __future__ import annotations

from typing import Any

NOT_RECORDED = "not recorded"
_BUG_CLASSES = frozenset({"GNU bug", "port bug"})
_SHIPPED = "shipped"


def render(target: str, summaries: list[dict[str, Any]] | None, findings: list[dict[str, Any]] | None) -> str:
    """Return a Markdown table of dark spots, bugs found, and fixes shipped."""
    rows = (
        ("Dark spots remaining", _dark_spots(summaries)),
        ("Bugs found", _bugs_found(findings)),
        ("Fixes shipped", _fixes_shipped(findings)),
    )
    lines = [
        f"# {target}",
        "",
        "| Item | Count |",
        "| --- | --- |",
    ]
    lines.extend(f"| {item} | {count} |" for item, count in rows)
    lines.append("")
    return "\n".join(lines)


def _dark_spots(summaries: list[dict[str, Any]] | None) -> str:
    if not summaries:
        return NOT_RECORDED
    total = 0
    for summary in summaries:
        if not isinstance(summary, dict) or "dark_spots" not in summary:
            return NOT_RECORDED
        count = summary["dark_spots"]
        if isinstance(count, bool) or not isinstance(count, int):
            return NOT_RECORDED
        total += count
    return str(total)


def _bugs_found(findings: list[dict[str, Any]] | None) -> str:
    if findings is None:
        return NOT_RECORDED
    total = 0
    for finding in findings:
        if not isinstance(finding, dict) or "class" not in finding:
            return NOT_RECORDED
        if finding["class"] in _BUG_CLASSES:
            total += 1
    return str(total)


def _fixes_shipped(findings: list[dict[str, Any]] | None) -> str:
    if findings is None:
        return NOT_RECORDED
    total = 0
    for finding in findings:
        if not isinstance(finding, dict) or "class" not in finding or "status" not in finding:
            return NOT_RECORDED
        if finding["class"] in _BUG_CLASSES and finding["status"] == _SHIPPED:
            total += 1
    return str(total)
