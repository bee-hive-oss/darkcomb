"""A plain English finding report. Missing fields stay ``not recorded``.

``render`` writes nothing. The caller saves the text. The report is refused
unless every automatic check passed.

Finding fields, all optional:

- ``gnu_found`` and ``port_found``: what was found on each side
- ``how``: which fuzzer or generator
- ``seed``: which seed or input
- ``found_at``: the date and time
- ``location`` and ``failure_type``: the crash location and failure type
- ``difference``: the output difference
- ``diffs``: evidence text, a string or a list of strings
"""

from __future__ import annotations

from typing import Any

NOT_RECORDED = "not recorded"

_HEADINGS = (
    "What was found",
    "How it was found",
    "When it was found",
    "What caused it to be found",
    "Checks that passed",
    "Evidence",
    "Decision",
)

_REFUSED = "refusing the report: the automatic checks did not pass"


def render(finding: dict[str, Any], checks: dict[str, Any]) -> str:
    """Return the Markdown report. Raise when the checks did not pass."""
    if not isinstance(finding, dict):
        raise TypeError("finding must be a dict")
    if not isinstance(checks, dict):
        raise TypeError("checks must be a dict")
    _require_ready(checks)
    sections = (
        _what(finding),
        _how(finding),
        _when(finding),
        _cause(finding),
        _checks(checks),
        _evidence(finding),
        _decision(),
    )
    parts = ["# Finding report", ""]
    for heading, body in zip(_HEADINGS, sections, strict=True):
        parts.append(f"## {heading}")
        parts.append("")
        parts.append(body.rstrip("\n"))
        parts.append("")
    return "\n".join(parts).rstrip() + "\n"


def _require_ready(checks: dict[str, Any]) -> None:
    if checks.get("ready_for_report") is not True:
        raise ValueError(_REFUSED)
    steps = checks.get("steps")
    if steps is None:
        return
    if not isinstance(steps, list):
        raise TypeError("checks steps must be a list")
    for step in steps:
        if not isinstance(step, dict) or step.get("passed") is not True:
            raise ValueError(_REFUSED)


def _text(finding: dict[str, Any], key: str) -> str:
    """Print a carried string or int. Anything else is not a recorded fact."""
    if key not in finding or finding[key] is None:
        return NOT_RECORDED
    value = finding[key]
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return NOT_RECORDED
    if isinstance(value, str) and value == "":
        return NOT_RECORDED
    return str(value)


def _what(finding: dict[str, Any]) -> str:
    return (
        f"GNU C tool: {_text(finding, 'gnu_found')}\n"
        f"Rust port: {_text(finding, 'port_found')}"
    )


def _how(finding: dict[str, Any]) -> str:
    return (
        f"Fuzzer or generator: {_text(finding, 'how')}\n"
        f"Seed or input: {_text(finding, 'seed')}"
    )


def _when(finding: dict[str, Any]) -> str:
    return _text(finding, "found_at")


def _cause(finding: dict[str, Any]) -> str:
    return (
        f"Crash location: {_text(finding, 'location')}\n"
        f"Failure type: {_text(finding, 'failure_type')}\n"
        f"Output difference: {_text(finding, 'difference')}"
    )


def _checks(checks: dict[str, Any]) -> str:
    steps = checks.get("steps")
    if not isinstance(steps, list) or not steps:
        return NOT_RECORDED
    lines = []
    for step in steps:
        name = step.get("name")
        reason = step.get("reason")
        if not isinstance(name, str) or name == "":
            name = NOT_RECORDED
        if not isinstance(reason, str) or reason == "":
            reason = NOT_RECORDED
        lines.append(f"- {name}: {reason}")
    return "\n".join(lines)


def _evidence(finding: dict[str, Any]) -> str:
    intro = (
        "The diffs between the GNU C tool and the Rust port are attached "
        "here for reference. They are not required reading."
    )
    blocks = _diff_blocks(finding)
    if blocks is None:
        return f"{intro}\n\n{NOT_RECORDED}"
    return f"{intro}\n\n{blocks}"


def _diff_blocks(finding: dict[str, Any]) -> str | None:
    if "diffs" not in finding or finding["diffs"] is None:
        return None
    diffs = finding["diffs"]
    if isinstance(diffs, str):
        chunks = [diffs]
    elif isinstance(diffs, list):
        chunks = []
        for item in diffs:
            if not isinstance(item, str):
                return None
            chunks.append(item)
    else:
        return None
    kept = [chunk.rstrip("\n") for chunk in chunks if chunk != ""]
    blocks = [f"```\n{chunk}\n```" for chunk in kept]
    if not blocks:
        return None
    return "\n\n".join(blocks)


def _decision() -> str:
    return "pending, a person decides send, edit, or drop"
