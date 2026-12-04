"""Finding report. The finding is an inline dict. No network and no git."""

import pytest

from darkcomb.report.finding_report import render

HEADINGS = (
    "What was found",
    "How it was found",
    "When it was found",
    "What caused it to be found",
    "Checks that passed",
    "Evidence",
    "Decision",
)

MARKER = "DIFF-MARKER-ONLY"


def _finding(**overrides) -> dict:
    finding = {
        "gnu_found": "GNU patch crashes on a huge hunk",
        "port_found": "patch-rs exits 0 on the same input",
        "how": "afl",
        "seed": 7,
        "found_at": "2026-12-03 12:00:00",
        "location": "src/pch.c:784",
        "failure_type": "crash",
        "difference": "exit 0 vs exit 139",
        "diffs": "--- gnu\n+++ port\n" + MARKER + "\n",
    }
    finding.update(overrides)
    return finding


def _checks(**overrides) -> dict:
    checks = {
        "ready_for_report": True,
        "steps": [
            {
                "name": "shrunk",
                "passed": True,
                "reason": "The reproducer exists and is not larger than the original.",
            },
            {
                "name": "recheck",
                "passed": True,
                "reason": "The latest release recheck says still_fails.",
            },
            {
                "name": "known",
                "passed": True,
                "reason": "The finding is not a known duplicate.",
            },
            {
                "name": "class",
                "passed": True,
                "reason": "The finding is not an intended divergence.",
            },
            {
                "name": "gate",
                "passed": True,
                "reason": "The do not report gate says report.",
            },
        ],
    }
    checks.update(overrides)
    return checks


def _between(text: str, start: str, end: str) -> str:
    return text.split(start, 1)[1].split(end, 1)[0]


def test_sections_are_in_order_and_the_diff_is_only_evidence():
    text = render(_finding(), _checks())
    positions = [text.index(f"## {heading}") for heading in HEADINGS]
    assert positions == sorted(positions)
    assert text.startswith("# Finding report\n")
    evidence = _between(text, "## Evidence", "## Decision")
    assert MARKER in evidence
    assert MARKER not in text.split("## Evidence", 1)[0]
    assert MARKER not in text.split("## Decision", 1)[1]
    assert "GNU C tool: GNU patch crashes on a huge hunk" in text
    assert "Rust port: patch-rs exits 0 on the same input" in text
    assert "Fuzzer or generator: afl" in text
    assert "Seed or input: 7" in text
    assert "2026-12-03 12:00:00" in _between(text, "## When it was found", "## What caused")
    assert "Crash location: src/pch.c:784" in text
    assert "Failure type: crash" in text
    assert "Output difference: exit 0 vs exit 139" in text
    assert "- shrunk: The reproducer exists and is not larger than the original." in text
    decision = text.split("## Decision", 1)[1]
    assert "pending, a person decides send, edit, or drop" in decision
    assert "\u2014" not in text and "\u2013" not in text


def test_a_missing_field_is_not_recorded_and_is_not_guessed():
    finding = _finding(seed=0)
    del finding["found_at"]
    del finding["location"]
    finding["failure_type"] = None
    finding["gnu_found"] = ""
    text = render(finding, _checks())
    what = _between(text, "## What was found", "## How it was found")
    assert "GNU C tool: not recorded" in what
    assert "Rust port: patch-rs exits 0 on the same input" in what
    assert "Seed or input: 0" in text
    when = _between(text, "## When it was found", "## What caused it to be found")
    assert when.strip() == "not recorded"
    cause = _between(text, "## What caused it to be found", "## Checks that passed")
    assert "Crash location: not recorded" in cause
    assert "Failure type: not recorded" in cause
    assert "src/pch.c:784" not in text
    blank = render({}, _checks(steps=None))
    for line in (
        "GNU C tool: not recorded",
        "Rust port: not recorded",
        "Fuzzer or generator: not recorded",
        "Seed or input: not recorded",
        "Crash location: not recorded",
        "Failure type: not recorded",
        "Output difference: not recorded",
    ):
        assert line in blank
    assert _between(blank, "## When it was found", "## What caused").strip() == "not recorded"
    assert _between(blank, "## Checks that passed", "## Evidence").strip() == "not recorded"
    evidence = _between(blank, "## Evidence", "## Decision")
    assert "not recorded" in evidence
    assert "pending, a person decides send, edit, or drop" in blank
    wrong = render(_finding(found_at={"year": 2026}, diffs=[]), _checks())
    when = _between(wrong, "## When it was found", "## What caused")
    assert when.strip() == "not recorded"
    assert "2026" not in when


def test_a_failed_check_refuses_the_report():
    with pytest.raises(ValueError, match="did not pass"):
        render(_finding(), {"ready_for_report": False, "steps": []})
    with pytest.raises(ValueError, match="did not pass"):
        render(_finding(), {"steps": _checks()["steps"]})
    failed = _checks()
    failed["steps"][0]["passed"] = False
    with pytest.raises(ValueError, match="did not pass"):
        render(_finding(), failed)
    with pytest.raises(TypeError):
        render([], _checks())
    with pytest.raises(TypeError):
        render(_finding(), [])
