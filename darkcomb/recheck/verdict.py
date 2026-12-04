"""Say whether a shrunk case still fails on GNU's latest release.

Building and running that release is heavy and happens on GitHub Actions.
These helpers only name the outcome. A ``fixed_upstream`` finding is marked
and kept. ``fixed_upstream`` and ``inconclusive`` both stop a draft.
"""

from __future__ import annotations

from typing import Any

STILL_FAILS = "still_fails"
FIXED_UPSTREAM = "fixed_upstream"
INCONCLUSIVE = "inconclusive"


def verdict(fails_on_latest: bool, built_ok: bool) -> str:
    """Return ``still_fails``, ``fixed_upstream``, or ``inconclusive``."""
    if not built_ok:
        return INCONCLUSIVE
    if fails_on_latest:
        return STILL_FAILS
    return FIXED_UPSTREAM


def allows_draft(kind: str) -> bool:
    """True only when the case still fails on a build of the latest release."""
    return kind == STILL_FAILS


def mark_finding(finding: dict[str, Any], kind: str) -> dict[str, Any]:
    """Record the verdict on a copy. The original finding is not deleted."""
    marked = dict(finding)
    marked["recheck"] = kind
    return marked
