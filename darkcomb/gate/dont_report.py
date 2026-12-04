"""Confirm a failure on distro builds and a plain upstream build before calling it a GNU bug.

The builds themselves run on GitHub Actions. This module only names the outcome.
"""

from __future__ import annotations

from typing import Any

INCOMPLETE = "incomplete"
REPORT = "report"
DISTRO_PATCH = "distro_patch"
DO_NOT_REPORT = "do_not_report"
NEEDS_PERSON = "needs_person"


def gate(results: list[dict[str, Any]]) -> dict[str, str]:
    """Return ``answer`` and a one sentence ``reason``."""
    upstream, distro = _fails_by_kind(results)
    if not upstream or len(distro) < 2:
        return _answer(INCOMPLETE, _incomplete_reason(len(upstream), len(distro)))
    upstream_failures = sum(upstream)
    distro_failures = sum(distro)
    if upstream_failures == len(upstream) and distro_failures == len(distro):
        return _answer(
            REPORT,
            "The upstream build fails and every distro build fails.",
        )
    if upstream_failures == 0 and distro_failures == 1:
        return _answer(
            DISTRO_PATCH,
            "Exactly one build fails and it is a distro build, so this is probably a distro patch.",
        )
    if upstream_failures == 0:
        return _answer(
            DO_NOT_REPORT,
            "The upstream build passes, so do not report this as a GNU bug.",
        )
    return _answer(
        NEEDS_PERSON,
        "The results are mixed, so a person has to decide.",
    )


def _answer(answer: str, reason: str) -> dict[str, str]:
    return {"answer": answer, "reason": reason}


def _incomplete_reason(upstream_count: int, distro_count: int) -> str:
    missing_upstream = upstream_count == 0
    few_distros = distro_count < 2
    if missing_upstream and few_distros:
        return "There is no upstream build and fewer than two distro builds."
    if missing_upstream:
        return "There is no upstream build."
    return "There are fewer than two distro builds."


def _fails_by_kind(results: list[dict[str, Any]]) -> tuple[list[bool], list[bool]]:
    if not isinstance(results, list):
        raise TypeError("results must be a list")
    upstream: list[bool] = []
    distro: list[bool] = []
    for item in results:
        if not isinstance(item, dict):
            raise TypeError("each build must be a dict")
        fails = item.get("fails")
        if not isinstance(fails, bool):
            raise TypeError("fails must be a bool")
        kind = item.get("kind")
        if kind == "upstream":
            upstream.append(fails)
        elif kind == "distro":
            distro.append(fails)
        else:
            raise ValueError(f"unknown build kind: {kind}")
    return upstream, distro
