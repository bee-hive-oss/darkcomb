"""Run the report checks in a fixed order and stop at the first failure.

``finding`` carries ``reproducer_size``, ``original_size``, ``recheck``,
``known``, ``class``, and ``gate``. A missing key fails that step with
``not recorded``. Nothing here writes a report.
"""

from __future__ import annotations

from typing import Any

NOT_RECORDED = "not recorded"
_STEPS = ("shrunk", "recheck", "known", "class", "gate")


def run_checks(finding: dict[str, Any]) -> dict[str, Any]:
    """Return ``ready_for_report`` and the steps that ran."""
    if not isinstance(finding, dict):
        raise TypeError("finding must be a dict")
    checks = {
        "shrunk": _shrunk,
        "recheck": _recheck,
        "known": _known,
        "class": _class,
        "gate": _gate,
    }
    steps = []
    for name in _STEPS:
        step = checks[name](finding)
        steps.append(step)
        if not step["passed"]:
            break
    ready = len(steps) == len(_STEPS) and all(step["passed"] for step in steps)
    return {"ready_for_report": ready, "steps": steps}


def _step(name: str, passed: bool, reason: str) -> dict[str, Any]:
    return {"name": name, "passed": passed, "reason": reason}


def _missing(name: str) -> dict[str, Any]:
    return _step(name, False, NOT_RECORDED)


def _number(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _shrunk(finding: dict[str, Any]) -> dict[str, Any]:
    if "reproducer_size" not in finding or "original_size" not in finding:
        return _missing("shrunk")
    reproducer = finding["reproducer_size"]
    original = finding["original_size"]
    if not _number(reproducer) or not _number(original):
        return _missing("shrunk")
    if reproducer > original:
        return _step("shrunk", False, "The reproducer is larger than the original.")
    return _step("shrunk", True, "The reproducer exists and is not larger than the original.")


def _recheck(finding: dict[str, Any]) -> dict[str, Any]:
    if "recheck" not in finding or not isinstance(finding["recheck"], str):
        return _missing("recheck")
    if finding["recheck"] == "still_fails":
        return _step("recheck", True, "The latest release recheck says still_fails.")
    return _step("recheck", False, "The latest release recheck does not say still_fails.")


def _known(finding: dict[str, Any]) -> dict[str, Any]:
    if "known" not in finding or not isinstance(finding["known"], bool):
        return _missing("known")
    if finding["known"]:
        return _step("known", False, "The finding is already known.")
    return _step("known", True, "The finding is not a known duplicate.")


def _class(finding: dict[str, Any]) -> dict[str, Any]:
    if "class" not in finding or not isinstance(finding["class"], str):
        return _missing("class")
    if finding["class"] == "intended divergence":
        return _step("class", False, "The finding is an intended divergence.")
    return _step("class", True, "The finding is not an intended divergence.")


def _gate(finding: dict[str, Any]) -> dict[str, Any]:
    if finding.get("class") != "GNU bug":
        return _step("gate", True, "Skipped because this is not a GNU bug.")
    if "gate" not in finding or not isinstance(finding["gate"], str):
        return _missing("gate")
    if finding["gate"] == "report":
        return _step("gate", True, "The do not report gate says report.")
    return _step("gate", False, "The do not report gate does not say report.")
