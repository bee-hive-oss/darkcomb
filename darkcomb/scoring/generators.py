"""Score seed generators by new coverage and findings per hour.

A label is advice. Nothing here deletes a generator or a run.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

KEEP_EDGES_PER_HOUR = 1.0
KEEP_FINDINGS_PER_HOUR = 0.1
RETIRE_HOURS = 10.0


def score(
    runs: list[dict[str, Any]],
    keep_edges_per_hour: float = KEEP_EDGES_PER_HOUR,
    keep_findings_per_hour: float = KEEP_FINDINGS_PER_HOUR,
) -> dict[str, Any]:
    """Return rates and a label for each generator.

    ``retire_candidate`` is both rates at zero over at least 10 hours.
    A generator with no minutes recorded is ``not enough data``.
    """
    if not isinstance(runs, list):
        raise TypeError("runs must be a list")
    _check_threshold(keep_edges_per_hour, "keep_edges_per_hour")
    _check_threshold(keep_findings_per_hour, "keep_findings_per_hour")
    grouped: dict[str, dict[str, float]] = {}
    order: list[str] = []
    for run in runs:
        name, minutes, edges, findings, usable = _one(run)
        if name not in grouped:
            grouped[name] = {"minutes": 0.0, "edges": 0.0, "findings": 0.0, "usable": 0.0}
            order.append(name)
        if not usable:
            continue
        bucket = grouped[name]
        bucket["minutes"] += minutes
        bucket["edges"] += edges
        bucket["findings"] += findings
        bucket["usable"] = 1.0
    rows = [
        _row(name, grouped[name], keep_edges_per_hour, keep_findings_per_hour) for name in order
    ]
    return {"generators": rows}


def write_score(path: Path, runs: list[dict[str, Any]], **thresholds: float) -> dict[str, Any]:
    """Write the score JSON to the path the caller gives. Create nothing else."""
    document = score(runs, **thresholds)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return document


def _check_threshold(value: float, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number")
    if value < 0:
        raise ValueError(f"{name} must be at least 0")


def _one(run: object) -> tuple[str, float, float, float, bool]:
    if not isinstance(run, dict) or not isinstance(run.get("generator"), str) or run["generator"] == "":
        raise ValueError("generator is not recorded")
    name = run["generator"]
    minutes = _number(run.get("minutes")) if "minutes" in run else None
    edges = _number(run.get("new_edges")) if "new_edges" in run else None
    findings = _number(run.get("findings")) if "findings" in run else None
    if minutes is None or minutes <= 0 or edges is None or findings is None:
        return name, 0.0, 0.0, 0.0, False
    return name, minutes, edges, findings, True


def _number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _row(
    name: str,
    bucket: dict[str, float],
    keep_edges_per_hour: float,
    keep_findings_per_hour: float,
) -> dict[str, Any]:
    if bucket["usable"] != 1.0:
        return {
            "generator": name,
            "minutes": 0,
            "new_edges_per_hour": None,
            "findings_per_hour": None,
            "label": "not enough data",
        }
    hours = bucket["minutes"] / 60.0
    edges_per_hour = bucket["edges"] / hours
    findings_per_hour = bucket["findings"] / hours
    if edges_per_hour == 0 and findings_per_hour == 0 and hours >= RETIRE_HOURS:
        label = "retire_candidate"
    elif (
        edges_per_hour >= keep_edges_per_hour or findings_per_hour >= keep_findings_per_hour
    ):
        label = "keep"
    else:
        label = "refine"
    return {
        "generator": name,
        "minutes": bucket["minutes"],
        "new_edges_per_hour": edges_per_hour,
        "findings_per_hour": findings_per_hour,
        "label": label,
    }
