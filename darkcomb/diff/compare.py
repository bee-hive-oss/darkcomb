"""Compare one GNU run with one port run and suggest a class.

The suggestion is not a report. A hang or a crash is evidence. Any other
disagreement is a port bug unless ``targets/<name>-divergences.toml`` names
that input as an intended divergence.
"""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any


def load_divergences(root: Path, target: str) -> dict[str, str]:
    """Map an input file name to the reason a person approved."""
    path = root / "targets" / f"{target}-divergences.toml"
    if not path.is_file():
        return {}
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    rows = data.get("divergence", [])
    if type(rows) is not list:
        raise SystemExit(f"bad divergences file: {path}")
    approved: dict[str, str] = {}
    for row in rows:
        if type(row) is not dict or type(row.get("input")) is not str:
            raise SystemExit(f"bad divergences file: {path}")
        reason = row.get("reason", "")
        if type(reason) is not str:
            raise SystemExit(f"bad divergences file: {path}")
        approved[row["input"]] = reason
    return approved


def differences(gnu: dict[str, Any], port: dict[str, Any]) -> list[str]:
    """Names of the fields that are not byte-for-byte the same."""
    found: list[str] = []
    if gnu["timeout"] or port["timeout"]:
        found.append("timeout")
    if gnu["exit_code"] != port["exit_code"]:
        found.append("exit_code")
    if gnu["stdout"] != port["stdout"]:
        found.append("stdout")
    if gnu["stderr"] != port["stderr"]:
        found.append("stderr")
    if gnu["files"] != port["files"]:
        found.append("files")
    return found


def suggest_class(
    name: str,
    gnu: dict[str, Any],
    port: dict[str, Any],
    approved: dict[str, str],
) -> str:
    """Return ``GNU bug``, ``port bug``, ``intended divergence``, or ``agree``."""
    if port["timeout"]:
        return "port bug"
    if gnu["timeout"]:
        return "GNU bug"
    gnu_crash = _crashed(gnu)
    port_crash = _crashed(port)
    if gnu_crash and not port_crash:
        return "GNU bug"
    if port_crash and not gnu_crash:
        return "port bug"
    changed = [item for item in differences(gnu, port) if item != "timeout"]
    if not changed and not gnu_crash and not port_crash:
        return "agree"
    if name in approved:
        return "intended divergence"
    return "port bug"


def _crashed(run: dict[str, Any]) -> bool:
    code = run["exit_code"]
    return type(code) is int and code < 0
