"""Decide whether generated seed runs have stalled short of the dark spots.

The result is advice. This module does not flip a target setting and does
not add steering.
"""

from __future__ import annotations

from typing import Any


def stalled(chunks: list[dict[str, Any]], window: int = 4) -> dict[str, Any]:
    """Look at the last ``window`` chunks, in time order."""
    if isinstance(window, bool) or not isinstance(window, int) or window < 1:
        raise ValueError("window must be an int of at least 1")
    if not isinstance(chunks, list):
        raise TypeError("chunks must be a list")
    if len(chunks) < window:
        return {"stalled": "not enough data"}
    last = [_count(chunk) for chunk in chunks[-window:]]
    dropped = any(last[index] < last[index - 1] for index in range(1, window))
    if dropped:
        return {"stalled": False}
    return {
        "stalled": True,
        "reason": f"The last {window} chunks show no drop in remaining dark spots.",
    }


def _count(chunk: object) -> int:
    if not isinstance(chunk, dict) or "dark_spots_remaining" not in chunk:
        raise ValueError("dark_spots_remaining is not recorded")
    value = chunk["dark_spots_remaining"]
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("dark_spots_remaining must be an int")
    return value
