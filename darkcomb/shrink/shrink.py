"""Delta debugging for one failing input. No process calls.

Try large chunks, then smaller chunks, then whole lines, then single bytes.
Keep a removal only when ``still_fails`` stays true. Stop after a pass with
no change, or when ``max_calls`` is used up.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

Predicate = Callable[[bytes], bool]


def shrink(
    data: bytes,
    still_fails: Predicate,
    *,
    max_calls: int = 5000,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Return the smallest failing input found, and whether a cap stopped it.

    ``deadline`` is a ``time.monotonic`` value. None means no wall-clock cap.
    When the deadline is reached, ``call`` stops the same way ``max_calls``
    does: it returns None and sets ``limited``.
    """
    if deadline is not None and (
        isinstance(deadline, bool) or not isinstance(deadline, (int, float))
    ):
        raise TypeError("deadline must be a monotonic timestamp or None")
    state = {"calls": 0, "limited": False}

    def call(candidate: bytes) -> bool | None:
        if state["calls"] >= max_calls or _past(deadline):
            state["limited"] = True
            return None
        state["calls"] += 1
        return bool(still_fails(candidate))

    answer = call(data)
    if answer is None or not answer:
        return _done(data, state)
    data, hit = _remove_chunks(data, call)
    if hit:
        return _done(data, state)
    data, hit = _remove_lines(data, call)
    if hit:
        return _done(data, state)
    data, hit = _remove_bytes(data, call)
    return _done(data, state)


def shrink_report(original: bytes, shrunk: dict[str, Any]) -> dict[str, Any]:
    """Sizes and the number of ``still_fails`` calls."""
    return {
        "original_size": len(original),
        "shrunk_size": len(shrunk["data"]),
        "calls": shrunk["calls"],
        "limited": shrunk["limited"],
    }


def _done(data: bytes, state: dict[str, Any]) -> dict[str, Any]:
    return {"data": data, "calls": state["calls"], "limited": state["limited"]}


def _past(deadline: float | None) -> bool:
    return deadline is not None and time.monotonic() >= deadline


def _remove_chunks(data: bytes, call) -> tuple[bytes, bool]:
    if len(data) < 4:
        return data, False
    size = max(len(data) // 2, 2)
    while True:
        changed = False
        start = 0
        while start < len(data):
            end = min(len(data), start + size)
            candidate = data[:start] + data[end:]
            if candidate == data:
                break
            answer = call(candidate)
            if answer is None:
                return data, True
            if answer:
                data = candidate
                changed = True
                break
            start = end
        if changed:
            if len(data) < 4:
                return data, False
            size = max(len(data) // 2, 2)
            continue
        if size <= 2:
            return data, False
        size = max(size // 2, 2)


def _remove_lines(data: bytes, call) -> tuple[bytes, bool]:
    while True:
        parts = data.splitlines(keepends=True)
        if len(parts) <= 1:
            return data, False
        changed = False
        for index in range(len(parts)):
            candidate = b"".join(parts[:index] + parts[index + 1 :])
            answer = call(candidate)
            if answer is None:
                return data, True
            if answer:
                data = candidate
                changed = True
                break
        if not changed:
            return data, False


def _remove_bytes(data: bytes, call) -> tuple[bytes, bool]:
    while data:
        changed = False
        for index in range(len(data)):
            candidate = data[:index] + data[index + 1 :]
            answer = call(candidate)
            if answer is None:
                return data, True
            if answer:
                data = candidate
                changed = True
                break
        if not changed:
            return data, False
    return data, False
