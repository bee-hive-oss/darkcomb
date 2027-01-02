"""Keep what a tracker reported last time when it cannot be read today."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def stored(path: Path, *lists: str) -> dict[str, Any] | None:
    """The last written document, or None when it is missing or damaged.

    A run that was stopped while writing leaves an empty or half file.
    """
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(document, dict):
        return None
    return document if all(isinstance(document.get(name), list) for name in lists) else None


def keep_unread(
    document: dict[str, Any],
    path: Path,
    *,
    sources: str,
    items: str,
    owner: str,
    flag: str,
) -> None:
    """Carry the items of every source that is not ``ok`` over from ``path``.

    ``sources``, ``items``, ``owner``, and ``flag`` are the document's own names
    for its sources, its reports, a report's source, and a marked spot.
    """
    order = [entry["name"] for entry in document[sources]]
    unread = {entry["name"] for entry in document[sources] if entry["status"] != "ok"}
    before = stored(path, items, "spots")
    if not unread or before is None:
        return
    kept = {item["link"]: item for item in before[items] if item[owner] in unread}
    merged = kept | {item["link"]: item for item in document[items]}
    document[items] = sorted(
        merged.values(), key=lambda item: (order.index(item[owner]), item["link"])
    )
    links = {_place(spot): kept.keys() & spot["links"] for spot in before["spots"]}
    for spot in document["spots"]:
        wanted = links.get(_place(spot), set()) | set(spot["links"])
        spot["links"] = [item["link"] for item in document[items] if item["link"] in wanted]
        spot[flag] = bool(spot["links"])


def _place(spot: dict[str, Any]) -> tuple:
    return spot["file"], spot["line"], spot["kind"], spot["function"], spot["branch"]
