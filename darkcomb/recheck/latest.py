"""Pick the newest stable tarball from a GNU directory listing.

The listing is text, usually the HTML of a release folder. Signature files,
checksum files, and prerelease names are ignored. Versions compare as
numbers, so 2.10 is newer than 2.8.
"""

from __future__ import annotations

import re
from html import unescape

_TARBALL = re.compile(r"^(?P<body>.+)\.tar\.(?P<comp>gz|bz2|xz|lz)$", re.IGNORECASE)
_VERSION = re.compile(r"^(?P<pkg>.+)-(?P<ver>\d+(?:\.\d+)*)$")
_HREF = re.compile(r'href="([^"]+)"', re.IGNORECASE)
# xz is the current GNU compression. Same version keeps the preferred form.
_COMP_RANK = {"xz": 0, "lz": 1, "bz2": 2, "gz": 3}


def latest_release(listing_text: str) -> dict[str, str]:
    """Return ``version`` and ``tarball`` for the newest stable release."""
    best: dict[str, str] | None = None
    best_key: tuple | None = None
    for name in _filenames(listing_text):
        parsed = _parse_tarball(name)
        if parsed is None:
            continue
        version, comp = parsed
        key = (_version_key(version), -_COMP_RANK.get(comp, 9))
        if best_key is None or key > best_key:
            best_key = key
            best = {"version": version, "tarball": name}
    if best is None:
        raise ValueError("no stable tarball in the listing")
    return best


def _filenames(listing_text: str) -> list[str]:
    names = []
    for raw in _HREF.findall(listing_text):
        name = unescape(raw.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1])
        if name:
            names.append(name)
    return names


def _parse_tarball(name: str) -> tuple[str, str] | None:
    match = _TARBALL.fullmatch(name)
    if match is None:
        return None
    version_match = _VERSION.fullmatch(match.group("body"))
    if version_match is None:
        return None
    return version_match.group("ver"), match.group("comp").lower()


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))
