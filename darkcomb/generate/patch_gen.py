"""Grammar shaped patch seeds. Odd on purpose, and the same seed repeats.

Themes are the shapes from the design: huge offsets and line counts, CRLF and
bare CR endings, mixed diff formats, odd file names, empty hunks, and a hunk
count of zero. ``--aim`` adds weight to the theme each ranked spot selects.
"""

from __future__ import annotations

import hashlib

FORMAT = "patch"

THEMES = ("huge", "endings", "mixed", "odd-name", "empty-hunk", "zero-count")


def theme_index(file_name: str, line: int) -> int:
    """Stable theme for one ranked spot. Only the file and the line are used."""
    digest = hashlib.sha256(f"{file_name}\n{line}".encode()).digest()
    return int.from_bytes(digest[:2], "big") % len(THEMES)


def generate(
    seed: int,
    count: int,
    spots: list[tuple[str, int]] | None = None,
) -> list[bytes]:
    """Return ``count`` patch files. ``spots`` favors themes; None keeps them even."""
    plan = _plan(seed, count, spots)
    return [_render(theme, seed, index) for index, theme in enumerate(plan)]


def _plan(seed: int, count: int, spots: list[tuple[str, int]] | None) -> list[str]:
    weights = [1] * len(THEMES)
    for file_name, line in spots or []:
        weights[theme_index(file_name, line)] += 1
    wheel: list[str] = []
    for name, weight in zip(THEMES, weights, strict=True):
        wheel.extend([name] * weight)
    start = seed % len(wheel)
    # A ranked list gives a wheel of thousands. Step across all of it, or a
    # short run stays inside one theme.
    step = max(1, len(wheel) // max(count, 1)) if spots else 1
    return [wheel[(start + index * step) % len(wheel)] for index in range(count)]


def _render(theme: str, seed: int, index: int) -> bytes:
    if theme == "huge":
        return _huge(seed, index)
    if theme == "endings":
        return _endings(seed, index)
    if theme == "mixed":
        return _mixed(seed, index)
    if theme == "odd-name":
        return _odd_name(seed, index)
    if theme == "empty-hunk":
        return _empty_hunk(seed, index)
    if theme == "zero-count":
        return _zero_count(seed, index)
    raise ValueError(f"unknown theme: {theme}")


def _huge(seed: int, index: int) -> bytes:
    offset = 1_000_000 + (seed + index) % 1000
    lines = 500_000 + (seed + index) % 1000
    return (
        f"--- a/file\t{seed}-{index}\n"
        f"+++ b/file\n"
        f"@@ -{offset},{lines} +{offset},{lines} @@\n"
        f"-old\n"
        f"+new{seed}_{index}\n"
    ).encode()


def _endings(seed: int, index: int) -> bytes:
    # CRLF throughout, then one line that ends in a bare CR.
    return (
        "--- a/file\r\n"
        "+++ b/file\r\n"
        "@@ -1,1 +1,1 @@\r\n"
        "-old\r\n"
        f"+new{seed}_{index}\r\n"
        "bare\r"
    ).encode()


def _mixed(seed: int, index: int) -> bytes:
    return (
        f"--- a/file\t{seed}-{index}\n"
        "+++ b/file\n"
        "@@ -1,1 +1,1 @@\n"
        "-old\n"
        f"+uni{seed}_{index}\n"
        "*** a/file\n"
        "--- b/file\n"
        "***************\n"
        "*** 1 ****\n"
        "! old\n"
        "--- 1 ----\n"
        "! new\n"
        "1c1\n"
        "< old\n"
        "---\n"
        "> new\n"
        "1c\n"
        f"ed{seed}_{index}\n"
        ".\n"
    ).encode()


def _odd_name(seed: int, index: int) -> bytes:
    return (
        f"--- a/odd name\t{seed}-{index}\n"
        "+++ b/odd name\n"
        "@@ -1,1 +1,1 @@\n"
        "-old\n"
        f"+new{seed}_{index}\n"
    ).encode()


def _empty_hunk(seed: int, index: int) -> bytes:
    return (
        f"--- a/file\t{seed}-{index}\n"
        "+++ b/file\n"
        "@@ -1,0 +1,0 @@\n"
    ).encode()


def _zero_count(seed: int, index: int) -> bytes:
    return f"--- a/file\t{seed}-{index}\n+++ b/file\n".encode()
