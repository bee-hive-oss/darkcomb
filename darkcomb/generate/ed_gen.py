"""Ed script seeds. Odd on purpose, and the same seed repeats.

Themes are addresses at and past the buffer end, zero and negative looking
addresses, empty regexes, very long lines, a missing final newline, nested
g commands, and a write to an odd file name. ``spots`` is accepted so the
generate command can pass an aim list through. The mix stays even.
"""

from __future__ import annotations

FORMAT = "ed"

THEMES = (
    "past-end",
    "zero-neg",
    "empty-regex",
    "long-line",
    "missing-newline",
    "nested-g",
    "odd-write",
)


def generate(
    seed: int,
    count: int,
    spots: list[tuple[str, int]] | None = None,
) -> list[bytes]:
    """Return ``count`` ed scripts. The same seed and count repeat."""
    if spots is not None and not isinstance(spots, list):
        raise TypeError("spots must be a list")
    plan = _plan(seed, count)
    return [_render(theme, seed, index) for index, theme in enumerate(plan)]


def _plan(seed: int, count: int) -> list[str]:
    start = seed % len(THEMES)
    return [THEMES[(start + index) % len(THEMES)] for index in range(count)]


def _render(theme: str, seed: int, index: int) -> bytes:
    if theme == "past-end":
        return _past_end(seed, index)
    if theme == "zero-neg":
        return _zero_neg(seed, index)
    if theme == "empty-regex":
        return _empty_regex(seed, index)
    if theme == "long-line":
        return _long_line(seed, index)
    if theme == "missing-newline":
        return _missing_newline(seed, index)
    if theme == "nested-g":
        return _nested_g(seed, index)
    if theme == "odd-write":
        return _odd_write(seed, index)
    raise ValueError(f"unknown theme: {theme}")


def _mark(seed: int, index: int) -> str:
    return f"{seed}-{index}"


def _past_end(seed: int, index: int) -> bytes:
    mark = _mark(seed, index)
    return (
        "$a\n"
        f"at-end {mark}\n"
        ".\n"
        "999999a\n"
        f"past-end {mark}\n"
        ".\n"
        "1000000c\n"
        f"far {mark}\n"
        ".\n"
        "q\n"
    ).encode()


def _zero_neg(seed: int, index: int) -> bytes:
    mark = _mark(seed, index)
    return (
        "0a\n"
        f"zero {mark}\n"
        ".\n"
        "-1i\n"
        f"neg {mark}\n"
        ".\n"
        "q\n"
    ).encode()


def _empty_regex(seed: int, index: int) -> bytes:
    mark = _mark(seed, index)
    return (
        "s///\n"
        "g//\n"
        "1a\n"
        f"empty {mark}\n"
        ".\n"
        "q\n"
    ).encode()


def _long_line(seed: int, index: int) -> bytes:
    line = ("L" * 200) + _mark(seed, index)
    return f"1a\n{line}\n.\nq\n".encode()


def _missing_newline(seed: int, index: int) -> bytes:
    """End on ``q`` with no newline after it. Every other theme ends in one."""
    mark = _mark(seed, index)
    return f"1d\n1c\nmissing {mark}\n.\nq".encode()


def _nested_g(seed: int, index: int) -> bytes:
    mark = _mark(seed, index)
    return (
        "g/a/g/b/d\n"
        "1a\n"
        f"nest {mark}\n"
        ".\n"
        "q\n"
    ).encode()


def _odd_write(seed: int, index: int) -> bytes:
    mark = _mark(seed, index)
    return (
        "w odd name\n"
        "1a\n"
        f"odd {mark}\n"
        ".\n"
        "q\n"
    ).encode()
