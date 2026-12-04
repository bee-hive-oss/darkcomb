"""Decide whether a failure is a GNU bug or a distro patch. Pure logic."""

from darkcomb.gate.dont_report import (
    DISTRO_PATCH,
    DO_NOT_REPORT,
    INCOMPLETE,
    NEEDS_PERSON,
    REPORT,
    gate,
)

__all__ = [
    "DISTRO_PATCH",
    "DO_NOT_REPORT",
    "INCOMPLETE",
    "NEEDS_PERSON",
    "REPORT",
    "gate",
]
