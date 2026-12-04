"""Recheck a shrunk case against GNU's latest release. Pure helpers."""

from darkcomb.recheck.latest import latest_release
from darkcomb.recheck.verdict import allows_draft, mark_finding, verdict

__all__ = ["allows_draft", "latest_release", "mark_finding", "verdict"]
