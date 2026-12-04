"""Darkcomb: aimed bug hunting in code no test reaches."""

from pathlib import Path

__version__ = "0.1.0"


def repo_root() -> Path:
    """Directory that contains this package and ``targets/``."""
    return Path(__file__).resolve().parents[1]
