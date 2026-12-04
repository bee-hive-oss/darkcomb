"""Smoke test: the repo settings file parses and declares the check command."""

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_repo_index_declares_check_command():
    data = tomllib.loads((ROOT / "repo-index.toml").read_text())
    assert data["tests"]["command"] == "./check.sh"
    assert data["publish"]["github"] == "bee-hive-oss/darkcomb"
