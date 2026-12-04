"""Stall check. Samples are inline. No network and no git."""

from pathlib import Path

import pytest

from darkcomb import repo_root
from darkcomb.steer.stall import stalled


def _chunks(*counts: int) -> list[dict]:
    return [{"chunk": index + 1, "dark_spots_remaining": count} for index, count in enumerate(counts)]


def test_dropping_flat_rising_and_too_few():
    assert stalled(_chunks(10, 9, 8, 7)) == {"stalled": False}
    flat = stalled(_chunks(8, 8, 8, 8))
    assert flat["stalled"] is True
    assert flat["reason"] == "The last 4 chunks show no drop in remaining dark spots."
    rising = stalled(_chunks(4, 5, 6, 7))
    assert rising["stalled"] is True
    assert stalled(_chunks(9, 8, 8)) == {"stalled": "not enough data"}
    # An older drop is outside the window. The last four are flat.
    assert stalled(_chunks(20, 10, 10, 10, 10))["stalled"] is True
    short = stalled(_chunks(5, 4), window=2)
    assert short == {"stalled": False}
    assert stalled(_chunks(3), window=2) == {"stalled": "not enough data"}
    with pytest.raises(TypeError):
        stalled([{"chunk": 1, "dark_spots_remaining": True}, {"chunk": 2, "dark_spots_remaining": 1}], window=2)


def test_no_config_file_is_changed(tmp_path: Path):
    source = (repo_root() / "darkcomb" / "steer" / "stall.py").read_text(encoding="utf-8")
    assert "patch.toml" not in source
    assert "write_text" not in source
    assert "directed" not in source
    before = sorted(path.name for path in tmp_path.iterdir())
    stalled(_chunks(1, 1, 1, 1))
    assert sorted(path.name for path in tmp_path.iterdir()) == before
    assert "\u2014" not in source and "\u2013" not in source
