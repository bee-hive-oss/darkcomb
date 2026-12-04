"""The ed target loads through the existing loader. No network and no git."""

from pathlib import Path

import pytest

from darkcomb import repo_root
from darkcomb.config import ConfigError, load_config, load_target

ROOT = repo_root()


def test_ed_target_matches_the_draft():
    loaded = load_target(ROOT, "ed")
    assert loaded["name"] == "ed"
    assert loaded["gnu_version"] == "1.22.6"
    assert loaded["gnu_binary"] == "/opt/gnu/ed-1.22.6/bin/ed"
    assert loaded["port_binary"] == "/opt/ports/ed-rs/target/release/ed-rs"
    assert loaded["timeout_seconds"] == 10
    assert loaded["invoke"] == ["{binary}"]
    assert loaded["input"] == "stdin"
    assert loaded["fuzz"] == {
        "afl": True,
        "libfuzzer_hook": "hooks/ed_parse.c",
        "cargo_fuzz": True,
        "generator": "generators/ed.py",
        "no_seed_side_run": True,
        "directed": False,
    }
    assert loaded["run"] == {"chunk_minutes": 60}


def test_show_command_parses_ed():
    from darkcomb.cli import build_parser

    args = build_parser().parse_args(["targets", "show", "ed"])
    assert args.name == "ed"
    assert callable(args.func)


def test_misspelled_field_is_refused(tmp_path: Path):
    source = (ROOT / "targets" / "ed.toml").read_text(encoding="utf-8")
    path = tmp_path / "ed.toml"
    path.write_text(source.replace("gnu_version", "gnu_verson"), encoding="utf-8")
    with pytest.raises(ConfigError) as caught:
        load_config(path)
    assert caught.value.field == "gnu_verson"
    assert "gnu_verson" in str(caught.value)
