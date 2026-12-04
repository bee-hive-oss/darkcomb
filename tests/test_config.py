"""Target configs match the design draft and bad fields are named."""

from pathlib import Path

import pytest

from darkcomb import repo_root
from darkcomb.config import ConfigError, load_config, load_target, validate

ROOT = repo_root()
DRAFT_TOP = {
    "name": "patch",
    "gnu_version": "2.8.1",
    "gnu_binary": "/opt/gnu/patch-2.8.1/bin/patch",
    "port_binary": "/opt/ports/patch-rs/target/release/patch",
    "test_suite": "tests/run_gnu_testsuite.sh",
    "timeout_seconds": 10,
    "invoke": ["{binary}", "-p0"],
    "input": "stdin",
}
DRAFT_FUZZ = {
    "afl": True,
    "libfuzzer_hook": "hooks/patch_parse.c",
    "cargo_fuzz": True,
    "generator": "generators/patch.py",
    "no_seed_side_run": True,
    "directed": False,
}


def test_patch_target_matches_the_design_draft():
    loaded = load_target(ROOT, "patch")
    for key, value in DRAFT_TOP.items():
        assert loaded[key] == value
    assert loaded["fuzz"] == DRAFT_FUZZ
    assert loaded["run"] == {"chunk_minutes": 60}


def _patch_text() -> str:
    return (ROOT / "targets" / "patch.toml").read_text(encoding="utf-8")


def test_misspelled_field_is_refused_by_name(tmp_path: Path):
    path = tmp_path / "patch.toml"
    path.write_text(_patch_text().replace("gnu_version", "gnu_verson"), encoding="utf-8")
    with pytest.raises(ConfigError) as caught:
        load_config(path)
    assert caught.value.field == "gnu_verson"
    assert "gnu_verson" in str(caught.value)


def test_unknown_nested_field_is_named(tmp_path: Path):
    path = tmp_path / "patch.toml"
    text = _patch_text().replace(
        "directed = false",
        "directed = false\ntypos = true",
    )
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError) as caught:
        load_config(path)
    assert caught.value.field == "fuzz.typos"


def test_missing_field_is_named():
    data = load_target(ROOT, "patch")
    del data["timeout_seconds"]
    with pytest.raises(ConfigError) as caught:
        validate(data)
    assert caught.value.field == "timeout_seconds"


def test_bad_type_is_named():
    data = load_target(ROOT, "patch")
    data["timeout_seconds"] = "10"
    with pytest.raises(ConfigError) as caught:
        validate(data)
    assert caught.value.field == "timeout_seconds"
