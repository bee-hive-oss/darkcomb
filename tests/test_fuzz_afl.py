"""AFL++ helpers. Samples are inline. No network, no git, and no afl-fuzz."""

from pathlib import Path

import pytest

from darkcomb import repo_root
from darkcomb.cli import build_parser
from darkcomb.fuzz.afl import (
    afl_command,
    chunk_minutes,
    classify_names,
    program_args,
    resolve_seeds,
    write_empty_seed,
)
from darkcomb.fuzz.cmd import engine_names

PIN = "0f7b43c7ea450c5d3e9eaf8301177628bc0171d580b2bd6a72822409767144ff"


def test_fuzz_engine_is_discovered_and_refuses_outside_actions(monkeypatch: pytest.MonkeyPatch):
    assert "afl" in engine_names()
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("DARKCOMB_ONE_OFF_PROOF", raising=False)

    def boom(name):
        raise AssertionError(f"engine module ran: {name}")

    monkeypatch.setattr("darkcomb.fuzz.cmd.engine_module", boom)
    args = build_parser().parse_args(
        ["fuzz", "patch", "--engine", "afl", "--no-seeds", "--out", "out"]
    )
    with pytest.raises(SystemExit) as caught:
        args.func(args)
    message = str(caught.value)
    assert "fuzz" in message
    assert "GitHub Actions" in message


def test_afl_command_feeds_stdin_for_one_chunk():
    argv = afl_command(
        "/opt/gnu/patch-2.8.1/bin/patch",
        "seeds",
        "out/afl",
        chunk_minutes(None, {"run": {"chunk_minutes": 60}}),
        program_args(["{binary}", "-p0"]),
    )
    assert argv == [
        "afl-fuzz",
        "-i",
        "seeds",
        "-o",
        "out/afl",
        "-V",
        "3600",
        "-m",
        "none",
        "--",
        "/opt/gnu/patch-2.8.1/bin/patch",
        "-p0",
    ]
    assert "@@" not in argv
    assert chunk_minutes(5, {"run": {"chunk_minutes": 60}}) == 5


def test_no_seeds_is_one_empty_input(tmp_path: Path):
    folder = write_empty_seed(tmp_path / "seeds")
    files = sorted(folder.iterdir())
    assert [path.name for path in files] == ["empty"]
    assert files[0].read_bytes() == b""
    assert resolve_seeds(None, True, tmp_path / "other") == tmp_path / "other"
    with pytest.raises(SystemExit) as caught:
        resolve_seeds("seeds", True, tmp_path / "bad")
    assert "--seeds" in str(caught.value)
    with pytest.raises(SystemExit) as missing:
        resolve_seeds(None, False, tmp_path / "missing")
    assert "--no-seeds" in str(missing.value)


def test_crash_listing_sorts_crash_hang_and_sanitizer():
    grouped = classify_names(
        [
            "default/crashes/id:000000,sig:11,src:000000,op:havoc",
            "default/hangs/id:000001,src:000000,op:havoc",
            "default/crashes/id:000002,sig:11,src:000001,asan",
            "default/crashes/README.txt",
            "default/crashes/id:000003,sig:11,ubsan",
        ]
    )
    assert grouped == {
        "crash": ["default/crashes/id:000000,sig:11,src:000000,op:havoc"],
        "hang": ["default/hangs/id:000001,src:000000,op:havoc"],
        "sanitizer": [
            "default/crashes/id:000002,sig:11,src:000001,asan",
            "default/crashes/id:000003,sig:11,ubsan",
        ],
    }


def test_image_reuses_the_coverage_pin_and_has_no_tokens():
    root = repo_root()
    image = (root / "containers" / "Containerfile.gnu-patch-fuzz").read_text(encoding="utf-8")
    script = (root / "containers" / "gnu-patch-fuzz.sh").read_text(encoding="utf-8")
    coverage = (root / "containers" / "gnu-patch-coverage.sh").read_text(encoding="utf-8")
    assert PIN in coverage
    assert PIN in image
    assert PIN in script
    assert "ftpmirror.gnu.org/gnu/patch/patch-" in image
    assert "PATCH_VERSION=2.8.1" in image
    assert "ftpmirror.gnu.org/gnu/patch/patch-${VERSION}.tar.gz" in script
    assert "VERSION=2.8.1" in script
    assert "FROM docker.io/library/debian:trixie-slim" in image
    assert "network=none" in image
    assert "network=none" in script
    blob = (image + script).lower()
    assert "github_token" not in blob
    assert "password" not in blob
    assert "afl-fuzz" in script
    assert "-m none" in script
    assert "-p0" in script
    assert "\u2014" not in image and "\u2013" not in image
    assert "\u2014" not in script and "\u2013" not in script
