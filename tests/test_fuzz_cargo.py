"""cargo-fuzz helpers. Samples are inline. No network, no git, and no cargo."""

import json
from pathlib import Path

import pytest

from darkcomb.cli import build_parser
from darkcomb.fuzz.cargo_fuzz import (
    cargo_command,
    fuzz_target_names,
    patch_rs_commit,
    prepare_commands,
    resolve_fuzz_target,
    run,
    write_run_json,
)
from darkcomb.fuzz.cmd import engine_names

COMMIT = "0123456789abcdef0123456789abcdef01234567"


def test_cargo_fuzz_engine_is_discovered_and_the_guard_runs_first(
    monkeypatch: pytest.MonkeyPatch,
):
    names = engine_names()
    assert "cargo-fuzz" in names
    assert "afl" in names
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("DARKCOMB_ONE_OFF_PROOF", raising=False)

    def boom(name):
        raise AssertionError(f"engine module ran: {name}")

    monkeypatch.setattr("darkcomb.fuzz.cmd.engine_module", boom)
    args = build_parser().parse_args(
        ["fuzz", "patch", "--engine", "cargo-fuzz", "--no-seeds", "--out", "out"]
    )
    with pytest.raises(SystemExit) as caught:
        args.func(args)
    assert "fuzz" in str(caught.value)
    assert "GitHub Actions" in str(caught.value)

    def ran(*_args, **_kwargs):
        raise AssertionError("work ran before the guard")

    monkeypatch.setattr("darkcomb.fuzz.cargo_fuzz.load_target", ran)
    monkeypatch.setattr("darkcomb.fuzz.cargo_fuzz.subprocess.run", ran)
    with pytest.raises(SystemExit) as direct:
        run(Path("/none"), "patch", None)
    assert "GitHub Actions" in str(direct.value)


def test_command_checks_out_the_recorded_commit_and_writes_crashes(tmp_path: Path):
    assert patch_rs_commit({"patch_rs_commit": COMMIT}) == COMMIT
    with pytest.raises(ValueError, match="not recorded"):
        patch_rs_commit({})
    with pytest.raises(ValueError, match="not recorded"):
        patch_rs_commit({"patch_rs_commit": "b7c3311"})
    commands = prepare_commands("/src/patch-rs", "out/patch-rs", COMMIT, False)
    assert commands == [
        ["git", "clone", "--no-checkout", "/src/patch-rs", "out/patch-rs"],
        ["git", "-C", "out/patch-rs", "checkout", "--detach", COMMIT],
    ]
    again = prepare_commands("/src/patch-rs", "out/patch-rs", COMMIT, True)
    assert again == [["git", "-C", "out/patch-rs", "checkout", "--detach", COMMIT]]
    assert "origin" not in " ".join(commands[0])
    names = fuzz_target_names(
        ["fuzz/fuzz_targets/parse.rs", "fuzz/fuzz_targets/lib.rs", "notes.txt"]
    )
    assert names == ["parse"]
    assert resolve_fuzz_target(None, names) == "parse"
    assert resolve_fuzz_target("apply", []) == "apply"
    with pytest.raises(SystemExit, match="not recorded"):
        resolve_fuzz_target(None, [])
    with pytest.raises(SystemExit, match="not recorded"):
        resolve_fuzz_target("", ["parse", "apply"])
    argv = cargo_command("parse", "seeds", "out/crashes", 3600, 10)
    assert argv == [
        "cargo",
        "+nightly",
        "fuzz",
        "run",
        "parse",
        "--",
        "-max_total_time=3600",
        "-timeout=10",
        "-rss_limit_mb=0",
        "-artifact_prefix=out/crashes/",
        "seeds",
    ]
    assert "\u2014" not in " ".join(argv)
    write_run_json(tmp_path / "run.json", COMMIT)
    document = json.loads((tmp_path / "run.json").read_text(encoding="utf-8"))
    assert document == {"engine": "cargo-fuzz", "patch_rs_commit": COMMIT}
