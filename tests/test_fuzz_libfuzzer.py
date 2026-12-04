"""libFuzzer helpers. Samples are inline. No network, no git, and no clang."""

from pathlib import Path

import pytest

from darkcomb import repo_root
from darkcomb.cli import build_parser
from darkcomb.fuzz.cmd import engine_names
from darkcomb.fuzz.libfuzzer import compile_command, run, run_command, timeout_seconds


def test_libfuzzer_engine_is_discovered_and_refuses_outside_actions(
    monkeypatch: pytest.MonkeyPatch,
):
    names = engine_names()
    assert "libfuzzer" in names
    assert "afl" in names
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("DARKCOMB_ONE_OFF_PROOF", raising=False)

    def boom(name):
        raise AssertionError(f"engine module ran: {name}")

    monkeypatch.setattr("darkcomb.fuzz.cmd.engine_module", boom)
    args = build_parser().parse_args(
        ["fuzz", "patch", "--engine", "libfuzzer", "--no-seeds", "--out", "out"]
    )
    with pytest.raises(SystemExit) as caught:
        args.func(args)
    message = str(caught.value)
    assert "fuzz" in message
    assert "GitHub Actions" in message

    def ran(*_args, **_kwargs):
        raise AssertionError("work ran before the guard")

    monkeypatch.setattr("darkcomb.fuzz.libfuzzer.load_target", ran)
    monkeypatch.setattr("darkcomb.fuzz.libfuzzer.subprocess.run", ran)
    with pytest.raises(SystemExit) as direct:
        run(Path("/none"), "patch", None)
    assert "GitHub Actions" in str(direct.value)


def test_compile_and_run_commands_use_sanitizers_and_a_time_cap():
    argv = compile_command(
        "clang",
        "hooks/patch_parse.c",
        "/opt/src/patch-2.8.1",
        "out/patch-parse-fuzzer",
    )
    assert argv[:4] == [
        "clang",
        "-fsanitize=fuzzer,address,undefined",
        "-O1",
        "-g",
    ]
    assert "-Dmain=unused_patch_main" in argv
    assert "hooks/patch_parse.c" in argv
    assert "/opt/src/patch-2.8.1/src/pch.c" in argv
    assert "/opt/src/patch-2.8.1/lib/libpatch.a" in argv
    assert "afl-clang-fast" not in argv
    assert "@@" not in argv
    run_argv = run_command(
        "out/patch-parse-fuzzer",
        "seeds",
        "out/crashes",
        3600,
        timeout_seconds({"timeout_seconds": 10}),
    )
    assert run_argv == [
        "out/patch-parse-fuzzer",
        "-max_total_time=3600",
        "-timeout=10",
        "-rss_limit_mb=0",
        "-artifact_prefix=out/crashes/",
        "seeds",
    ]


def test_hook_stays_inside_a_temp_dir_and_the_script_has_no_tokens():
    root = repo_root()
    hook = (root / "hooks" / "patch_parse.c").read_text(encoding="utf-8")
    script = (root / "containers" / "gnu-patch-libfuzzer.sh").read_text(encoding="utf-8")
    assert "LLVMFuzzerTestOneInput" in hook
    assert "mkdtemp" in hook
    assert "/tmp/darkcomb-parse-" in hook
    assert "open_patch_file" in hook
    assert "there_is_another_patch" in hook
    assert "another_hunk" in hook
    assert 'strcmp (entry->d_name, "..")' in hook
    assert "http://" not in hook
    assert "curl" not in script
    assert "git push" not in script
    assert "network=none" in script
    assert "-fsanitize=fuzzer,address,undefined" in script
    assert "-Dmain=unused_patch_main" in script
    assert "-max_total_time=" in script
    assert "-artifact_prefix=" in script
    assert "Containerfile.gnu-patch-fuzz" in script
    blob = (hook + script).lower()
    assert "github_token" not in blob
    assert "password" not in blob
    assert "\u2014" not in blob and "\u2013" not in blob
