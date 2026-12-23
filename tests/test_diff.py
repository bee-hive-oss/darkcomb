"""Differential classes. Samples are inline. The real binaries are not required."""

import stat
import time
from pathlib import Path

import pytest

from darkcomb import private_corpus, repo_root
from darkcomb.cli import build_parser
from darkcomb.diff.compare import load_divergences, suggest_class
from darkcomb.diff.runner import plan_input, run_folder

INPUTS = Path(__file__).resolve().parent / "inputs" / "patch"
INVOKE = {"invoke": ["{binary}", "-p0"], "input": "stdin"}


def _run(**overrides):
    base = {
        "timeout": False,
        "exit_code": 0,
        "stdout": b"",
        "stderr": b"",
        "files": {"f": b"1\n"},
    }
    base.update(overrides)
    return base


def _script(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _root(tmp: Path, gnu: Path, port: Path, divergences: str = "") -> Path:
    target = tmp / "targets"
    target.mkdir(parents=True)
    (target / "patch.toml").write_text(
        "\n".join(
            [
                'name = "patch"',
                'gnu_version = "2.8.1"',
                f'gnu_binary = "{gnu}"',
                f'port_binary = "{port}"',
                'test_suite = "tests/run_gnu_testsuite.sh"',
                "timeout_seconds = 10",
                'invoke = ["{binary}", "-p0"]',
                'input = "stdin"',
                "",
                "[fuzz]",
                "afl = true",
                'libfuzzer_hook = "hooks/patch_parse.c"',
                "cargo_fuzz = true",
                'generator = "generators/patch.py"',
                "no_seed_side_run = true",
                "directed = false",
                "",
                "[run]",
                "chunk_minutes = 60",
                "",
            ]
        ),
        encoding="utf-8",
    )
    if divergences:
        (target / "patch-divergences.toml").write_text(divergences, encoding="utf-8")
    return tmp


def _known_input(name: str) -> Path:
    """A moved known input: the private corpus copy, else the old public path (darkcomb #123)."""
    path = private_corpus.locate(INPUTS / name, *(private_corpus.INPUTS / name).parts)
    if path is None:
        pytest.skip("known inputs live in the private corpus checkout, which is not here")
    return path


def test_committed_inputs_plan_the_known_invocations():
    hang = plan_input(_known_input("issue-19-hang.diff"), INVOKE)
    assert hang.stdin_path is None
    assert hang.args[0] == "-i"
    assert hang.args[-1] == "f"
    assert hang.seeds == (("f", b"a\nb\nc\n"),)
    dry_path = _known_input("issue-75-dry-run.diff")
    dry = plan_input(dry_path, INVOKE)
    assert dry.args == ("--dry-run", "-p0")
    assert dry.stdin_path == dry_path
    assert dry.seeds == (("f", b"1\n"),)
    unified = dry_path
    assert unified.read_bytes().startswith(b"--- f\n")


def test_dry_run_is_approved_and_the_hang_is_not():
    root = repo_root()
    moved = root / "targets" / "patch-divergences.toml"
    if not moved.is_file() and private_corpus.find(*private_corpus.KNOWN.parts) is None:
        pytest.skip("approved divergences live in the private corpus checkout, which is not here")
    approved = load_divergences(root, "patch")
    assert "issue-75-dry-run.diff" in approved
    assert "issue-19-hang.diff" not in approved


def test_timeout_crash_and_approved_names_pick_the_class():
    hang = _run(timeout=True, exit_code=None)
    finished = _run(exit_code=2, stderr=b"nope\n")
    assert suggest_class("issue-19-hang.diff", hang, finished, {}) == "GNU bug"
    assert suggest_class("issue-19-hang.diff", finished, hang, {}) == "port bug"
    assert suggest_class("x.diff", _run(exit_code=-11), _run(), {}) == "GNU bug"
    assert suggest_class("x.diff", _run(), _run(exit_code=-11), {}) == "port bug"
    mismatched = (_run(exit_code=1, stdout=b"fail\n"), _run(exit_code=0, stdout=b"ok\n"))
    approved = {"issue-75-dry-run.diff": "kept"}
    assert suggest_class("issue-75-dry-run.diff", *mismatched, approved) == (
        "intended divergence"
    )
    assert suggest_class("other.diff", *mismatched, approved) == "port bug"
    same = _run()
    assert suggest_class("issue-75-dry-run.diff", same, dict(same), approved) == "agree"


def test_a_hang_is_reported_as_a_timeout(tmp_path: Path):
    gnu = _script(tmp_path, "gnu.sh", "sleep 30\n")
    port = _script(tmp_path, "port.sh", "exit 2\n")
    root = _root(tmp_path / "root", gnu, port)
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    hang_input = _known_input("issue-19-hang.diff")
    (inputs / "issue-19-hang.diff").write_bytes(hang_input.read_bytes())
    started = time.monotonic()
    report = run_folder(root, "patch", inputs, timeout=0.5)
    assert time.monotonic() - started < 5
    case = report["cases"][0]
    assert case["class"] == "GNU bug"
    assert case["confirmed"] is False
    assert case["gnu"]["timeout"] is True
    assert case["port"]["timeout"] is False
    assert "timeout" in case["differences"]
    assert case["gnu"]["argv"][1] == "-i"


def test_output_bytes_that_differ_are_a_port_bug_unless_approved(tmp_path: Path):
    gnu = _script(tmp_path, "gnu.sh", "printf 'aaa' > f\nexit 1\n")
    port = _script(tmp_path, "port.sh", "printf 'aab' > f\nexit 0\n")
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    (inputs / "issue-75-dry-run.diff").write_bytes(b"--- f\n+++ f\n@@ -1 +1 @@\n-1\n+2\n")
    (inputs / "issue-75-dry-run.args").write_text(
        'args = ["--dry-run", "-p0"]\nstdin = true\n\n[seed]\nf = "1\\n"\n',
        encoding="utf-8",
    )
    plain = _root(tmp_path / "plain", gnu, port)
    unlisted = run_folder(plain, "patch", inputs, timeout=2)
    assert unlisted["cases"][0]["class"] == "port bug"
    assert "files" in unlisted["cases"][0]["differences"]
    assert unlisted["cases"][0]["gnu"]["files"] != unlisted["cases"][0]["port"]["files"]
    listed = _root(
        tmp_path / "listed",
        gnu,
        port,
        '[[divergence]]\ninput = "issue-75-dry-run.diff"\nreason = "approved"\n',
    )
    approved = run_folder(listed, "patch", inputs, timeout=2)
    case = approved["cases"][0]
    assert case["class"] == "intended divergence"
    assert case["confirmed"] is True
    assert case["divergence_reason"] == "approved"
    assert case["port"]["timeout"] is False


def test_diff_command_is_registered():
    args = build_parser().parse_args(["diff", "patch", "tests/inputs/patch"])
    assert args.target == "patch"
    assert callable(args.func)
