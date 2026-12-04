"""The darkcomb command prints a target and discovers later subcommands."""

import importlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from darkcomb.cli import discover_registers, main


def test_targets_show_prints_the_parsed_patch_config(capsys: pytest.CaptureFixture[str]):
    assert main(["targets", "show", "patch"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["name"] == "patch"
    assert printed["gnu_version"] == "2.8.1"
    assert printed["fuzz"]["libfuzzer_hook"] == "hooks/patch_parse.c"
    assert printed["run"]["chunk_minutes"] == 60


def test_unknown_target_names_the_target(capsys: pytest.CaptureFixture[str]):
    assert main(["targets", "show", "no-such"]) == 1
    err = capsys.readouterr().err
    assert "no-such" in err


def test_only_a_package_that_defines_register_is_kept(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    package = tmp_path / "darkcomb"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "skip.txt").write_text("nope", encoding="utf-8")
    plain = package / "notes"
    plain.mkdir()
    (plain / "__init__.py").write_text("VALUE = 1\n", encoding="utf-8")
    extra = package / "extra"
    extra.mkdir()
    (extra / "__init__.py").write_text("", encoding="utf-8")
    calls: list[object] = []

    def fake_import(name: str):
        if name == "darkcomb.notes":
            return SimpleNamespace(VALUE=1)
        if name == "darkcomb.extra":
            def register(subparsers: object) -> None:
                calls.append(subparsers)
            return SimpleNamespace(register=register)
        raise AssertionError(name)

    monkeypatch.setattr(importlib, "import_module", fake_import)
    found = discover_registers(package)
    assert len(found) == 1
    found[0]("subparsers")
    assert calls == ["subparsers"]
