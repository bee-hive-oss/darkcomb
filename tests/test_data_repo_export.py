"""Data repo export. Samples are inline. No network and no git."""

import argparse
from pathlib import Path

import pytest

from darkcomb.data_repo import register
from darkcomb.data_repo.export import export_results


def test_export_copies_confirmed_only_and_keeps_source(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    target = "patch"
    staging = root / "results" / target
    reproducers = staging / "reproducers"
    reproducers.mkdir(parents=True)
    summary = '{"schema": "darkcomb.coverage-summary.v1", "dark_spots": 2}\n'
    (staging / "c-coverage-summary.json").write_text(summary, encoding="utf-8")
    (staging / "rust-coverage-summary.json").write_text("{}\n", encoding="utf-8")
    (staging / "findings.json").write_text('{"findings": []}\n', encoding="utf-8")
    confirmed_fp = "ab" * 32
    other_fp = "cd" * 32
    (reproducers / confirmed_fp).write_bytes(b"minimized")
    (reproducers / other_fp).write_bytes(b"leave-me")
    confirmed = tmp_path / "confirmed.txt"
    confirmed.write_text(f"{confirmed_fp}\n\n", encoding="utf-8")
    dest = tmp_path / "datarepo"
    dest.mkdir()
    (dest / "NOTES").write_text("keep\n", encoding="utf-8")

    export_results(root, target, dest, confirmed)

    coverage = dest / target / "coverage"
    assert (coverage / "c-coverage-summary.json").read_text(encoding="utf-8") == summary
    assert (coverage / "rust-coverage-summary.json").read_text(encoding="utf-8") == "{}\n"
    assert not (coverage / "findings.json").exists()
    assert (dest / target / "reproducers" / confirmed_fp).read_bytes() == b"minimized"
    assert not (dest / target / "reproducers" / other_fp).exists()
    assert (dest / "NOTES").read_text(encoding="utf-8") == "keep\n"
    assert (staging / "c-coverage-summary.json").read_text(encoding="utf-8") == summary
    assert (staging / "findings.json").read_text(encoding="utf-8") == '{"findings": []}\n'
    assert (reproducers / confirmed_fp).read_bytes() == b"minimized"
    assert (reproducers / other_fp).read_bytes() == b"leave-me"

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    register(sub)
    args = parser.parse_args(
        ["data-repo", "export", target, "--to", str(dest), "--confirmed", str(confirmed)]
    )
    assert args.target == target
    assert args.to == str(dest)
    assert args.confirmed == str(confirmed)


def test_a_path_with_dotdot_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    staging = root / "results" / "patch"
    staging.mkdir(parents=True)
    summary = staging / "c-coverage-summary.json"
    summary.write_text("{}\n", encoding="utf-8")
    confirmed = tmp_path / "confirmed.txt"
    confirmed.write_text("", encoding="utf-8")
    dest = tmp_path / "datarepo"
    dest.mkdir()
    names = sorted(path.name for path in tmp_path.iterdir())

    with pytest.raises(SystemExit, match="refusing path"):
        export_results(root, "patch", dest / ".." / "outside", confirmed)
    with pytest.raises(SystemExit, match="refusing target"):
        export_results(root, "..", dest, confirmed)
    with pytest.raises(SystemExit, match="refusing path"):
        export_results(root, "patch", dest, tmp_path / ".." / "confirmed.txt")

    assert summary.read_text(encoding="utf-8") == "{}\n"
    assert not (tmp_path / "outside").exists()
    assert names == sorted(path.name for path in tmp_path.iterdir())
