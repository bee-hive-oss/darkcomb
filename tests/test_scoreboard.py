"""Scoreboard counts. The sample is inline. No network and no git."""

from pathlib import Path

import pytest

from darkcomb.cli import build_parser
from darkcomb.scoreboard.render import NOT_RECORDED, render


def _cell(text: str, item: str) -> str:
    for line in text.splitlines():
        if line.startswith(f"| {item} |"):
            return line.split("|")[2].strip()
    raise AssertionError(item)


def test_counts_match_the_sample():
    text = render(
        "patch",
        [{"side": "c", "dark_spots": 10}, {"side": "rust", "dark_spots": 3}],
        [
            {"class": "GNU bug", "status": "open"},
            {"class": "port bug", "status": "shipped"},
            {"class": "port bug", "status": "fixed"},
            {"class": "intended divergence", "status": "shipped"},
            {"class": "agree", "status": "open"},
        ],
    )
    assert text.startswith("# patch\n")
    assert _cell(text, "Dark spots remaining") == "13"
    assert _cell(text, "Bugs found") == "3"
    assert _cell(text, "Fixes shipped") == "1"
    assert NOT_RECORDED not in text


def test_missing_keys_print_not_recorded_and_never_zero():
    text = render(
        "patch",
        [{"side": "c"}],
        [{"location": "issue-19-hang.diff"}],
    )
    assert _cell(text, "Dark spots remaining") == NOT_RECORDED
    assert _cell(text, "Bugs found") == NOT_RECORDED
    assert _cell(text, "Fixes shipped") == NOT_RECORDED
    assert "| 0 |" not in text

    partial = render(
        "ed",
        [{"dark_spots": 4}],
        [{"class": "GNU bug"}, {"class": "port bug", "status": "shipped"}],
    )
    assert _cell(partial, "Dark spots remaining") == "4"
    assert _cell(partial, "Bugs found") == "2"
    assert _cell(partial, "Fixes shipped") == NOT_RECORDED

    empty = render("patch", [{"dark_spots": 0}], [])
    assert _cell(empty, "Dark spots remaining") == "0"
    assert _cell(empty, "Bugs found") == "0"
    assert _cell(empty, "Fixes shipped") == "0"


def test_command_refuses_to_write_scoreboard_md(tmp_path: Path):
    for name in ("SCOREBOARD.md", "nested/SCOREBOARD.md"):
        args = build_parser().parse_args(["scoreboard", "patch", "--out", str(tmp_path / name)])
        with pytest.raises(SystemExit) as caught:
            args.func(args)
        assert "SCOREBOARD.md" in str(caught.value)
        assert not (tmp_path / name).exists()


def test_command_writes_the_given_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = tmp_path / "repo"
    folder = root / "results" / "patch"
    folder.mkdir(parents=True)
    (folder / "c-coverage-summary.json").write_text('{"dark_spots": 2}', encoding="utf-8")
    (folder / "findings.json").write_text(
        '{"findings": [{"class": "GNU bug", "status": "shipped"}]}',
        encoding="utf-8",
    )
    monkeypatch.setattr("darkcomb.scoreboard.repo_root", lambda: root)
    out = tmp_path / "board.md"
    args = build_parser().parse_args(["scoreboard", "patch", "--out", str(out)])
    assert args.func(args) == 0
    text = out.read_text(encoding="utf-8")
    assert _cell(text, "Dark spots remaining") == "2"
    assert _cell(text, "Bugs found") == "1"
    assert _cell(text, "Fixes shipped") == "1"
    assert not (root / "SCOREBOARD.md").exists()
    assert "\u2014" not in text and "\u2013" not in text
