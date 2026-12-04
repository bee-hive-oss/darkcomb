"""The heavy-command guard. No network and no git."""

import pytest

from darkcomb.guard import HEAVY_COMMANDS, require_actions


def _clear(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("DARKCOMB_ONE_OFF_PROOF", raising=False)


def test_heavy_commands_are_named():
    assert HEAVY_COMMANDS == ("coverage", "fuzz", "diff-run")


def test_actions_set_returns_quietly(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]):
    _clear(monkeypatch)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    require_actions("fuzz")
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_actions_unset_names_the_command(monkeypatch: pytest.MonkeyPatch):
    _clear(monkeypatch)
    with pytest.raises(SystemExit) as caught:
        require_actions("fuzz")
    message = str(caught.value)
    assert "fuzz" in message
    assert "GitHub Actions" in message


def test_escape_hatch_one_prints_one_warning(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    _clear(monkeypatch)
    monkeypatch.setenv("DARKCOMB_ONE_OFF_PROOF", "1")
    require_actions("coverage")
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "warning: coverage is running as a one-off proof\n"


def test_escape_hatch_zero_does_not_count(monkeypatch: pytest.MonkeyPatch):
    _clear(monkeypatch)
    monkeypatch.setenv("DARKCOMB_ONE_OFF_PROOF", "0")
    with pytest.raises(SystemExit) as caught:
        require_actions("diff-run")
    assert "diff-run" in str(caught.value)


def test_escape_hatch_true_does_not_count(monkeypatch: pytest.MonkeyPatch):
    _clear(monkeypatch)
    monkeypatch.setenv("DARKCOMB_ONE_OFF_PROOF", "true")
    with pytest.raises(SystemExit) as caught:
        require_actions("fuzz")
    assert "fuzz" in str(caught.value)
