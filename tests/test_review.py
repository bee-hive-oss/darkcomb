"""Review gate. Samples are inline. No network and no mail."""

from pathlib import Path

import pytest

from darkcomb.review.decisions import is_released, record

REPORT = "GNU patch crashes\nRust port exits 0\n"


def test_no_decision_is_not_released(tmp_path: Path):
    path = tmp_path / "decisions.json"
    assert is_released(path, "fp-1", REPORT) is False
    assert not path.exists()


def test_send_then_edit_and_send_then_changed_text(tmp_path: Path):
    path = tmp_path / "decisions.json"
    record(path, "fp-1", REPORT, "send", "2026-12-04T00:00:00Z")
    assert is_released(path, "fp-1", REPORT) is True
    record(path, "fp-1", REPORT, "edit", "2026-12-04T01:00:00Z")
    assert is_released(path, "fp-1", REPORT) is False
    record(path, "fp-2", REPORT, "send", "2026-12-04T02:00:00Z")
    assert is_released(path, "fp-2", REPORT) is True
    assert is_released(path, "fp-2", REPORT + " ") is False
    record(path, "fp-3", REPORT, "drop", "2026-12-04T03:00:00Z")
    assert is_released(path, "fp-3", REPORT) is False


def test_a_bad_decision_word_raises_and_import_creates_no_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / "decisions.json"
    with pytest.raises(ValueError, match="unknown decision"):
        record(path, "fp-1", REPORT, "approve", "2026-12-04T00:00:00Z")
    assert not path.exists()
    monkeypatch.chdir(tmp_path)
    assert list(tmp_path.iterdir()) == []
