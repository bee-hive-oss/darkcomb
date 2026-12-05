"""Crash triage and the ticket filer. Fake replays and inline bytes: no network,
no process, no git, and no real Forgejo."""

import io
import json
import re
from pathlib import Path

import pytest

from darkcomb import repo_root
from darkcomb.crashes.file_tickets import file_drafts
from darkcomb.crashes.triage import (
    Outcome,
    classify,
    load_index,
    save_index,
    triage,
    write_drafts,
)
from darkcomb.findings.fingerprint import empty_document, fingerprint

OVERFLOW = Outcome("asan:heap-buffer-overflow", "pch_swap pch.c:77", "#0 pch_swap pch.c:77")
INT_WRAP = Outcome("ubsan:signed integer overflow", "inp.c:42", "")


def _fake_run(data: bytes):
    if b"BOOM" in data:
        return OVERFLOW
    if b"WRAP" in data:
        return INT_WRAP
    return None


class _Api:
    """Records every call. A POST hands out issue number 7."""

    def __init__(self):
        self.calls = []

    def __call__(self, method, path, payload=None):
        self.calls.append((method, path))
        if method == "POST":
            return {"number": 7}
        return []


def _two_drafts():
    index = empty_document("patch")
    inputs = [("crashes/a", b"xxBOOMyy"), ("crashes/b", b"WRAP and junk")]
    return index, triage(inputs, _fake_run, index)


def test_same_fingerprint_yields_one_draft():
    index = empty_document("patch")
    inputs = [("crashes/a", b"xxBOOMyy"), ("hangs/b", b"zzzBOOM\n1"), ("crashes/c", b"fine")]
    drafts = triage(inputs, _fake_run, index)
    assert len(drafts) == 1
    assert drafts[0]["fingerprint"] == fingerprint(OVERFLOW.location, OVERFLOW.failure_type)
    assert drafts[0]["repro"] == b"BOOM"
    assert [item["count"] for item in index["findings"]] == [2]
    again = triage(inputs, _fake_run, index)
    assert again == []
    assert [item["count"] for item in index["findings"]] == [4]
    assert classify(0, "", False) is None
    assert classify(0, "", True).failure_type == "timeout"


def test_distinct_crash_yields_a_second_draft():
    index, drafts = _two_drafts()
    assert len(drafts) == 2
    assert len({draft["fingerprint"] for draft in drafts}) == 2
    kinds = {draft["failure_type"] for draft in drafts}
    assert kinds == {OVERFLOW.failure_type, INT_WRAP.failure_type}
    assert len(index["findings"]) == 2
    hang = triage([("hangs/h", b"slow")], lambda data: Outcome("timeout", None, ""), index)
    assert len(hang) == 1
    assert hang[0]["location"].startswith("hang:")


def test_draft_includes_minimized_repro_and_does_not_file(tmp_path: Path):
    _index, drafts = _two_drafts()
    body = next(d for d in drafts if d["repro"] == b"BOOM")["body"]
    headings = ["## Goal", "## Stack on", "## Needs", "## Scope", "## Proof", "## Done when"]
    positions = [body.index(heading) for heading in headings]
    assert positions == sorted(positions)
    assert "\nNeeds: none\n" in body
    assert not re.search(r"^allowed files:", body, re.IGNORECASE | re.MULTILINE)
    assert not re.search(r"^allows:", body, re.IGNORECASE | re.MULTILINE)
    assert "```\nBOOM\n```" in body
    assert "[fp:" in drafts[0]["title"]
    assert "\u2014" not in body and "\u2013" not in body
    write_drafts(drafts, tmp_path / "drafts")
    stems = sorted(path.name for path in (tmp_path / "drafts").iterdir())
    assert len(stems) == 4
    assert any(name.endswith(".repro") for name in stems)
    assert not (tmp_path / "index.json").exists()
    with pytest.raises(SystemExit):
        write_drafts(drafts, repo_root() / "results" / "crash-drafts")
    with pytest.raises(SystemExit):
        save_index(repo_root() / "results" / "crash-index.json", empty_document("patch"))


def test_dry_run_filer_prints_and_does_not_open(tmp_path: Path):
    index, drafts = _two_drafts()
    index_path = tmp_path / "index.json"
    save_index(index_path, index)
    before = index_path.read_text(encoding="utf-8")
    api = _Api()
    out = io.StringIO()
    file_drafts(drafts, index_path, "bryan/darkcomb", api, do_file=False, out=out)
    assert drafts[0]["title"] in out.getvalue()
    assert "would open on bryan/darkcomb" in out.getvalue()
    assert api.calls == []
    assert index_path.read_text(encoding="utf-8") == before
    opened = file_drafts(drafts[:1], index_path, "bryan/darkcomb", api, do_file=True, out=out)
    assert opened == [7]
    assert [call[0] for call in api.calls].count("POST") == 1
    assert load_index(index_path)["findings"][0].get("issue") == 7 or any(
        item.get("issue") == 7 for item in load_index(index_path)["findings"]
    )
    again = file_drafts(drafts[:1], index_path, "bryan/darkcomb", api, do_file=True, out=out)
    assert again == []
    assert [call[0] for call in api.calls].count("POST") == 1
    assert json.loads(index_path.read_text(encoding="utf-8"))["schema"] == "darkcomb.findings.v1"
