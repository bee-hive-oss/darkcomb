"""Upstream draft. Samples are inline. No network and no mail."""

import pytest

from darkcomb import repo_root
from darkcomb.draft_upstream.upstream_report import LISTS, render_email, render_tracker

FINDING = {
    "class": "GNU bug",
    "tool": "patch",
    "checks": {"ready_for_report": True},
    "gnu_version": "2.8.1",
    "summary": "A huge hunk crashes the parser.",
    "reproducer": "@@ -1000000,1 +1000000,1 @@\n-a\n+b\n",
    "expected": "a non-zero exit and no crash",
    "actual": "AddressSanitizer abort",
    "sanitizer": "heap-buffer-overflow src/pch.c:784",
}


def test_both_renderings_start_with_the_draft_line():
    email = render_email(FINDING)
    tracker = render_tracker(FINDING)
    draft = "DRAFT, NOT SENT. A person must review this first."
    assert email.startswith(draft + "\n")
    assert tracker.startswith(draft + "\n")
    assert email.splitlines()[1] == f"To: {LISTS['patch']}"
    assert email.splitlines()[2] == "Subject: patch: A huge hunk crashes the parser."
    assert "To:" not in tracker
    assert "Tracker: Savannah patch" in tracker
    for text in (email, tracker):
        assert "GNU release tested: 2.8.1" in text
        assert FINDING["reproducer"] in text
        assert "Expected: a non-zero exit and no crash" in text
        assert "What happened: AddressSanitizer abort" in text
        assert "heap-buffer-overflow src/pch.c:784" in text
        assert "\u2014" not in text and "\u2013" not in text
    assert LISTS == {"patch": "bug-patch@gnu.org"}


def test_refusals_and_a_tool_outside_the_table():
    port = dict(FINDING)
    port["class"] = "port bug"
    with pytest.raises(ValueError, match="not a GNU bug"):
        render_email(port)
    with pytest.raises(ValueError, match="not a GNU bug"):
        render_tracker(port)
    failed = dict(FINDING)
    failed["checks"] = {"ready_for_report": False}
    with pytest.raises(ValueError, match="did not pass"):
        render_email(failed)
    missing = dict(FINDING)
    del missing["checks"]
    with pytest.raises(ValueError, match="did not pass"):
        render_tracker(missing)
    other = dict(FINDING)
    other["tool"] = "ed"
    with pytest.raises(ValueError, match="no bug list"):
        render_email(other)
    with pytest.raises(ValueError, match="no bug list"):
        render_tracker(other)


def test_the_module_imports_no_network_mail_or_process():
    source = (repo_root() / "darkcomb" / "draft_upstream" / "upstream_report.py").read_text(
        encoding="utf-8"
    )
    for banned in ("subprocess", "socket", "smtplib", "urllib", "http", "requests", "ftplib", "Popen"):
        assert banned not in source
    assert "bug-patch@gnu.org" in source
    assert source.count("bug-patch@gnu.org") == 1
