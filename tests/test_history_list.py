"""Mailing-list matching. The sample messages are inline and name nobody."""

import json

from darkcomb.history.cmd import source_names
from darkcomb.history.mailing_list import mark_spots, scrub, select_reports, vocabulary

SOURCES = {
    "src/pch.c": "int\nnext_intuit_at (void)\n{\n  return 0;\n}\n",
    "src/patch.c": 'void\nusage (void)\n{\n  puts("  --dry-run  Do not actually change any files");\n}\n',
}

SPOTS = [
    {"file": "src/pch.c", "line": 4, "kind": "line", "function": "next_intuit_at", "branch": None},
    {"file": "src/pch.c", "line": 9, "kind": "line", "function": "another_call", "branch": None},
    {"file": "src/patch.c", "line": 4, "kind": "line", "function": "usage", "branch": None},
    {"file": "src/util.c", "line": 9, "kind": "branch", "function": "say", "branch": 1},
]


def _words():
    return vocabulary(SOURCES, SPOTS)


def test_list_module_keeps_the_git_command_discovery():
    # history/cmd.py is not edited here. Its discovered sources stay git.
    assert source_names() == ["git"]
    from darkcomb.history.mailing_list import run

    assert callable(run)


def test_hang_and_dry_run_reports_are_kept_and_linked():
    words = _words()
    messages = [
        {
            "subject": '[PATCH] pch.c: infinite loop on a normal command followed by "."',
            "date": "Sat, 7 Nov 2026 03:09:17 +0300",
            "body": "next_intuit_at loops.\nFrom: Reporter <reporter@example.com>\n",
            "link": "https://lists.gnu.org/archive/html/bug-patch/2026-11/msg00000.html",
        },
        {
            "subject": "patch --dry-run erroneously fails on multiple patches to the same file",
            "date": "Mon, 07 Sep 2026 19:02:53 +0900",
            "body": "See the earlier thread.\nContact: reporter@example.com\n",
            "link": "https://lists.gnu.org/archive/html/bug-patch/2026-09/msg00000.html",
        },
        {
            "subject": "Time to standardize the diff format?",
            "date": "Mon, 28 Sep 2026 18:32:31 +0200",
            "body": "A general note, with no source name.\n",
            "link": "https://lists.gnu.org/archive/html/bug-patch/2026-09/msg00001.html",
        },
    ]
    reports = select_reports(messages, words)
    links = [report["link"] for report in reports]
    assert links == [
        "https://lists.gnu.org/archive/html/bug-patch/2026-11/msg00000.html",
        "https://lists.gnu.org/archive/html/bug-patch/2026-09/msg00000.html",
    ]
    stored = json.dumps(reports)
    assert "reporter@example.com" not in stored
    assert "Reporter" not in stored
    for report in reports:
        assert set(report) == {"subject", "date", "link", "matches", "source_lines"}
    marked = mark_spots(SPOTS, reports, words)
    by_file = {spot["file"]: spot for spot in marked}
    pch = [spot for spot in marked if spot["file"] == "src/pch.c"]
    named = next(spot for spot in pch if spot["function"] == "next_intuit_at")
    other = next(spot for spot in pch if spot["function"] == "another_call")
    assert named["reported"] is True
    assert named["links"] == [
        "https://lists.gnu.org/archive/html/bug-patch/2026-11/msg00000.html"
    ]
    assert other["reported"] is False
    assert by_file["src/patch.c"]["reported"] is True
    assert "2026-09/msg00000.html" in by_file["src/patch.c"]["links"][0]
    assert by_file["src/util.c"]["reported"] is False
    assert by_file["src/util.c"]["links"] == []


def test_scrub_removes_an_address_from_a_subject():
    assert scrub("see me at reporter@example.com today") == "see me at today"
