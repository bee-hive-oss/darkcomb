"""Git history mapping. Samples are inline. This file does not run git."""

import json
from pathlib import Path

from darkcomb.history.cmd import source_names
from darkcomb.history.git_history import (
    apply_unified,
    changed_lines,
    is_fix,
    map_commits,
    require_public_fetch_url,
)

DELETE = """\
diff --git a/src/patch.c b/src/patch.c
--- a/src/patch.c
+++ b/src/patch.c
@@ -1173,3 +1172,0 @@ locate_hunk
-    if (!pat_lines)
-	return first_guess;
-
"""

REPLACE = """\
diff --git a/src/pch.c b/src/pch.c
--- a/src/pch.c
+++ b/src/pch.c
@@ -784 +784 @@ intuit_diff_type
-	  first_command_line >= 0 &&
+	  first_command_line >= 0 && first_ed_command_letter &&
"""

SAFE = """\
diff --git a/src/safe.c b/src/safe.c
--- a/src/safe.c
+++ b/src/safe.c
@@ -555,1 +555,4 @@ safe_xstat
-    return -1;
+    if (result < 0)
+        return -1;
+    return result;
+
"""

IMPORT = """\
diff --git a/src/a.c b/src/a.c
--- /dev/null
+++ b/src/a.c
@@ -0,0 +1,3 @@
+one
+two
+three
"""

CRASH = """\
diff --git a/src/a.c b/src/a.c
--- a/src/a.c
+++ b/src/a.c
@@ -2 +2 @@
-two
+TWO
"""

HANG = """\
diff --git a/src/a.c b/src/a.c
--- a/src/a.c
+++ b/src/a.c
@@ -1,1 +0,0 @@
-one
"""

RENAME = """\
diff --git a/src/a.c b/src/a.c
--- a/src/a.c
+++ b/src/a.c
@@ -2 +2 @@
-three
+THREE
"""


def test_git_source_is_discovered_without_editing_the_command():
    assert source_names() == ["git"]


def test_fix_commits_are_the_ones_that_say_so():
    assert is_fix("infloop on null ranges", "")
    assert is_fix("Fix infinite loop when a dot follows a command", "")
    assert is_fix("Prevent creation of out-of-tree files", "CVE-2026-115207")
    assert is_fix("Add a comment", "no behavior change") is False


def test_three_hand_picked_fixes_map_to_the_right_lines():
    assert changed_lines(DELETE) == [
        {"file": "src/patch.c", "removed": [1173, 1174, 1175], "added": []}
    ]
    assert changed_lines(REPLACE) == [
        {"file": "src/pch.c", "removed": [784], "added": [784]}
    ]
    assert changed_lines(SAFE) == [
        {"file": "src/safe.c", "removed": [555], "added": [555, 556, 557, 558]}
    ]


def test_a_replaced_line_keeps_its_id_and_a_fix_marks_it():
    touched: dict[int, list[str]] = {}
    counter = {"n": 1}

    def fresh() -> int:
        token = counter["n"]
        counter["n"] += 1
        return token

    tokens = apply_unified([], "@@ -0,0 +1,3 @@\n+a\n+b\n+c\n", None, touched, fresh)
    assert tokens == [1, 2, 3]
    tokens = apply_unified(
        tokens,
        "@@ -2 +2 @@\n-b\n+B\n",
        "fix1",
        touched,
        fresh,
    )
    assert tokens == [1, 2, 3]
    assert touched[2] == ["fix1"]
    assert 1 not in touched and 3 not in touched


def test_inline_history_marks_only_fix_commits():
    spots = [
        {"file": "src/a.c", "line": 1, "kind": "line", "function": "main", "branch": None},
        {"file": "src/a.c", "line": 2, "kind": "line", "function": "main", "branch": None},
        {"file": "src/a.c", "line": 3, "kind": "branch", "function": "main", "branch": 0},
    ]
    parsed = [
        {"commit": "c1", "subject": "Import the file", "body": "", "diff": IMPORT},
        {"commit": "c2", "subject": "Fix the crash on line two", "body": "", "diff": CRASH},
        {"commit": "c3", "subject": "Fix the hang by dropping line one", "body": "", "diff": HANG},
        {"commit": "c4", "subject": "Rename a word", "body": "", "diff": RENAME},
    ]
    document = map_commits(
        parsed,
        ["c1", "c2", "c3", "c4"],
        release="v1",
        release_commit="c2",
        head="c4",
        spots=spots,
        read_release=lambda name: "one\nTWO\nthree\n" if name == "src/a.c" else "",
    )
    assert document["read_only"] is True
    assert document["schema"] == "darkcomb.history-git.v1"
    by_line = {spot["line"]: spot for spot in document["spots"]}
    assert by_line[1]["touched_by_fix"] is True
    assert by_line[2]["touched_by_fix"] is True
    assert by_line[3]["touched_by_fix"] is False
    assert by_line[3]["commits"] == []
    subjects = [fix["subject"] for fix in document["fixes"]]
    assert subjects == [
        "Fix the crash on line two",
        "Fix the hang by dropping line one",
    ]
    crash = document["fixes"][0]
    assert crash["changes"] == [{"file": "src/a.c", "removed": [2], "added": [2]}]
    assert json.dumps(document)


def test_a_push_url_that_is_not_public_is_refused():
    try:
        require_public_fetch_url("git@example:patch.git")
    except SystemExit as exc:
        assert "not a public clone" in str(exc)
    else:
        raise AssertionError("private url was accepted")
    require_public_fetch_url("https://example/patch.git")


def test_recorded_history_keeps_the_three_hand_picked_fixes():
    path = Path(__file__).resolve().parents[1] / "results" / "patch" / "history-git.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    by_commit = {fix["commit"]: fix for fix in document["fixes"]}
    expected = {
        "faba04ef4f2b410257f76c1b9dc85e350929c4b9": (
            "src/patch.c",
            [1173, 1174, 1175],
            [],
        ),
        "82f3911cb9e2e4c0d36c9d646f0fe0b3e0b412e4": ("src/pch.c", [784], [784]),
        "e4add5e5e093f0f44a146ab2fe970e2a2d5b96c4": (
            "src/safe.c",
            [555],
            [555, 556, 557, 558],
        ),
    }
    for commit, (file_name, removed, added) in expected.items():
        changes = [row for row in by_commit[commit]["changes"] if row["file"] == file_name]
        assert changes == [{"file": file_name, "removed": removed, "added": added}]
    assert document["read_only"] is True
    assert all("touched_by_fix" in spot and "commits" in spot for spot in document["spots"])
