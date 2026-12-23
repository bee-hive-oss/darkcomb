"""Savannah parser. Samples are inline. No network and no git."""

import json

from darkcomb import private_corpus, repo_root
from darkcomb.cli import build_parser
from darkcomb.history.cmd import source_names
from darkcomb.history_savannah.savannah import SCHEMA, fetch_text, run, scrub

SPOTS = [
    {
        "file": "src/pch.c",
        "line": 4,
        "kind": "line",
        "function": "next_intuit_at",
        "branch": None,
    },
    {
        "file": "src/pch.c",
        "line": 9,
        "kind": "line",
        "function": "another_hunk",
        "branch": None,
    },
    {
        "file": "src/util.c",
        "line": 2,
        "kind": "line",
        "function": "copy_file",
        "branch": None,
    },
]

PAGE = """
<html><title>GNU patch - Bugs: Browse Items [Savannah]</title>
<table class='box'>
<tr>
<td><a href="?1">#1</a></td>
<td>next_intuit_at loops in pch.c</td>
<td>Pat Example &lt;pat@example.com&gt;</td>
<td></td>
<td>2014-12-20</td>
</tr>
<tr>
<td><a href="?2">#2</a></td>
<td>please update the package</td>
<td></td>
<td></td>
<td>2014-12-21</td>
</tr>
</table>
</html>
"""


def _root(tmp_path):
    directory = tmp_path / "results" / "patch"
    directory.mkdir(parents=True)
    payload = {"spots": SPOTS}
    (directory / "c-dark-spots.json").write_text(json.dumps(payload), encoding="utf-8")
    return tmp_path


def _read(tmp_path):
    path = tmp_path / "results" / "patch" / "history-savannah.json"
    return json.loads(path.read_text(encoding="utf-8"))


def test_timeout_writes_unreachable_and_exits_zero(tmp_path):
    def fetch(url, timeout=10, opener=None):
        del url, timeout, opener
        raise TimeoutError("timed out")

    assert run(_root(tmp_path), "patch", fetch=fetch) == 0
    document = _read(tmp_path)
    assert document["status"] == "unreachable"
    assert document["reports"] == []
    assert document["schema"] == SCHEMA
    assert len(document["spots"]) == len(SPOTS)
    assert all(spot["reported"] is False for spot in document["spots"])


def test_garbage_writes_unreachable_and_exits_zero(tmp_path):
    def fetch(url, timeout=10, opener=None):
        del url, timeout, opener
        return "this is garbage"

    assert run(_root(tmp_path), "patch", fetch=fetch) == 0
    document = _read(tmp_path)
    assert document["status"] == "unreachable"
    assert document["reports"] == []
    assert "@" not in json.dumps(document)


def test_matched_reports_store_subject_date_and_link_only(tmp_path):
    def fetch(url, timeout=10, opener=None):
        del url, timeout, opener
        return PAGE

    assert run(_root(tmp_path), "patch", fetch=fetch) == 0
    document = _read(tmp_path)
    stored = json.dumps(document)
    assert document["status"] == "ok"
    assert "pat@example.com" not in stored
    assert "Pat Example" not in stored
    assert len(document["reports"]) == 1
    report = document["reports"][0]
    assert set(report) == {"subject", "date", "link"}
    assert report["subject"] == "next_intuit_at loops in pch.c"
    assert report["date"] == "2014-12-20"
    assert report["link"] == "https://savannah.gnu.org/bugs/?1"
    by_line = {(spot["file"], spot["line"]): spot for spot in document["spots"]}
    assert by_line[("src/pch.c", 4)]["reported"] is True
    assert by_line[("src/pch.c", 9)]["reported"] is True
    assert by_line[("src/util.c", 2)]["reported"] is False


def test_fetch_text_reports_a_timeout():
    def opener(request, timeout):
        del request, timeout
        raise TimeoutError("timed out")

    try:
        fetch_text("https://savannah.gnu.org/bugs/?group=patch", opener=opener)
    except TimeoutError as exc:
        assert "timed out" in str(exc)
    else:
        raise AssertionError("timeout was ignored")


def test_scrub_drops_an_address_and_unicode_dashes():
    assert scrub("see pat@example.com today") == "see today"
    assert scrub("a \u2014 b \u2013 c") == "a - b - c"


def test_history_savannah_command_is_registered():
    assert source_names() == ["git"]
    args = build_parser().parse_args(["history-savannah", "patch"])
    assert args.target == "patch"
    assert callable(args.func)


def test_committed_history_matches_dark_spots():
    root = repo_root()
    path = root / "results" / "patch" / "history-savannah.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    # The dark-spot list moved to the private corpus (darkcomb #123).
    spots_path = private_corpus.locate(
        root / "results" / "patch" / "c-dark-spots.json",
        *(private_corpus.RESULTS / "c-dark-spots.json").parts,
    )
    if spots_path is None:
        summary = json.loads((root / "results" / "patch" / "c-coverage-summary.json").read_text())
        assert len(document["spots"]) == summary["dark_spots"]
        spots = {"spots": document["spots"]}
    else:
        spots = json.loads(spots_path.read_text())
    assert document["schema"] == SCHEMA
    assert document["target"] == "patch"
    assert document["source"] == "savannah"
    assert document["read_only"] is True
    assert document["status"] in {"ok", "unreachable"}
    blob = path.read_text(encoding="utf-8")
    assert "@" not in blob
    assert "\u2014" not in blob
    assert "\u2013" not in blob
    if document["status"] == "unreachable":
        assert document["reports"] == []
    assert len(document["spots"]) == len(spots["spots"])
    for raw, marked in zip(spots["spots"], document["spots"], strict=True):
        assert marked["file"] == raw["file"]
        assert marked["line"] == raw["line"]
        assert marked["kind"] == raw["kind"]
        assert marked["function"] == raw["function"]
        assert marked["branch"] == raw["branch"]
        assert marked["reported"] is bool(marked["links"])
    for report in document["reports"]:
        assert set(report) == {"subject", "date", "link"}
        assert report["link"].startswith("https://savannah.gnu.org/bugs/?")
        assert report["subject"]
        assert report["date"]
