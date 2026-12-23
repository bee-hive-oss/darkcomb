"""Distro tracker parsers. Samples are inline. No network and no git."""

import json

from darkcomb import private_corpus, repo_root
from darkcomb.cli import build_parser
from darkcomb.history.cmd import source_names
from darkcomb.history_distro.distro import (
    INDEX,
    SCHEMA,
    TRACKER_ORDER,
    collect,
    fetch_text,
    scrub,
)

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
        "file": "src/safe.c",
        "line": 3,
        "kind": "line",
        "function": "safe_open",
        "branch": None,
    },
    {
        "file": "src/util.c",
        "line": 2,
        "kind": "branch",
        "function": "say",
        "branch": 1,
    },
]

DEBIAN = """
<TITLE>Bugs in package patch -- Debian Bug report logs</TITLE>
<div class="shortbugstatus">
  <a href="bugreport.cgi?bug=1">#1</a>
  <a href="bugreport.cgi?bug=1">next_intuit_at loops in pch.c</a>
  <div id="extra_status_1" class="shortbugstatusextra">
  <span>Reported by: Pat Example &lt;pat@example.com&gt;</span>
  <span>Date: Sat, 20 Dec 2014 13:48:01 UTC;</span>
  </div>
</div>
<div class="shortbugstatus">
  <a href="bugreport.cgi?bug=2">#2</a>
  <a href="bugreport.cgi?bug=2">please update the package</a>
  <div id="extra_status_2" class="shortbugstatusextra">
  <span>Date: Sun, 21 Dec 2014 00:00:00 UTC;</span>
  </div>
</div>
"""

UBUNTU = json.dumps(
    {
        "total_size": 1,
        "entries": [
            {
                "title": 'Bug #5 in patch (Ubuntu): "crash in another_hunk"',
                "date_created": "2010-09-06T04:23:29+00:00",
                "web_link": "https://bugs.launchpad.net/bugs/5",
                "self_link": "https://api.launchpad.net/1.0/bugs/5",
                "owner_link": "https://api.launchpad.net/1.0/~pat",
            }
        ],
    }
)

FEDORA = json.dumps(
    {
        "total_matches": 1,
        "bugs": [
            {
                "id": 9,
                "summary": "safe.c open fails, see pat@example.com",
                "creation_time": "2004-08-11T09:50:21Z",
                "creator": "pat@example.com",
            }
        ],
    }
)

REDHAT = json.dumps(
    {
        "total_matches": 2,
        "bugs": [
            {
                "id": 3,
                "summary": "Fedora only inp.c note",
                "creation_time": "2001-01-01T00:00:00Z",
                "product": "Fedora",
            },
            {
                "id": 4,
                "summary": "pch.c:4 breaks under load",
                "creation_time": "2002-01-01T00:00:00Z",
                "product": "Red Hat Enterprise Linux 5",
            },
        ],
    }
)


def _fetch(pages):
    def fetch(url: str) -> str:
        if url in pages:
            value = pages[url]
            if isinstance(value, BaseException):
                raise value
            return value
        return ""

    return fetch


def _pages():
    return {
        INDEX["debian"]: DEBIAN,
        INDEX["ubuntu"]: UBUNTU,
        INDEX["fedora"]: FEDORA,
        INDEX["redhat"]: REDHAT,
    }


def test_matched_reports_store_four_fields_and_no_personal_data():
    document = collect(SPOTS, _fetch(_pages()))
    stored = json.dumps(document)
    assert "pat@example.com" not in stored
    assert "Pat Example" not in stored
    assert "~pat" not in stored
    assert "creator" not in stored
    assert [item["status"] for item in document["trackers"]] == ["ok"] * 4
    subjects = {(item["tracker"], item["subject"]) for item in document["reports"]}
    assert ("debian", "next_intuit_at loops in pch.c") in subjects
    assert ("ubuntu", "crash in another_hunk") in subjects
    assert ("redhat", "pch.c:4 breaks under load") in subjects
    assert all("please update" not in item["subject"] for item in document["reports"])
    assert all("Fedora only" not in item["subject"] for item in document["reports"])
    fedora = [item for item in document["reports"] if item["tracker"] == "fedora"]
    assert len(fedora) == 1
    assert fedora[0]["subject"] == "safe.c open fails, see"
    assert "@" not in fedora[0]["subject"]
    for report in document["reports"]:
        assert set(report) == {"subject", "date", "tracker", "link"}
        assert report["link"].startswith("https://")
    by_line = {(spot["file"], spot["line"]): spot for spot in document["spots"]}
    named = by_line[("src/pch.c", 4)]
    assert named["reported"] is True
    assert any("bug=1" in link for link in named["links"])
    assert any("id=4" in link for link in named["links"])
    other = by_line[("src/pch.c", 9)]
    assert other["reported"] is True
    assert other["links"] == ["https://bugs.launchpad.net/bugs/5"]
    # A file name keeps the report. It does not mark every spot in that file.
    assert by_line[("src/safe.c", 3)]["reported"] is False
    assert by_line[("src/util.c", 2)]["reported"] is False


def test_unreachable_tracker_does_not_stop_the_others():
    pages = _pages()
    pages[INDEX["ubuntu"]] = TimeoutError("timed out")
    pages[INDEX["fedora"]] = "this is garbage"
    document = collect(SPOTS, _fetch(pages))
    status = {item["name"]: item["status"] for item in document["trackers"]}
    assert status == {
        "debian": "ok",
        "ubuntu": "unreachable",
        "fedora": "unreachable",
        "redhat": "ok",
    }
    trackers = {item["tracker"] for item in document["reports"]}
    assert trackers == {"debian", "redhat"}
    assert document["schema"] == SCHEMA
    assert document["read_only"] is True


def test_fetch_text_reports_a_timeout():
    def opener(request, timeout):
        del request, timeout
        raise TimeoutError("timed out")

    try:
        fetch_text("https://bugs.debian.org/cgi-bin/pkgreport.cgi?pkg=patch", opener=opener)
    except TimeoutError as exc:
        assert "timed out" in str(exc)
    else:
        raise AssertionError("timeout was ignored")


def test_scrub_drops_an_address_and_unicode_dashes():
    assert scrub("see pat@example.com today") == "see today"
    assert scrub("a \u2014 b \u2013 c") == "a - b - c"


def test_history_distro_command_is_registered():
    assert source_names() == ["git"]
    args = build_parser().parse_args(["history-distro", "patch"])
    assert args.target == "patch"
    assert callable(args.func)


def test_committed_history_matches_dark_spots():
    root = repo_root()
    path = root / "results" / "patch" / "history-distro.json"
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
    assert document["source"] == "distro"
    assert document["read_only"] is True
    assert [item["name"] for item in document["trackers"]] == list(TRACKER_ORDER)
    assert len(document["spots"]) == len(spots["spots"])
    blob = path.read_text(encoding="utf-8")
    assert "@" not in blob
    assert "\u2014" not in blob
    assert "\u2013" not in blob
    for raw, marked in zip(spots["spots"], document["spots"], strict=True):
        assert marked["file"] == raw["file"]
        assert marked["line"] == raw["line"]
        assert marked["kind"] == raw["kind"]
        assert marked["function"] == raw["function"]
        assert marked["branch"] == raw["branch"]
        assert marked["reported"] is bool(marked["links"])
    for report in document["reports"]:
        assert set(report) == {"subject", "date", "tracker", "link"}
        assert report["tracker"] in TRACKER_ORDER
        assert report["link"].startswith("https://")
        assert report["subject"]
        assert report["date"]
