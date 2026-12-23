"""CVE parsers. Samples are inline. No network and no git."""

import json

from darkcomb import private_corpus, repo_root
from darkcomb.cli import build_parser
from darkcomb.history.cmd import source_names
from darkcomb.history_cve.cve import (
    NVD_URL,
    OSV_URL,
    SCHEMA,
    SOURCE_ORDER,
    collect,
    fetch_text,
    scrub,
)

COMMIT = "a" * 40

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
]

HISTORY = [
    {**SPOTS[0], "commits": [COMMIT]},
    {**SPOTS[1], "commits": []},
    {**SPOTS[2], "commits": []},
]

NVD = json.dumps(
    {
        "totalResults": 3,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2018-6952",
                    "published": "2018-02-13T07:29:00.000",
                    "sourceIdentifier": "secalert@redhat.com",
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": "Double free in another_hunk.",
                        }
                    ],
                    "references": [{"url": "https://example.invalid/skip"}],
                }
            },
            {
                "cve": {
                    "id": "CVE-2014-0001",
                    "published": "2014-01-02T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "A crash."}],
                    "references": [
                        {
                            "url": (
                                "https://git.savannah.gnu.org/cgit/patch.git/commit/?id="
                                + COMMIT
                            )
                        }
                    ],
                }
            },
            {
                "cve": {
                    "id": "CVE-2000-0001",
                    "published": "2000-01-01T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Unrelated note."}],
                    "references": [],
                }
            },
        ],
    }
)

OSV = json.dumps(
    {
        "vulns": [
            {
                "id": "DEBIAN-CVE-2019-13636",
                "published": "2019-07-17T00:00:00Z",
                "upstream": ["CVE-2019-13636"],
                "details": "symlinks in safe.c, contact pat@example.com",
                "references": [],
            },
            {
                "id": "DLA-1348-1",
                "published": "2018-04-16T00:00:00Z",
                "details": "advisory mentions pch.c",
                "references": [],
            },
        ]
    }
)


def _fetch(pages):
    def fetch(url: str, data: str | None = None) -> str:
        del data
        if url in pages:
            value = pages[url]
            if isinstance(value, BaseException):
                raise value
            return value
        raise TimeoutError(url)

    return fetch


def _pages():
    return {NVD_URL: NVD, OSV_URL: OSV}


def test_records_keep_cve_id_date_source_and_link_only():
    document = collect(SPOTS, HISTORY, _fetch(_pages()))
    stored = json.dumps(document)
    assert "secalert@redhat.com" not in stored
    assert "pat@example.com" not in stored
    assert "sourceIdentifier" not in stored
    assert "DLA-1348-1" not in stored
    assert "CVE-2000-0001" not in stored
    assert [item["status"] for item in document["sources"]] == ["ok", "ok"]
    by_id = {(item["source"], item["cve"]): item for item in document["records"]}
    assert set(by_id) == {
        ("nvd", "CVE-2018-6952"),
        ("nvd", "CVE-2014-0001"),
        ("osv", "CVE-2019-13636"),
    }
    for record in document["records"]:
        assert set(record) == {"cve", "date", "source", "link"}
        assert record["link"].startswith("https://")
    assert by_id[("nvd", "CVE-2018-6952")]["link"].endswith("CVE-2018-6952")
    assert "DEBIAN-CVE-2019-13636" in by_id[("osv", "CVE-2019-13636")]["link"]
    assert "@" not in stored
    by_line = {(spot["file"], spot["line"]): spot for spot in document["spots"]}
    commit_spot = by_line[("src/pch.c", 4)]
    assert commit_spot["security_reported"] is True
    assert any("CVE-2014-0001" in link for link in commit_spot["links"])
    named = by_line[("src/pch.c", 9)]
    assert named["security_reported"] is True
    assert named["links"] == ["https://nvd.nist.gov/vuln/detail/CVE-2018-6952"]
    # A file name keeps the record. It does not mark every spot in that file.
    assert by_line[("src/safe.c", 3)]["security_reported"] is False


def test_unreachable_source_does_not_stop_the_other():
    pages = _pages()
    pages[NVD_URL] = TimeoutError("timed out")
    pages[OSV_URL] = OSV
    document = collect(SPOTS, HISTORY, _fetch(pages))
    status = {item["name"]: item["status"] for item in document["sources"]}
    assert status == {"nvd": "unreachable", "osv": "ok"}
    assert [item["cve"] for item in document["records"]] == ["CVE-2019-13636"]
    assert document["schema"] == SCHEMA
    assert document["read_only"] is True

    pages[NVD_URL] = "this is garbage"
    document = collect(SPOTS, HISTORY, _fetch(pages))
    status = {item["name"]: item["status"] for item in document["sources"]}
    assert status["nvd"] == "unreachable"
    assert status["osv"] == "ok"
    assert document["records"][0]["source"] == "osv"


def test_fetch_text_reports_a_timeout():
    def opener(request, timeout):
        del request, timeout
        raise TimeoutError("timed out")

    try:
        fetch_text("https://services.nvd.nist.gov/rest/json/cves/2.0", opener=opener)
    except TimeoutError as exc:
        assert "timed out" in str(exc)
    else:
        raise AssertionError("timeout was ignored")


def test_scrub_drops_an_address_and_unicode_dashes():
    assert scrub("see pat@example.com today") == "see today"
    assert scrub("a \u2014 b \u2013 c") == "a - b - c"


def test_history_cve_command_is_registered():
    assert source_names() == ["git"]
    args = build_parser().parse_args(["history-cve", "patch"])
    assert args.target == "patch"
    assert callable(args.func)


def test_committed_history_matches_dark_spots():
    root = repo_root()
    path = root / "results" / "patch" / "history-cve.json"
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
    assert document["source"] == "cve"
    assert document["read_only"] is True
    assert [item["name"] for item in document["sources"]] == list(SOURCE_ORDER)
    assert len(document["spots"]) == len(spots["spots"])
    blob = path.read_text(encoding="utf-8")
    assert "@" not in blob
    assert "\u2014" not in blob
    assert "\u2013" not in blob
    ids = {item["cve"] for item in document["records"]}
    assert "CVE-2018-6952" in ids
    for raw, marked in zip(spots["spots"], document["spots"], strict=True):
        assert marked["file"] == raw["file"]
        assert marked["line"] == raw["line"]
        assert marked["kind"] == raw["kind"]
        assert marked["function"] == raw["function"]
        assert marked["branch"] == raw["branch"]
        assert marked["security_reported"] is bool(marked["links"])
    for record in document["records"]:
        assert set(record) == {"cve", "date", "source", "link"}
        assert record["source"] in SOURCE_ORDER
        assert record["cve"].startswith("CVE-")
        assert record["link"].startswith("https://")
        assert record["date"]
