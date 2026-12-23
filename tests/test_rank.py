"""Ranking rules. The samples are inline and do not use the network or git."""

import json
import re
from collections import Counter

from darkcomb import private_corpus, repo_root
from darkcomb.cli import build_parser
from darkcomb.rank.rank import _rank_side, line_marks, rank_spot
from darkcomb.rank.report import render


def test_never_reported_outranks_history_and_not_chased():
    assert rank_spot(chased="", fixed=False, reported=False) == (
        1,
        "untested and never reported",
    )
    fixed_only = rank_spot(chased="", fixed=True, reported=False)
    reported_only = rank_spot(chased="", fixed=False, reported=True)
    both = rank_spot(chased="", fixed=True, reported=True)
    assert fixed_only[0] == reported_only[0] == both[0] == 2
    assert "fix commit" in fixed_only[1]
    assert "bug-patch" in reported_only[1]
    assert "fix commit" in both[1] and "bug-patch" in both[1]
    # A chased class stays rank 3 even when history also names the line.
    assert rank_spot(chased="out-of-memory", fixed=True, reported=True) == (
        3,
        "out of memory, not chased",
    )
    assert rank_spot(chased="other-system", fixed=True, reported=True) == (
        3,
        "other system, not chased",
    )


def test_platform_regions_and_oom_lines():
    lines = [
        "int unix_only;",
        "#if HAVE_SETMODE_DOS",
        "int dos_body;",
        "#else",
        "int unix_else;",
        "#endif",
        "#ifndef HAVE_SETMODE_DOS",
        "int unix_body;",
        "#else",
        "int dos_else;",
        "#endif",
        "#if HAVE_SETMODE_DOS",
        "#if defined(FOO)",
        "int inside;",
        "#else",
        "int inside_else;",
        "#endif",
        "#endif",
        "xalloc_die();",
        "#if HAVE_SETMODE_DOS",
        "  xalloc_die();",
        "#endif",
    ]
    marks = line_marks("\n".join(lines) + "\n")
    assert marks.get(1) is None
    assert marks[3] == "other-system"
    assert marks.get(5) is None
    assert marks.get(8) is None
    assert marks[10] == "other-system"
    assert marks[14] == "other-system"
    assert marks[16] == "other-system"
    assert marks[19] == "out-of-memory"
    assert marks[21] == "out-of-memory"


def test_every_ranked_spot_has_a_rank_and_a_reason():
    spots = [
        {"file": "src/a.c", "line": 1, "kind": "line", "function": "never", "branch": None},
        {"file": "src/a.c", "line": 2, "kind": "line", "function": "fixed", "branch": None},
        {"file": "src/a.c", "line": 3, "kind": "branch", "function": "oom", "branch": 1},
    ]
    ranked = _rank_side(
        spots,
        "c",
        {"src/a.c": {3: "out-of-memory"}},
        {("src/a.c", 2, "line", None)},
        set(),
    )
    assert [spot["rank"] for spot in ranked] == [1, 2, 3]
    assert all(spot["reason"] and spot["side"] == "c" for spot in ranked)
    assert ranked[2]["branch"] == 1


def test_report_copies_the_coverage_summary_totals():
    c_summary = {
        "gnu_version": "2.8.1",
        "lines": {"percent": 76.1, "hit": 3088, "found": 4058},
        "branches": {"percent": 64.9, "hit": 2184, "found": 3363},
        "dark_spots": 2149,
    }
    rust_summary = {
        "patch_rs_commit": "b7c3311f406a54b65c8eb95c48916f5902f84374",
        "lines": {"percent": 80.6, "hit": 4921, "found": 6104},
        "branches": {"percent": 68.2, "hit": 1779, "found": 2610},
        "dark_spots": 1972,
    }
    ranked = {
        "spots": [
            {
                "side": "c",
                "file": "src/util.c",
                "line": 9,
                "kind": "line",
                "branch": None,
                "rank": 1,
                "reason": "untested and never reported",
            },
            {
                "side": "c",
                "file": "src/util.c",
                "line": 10,
                "kind": "branch",
                "branch": 0,
                "rank": 1,
                "reason": "untested and never reported",
            },
        ]
    }
    text = render(c_summary, rust_summary, {1: 2, 2: 0, 3: 0}, ranked)
    assert "76.1% (3088 of 4058)" in text
    assert "64.9% (2184 of 3363)" in text
    assert "2149 dark spots." in text
    assert "80.6% (4921 of 6104)" in text
    assert "68.2% (1779 of 2610)" in text
    assert "1972 dark spots." in text
    assert "`b7c3311f406a`" in text
    assert "c src/util.c:9 line - untested and never reported" in text
    assert "c src/util.c:10 branch 0 - untested and never reported" in text
    assert "branch branch" not in text
    assert "\u2014" not in text
    assert "\u2013" not in text


def test_rank_command_is_registered():
    args = build_parser().parse_args(["rank", "patch"])
    assert args.target == "patch"
    assert callable(args.func)


def test_committed_report_totals_match_the_coverage_summaries():
    root = repo_root()
    results = root / "results" / "patch"
    c_summary = json.loads((results / "c-coverage-summary.json").read_text(encoding="utf-8"))
    rust_summary = json.loads(
        (results / "rust-coverage-summary.json").read_text(encoding="utf-8")
    )
    report = (results / "REPORT.md").read_text(encoding="utf-8")
    # ranked.json moved to the private corpus (darkcomb #123).
    ranked_path = private_corpus.locate(
        results / "ranked.json", *(private_corpus.RESULTS / "ranked.json").parts
    )
    if ranked_path is not None:
        ranked = json.loads(ranked_path.read_text(encoding="utf-8"))
        spots = ranked["spots"]
        assert ranked["schema"] == "darkcomb.ranked.v1"
        assert ranked["target"] == "patch"
        assert len(spots) == c_summary["dark_spots"] + rust_summary["dark_spots"]
        assert sum(spot["side"] == "c" for spot in spots) == c_summary["dark_spots"]
        assert sum(spot["side"] == "rust" for spot in spots) == rust_summary["dark_spots"]
        assert all(spot["rank"] in (1, 2, 3) and spot["reason"] for spot in spots)
        ranks = sorted(Counter(spot["rank"] for spot in spots).items())
    else:
        ranks = [
            (int(rank), int(count))
            for rank, count in re.findall(r"^- Rank (\d+): (\d+)$", report, re.MULTILINE)
        ]
        assert [rank for rank, _ in ranks] == [1, 2, 3]
        assert sum(count for _, count in ranks) == (
            c_summary["dark_spots"] + rust_summary["dark_spots"]
        )
    assert "\u2014" not in report and "\u2013" not in report
    for block, label in (
        (c_summary["lines"], "lines"),
        (c_summary["branches"], "branches"),
        (rust_summary["lines"], "lines"),
        (rust_summary["branches"], "branches"),
    ):
        assert f"{block['percent']}% ({block['hit']} of {block['found']})" in report, label
    assert f"{c_summary['dark_spots']} dark spots." in report
    assert f"{rust_summary['dark_spots']} dark spots." in report
    for rank, count in ranks:
        assert f"- Rank {rank}: {count}" in report
