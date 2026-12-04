"""The C coverage parser, using a tiny gcov document written inline."""

import json

from darkcomb.coverage.c_side import _gap, _parse_lcov_summary
from darkcomb.coverage.shape import (
    close_to,
    make_spot,
    parse_gcov_document,
    percent,
    spot_document,
    summary_document,
)

SAMPLE = {
    "files": [
        {
            "file": "/build/src/a.c",
            "lines": [
                {
                    "line_number": 2,
                    "function_name": "main",
                    "count": 1,
                    "branches": [
                        {"count": 0},
                        {"count": 4},
                    ],
                },
                {
                    "line_number": 3,
                    "function_name": "main",
                    "count": 0,
                    "branches": [],
                },
            ],
        }
    ]
}


def test_unrun_line_and_branch_are_dark_spots():
    spots, counts = parse_gcov_document(SAMPLE)
    assert counts == {
        "lines_hit": 1,
        "lines_found": 2,
        "branches_hit": 1,
        "branches_found": 2,
    }
    document = spot_document("patch", "c", spots)
    assert document["schema"] == "darkcomb.dark-spots.v1"
    for spot in document["spots"]:
        assert {"file", "line", "kind"} <= set(spot)
    assert document["spots"] == [
        make_spot(file="src/a.c", line=2, kind="branch", function="main", branch=0),
        make_spot(file="src/a.c", line=3, kind="line", function="main", branch=None),
    ]


def test_percent_is_one_decimal():
    assert percent(764, 1000) == 76.4
    assert percent(653, 1000) == 65.3
    assert close_to(76.4, 76.4)


def test_summary_records_a_gap_when_the_scoreboard_differs():
    text = "lines......: 70.0% (7 of 10 lines)\nbranches...: 50.0% (1 of 2 branches)\n"
    assert _parse_lcov_summary(text) == ((7, 10), (1, 2))
    gap = _gap(7, 10, 1, 2, text)
    assert "76.4" in gap and "65.3" in gap
    document = summary_document(
        target="patch",
        side="c",
        lines_hit=7,
        lines_found=10,
        branches_hit=1,
        branches_found=2,
        scoreboard_lines=76.4,
        scoreboard_branches=65.3,
        dark_spots=1,
        gap=gap,
    )
    assert document["matches_scoreboard"] is False
    assert document["gap"]
    assert json.loads(json.dumps(document))["side"] == "c"


def test_summary_matches_when_the_percentages_agree():
    document = summary_document(
        target="patch",
        side="c",
        lines_hit=764,
        lines_found=1000,
        branches_hit=653,
        branches_found=1000,
        scoreboard_lines=76.4,
        scoreboard_branches=65.3,
        dark_spots=0,
        gap="unused",
    )
    assert document["matches_scoreboard"] is True
    assert document["gap"] is None
