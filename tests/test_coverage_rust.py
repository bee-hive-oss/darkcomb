"""The Rust coverage parser, using a tiny llvm-cov document written inline."""

import json

from darkcomb.coverage.cmd import side_names
from darkcomb.coverage.rust_side import (
    _gap,
    demangle_rust,
    parse_llvm_cov,
)
from darkcomb.coverage.shape import make_spot, spot_document, summary_document

SAMPLE = {
    "data": [
        {
            "files": [
                {
                    "filename": "/build/patch-rs/src/main.rs",
                    "segments": [
                        [1, 1, 1, True, True, False],
                        [2, 8, 1, True, True, False],
                        [2, 13, 0, False, False, False],
                        [3, 9, 0, True, True, False],
                        [3, 10, 0, False, False, False],
                    ],
                    "branches": [
                        [2, 8, 2, 13, 1, 0, 0, 0, 4],
                        # A second instantiation of the same decision stays one branch.
                        [2, 8, 2, 13, 0, 0, 0, 0, 4],
                    ],
                    "summary": {
                        "lines": {"count": 3, "covered": 2, "percent": 66.666},
                        "branches": {"count": 2, "covered": 1, "notcovered": 1, "percent": 50},
                    },
                }
            ],
            "functions": [
                {
                    "name": "_RNvCs8XHSNABCSRc_8tiny_cov6choose",
                    "filenames": ["/build/patch-rs/src/main.rs"],
                    "regions": [
                        [1, 1, 1, 20, 1, 0, 0, 0],
                        [2, 8, 2, 13, 1, 0, 0, 0],
                        [3, 9, 3, 10, 0, 0, 0, 0],
                    ],
                }
            ],
            "totals": {
                "lines": {"count": 3, "covered": 2, "percent": 66.666},
                "branches": {"count": 2, "covered": 1, "notcovered": 1, "percent": 50},
            },
        }
    ],
    "type": "llvm.coverage.json.export",
}


def test_rust_side_is_discovered_without_editing_the_command():
    assert "rust" in side_names()
    assert "c" in side_names()


def test_demangle_rust_v0_path():
    assert demangle_rust("_RNvCs8XHSNABCSRc_8tiny_cov6choose") == "tiny_cov::choose"
    assert demangle_rust("plain") == "plain"


def test_unrun_line_and_false_arm_are_dark_spots():
    spots, counts = parse_llvm_cov(SAMPLE)
    assert counts == {
        "lines_hit": 2,
        "lines_found": 3,
        "branches_hit": 1,
        "branches_found": 2,
    }
    document = spot_document("patch", "rust", spots)
    assert document["schema"] == "darkcomb.dark-spots.v1"
    for spot in document["spots"]:
        assert {"file", "line", "kind"} <= set(spot)
    assert document["spots"] == [
        make_spot(file="src/main.rs", line=2, kind="branch", function="tiny_cov::choose", branch=1),
        make_spot(file="src/main.rs", line=3, kind="line", function="tiny_cov::choose", branch=None),
    ]


def test_gap_names_the_scoreboard_when_the_run_differs():
    gap = _gap(7, 10, 1, 2, commit="b7c3311", rustc="rustc 1.102.0-nightly", suite="47/49")
    assert "80.8" in gap and "68.4" in gap
    assert "b7c3311" in gap
    document = summary_document(
        target="patch",
        side="rust",
        lines_hit=7,
        lines_found=10,
        branches_hit=1,
        branches_found=2,
        scoreboard_lines=80.8,
        scoreboard_branches=68.4,
        dark_spots=2,
        extra={"patch_rs_commit": "b7c3311f406a54b65c8eb95c48916f5902f84374"},
        gap=gap,
    )
    assert document["matches_scoreboard"] is False
    assert document["patch_rs_commit"].startswith("b7c3311")
    assert json.loads(json.dumps(document))["side"] == "rust"
