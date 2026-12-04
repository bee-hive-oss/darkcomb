"""Generator scores. Samples are inline. No network and no git."""

import json
from pathlib import Path

from darkcomb.scoring.generators import score, write_score


def _labels(document: dict) -> dict[str, str]:
    return {row["generator"]: row["label"] for row in document["generators"]}


def test_rates_are_per_hour_and_zero_minutes_are_not_enough_data(tmp_path: Path):
    runs = [
        {"generator": "patch", "minutes": 30, "new_edges": 15, "findings": 3},
        {"generator": "patch", "minutes": 30, "new_edges": 15, "findings": 3},
        {"generator": "ed", "minutes": 0, "new_edges": 9, "findings": 9},
        {"generator": "bare"},
    ]
    document = score(runs)
    by_name = {row["generator"]: row for row in document["generators"]}
    assert by_name["patch"]["new_edges_per_hour"] == 30
    assert by_name["patch"]["findings_per_hour"] == 6
    assert by_name["patch"]["label"] == "keep"
    assert by_name["ed"]["label"] == "not enough data"
    assert by_name["ed"]["new_edges_per_hour"] is None
    assert by_name["bare"]["label"] == "not enough data"
    sibling = tmp_path / "keep.txt"
    sibling.write_text("stay", encoding="utf-8")
    written = write_score(tmp_path / "out" / "scores.json", runs)
    assert written == document
    saved = json.loads((tmp_path / "out" / "scores.json").read_text(encoding="utf-8"))
    assert saved == document
    assert sibling.read_text(encoding="utf-8") == "stay"
    assert list((tmp_path / "out").iterdir()) == [tmp_path / "out" / "scores.json"]


def test_each_label_is_reachable_and_nothing_is_removed(tmp_path: Path):
    document = score(
        [
            {"generator": "keep", "minutes": 60, "new_edges": 60, "findings": 0},
            {"generator": "refine", "minutes": 60, "new_edges": 0, "findings": 0},
            {"generator": "retire", "minutes": 600, "new_edges": 0, "findings": 0},
            {"generator": "empty", "minutes": None, "new_edges": 1, "findings": 1},
        ]
    )
    assert _labels(document) == {
        "keep": "keep",
        "refine": "refine",
        "retire": "retire_candidate",
        "empty": "not enough data",
    }
    low = score(
        [{"generator": "slow", "minutes": 120, "new_edges": 1, "findings": 0}],
        keep_edges_per_hour=10,
        keep_findings_per_hour=1,
    )
    assert low["generators"][0]["label"] == "refine"
    assert low["generators"][0]["new_edges_per_hour"] == 0.5
    untouched = tmp_path / "runs.json"
    untouched.write_text("[]", encoding="utf-8")
    write_score(tmp_path / "scores.json", [{"generator": "keep", "minutes": 60, "new_edges": 1, "findings": 0}])
    assert untouched.read_text(encoding="utf-8") == "[]"
