"""Report checks. The finding is an inline dict. No network and no git."""

from darkcomb.checks.chain import run_checks

NAMES = ["shrunk", "recheck", "known", "class", "gate"]


def _good(**overrides) -> dict:
    finding = {
        "reproducer_size": 4,
        "original_size": 4,
        "recheck": "still_fails",
        "known": False,
        "class": "GNU bug",
        "gate": "report",
    }
    finding.update(overrides)
    return finding


def _names(result: dict) -> list[str]:
    return [step["name"] for step in result["steps"]]


def test_every_step_passes_in_order():
    result = run_checks(_good(reproducer_size=2, original_size=4))
    assert result["ready_for_report"] is True
    assert _names(result) == NAMES
    assert all(step["passed"] is True and step["reason"] for step in result["steps"])
    assert "\u2014" not in result["steps"][0]["reason"]


def test_each_failure_stops_the_chain():
    cases = [
        ({"reproducer_size": 8, "original_size": 3}, "shrunk"),
        ({"recheck": "fixed_upstream"}, "recheck"),
        ({"recheck": "inconclusive"}, "recheck"),
        ({"known": True}, "known"),
        ({"class": "intended divergence"}, "class"),
        ({"gate": "do_not_report"}, "gate"),
    ]
    for overrides, failed in cases:
        result = run_checks(_good(**overrides))
        assert result["ready_for_report"] is False
        assert _names(result) == NAMES[: NAMES.index(failed) + 1]
        assert result["steps"][-1]["passed"] is False
        assert result["steps"][-1]["reason"] != "not recorded"
        assert all(step["passed"] is True for step in result["steps"][:-1])


def test_a_missing_key_is_not_recorded_and_is_not_guessed():
    for key, failed in (
        ("reproducer_size", "shrunk"),
        ("original_size", "shrunk"),
        ("recheck", "recheck"),
        ("known", "known"),
        ("class", "class"),
        ("gate", "gate"),
    ):
        finding = _good()
        del finding[key]
        result = run_checks(finding)
        assert result["ready_for_report"] is False
        assert result["steps"][-1]["name"] == failed
        assert result["steps"][-1]["reason"] == "not recorded"
        assert _names(result) == NAMES[: NAMES.index(failed) + 1]
    guessed = run_checks(_good(reproducer_size=True))
    assert guessed["steps"][0]["reason"] == "not recorded"
    assert guessed["ready_for_report"] is False


def test_a_port_bug_skips_the_gate():
    finding = _good(gate="do_not_report")
    finding["class"] = "port bug"
    result = run_checks(finding)
    assert result["ready_for_report"] is True
    assert _names(result) == NAMES
    gate = result["steps"][-1]
    assert gate["name"] == "gate"
    assert gate["passed"] is True
    assert gate["reason"] == "Skipped because this is not a GNU bug."
