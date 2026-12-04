"""Do not report gate. Every answer uses a small inline list of builds."""

from darkcomb.gate.dont_report import (
    DISTRO_PATCH,
    DO_NOT_REPORT,
    INCOMPLETE,
    NEEDS_PERSON,
    REPORT,
    gate,
)


def _build(name: str, kind: str, fails: bool) -> dict:
    return {"build": name, "kind": kind, "fails": fails}


def _reason_is_one_sentence(reason: str) -> None:
    assert reason.endswith(".")
    assert reason.count(".") == 1
    assert "\u2014" not in reason
    assert "\u2013" not in reason


def test_incomplete_without_upstream_or_with_fewer_than_two_distros():
    no_builds = gate([])
    assert no_builds["answer"] == INCOMPLETE
    assert no_builds["reason"] == "There is no upstream build and fewer than two distro builds."

    no_upstream = gate(
        [
            _build("debian", "distro", True),
            _build("fedora", "distro", False),
        ]
    )
    assert no_upstream["answer"] == INCOMPLETE
    assert no_upstream["reason"] == "There is no upstream build."

    one_distro = gate(
        [
            _build("gnu", "upstream", True),
            _build("debian", "distro", True),
        ]
    )
    assert one_distro["answer"] == INCOMPLETE
    assert one_distro["reason"] == "There are fewer than two distro builds."
    for result in (no_builds, no_upstream, one_distro):
        _reason_is_one_sentence(result["reason"])


def test_report_when_upstream_and_every_distro_fail():
    found = gate(
        [
            _build("gnu", "upstream", True),
            _build("debian", "distro", True),
            _build("fedora", "distro", True),
            _build("ubuntu", "distro", True),
        ]
    )
    assert found["answer"] == REPORT
    assert found["reason"] == "The upstream build fails and every distro build fails."
    _reason_is_one_sentence(found["reason"])


def test_distro_patch_when_exactly_one_distro_build_fails():
    found = gate(
        [
            _build("gnu", "upstream", False),
            _build("debian", "distro", True),
            _build("fedora", "distro", False),
        ]
    )
    assert found["answer"] == DISTRO_PATCH
    assert found["reason"] == (
        "Exactly one build fails and it is a distro build, so this is probably a distro patch."
    )
    _reason_is_one_sentence(found["reason"])


def test_do_not_report_when_the_upstream_build_passes():
    clean = gate(
        [
            _build("gnu", "upstream", False),
            _build("debian", "distro", False),
            _build("fedora", "distro", False),
        ]
    )
    two_distros_fail = gate(
        [
            _build("gnu", "upstream", False),
            _build("debian", "distro", True),
            _build("fedora", "distro", True),
        ]
    )
    assert clean["answer"] == DO_NOT_REPORT
    assert two_distros_fail["answer"] == DO_NOT_REPORT
    reason = "The upstream build passes, so do not report this as a GNU bug."
    assert clean["reason"] == reason
    assert two_distros_fail["reason"] == reason
    _reason_is_one_sentence(reason)


def test_needs_person_when_the_mix_is_anything_else():
    one_distro_passes = gate(
        [
            _build("gnu", "upstream", True),
            _build("debian", "distro", True),
            _build("fedora", "distro", False),
        ]
    )
    only_upstream_fails = gate(
        [
            _build("gnu", "upstream", True),
            _build("debian", "distro", False),
            _build("fedora", "distro", False),
        ]
    )
    assert one_distro_passes["answer"] == NEEDS_PERSON
    assert only_upstream_fails["answer"] == NEEDS_PERSON
    reason = "The results are mixed, so a person has to decide."
    assert one_distro_passes["reason"] == reason
    assert only_upstream_fails["reason"] == reason
    _reason_is_one_sentence(reason)
