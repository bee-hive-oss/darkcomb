"""Release listing and recheck verdicts. The sample listing is inline."""

from darkcomb.recheck.latest import latest_release
from darkcomb.recheck.verdict import (
    FIXED_UPSTREAM,
    INCONCLUSIVE,
    STILL_FAILS,
    allows_draft,
    mark_finding,
    verdict,
)

LISTING = """
<html><body>
<a href="patch-2.8.tar.xz">patch-2.8.tar.xz</a>
<a href="patch-2.8.tar.xz.sig">patch-2.8.tar.xz.sig</a>
<a href="patch-2.9.tar.gz">patch-2.9.tar.gz</a>
<a href="patch-2.10.tar.xz">patch-2.10.tar.xz</a>
<a href="patch-2.10.tar.xz.sig">patch-2.10.tar.xz.sig</a>
<a href="patch-2.10.tar.xz.sha256">patch-2.10.tar.xz.sha256</a>
<a href="patch-2.11-rc1.tar.xz">patch-2.11-rc1.tar.xz</a>
<a href="SHA256SUMS">SHA256SUMS</a>
</body></html>
"""


def test_newest_stable_tarball_is_2_10_not_the_sig_or_rc():
    found = latest_release(LISTING)
    assert found == {"version": "2.10", "tarball": "patch-2.10.tar.xz"}


def test_versions_compare_number_by_number():
    listing = """
    <a href="patch-2.10.tar.gz">patch-2.10.tar.gz</a>
    <a href="patch-2.9.tar.xz">patch-2.9.tar.xz</a>
    <a href="patch-2.10.tar.xz">patch-2.10.tar.xz</a>
    """
    assert latest_release(listing)["tarball"] == "patch-2.10.tar.xz"
    newer = """
    <a href="tool-1.9.tar.xz">tool-1.9.tar.xz</a>
    <a href="tool-1.10.tar.gz">tool-1.10.tar.gz</a>
    """
    assert latest_release(newer)["version"] == "1.10"


def test_verdict_names_the_three_outcomes():
    assert verdict(True, True) == STILL_FAILS
    assert verdict(False, True) == FIXED_UPSTREAM
    assert verdict(True, False) == INCONCLUSIVE
    assert verdict(False, False) == INCONCLUSIVE


def test_fixed_upstream_and_inconclusive_stop_a_draft():
    assert allows_draft(STILL_FAILS) is True
    assert allows_draft(FIXED_UPSTREAM) is False
    assert allows_draft(INCONCLUSIVE) is False
    original = {"location": "issue-19-hang.diff", "failure_type": "timeout"}
    marked = mark_finding(original, FIXED_UPSTREAM)
    assert original == {"location": "issue-19-hang.diff", "failure_type": "timeout"}
    assert marked["recheck"] == FIXED_UPSTREAM
    assert marked["location"] == original["location"]
    assert marked["failure_type"] == original["failure_type"]
