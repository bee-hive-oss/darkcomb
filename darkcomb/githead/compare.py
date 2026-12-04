"""Compare a failure on the latest GNU release with unreleased git head.

The four answers are the whole result. Nothing here builds or clones.
"""

from __future__ import annotations


def compare(fails_on_release: bool, fails_on_head: bool) -> str:
    """Return one of the four labels. Integers are not accepted as flags."""
    if not isinstance(fails_on_release, bool) or not isinstance(fails_on_head, bool):
        raise TypeError("failure flags must be bools")
    if fails_on_release and fails_on_head:
        return "candidate_new_bug"
    if fails_on_release and not fails_on_head:
        return "fixed_upstream_not_shipped"
    if fails_on_head:
        return "regression_in_head"
    return "no_failure"
