"""Git head comparison. Flags are inline. No network and no git."""

import pytest

from darkcomb import repo_root
from darkcomb.githead.compare import compare


def test_four_answers():
    assert compare(True, True) == "candidate_new_bug"
    assert compare(True, False) == "fixed_upstream_not_shipped"
    assert compare(False, True) == "regression_in_head"
    assert compare(False, False) == "no_failure"
    with pytest.raises(TypeError):
        compare(1, 0)


def test_script_never_pushes_and_records_the_commit():
    script = (repo_root() / "containers" / "gnu-patch-head.sh").read_text(encoding="utf-8")
    assert "git push" not in script
    assert "git.savannah.gnu.org/git/patch.git" in script
    assert "rev-parse HEAD" in script
    assert "$OUT/commit" in script
    assert "-fsanitize=address,undefined" in script
    assert "AFL_USE_ASAN=1" in script
    assert "AFL_USE_UBSAN=1" in script
    assert "GITHUB_ACTIONS" in script
    assert "Containerfile.gnu-patch-fuzz" in script
    assert "\u2014" not in script and "\u2013" not in script
