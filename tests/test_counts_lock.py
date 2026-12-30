"""The counts lock counts every test pytest collects."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from darkcomb.counts.lock import _tests, measure

ROOT = Path(__file__).resolve().parent.parent

ASSIGNED = """
def _check_b():
    pass


def test_a():
    pass


test_b = _check_b
"""

CLASS_AND_ASYNC = """
class TestSample:
    def test_one(self):
        pass

    def test_two(self):
        pass


async def test_async():
    pass
"""

PARAMETRIZED = """
import pytest


@pytest.mark.parametrize("n", [1, 2, 3])
def test_cases(n):
    pass
"""

NOT_COLLECTED = """
def test_a():
    pass


test_not_callable = 5
"""

BROKEN = """
import darkcomb_missing_module_for_counts_lock


def test_broken():
    pass
"""


def _tree(tmp_path: Path, source: str) -> Path:
    folder = tmp_path / "tests"
    folder.mkdir()
    (folder / "test_sample.py").write_text(source, encoding="utf-8")
    return tmp_path


def test_assigned_test_name_is_counted(tmp_path):
    assert _tests(_tree(tmp_path, ASSIGNED)) == 2


def test_class_methods_and_async_test_are_counted(tmp_path):
    assert _tests(_tree(tmp_path, CLASS_AND_ASYNC)) == 3


def test_parametrized_cases_are_counted_one_each(tmp_path):
    assert _tests(_tree(tmp_path, PARAMETRIZED)) == 3


def test_name_pytest_does_not_collect_is_not_counted(tmp_path):
    assert _tests(_tree(tmp_path, NOT_COLLECTED)) == 1


def test_import_failure_fails_the_count_and_names_collection(tmp_path):
    root = _tree(tmp_path, ASSIGNED)
    (root / "tests" / "test_broken.py").write_text(BROKEN, encoding="utf-8")
    with pytest.raises(SystemExit) as caught:
        _tests(root)
    message = str(caught.value)
    assert "collection" in message
    assert "fail" in message


def test_lock_matches_collected_tests_on_this_tree():
    locked = json.loads(
        (ROOT / "results" / "patch" / "counts-lock.json").read_text(encoding="utf-8")
    )
    done = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
            "-p",
            "no:cacheprovider",
            "tests",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    collected = [line for line in done.stdout.splitlines() if "::" in line]
    assert locked["tests"] == len(collected)
    assert measure(ROOT)["tests"] == len(collected)
