"""Shrinking uses inline predicates. No process is started."""

import ast
from pathlib import Path

from darkcomb.shrink.shrink import shrink, shrink_report

SOURCE = Path(__file__).resolve().parents[1] / "darkcomb" / "shrink" / "shrink.py"


def test_one_needed_line_is_all_that_remains():
    original = b"alpha\nbeta\ngamma\n"

    def still_fails(buf: bytes) -> bool:
        return b"beta" in buf

    shrunk = shrink(original, still_fails)
    assert shrunk["data"] == b"beta"
    assert shrunk["limited"] is False
    assert still_fails(shrunk["data"])
    assert len(shrunk["data"]) <= len(original)
    report = shrink_report(original, shrunk)
    assert report["original_size"] == len(original)
    assert report["shrunk_size"] == len(shrunk["data"])
    assert report["calls"] == shrunk["calls"]
    assert report["limited"] is False


def test_two_separated_bytes_are_both_kept():
    original = b"aXbbbbYc"

    def still_fails(buf: bytes) -> bool:
        return b"X" in buf and b"Y" in buf

    shrunk = shrink(original, still_fails)
    assert shrunk["data"] == b"XY"
    assert shrunk["limited"] is False
    assert still_fails(shrunk["data"])
    assert len(shrunk["data"]) <= len(original)
    report = shrink_report(original, shrunk)
    assert report == {
        "original_size": 8,
        "shrunk_size": 2,
        "calls": shrunk["calls"],
        "limited": False,
    }


def test_max_calls_is_honored_and_flagged():
    original = b"aXbbbbYc"
    seen = []

    def still_fails(buf: bytes) -> bool:
        seen.append(buf)
        return b"X" in buf and b"Y" in buf

    shrunk = shrink(original, still_fails, max_calls=2)
    assert shrunk["limited"] is True
    assert shrunk["calls"] == 2
    assert len(seen) == 2
    assert b"X" in shrunk["data"] and b"Y" in shrunk["data"]
    assert len(shrunk["data"]) <= len(original)
    report = shrink_report(original, shrunk)
    assert report["limited"] is True
    assert report["calls"] == 2
    assert report["shrunk_size"] <= report["original_size"]


def test_module_imports_nothing_that_runs_processes():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    banned = {"subprocess", "os", "socket", "shutil", "urllib"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name.split(".")[0] for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [(node.module or "").split(".")[0]]
        else:
            continue
        assert banned.isdisjoint(names)
