"""Patch seed generator. Samples are inline. No network and no git."""

import json
import re
from pathlib import Path

from darkcomb.cli import build_parser
from darkcomb.generate.cmd import format_names
from darkcomb.generate.patch_gen import THEMES, theme_index


def _run(out: Path, seed: int, count: int, aim: str | None = None) -> dict[str, bytes]:
    argv = ["generate", "patch", "--out", str(out), "--seed", str(seed), "--count", str(count)]
    if aim is not None:
        argv.extend(["--aim", aim])
    args = build_parser().parse_args(argv)
    assert args.func(args) == 0
    found = {path.name: path.read_bytes() for path in sorted(out.glob("*.patch"))}
    assert list(found) == [f"{index:04d}.patch" for index in range(count)]
    return found


def _theme(blob: bytes) -> str:
    if b"\r" in blob:
        return "endings"
    if b"odd name" in blob:
        return "odd-name"
    if b"***************" in blob:
        return "mixed"
    if b"@@ -1,0 +1,0 @@" in blob:
        return "empty-hunk"
    match = re.search(br"@@ -(\d+),(\d+) ", blob)
    if match is not None and int(match.group(1)) >= 1_000_000 and int(match.group(2)) >= 500_000:
        return "huge"
    if b"@@" not in blob:
        return "zero-count"
    raise AssertionError(blob)


def _spots_for(theme: str, count: int) -> list[dict]:
    found = []
    line = 1
    while len(found) < count:
        if THEMES[theme_index("src/aim.c", line)] == theme:
            found.append({"file": "src/aim.c", "line": line, "rank": 1})
        line += 1
    return found


def _write_ranked(path: Path, spots: list[dict]) -> None:
    path.write_text(json.dumps({"spots": spots}), encoding="utf-8")


def test_patch_format_is_discovered_from_format():
    assert "patch" in format_names()
    args = build_parser().parse_args(["generate", "patch", "--out", "out", "--seed", "1", "--count", "1"])
    assert args.format == "patch"
    assert callable(args.func)


def test_same_seed_and_count_are_byte_for_byte_the_same(tmp_path: Path):
    first = _run(tmp_path / "a", seed=4, count=12)
    second = _run(tmp_path / "b", seed=4, count=12)
    third = _run(tmp_path / "c", seed=9, count=12)
    assert first == second
    assert first != third


def test_every_theme_shows_up(tmp_path: Path):
    files = _run(tmp_path / "out", seed=1, count=12)
    seen = {_theme(blob) for blob in files.values()}
    assert seen == set(THEMES)
    endings = next(blob for blob in files.values() if _theme(blob) == "endings")
    assert b"\r\n" in endings
    assert b"\r" in endings.replace(b"\r\n", b"")
    mixed = next(blob for blob in files.values() if _theme(blob) == "mixed")
    assert b"@@ -1,1 +1,1 @@" in mixed
    assert b"***************" in mixed
    assert b"\n1c1\n" in mixed
    assert b"\n1c\n" in mixed


def test_aim_skips_entries_without_file_or_line_and_changes_the_mix(tmp_path: Path):
    skipped = [
        {"rank": 1, "reason": "no location"},
        {"file": "src/aim.c"},
        {"line": 4},
        {"file": "", "line": 4},
        {"file": "src/aim.c", "line": True},
        "not a spot",
    ]
    only_skipped = tmp_path / "skipped.json"
    _write_ranked(only_skipped, skipped)
    even = _run(tmp_path / "even", seed=7, count=60)
    skipped_run = _run(tmp_path / "skip", seed=7, count=60, aim=str(only_skipped))
    assert skipped_run == even

    aimed = tmp_path / "aimed.json"
    _write_ranked(aimed, _spots_for("huge", 30) + skipped)
    favored = _run(tmp_path / "aim", seed=7, count=60, aim=str(aimed))
    even_huge = sum(_theme(blob) == "huge" for blob in even.values())
    aim_huge = sum(_theme(blob) == "huge" for blob in favored.values())
    assert even_huge == 10
    assert aim_huge > even_huge


def test_bare_aim_reads_results_patch_ranked_json(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("darkcomb.generate.cmd.repo_root", lambda: tmp_path)
    path = tmp_path / "results" / "patch" / "ranked.json"
    path.parent.mkdir(parents=True)
    _write_ranked(path, _spots_for("odd-name", 30) + [{"file": "src/no-line.c"}])
    even = _run(tmp_path / "even", seed=3, count=60)
    argv = ["generate", "patch", "--out", str(tmp_path / "aim"), "--seed", "3", "--count", "60", "--aim"]
    args = build_parser().parse_args(argv)
    assert args.func(args) == 0
    favored = {
        item.name: item.read_bytes() for item in sorted((tmp_path / "aim").glob("*.patch"))
    }
    even_odd = sum(_theme(blob) == "odd-name" for blob in even.values())
    aim_odd = sum(_theme(blob) == "odd-name" for blob in favored.values())
    assert even_odd == 10
    assert aim_odd > even_odd
