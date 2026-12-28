"""Patch seed generator. Samples are inline. No network and no git."""

import json
import re
from pathlib import Path

import pytest

from darkcomb.cli import build_parser
from darkcomb.generate.cmd import format_names, touched_spots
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


def test_touched_files_keep_only_matching_ranked_spots(tmp_path: Path, capsys):
    ranked = tmp_path / "ranked.json"
    spots = _spots_for("huge", 30) + [
        {"file": "src/pch.c", "line": line, "rank": 2} for line in range(1, 6)
    ]
    _write_ranked(ranked, spots)
    assert touched_spots([("src/aim.c", 1), ("src/pch.c", 2)], ["ports/patch/src/aim.c"]) == [
        ("src/aim.c", 1)
    ]
    assert touched_spots([("src/aim.c", 1)], ["src/aim.c.orig", "xsrc/aim.c"]) == []

    argv = ["generate", "patch", "--out", str(tmp_path / "hit"), "--seed", "7", "--count", "60"]
    argv += ["--aim", str(ranked), "--touched", "ports/patch/src/aim.c"]
    args = build_parser().parse_args(argv)
    assert args.func(args) == 0
    assert capsys.readouterr().out.strip() == "30 spots matched"
    hit = {item.name: item.read_bytes() for item in sorted((tmp_path / "hit").glob("*.patch"))}
    assert sum(_theme(blob) == "huge" for blob in hit.values()) > 10

    listing = tmp_path / "touched.txt"
    listing.write_text("README.md\ndarkcomb/cli.py\n", encoding="utf-8")
    argv = ["generate", "patch", "--out", str(tmp_path / "miss"), "--seed", "7", "--count", "60"]
    argv += ["--aim", str(ranked), "--touched-file", str(listing)]
    args = build_parser().parse_args(argv)
    assert args.func(args) == 0
    assert capsys.readouterr().out.strip() == "0 spots matched"
    even = _run(tmp_path / "even", seed=7, count=60)
    miss = {item.name: item.read_bytes() for item in sorted((tmp_path / "miss").glob("*.patch"))}
    assert miss == even

    argv = ["generate", "patch", "--out", str(tmp_path / "x"), "--seed", "1", "--count", "1"]
    args = build_parser().parse_args(argv + ["--touched", "src/aim.c"])
    with pytest.raises(SystemExit) as caught:
        args.func(args)
    assert "--aim" in str(caught.value)


def _bare_aim(out: Path, seed: int, count: int) -> dict[str, bytes]:
    argv = ["generate", "patch", "--out", str(out), "--seed", str(seed), "--count", str(count), "--aim"]
    args = build_parser().parse_args(argv)
    assert args.func(args) == 0
    return {item.name: item.read_bytes() for item in sorted(out.glob("*.patch"))}


def _odd_count(files: dict[str, bytes]) -> int:
    return sum(_theme(blob) == "odd-name" for blob in files.values())


@pytest.fixture
def bare_root(tmp_path: Path, monkeypatch) -> Path:
    """A repo root with no local ranked.json and no private corpus anywhere."""
    root = tmp_path / "repo"
    root.mkdir()
    monkeypatch.setattr("darkcomb.generate.cmd.repo_root", lambda: root)
    monkeypatch.setattr("darkcomb.private_corpus.repo_root", lambda: root)
    monkeypatch.delenv("DARKCOMB_CORPUS", raising=False)
    monkeypatch.delenv("RUNNER_TEMP", raising=False)
    return root


def _private_ranked(base: Path, theme: str = "odd-name") -> Path:
    path = base / "targets" / "patch" / "results" / "ranked.json"
    path.parent.mkdir(parents=True)
    _write_ranked(path, _spots_for(theme, 30))
    return path


def test_bare_aim_reads_darkcomb_corpus_env_checkout(tmp_path: Path, monkeypatch, bare_root: Path):
    corpus = tmp_path / "private"
    _private_ranked(corpus)
    monkeypatch.setenv("DARKCOMB_CORPUS", str(corpus))
    even = _run(tmp_path / "even", seed=3, count=60)
    favored = _bare_aim(tmp_path / "aim", seed=3, count=60)
    assert _odd_count(even) == 10
    assert _odd_count(favored) > _odd_count(even)


def test_bare_aim_reads_corpus_dir_beside_repo(tmp_path: Path, bare_root: Path):
    _private_ranked(bare_root / "_corpus")
    even = _run(tmp_path / "even", seed=3, count=60)
    favored = _bare_aim(tmp_path / "aim", seed=3, count=60)
    assert _odd_count(even) == 10
    assert _odd_count(favored) > _odd_count(even)


def test_bare_aim_reads_runner_temp_corpus_repo(tmp_path: Path, monkeypatch, bare_root: Path):
    runner_temp = tmp_path / "runner-temp"
    _private_ranked(runner_temp / "corpus-repo")
    monkeypatch.setenv("RUNNER_TEMP", str(runner_temp))
    even = _run(tmp_path / "even", seed=3, count=60)
    favored = _bare_aim(tmp_path / "aim", seed=3, count=60)
    assert _odd_count(even) == 10
    assert _odd_count(favored) > _odd_count(even)


def test_bare_aim_prefers_local_ranked_over_private_copy(tmp_path: Path, bare_root: Path):
    local = bare_root / "results" / "patch" / "ranked.json"
    local.parent.mkdir(parents=True)
    _write_ranked(local, _spots_for("odd-name", 30))
    # A private copy with no usable spots would leave the mix even if it were read.
    _private_ranked(bare_root / "_corpus", theme="huge")
    (bare_root / "_corpus" / "targets" / "patch" / "results" / "ranked.json").write_text(
        json.dumps({"spots": []}), encoding="utf-8"
    )
    even = _run(tmp_path / "even", seed=3, count=60)
    favored = _bare_aim(tmp_path / "aim", seed=3, count=60)
    assert _odd_count(even) == 10
    assert _odd_count(favored) > _odd_count(even)


def test_explicit_aim_path_does_not_fall_back_to_private_copy(tmp_path: Path, bare_root: Path):
    _private_ranked(bare_root / "_corpus")
    missing = tmp_path / "missing.json"
    argv = ["generate", "patch", "--out", str(tmp_path / "aim"), "--seed", "3", "--count", "5"]
    args = build_parser().parse_args(argv + ["--aim", str(missing)])
    with pytest.raises(SystemExit) as caught:
        args.func(args)
    assert str(caught.value) == f"ranked file not found: {missing}"


def test_bare_aim_without_any_ranked_file_names_the_local_path(tmp_path: Path, bare_root: Path):
    argv = ["generate", "patch", "--out", str(tmp_path / "aim"), "--seed", "3", "--count", "5", "--aim"]
    args = build_parser().parse_args(argv)
    with pytest.raises(SystemExit) as caught:
        args.func(args)
    local = bare_root / "results" / "patch" / "ranked.json"
    assert str(caught.value) == f"ranked file not found: {local}"
