"""Ed seed generator. Samples are inline. No network and no git."""

from pathlib import Path

from darkcomb.cli import build_parser
from darkcomb.generate.cmd import format_names
from darkcomb.generate.ed_gen import THEMES


def _run(out: Path, seed: int, count: int) -> dict[str, bytes]:
    args = build_parser().parse_args(
        ["generate", "ed", "--out", str(out), "--seed", str(seed), "--count", str(count)]
    )
    assert args.func(args) == 0
    found = {path.name: path.read_bytes() for path in sorted(out.glob("*.patch"))}
    assert list(found) == [f"{index:04d}.patch" for index in range(count)]
    return found


def _theme(blob: bytes) -> str:
    if not blob.endswith(b"\n"):
        return "missing-newline"
    if b"999999a\n" in blob and b"1000000c\n" in blob:
        return "past-end"
    if b"0a\n" in blob and b"-1i\n" in blob:
        return "zero-neg"
    if b"s///\n" in blob and b"g//\n" in blob:
        return "empty-regex"
    if b"g/a/g/b/" in blob:
        return "nested-g"
    if b"w odd name\n" in blob:
        return "odd-write"
    if any(len(line) >= 200 for line in blob.splitlines()):
        return "long-line"
    raise AssertionError(blob)


def test_ed_format_is_discovered_from_format():
    names = format_names()
    assert "ed" in names
    assert "patch" in names
    args = build_parser().parse_args(
        ["generate", "ed", "--out", "out", "--seed", "1", "--count", "1"]
    )
    assert args.format == "ed"
    assert callable(args.func)


def test_same_seed_and_count_are_byte_for_byte_the_same(tmp_path: Path):
    first = _run(tmp_path / "a", seed=4, count=14)
    second = _run(tmp_path / "b", seed=4, count=14)
    third = _run(tmp_path / "c", seed=9, count=14)
    assert first == second
    assert first != third


def test_every_shape_theme_appears(tmp_path: Path):
    files = _run(tmp_path / "out", seed=1, count=14)
    seen = {_theme(blob) for blob in files.values()}
    assert seen == set(THEMES)
    missing = [blob for blob in files.values() if not blob.endswith(b"\n")]
    assert len(missing) == 2
    assert all(b"\n" in blob for blob in missing)
    joined = b"".join(files.values())
    for piece in (
        b"$a\n",
        b"999999a\n",
        b"1000000c\n",
        b"0a\n",
        b"-1i\n",
        b"s///\n",
        b"g//\n",
        b"g/a/g/b/d\n",
        b"1d\n",
        b"w odd name\n",
        b"q",
    ):
        assert piece in joined
    assert any(len(line) >= 200 for blob in files.values() for line in blob.splitlines())
