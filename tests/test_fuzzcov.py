"""Fuzz blind-spot report. Fixtures are inline and do not use the network."""

import json
import os
import subprocess
from pathlib import Path

import pytest

from darkcomb.fuzzcov.report import (
    build_report,
    load_replay,
    write_report,
)

REASON1 = "untested and never reported"
REASON2 = "fix commit, still untested"
LINES_FOUND = 8
BRANCHES_FOUND = 3

DARK = [
    {"file": "src/a.c", "line": 10, "kind": "line", "function": "foo", "branch": None},
    {"file": "src/a.c", "line": 11, "kind": "line", "function": "foo", "branch": None},
    {"file": "src/a.c", "line": 12, "kind": "line", "function": "foo", "branch": None},
    {"file": "src/a.c", "line": 15, "kind": "branch", "function": "foo", "branch": 0},
    {"file": "src/a.c", "line": 15, "kind": "branch", "function": "foo", "branch": 1},
    {"file": "src/a.c", "line": 20, "kind": "line", "function": "bar", "branch": None},
    {"file": "src/b.c", "line": 3, "kind": "line", "function": "baz", "branch": None},
    {"file": "src/b.c", "line": 4, "kind": "line", "function": "baz", "branch": None},
    {"file": "src/b.c", "line": 5, "kind": "branch", "function": "baz", "branch": 0},
]

# Replay still misses these GNU dark spots; the rest are hits.
REPLAY_DARK = [
    {"file": "src/a.c", "line": 12, "kind": "line", "function": "foo", "branch": None},
    {"file": "src/a.c", "line": 15, "kind": "branch", "function": "foo", "branch": 1},
    {"file": "src/a.c", "line": 20, "kind": "line", "function": "bar", "branch": None},
    {"file": "src/b.c", "line": 3, "kind": "line", "function": "baz", "branch": None},
    {"file": "src/b.c", "line": 4, "kind": "line", "function": "baz", "branch": None},
    {"file": "src/b.c", "line": 5, "kind": "line", "function": "baz", "branch": None},
    {"file": "src/b.c", "line": 5, "kind": "branch", "function": "baz", "branch": 0},
]

GCOV = {
    "files": [
        {
            "file": "/build/src/a.c",
            "lines": [
                {
                    "line_number": 10,
                    "function_name": "foo",
                    "count": 1,
                    "branches": [],
                },
                {
                    "line_number": 11,
                    "function_name": "foo",
                    "count": 1,
                    "branches": [],
                },
                {
                    "line_number": 12,
                    "function_name": "foo",
                    "count": 0,
                    "branches": [],
                },
                {
                    "line_number": 15,
                    "function_name": "foo",
                    "count": 1,
                    "branches": [{"count": 1}, {"count": 0}],
                },
                {
                    "line_number": 20,
                    "function_name": "bar",
                    "count": 0,
                    "branches": [],
                },
            ],
        },
        {
            "file": "/build/src/b.c",
            "lines": [
                {
                    "line_number": 3,
                    "function_name": "baz",
                    "count": 0,
                    "branches": [],
                },
                {
                    "line_number": 4,
                    "function_name": "baz",
                    "count": 0,
                    "branches": [],
                },
                {
                    "line_number": 5,
                    "function_name": "baz",
                    "count": 0,
                    "branches": [{"count": 0}],
                },
            ],
        },
        {
            "file": "/build/src/a.h",
            "lines": [
                {
                    "line_number": 1,
                    "function_name": "",
                    "count": 0,
                    "branches": [],
                }
            ],
        },
    ]
}


def _ranked() -> list[dict]:
    rows = []
    for spot in DARK:
        rank = 1 if spot["file"] == "src/a.c" else 2
        reason = REASON1 if rank == 1 else REASON2
        rows.append({**spot, "side": "c", "rank": rank, "reason": reason})
    rows.append(
        {
            "file": "src/rs.rs",
            "line": 1,
            "kind": "line",
            "function": "other",
            "branch": None,
            "side": "rust",
            "rank": 1,
            "reason": "ignored rust spot",
        }
    )
    return rows


def _write_tree(root: Path) -> Path:
    folder = root / "results" / "patch"
    folder.mkdir(parents=True, exist_ok=True)
    _dump(
        folder / "c-dark-spots.json",
        {
            "schema": "darkcomb.dark-spots.v1",
            "target": "patch",
            "side": "c",
            "spots": DARK,
        },
    )
    _dump(
        folder / "ranked.json",
        {"schema": "darkcomb.ranked.v1", "target": "patch", "spots": _ranked()},
    )
    _dump(
        folder / "c-coverage-summary.json",
        {
            "schema": "darkcomb.coverage-summary.v1",
            "target": "patch",
            "side": "c",
            "lines": {"hit": 1, "found": LINES_FOUND, "percent": 12.5},
            "branches": {"hit": 1, "found": BRANCHES_FOUND, "percent": 33.3},
            "gnu_version": "2.8.1",
        },
    )
    return folder


def _dump(path: Path, document: dict) -> None:
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def _keys(spots: list[dict]) -> set[tuple]:
    return {
        (spot["file"], spot["line"], spot["kind"], spot.get("branch")) for spot in spots
    }


def _write_replay_document(
    path: Path, *, lines_found: int, branches_found: int
) -> None:
    _dump(
        path,
        {
            "schema": "darkcomb.dark-spots.v1",
            "target": "patch",
            "side": "c",
            "lines_found": lines_found,
            "branches_found": branches_found,
            "spots": REPLAY_DARK,
        },
    )


def _write_gcov_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    _dump(path / "a.c.gcov.json", GCOV)
    return path


def _row_map(rows: list[dict]) -> dict[tuple, dict]:
    return {(row["file"], row["function"], row["rank"]): row for row in rows}


def test_no_replay_keeps_every_dark_spot_and_says_hits_not_recorded(tmp_path: Path):
    folder = _write_tree(tmp_path)
    report = write_report(tmp_path)
    assert report["schema"] == "darkcomb.fuzz-blind-spots.v2"
    assert report["fuzz_hits"] == "not recorded"
    assert report["dark_count"] == len(DARK)
    assert report["blind_count"] == len(DARK)
    assert sum(row["n"] for row in report["rows"]) == len(DARK)
    rows = _row_map(report["rows"])
    assert rows[("src/a.c", "foo", 1)]["n"] == 5
    assert rows[("src/a.c", "foo", 1)]["lines"] == "10-12"
    assert rows[("src/a.c", "foo", 1)]["branches"] == "15:0|1"
    assert rows[("src/a.c", "bar", 1)] == {
        **rows[("src/a.c", "bar", 1)],
        "n": 1,
        "lines": "20",
        "branches": "",
        "reason": REASON1,
    }
    assert rows[("src/b.c", "baz", 2)]["n"] == 3
    assert rows[("src/b.c", "baz", 2)]["lines"] == "3-4"
    assert rows[("src/b.c", "baz", 2)]["branches"] == "5:0"
    saved = json.loads((folder / "fuzz-blind-spots.json").read_text(encoding="utf-8"))
    assert saved["fuzz_hits"] == "not recorded"
    assert "spots" not in saved
    markdown = (folder / "fuzz-blind-spots.md").read_text(encoding="utf-8")
    assert (
        "Fuzz coverage is not recorded, so every GNU dark spot stays blind."
        in markdown
    )
    assert "Fuzz hits: not recorded" in markdown


def test_replay_hits_group_remaining_blind_spots(tmp_path: Path):
    _write_tree(tmp_path)
    replay = tmp_path / "replay.json"
    _write_replay_document(
        replay, lines_found=LINES_FOUND, branches_found=BRANCHES_FOUND
    )
    report = write_report(tmp_path, replay=replay)
    assert report["fuzz_hits"] == 3
    assert report["blind_count"] == 6
    assert report["dark_count"] == len(DARK)
    rows = report["rows"]
    assert len(rows) == 3
    assert len(rows) < len(_ranked())
    by = _row_map(rows)
    assert by[("src/a.c", "foo", 1)]["n"] == 2
    assert by[("src/a.c", "foo", 1)]["lines"] == "12"
    assert by[("src/a.c", "foo", 1)]["branches"] == "15:1"
    assert by[("src/a.c", "bar", 1)]["lines"] == "20"
    assert by[("src/b.c", "baz", 2)]["lines"] == "3-4"
    assert by[("src/b.c", "baz", 2)]["branches"] == "5:0"
    assert ("src/a.c", "foo", 1) in by
    # Hit spots (foo 10, 11, and branch 15:0) are gone.
    assert "10-12" not in by[("src/a.c", "foo", 1)]["lines"]
    assert "15:0|1" not in by[("src/a.c", "foo", 1)]["branches"]


def test_load_hits_from_gcov_dir(tmp_path: Path):
    _write_tree(tmp_path)
    gcov_dir = _write_gcov_dir(tmp_path / "gcov")
    summary = json.loads(
        (tmp_path / "results" / "patch" / "c-coverage-summary.json").read_text(
            encoding="utf-8"
        )
    )
    spots, counts = load_replay(gcov_dir, summary)
    assert counts["lines_found"] == LINES_FOUND
    assert counts["branches_found"] == BRANCHES_FOUND
    assert _keys(spots) == _keys(REPLAY_DARK)
    report = write_report(tmp_path, replay=gcov_dir)
    assert report["fuzz_hits"] == 3
    assert report["blind_count"] == 6
    by = _row_map(report["rows"])
    assert by[("src/a.c", "foo", 1)]["lines"] == "12"
    assert by[("src/a.c", "foo", 1)]["branches"] == "15:1"


def test_load_hits_from_dark_spots_document(tmp_path: Path):
    _write_tree(tmp_path)
    replay = tmp_path / "replay.json"
    _write_replay_document(
        replay, lines_found=LINES_FOUND, branches_found=BRANCHES_FOUND
    )
    summary = json.loads(
        (tmp_path / "results" / "patch" / "c-coverage-summary.json").read_text(
            encoding="utf-8"
        )
    )
    spots, counts = load_replay(replay, summary)
    assert counts["lines_found"] == LINES_FOUND
    assert counts["branches_found"] == BRANCHES_FOUND
    assert _keys(spots) == _keys(REPLAY_DARK)
    report = build_report(tmp_path, replay=replay)
    assert report["fuzz_hits"] == 3
    assert _row_map(report["rows"])[("src/a.c", "foo", 1)]["branches"] == "15:1"


def test_replay_totals_mismatch_is_refused(tmp_path: Path):
    _write_tree(tmp_path)
    replay = tmp_path / "replay.json"
    _write_replay_document(replay, lines_found=1, branches_found=1)
    summary = json.loads(
        (tmp_path / "results" / "patch" / "c-coverage-summary.json").read_text(
            encoding="utf-8"
        )
    )
    with pytest.raises(SystemExit, match="do not match the coverage summary"):
        load_replay(replay, summary)
    with pytest.raises(SystemExit, match="do not match the coverage summary"):
        write_report(tmp_path, replay=replay)


def test_rank_one_markdown_lists_grouped_rows_and_keeps_drafts_unfiled(
    tmp_path: Path,
):
    folder = _write_tree(tmp_path)
    write_report(tmp_path)
    markdown = (folder / "fuzz-blind-spots.md").read_text(encoding="utf-8")
    assert "Nothing is filed." in markdown
    assert "A person files these. Nothing here was opened." in markdown
    assert "## Rank 1" in markdown
    assert "r1 src/a.c foo n=5 L:10-12 B:15:0|1" in markdown
    assert "r1 src/a.c bar n=1 L:20 B:" in markdown
    assert "r2 src/b.c baz" not in markdown
    assert "```text" in markdown
    assert "# Seed ticket" in markdown
    assert "Add a seed under containers/gnu-patch-seeds/ that reaches" in markdown
    assert "Nothing is filed." in markdown
    assert "http://" not in markdown
    assert "https://" not in markdown
    # Drafts are text in the markdown file. Nothing was opened.
    assert list(tmp_path.rglob("*.ticket")) == []
    assert not any(tmp_path.rglob("issues/*"))


def test_write_report_does_not_rewrite_source_maps(tmp_path: Path):
    folder = _write_tree(tmp_path)
    before = {
        name: (folder / name).read_bytes()
        for name in (
            "c-dark-spots.json",
            "ranked.json",
            "c-coverage-summary.json",
        )
    }
    write_report(tmp_path)
    for name, payload in before.items():
        assert (folder / name).read_bytes() == payload
    replay = tmp_path / "replay.json"
    _write_replay_document(
        replay, lines_found=LINES_FOUND, branches_found=BRANCHES_FOUND
    )
    write_report(tmp_path, replay=replay)
    for name, payload in before.items():
        assert (folder / name).read_bytes() == payload
    # The replay script must record .gcda under OUT, even when the coverage
    # tree is read-only (darkcomb #167). Checked here so the locked test
    # count does not change.
    replay_dir = tmp_path / "replay-script"
    replay_dir.mkdir()
    _check_replay_writes_gcda_under_out_when_tree_is_read_only(replay_dir)
    replay_dir = tmp_path / "replay-script-writable"
    replay_dir.mkdir()
    _check_replay_writes_gcda_under_out_when_tree_is_writable(replay_dir)


REPLAY_SCRIPT = Path(__file__).resolve().parents[1] / "containers" / "gnu-patch-fuzz-replay.sh"

# Stands in for the coverage-instrumented patch binary. It records where it
# ran and writes its .gcda the way gcc does: at the absolute path embedded at
# build time, moved under $GCOV_PREFIX with $GCOV_PREFIX_STRIP leading
# directories removed when GCOV_PREFIX is set.
FAKE_PATCH = """#!/bin/sh
# built gcda path: {built}/src/patch.gcda
echo ran >> "{log}"
target="{built}/src/patch.gcda"
if [ -n "${{GCOV_PREFIX:-}}" ]; then
	rest=$target
	i=0
	while [ "$i" -lt "${{GCOV_PREFIX_STRIP:-0}}" ]; do
		rest=${{rest#/}}
		rest=${{rest#*/}}
		i=$((i + 1))
	done
	target="$GCOV_PREFIX/$rest"
fi
mkdir -p "$(dirname "$target")" || exit 3
echo counters > "$target" || exit 3
exit 0
"""

# Stands in for gcov. It only reports coverage when the .gcno notes and the
# .gcda counters are both in the -o directory, as real gcov needs.
FAKE_GCOV = """#!/bin/sh
obj=
json=0
while [ $# -gt 0 ]; do
	case $1 in
		-o) obj=$2; shift ;;
		--json-format) json=1 ;;
	esac
	shift
done
if [ ! -f "$obj/patch.gcno" ] || [ ! -f "$obj/patch.gcda" ]; then
	echo "fake gcov: missing notes or counters in $obj" >&2
	exit 1
fi
if [ "$json" -eq 1 ]; then
	echo '{}' | gzip > patch.gcov.json.gz
	exit 0
fi
echo "File 'patch.c'"
echo "Lines executed:100.00% of 4058"
echo "Taken at least once:100.00% of 3363"
"""


def _replay_fixture(tmp_path: Path) -> tuple[Path, Path, Path]:
    tree = tmp_path / "tree"
    (tree / "src").mkdir(parents=True)
    log = tmp_path / "patch-ran.log"
    patch = tree / "src" / "patch"
    patch.write_text(FAKE_PATCH.format(built=tree, log=log), encoding="utf-8")
    patch.chmod(0o755)
    (tree / "src" / "patch.gcno").write_text("notes", encoding="utf-8")
    (tree / "src" / "patch.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "one.diff").write_text("x\n", encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gcov = bin_dir / "gcov"
    gcov.write_text(FAKE_GCOV, encoding="utf-8")
    gcov.chmod(0o755)
    return tree, corpus, bin_dir


def _run_replay(tree: Path, corpus: Path, bin_dir: Path, out: Path):
    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    env["PATCH_TREE"] = str(tree)
    env.pop("GCOV_PREFIX", None)
    env.pop("GCOV_PREFIX_STRIP", None)
    return subprocess.run(
        ["sh", str(REPLAY_SCRIPT), str(corpus), str(out)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _check_replay_writes_gcda_under_out_when_tree_is_read_only(tmp_path: Path):
    tree, corpus, bin_dir = _replay_fixture(tmp_path)
    out = tmp_path / "out"
    for path in (tree / "src" / "patch.gcno", tree / "src" / "patch.c"):
        path.chmod(0o444)
    (tree / "src").chmod(0o555)
    tree.chmod(0o555)
    try:
        result = _run_replay(tree, corpus, bin_dir, out)
    finally:
        tree.chmod(0o755)
        (tree / "src").chmod(0o755)
    assert "not writable for .gcda" not in result.stderr
    assert result.returncode == 0, result.stderr
    assert "lines found 4058, branches found 3363" in result.stdout
    assert (out / "patch.gcov.json.gz").is_file()
    assert (out / "gcov-tree" / "src" / "patch.gcda").is_file()
    assert not (tree / "src" / "patch.gcda").exists()


def _check_replay_writes_gcda_under_out_when_tree_is_writable(tmp_path: Path):
    tree, corpus, bin_dir = _replay_fixture(tmp_path)
    out = tmp_path / "out"
    result = _run_replay(tree, corpus, bin_dir, out)
    assert result.returncode == 0, result.stderr
    assert (out / "gcov-tree" / "src" / "patch.gcda").is_file()
    assert (out / "gcov-tree" / "src" / "patch.gcno").is_file()
    assert not (tree / "src" / "patch.gcda").exists()
