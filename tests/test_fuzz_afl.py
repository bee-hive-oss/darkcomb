"""AFL++ helpers. Samples are inline. No network, no git, and no afl-fuzz."""

import json
import os
import subprocess
from pathlib import Path

import pytest

from darkcomb import repo_root
from darkcomb.cli import build_parser
from darkcomb.fuzz.afl import (
    afl_command,
    chunk_minutes,
    classify_names,
    program_args,
    resolve_seeds,
    write_empty_seed,
)
from darkcomb.fuzz.cmd import engine_names

PIN = "0f7b43c7ea450c5d3e9eaf8301177628bc0171d580b2bd6a72822409767144ff"


def test_fuzz_engine_is_discovered_and_refuses_outside_actions(monkeypatch: pytest.MonkeyPatch):
    assert "afl" in engine_names()
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("DARKCOMB_ONE_OFF_PROOF", raising=False)

    def boom(name):
        raise AssertionError(f"engine module ran: {name}")

    monkeypatch.setattr("darkcomb.fuzz.cmd.engine_module", boom)
    args = build_parser().parse_args(
        ["fuzz", "patch", "--engine", "afl", "--no-seeds", "--out", "out"]
    )
    with pytest.raises(SystemExit) as caught:
        args.func(args)
    message = str(caught.value)
    assert "fuzz" in message
    assert "GitHub Actions" in message


def test_afl_command_feeds_stdin_for_one_chunk():
    argv = afl_command(
        "/opt/gnu/patch-2.8.1/bin/patch",
        "seeds",
        "out/afl",
        chunk_minutes(None, {"run": {"chunk_minutes": 60}}),
        program_args(["{binary}", "-p0"]),
    )
    assert argv == [
        "afl-fuzz",
        "-i",
        "seeds",
        "-o",
        "out/afl",
        "-V",
        "3600",
        "-m",
        "none",
        "--",
        "/opt/gnu/patch-2.8.1/bin/patch",
        "-p0",
    ]
    assert "@@" not in argv
    assert chunk_minutes(5, {"run": {"chunk_minutes": 60}}) == 5


def test_no_seeds_is_one_empty_input(tmp_path: Path):
    folder = write_empty_seed(tmp_path / "seeds")
    files = sorted(folder.iterdir())
    assert [path.name for path in files] == ["empty"]
    assert files[0].read_bytes() == b""
    assert resolve_seeds(None, True, tmp_path / "other") == tmp_path / "other"
    with pytest.raises(SystemExit) as caught:
        resolve_seeds("seeds", True, tmp_path / "bad")
    assert "--seeds" in str(caught.value)
    with pytest.raises(SystemExit) as missing:
        resolve_seeds(None, False, tmp_path / "missing")
    assert "--no-seeds" in str(missing.value)


def test_crash_listing_sorts_crash_hang_and_sanitizer():
    grouped = classify_names(
        [
            "default/crashes/id:000000,sig:11,src:000000,op:havoc",
            "default/hangs/id:000001,src:000000,op:havoc",
            "default/crashes/id:000002,sig:11,src:000001,asan",
            "default/crashes/README.txt",
            "default/crashes/id:000003,sig:11,ubsan",
        ]
    )
    assert grouped == {
        "crash": ["default/crashes/id:000000,sig:11,src:000000,op:havoc"],
        "hang": ["default/hangs/id:000001,src:000000,op:havoc"],
        "sanitizer": [
            "default/crashes/id:000002,sig:11,src:000001,asan",
            "default/crashes/id:000003,sig:11,ubsan",
        ],
    }


def test_image_reuses_the_coverage_pin_and_has_no_tokens():
    root = repo_root()
    image = (root / "containers" / "Containerfile.gnu-patch-fuzz").read_text(encoding="utf-8")
    script = (root / "containers" / "gnu-patch-fuzz.sh").read_text(encoding="utf-8")
    coverage = (root / "containers" / "gnu-patch-coverage.sh").read_text(encoding="utf-8")
    assert PIN in coverage
    assert PIN in image
    assert PIN in script
    assert "ftpmirror.gnu.org/gnu/patch/patch-" in image
    assert "PATCH_VERSION=2.8.1" in image
    assert "ftpmirror.gnu.org/gnu/patch/patch-${VERSION}.tar.gz" in script
    assert "VERSION=2.8.1" in script
    assert "FROM docker.io/library/debian:trixie-slim" in image
    assert "network=none" in image
    assert "network=none" in script
    blob = (image + script).lower()
    assert "github_token" not in blob
    assert "password" not in blob
    assert "afl-fuzz" in script
    assert "-m none" in script
    assert "-p0" in script
    assert "\u2014" not in image and "\u2013" not in image
    assert "\u2014" not in script and "\u2013" not in script


STATS = """start_time        : 1796434090
run_time          : 3966
execs_done        : 407238
execs_per_sec     : 102.66
corpus_count      : 5472
stability         : 44.43%
bitmap_cvg        : 27.49%
saved_crashes     : 9
saved_hangs       : 7
edges_found       : 2271
total_edges       : 8262
"""
OLD_STATS = """execs_done        : 1000
execs_per_sec     : 5.5
paths_total       : 12
stability_factor  : 99.10%
unique_crashes    : 2
unique_hangs      : 0
"""


def _helpers(call: str, *args: str) -> subprocess.CompletedProcess:
    """Source gnu-patch-fuzz.sh for its helpers only, then run one call."""
    script = repo_root() / "containers" / "gnu-patch-fuzz.sh"
    env = dict(os.environ, DARKCOMB_FUZZ_FUNCS_ONLY="1")
    return subprocess.run(
        ["sh", "-c", f'. "$0"; {call}', str(script), *args],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )


def test_piece_summary_json_has_every_field_from_fuzzer_stats(tmp_path: Path):
    afl = tmp_path / "afl"
    for name, stats in (("main", STATS), ("secondary1", OLD_STATS)):
        (afl / name / "queue").mkdir(parents=True)
        (afl / name / "fuzzer_stats").write_text(stats)
    (afl / "main" / "queue" / "id:000001,src:000000,+cov").write_bytes(b"x")
    (afl / "main" / "queue" / "id:000002,src:000000").write_bytes(b"y")
    (afl / "secondary2" / "queue").mkdir(parents=True)
    (afl / "foreign" / "queue").mkdir(parents=True)
    _helpers('write_piece_summary "$1" 2 20 3', str(tmp_path))
    data = json.loads((tmp_path / "piece-summary.json").read_text())
    assert data["schema"] == "darkcomb.fuzz-piece.v1"
    assert (data["piece"], data["shard"], data["minutes"]) == (2, 3, 20)
    assert data["new_coverage_inputs"] == 1
    names = [item["name"] for item in data["instances"]]
    assert names == ["main", "secondary1", "secondary2"]
    main, old, empty = data["instances"]
    assert main == {
        "name": "main",
        "corpus_count": 5472,
        "execs_done": 407238,
        "execs_per_sec": 102.66,
        "stability": 44.43,
        "bitmap_cvg": 27.49,
        "saved_crashes": 9,
        "saved_hangs": 7,
        "edges_found": 2271,
        "total_edges": 8262,
        "run_time": 3966,
    }
    assert (old["corpus_count"], old["stability"], old["saved_crashes"]) == (12, 99.1, 2)
    assert old["edges_found"] is None
    assert set(empty) == set(main) and empty["execs_done"] is None
    assert data["totals"] == {
        "corpus_count": 5472,
        "execs_done": 408238,
        "saved_crashes": 11,
        "saved_hangs": 7,
    }
    assert len((tmp_path / "piece-summary.json").read_bytes()) < 2000


def test_log_summary_prints_counts_not_the_afl_log(tmp_path: Path):
    log = tmp_path / "afl-fuzz.log"
    lines = []
    for index in range(25000):
        lines.append(f"[*] Fuzzing test case #{index} (5434 total, 3 crashes saved)")
        lines.append("[!] WARNING: instability detected during calibration")
    lines.append("[-] PROGRAM ABORT : no seeds")
    log.write_text("\n".join(lines) + "\n")
    out = _helpers('quiet_log "$1"', str(log)).stdout.splitlines()
    assert len(out) <= 25
    assert out[-1] == "afl log afl-fuzz.log: 50001 lines, 25000 instability warnings"
    assert any("PROGRAM ABORT" in line for line in out)
    assert not any("Fuzzing test case" in line for line in out)
    assert _helpers('quiet_log "$1"', str(tmp_path / "missing.log")).stdout == ""


def test_script_traps_term_and_runs_cmin_only_after_the_grow_only_union():
    root = repo_root()
    script = (root / "containers" / "gnu-patch-fuzz.sh").read_text(encoding="utf-8")
    cmin = (root / "containers" / "gnu-patch-cmin.sh").read_text(encoding="utf-8")
    assert "trap stop_afl INT TERM" in script
    assert 'kill -TERM "$pid"' in script
    tail = script[script.index("trap stop_afl INT TERM") :]
    crashes = tail.index('mkdir -p "$OUT/crashes"')
    summary = tail.index('write_piece_summary "$OUT"')
    union = tail.index('publish_corpus "$INPUTS" "$OUT/afl" "$OUT/corpus"')
    early = tail.index('if [ "$stopping" -eq 1 ]')
    assert crashes < summary < union < early
    assert "show_fuzz_log" not in script
    assert 'cat "$stats"' not in script
    assert "one written exception to the grow-only rule" in script
    assert "Crash and hang inputs are never cmin'd or dropped" in script
    mode = script[script.index("\tcmin)") : script.index("FUZZ_MODE must be fuzz or cmin")]
    assert "cmin-only" in mode
    assert "kept all" in mode
    assert "cmin-only" in cmin
    assert cmin.index("afl-cmin -i") < cmin.index('if [ "$ONLY" = cmin-only ]')
    assert cmin.index('if [ "$ONLY" = cmin-only ]') < cmin.index("afl-tmin -i")


def test_resume_uses_dash_i_dash_and_autoresume_only_when_state_exists(tmp_path: Path):
    out = tmp_path / "out"
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "a").write_bytes(b"alpha")
    (seeds / "b").write_bytes(b"beta")
    cold = _helpers('afl_in "$1" main "$2"', str(out), str(seeds)).stdout.strip()
    assert cold == str(seeds)
    queue = out / "afl" / "main" / "queue"
    queue.mkdir(parents=True)
    (queue / "id:000000,orig:a").write_bytes(b"alpha")
    assert _helpers('afl_in "$1" main "$2"', str(out), str(seeds)).stdout.strip() == "-"
    fresh = _helpers('afl_in "$1" secondary2 "$2"', str(out), str(seeds)).stdout.strip()
    assert fresh == str(seeds)
    first = _helpers('stage_foreign "$1" "$2"', str(out), str(seeds)).stdout
    assert "foreign inputs added: 1" in first
    foreign = out / "afl" / "foreign" / "queue"
    assert [p.name for p in foreign.iterdir()] == ["id:000000,orig:foreign"]
    assert (foreign / "id:000000,orig:foreign").read_bytes() == b"beta"
    (seeds / "c").write_bytes(b"gamma")
    again = _helpers('stage_foreign "$1" "$2"', str(out), str(seeds)).stdout
    assert "foreign inputs added: 1" in again
    assert sorted(p.name for p in foreign.iterdir()) == [
        "id:000000,orig:foreign",
        "id:000001,orig:foreign",
    ]
    script = (repo_root() / "containers" / "gnu-patch-fuzz.sh").read_text(encoding="utf-8")
    block = script[script.index("if has_queue \"$OUT\" main; then") :]
    block = block[: block.index("cd \"$WORK\"")]
    assert "export AFL_AUTORESUME=1" in block
    assert block.index("export AFL_AUTORESUME=1") < block.index("else")
    assert 'rm -rf "$OUT/afl"' in block[block.index("else") :]
    assert script.count('-i "$(afl_in "$OUT"') == 2
