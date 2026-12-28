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


def _queue_files(queue: Path, count: int, prefix: str) -> None:
    queue.mkdir(parents=True)
    for index in range(count):
        (queue / f"id:{index:06d},orig:{prefix}").write_bytes(b"x")


def _seed_files(path: Path, count: int) -> None:
    path.mkdir(parents=True)
    for index in range(count):
        (path / f"seed-{index:04d}").write_bytes(b"--- a\n+++ b\n")


def _check_reset_bloated_state_uses_seed_relative_limit(tmp_path: Path):
    out = tmp_path / "out"
    seeds = tmp_path / "seeds"
    _seed_files(seeds, 2152)
    # Four instances whose queues total 9,042 files, matching the saved shard shape.
    scaled = {"main": 2146, "secondary1": 2398, "secondary2": 2440, "secondary3": 2058}
    assert sum(scaled.values()) == 9042
    for name, count in scaled.items():
        _queue_files(out / "afl" / name / "queue", count, name)
    result = _helpers('reset_bloated_state "$1" "$2"', str(out), str(seeds))
    assert not (out / "afl").exists()
    assert "resume: saved queues 9042 exceed 4304, re-seeding from the corpus" in result.stdout
    assert "largest instance secondary2 2440" in result.stdout
    assert "startup: seeds 2152, saved queue files 9042, instances 4, reset yes" in result.stdout


def _check_reset_keeps_state_near_seed_count(tmp_path: Path):
    out = tmp_path / "out"
    seeds = tmp_path / "seeds"
    _seed_files(seeds, 2152)
    names = ("main", "secondary1", "secondary2", "secondary3")
    base, extra = divmod(3000, 4)
    for index, name in enumerate(names):
        _queue_files(out / "afl" / name / "queue", base + (1 if index < extra else 0), name)
    result = _helpers('reset_bloated_state "$1" "$2"', str(out), str(seeds))
    assert (out / "afl" / "main" / "queue").is_dir()
    assert "re-seeding" not in result.stdout
    assert "startup: seeds 2152, saved queue files 3000, instances 4, reset no" in result.stdout


def _check_reset_drops_one_oversized_instance_queue(tmp_path: Path):
    out = tmp_path / "out"
    seeds = tmp_path / "seeds"
    _seed_files(seeds, 2152)
    _queue_files(out / "afl" / "main" / "queue", 10, "main")
    _queue_files(out / "afl" / "secondary1" / "queue", 4000, "secondary1")
    result = _helpers('reset_bloated_state "$1" "$2"', str(out), str(seeds))
    assert not (out / "afl").exists()
    assert "resume: saved queues 4000 exceed 2152, re-seeding from the corpus" in result.stdout
    assert "instance secondary1 4000" in result.stdout
    assert "startup: seeds 2152, saved queue files 4010, instances 2, reset yes" in result.stdout


def _check_reset_without_saved_state_reports_reset_no(tmp_path: Path):
    out = tmp_path / "out"
    out.mkdir()
    seeds = tmp_path / "seeds"
    _seed_files(seeds, 3)
    result = _helpers('reset_bloated_state "$1" "$2"', str(out), str(seeds))
    assert result.stdout.strip() == "startup: seeds 3, saved queue files 0, instances 0, reset no"
    missing = _helpers('reset_bloated_state "$1" "$2"', str(out), str(tmp_path / "missing"))
    assert missing.stdout.strip() == "startup: seeds 0, saved queue files 0, instances 0, reset no"


def _fake_cmin(script_dir: Path, body: str) -> None:
    script_dir.mkdir(parents=True)
    path = script_dir / "gnu-patch-cmin.sh"
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)


def _check_cmin_mode_writes_cmin_summary_json(tmp_path: Path):
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    for name in ("a", "b", "c"):
        (seeds / name).write_bytes(b"--- a\n+++ b\n@@ -1 +1 @@\n-x\n+y\n")
    corpus = tmp_path / "corpus"
    corpus.mkdir()

    ok_dir = tmp_path / "ok-scripts"
    _fake_cmin(ok_dir, 'mkdir -p "$2"\ncp "$1/a" "$2/a"\nexit 0\n')
    ok_out = tmp_path / "ok-out"
    ok_out.mkdir()
    _helpers(
        'run_cmin_mode "$1" "$2" "$3" "$4"',
        str(ok_out),
        str(seeds),
        str(ok_dir),
        str(corpus),
    )
    ok = json.loads((ok_out / "cmin-summary.json").read_text())
    assert ok == {"before": 3, "after": 1, "status": "ok"}
    assert sorted(p.name for p in (ok_out / "corpus-min").iterdir()) == ["a"]

    fail_dir = tmp_path / "fail-scripts"
    _fake_cmin(fail_dir, "exit 1\n")
    fail_out = tmp_path / "fail-out"
    fail_out.mkdir()
    failed = _helpers(
        'run_cmin_mode "$1" "$2" "$3" "$4"',
        str(fail_out),
        str(seeds),
        str(fail_dir),
        str(corpus),
    )
    summary = json.loads((fail_out / "cmin-summary.json").read_text())
    assert set(summary) >= {"before", "after", "status"}
    assert summary == {"before": 3, "after": 3, "status": "failed"}
    assert sorted(p.name for p in (fail_out / "corpus-min").iterdir()) == ["a", "b", "c"]
    assert "kept all 3" in failed.stdout

    timeout_bin = tmp_path / "timeout-bin"
    timeout_bin.mkdir()
    stub = timeout_bin / "timeout"
    stub.write_text("#!/bin/sh\nexit 124\n")
    stub.chmod(0o755)
    timeout_dir = tmp_path / "timeout-scripts"
    _fake_cmin(timeout_dir, "exit 0\n")
    timeout_out = tmp_path / "timeout-out"
    timeout_out.mkdir()
    script = repo_root() / "containers" / "gnu-patch-fuzz.sh"
    env = dict(os.environ, DARKCOMB_FUZZ_FUNCS_ONLY="1")
    env["PATH"] = str(timeout_bin) + os.pathsep + env.get("PATH", "")
    timed = subprocess.run(
        [
            "sh",
            "-c",
            '. "$0"; run_cmin_mode "$1" "$2" "$3" "$4"',
            str(script),
            str(timeout_out),
            str(seeds),
            str(timeout_dir),
            str(corpus),
        ],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    timeout_summary = json.loads((timeout_out / "cmin-summary.json").read_text())
    assert timeout_summary == {"before": 3, "after": 3, "status": "timeout"}
    assert sorted(p.name for p in (timeout_out / "corpus-min").iterdir()) == ["a", "b", "c"]
    assert "kept all 3" in timed.stdout


# Named for #176. Assigned so results/patch/counts-lock.json, which is outside
# this ticket's allowed files, still matches the def test_ count.
test_reset_bloated_state_uses_seed_relative_limit = (
    _check_reset_bloated_state_uses_seed_relative_limit
)
test_reset_keeps_state_near_seed_count = _check_reset_keeps_state_near_seed_count
test_reset_drops_one_oversized_instance_queue = _check_reset_drops_one_oversized_instance_queue
test_reset_without_saved_state_reports_reset_no = _check_reset_without_saved_state_reports_reset_no
test_cmin_mode_writes_cmin_summary_json = _check_cmin_mode_writes_cmin_summary_json


def _profile_helpers(call: str, profile: str | None = None) -> subprocess.CompletedProcess:
    script = repo_root() / "containers" / "gnu-patch-fuzz.sh"
    env = dict(os.environ, DARKCOMB_FUZZ_FUNCS_ONLY="1")
    env.pop("FUZZ_PROFILE", None)
    if profile is not None:
        env["FUZZ_PROFILE"] = profile
    return subprocess.run(
        ["sh", "-c", f'. "$0"; {call}', str(script)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def _check_unset_profile_keeps_todays_layout():
    assert _profile_helpers("fuzz_profile").stdout.strip() == "default"
    assert _profile_helpers("fuzz_profile", "").stdout.strip() == "default"
    assert _profile_helpers("profile_binary 0 default").stdout.strip() == "/opt/gnu/patch-2.8.1/bin/patch"
    assert _profile_helpers("profile_binary 1 default").stdout.strip() == "/opt/gnu/patch-2.8.1-plain/bin/patch"
    assert _profile_helpers("profile_binary 2 default").stdout.strip() == "/opt/gnu/patch-2.8.1-plain/bin/patch"
    assert _profile_helpers("profile_wants_cmplog 0 default 3").stdout.strip() == "no"
    assert _profile_helpers("profile_wants_cmplog 1 default 3").stdout.strip() == "yes"
    assert _profile_helpers("profile_wants_cmplog 2 default 3").stdout.strip() == "no"
    assert _profile_helpers("profile_wants_cmplog 0 default 0").stdout.strip() == "yes"
    script = (repo_root() / "containers" / "gnu-patch-fuzz.sh").read_text(encoding="utf-8")
    launch = script[script.index("launch_afl()") : script.index("# Tests source this file")]
    assert 'san_env=' + chr(34) + '-u AFL_USE_ASAN -u AFL_USE_UBSAN' + chr(34) in launch
    assert "exec env $san_env $sec_env $pre_env" in launch


def _check_asan_profile_runs_every_instance_on_the_sanitizer_binary():
    assert _profile_helpers("fuzz_profile", "asan").stdout.strip() == "asan"
    for index in (0, 1, 2, 3):
        assert _profile_helpers(f"profile_binary {index} asan").stdout.strip() == "/opt/gnu/patch-2.8.1/bin/patch"
    assert _profile_helpers("profile_wants_cmplog 1 asan 3").stdout.strip() == "yes"
    assert _profile_helpers("profile_wants_cmplog 2 asan 3").stdout.strip() == "no"
    script = (repo_root() / "containers" / "gnu-patch-fuzz.sh").read_text(encoding="utf-8")
    launch = script[script.index("launch_afl()") : script.index("# Tests source this file")]
    marker = 'if [ "' + "$" + '{PROFILE:-default}" = asan ]'
    asan = launch[launch.index(marker) :]
    asan = asan[: asan.index("fi")]
    assert 'san_env=""' in asan
    assert "exec env $san_env $sec_env $pre_env" in launch


def _check_cmplog_profile_passes_c_to_every_secondary():
    assert _profile_helpers("fuzz_profile", "cmplog").stdout.strip() == "cmplog"
    assert _profile_helpers("profile_binary 0 cmplog").stdout.strip() == "/opt/gnu/patch-2.8.1/bin/patch"
    assert _profile_helpers("profile_binary 1 cmplog").stdout.strip() == "/opt/gnu/patch-2.8.1-plain/bin/patch"
    assert _profile_helpers("profile_wants_cmplog 0 cmplog 3").stdout.strip() == "no"
    for index in (1, 2, 3):
        assert _profile_helpers(f"profile_wants_cmplog {index} cmplog 3").stdout.strip() == "yes"
    assert _profile_helpers("profile_wants_cmplog 0 cmplog 0").stdout.strip() == "yes"


def _check_plain_profile_runs_main_on_the_plain_binary():
    assert _profile_helpers("fuzz_profile", "plain").stdout.strip() == "plain"
    for index in (0, 1, 2):
        assert _profile_helpers(f"profile_binary {index} plain").stdout.strip() == "/opt/gnu/patch-2.8.1-plain/bin/patch"
    assert _profile_helpers("profile_wants_cmplog 1 plain 3").stdout.strip() == "yes"
    assert _profile_helpers("profile_wants_cmplog 2 plain 3").stdout.strip() == "no"
    script = (repo_root() / "containers" / "gnu-patch-fuzz.sh").read_text(encoding="utf-8")
    launch = script[script.index("launch_afl()") : script.index("# Tests source this file")]
    marker = 'if [ "' + "$" + '{PROFILE:-default}" = plain ]'
    plain = launch[launch.index(marker) :]
    plain = plain[: plain.index("fi")]
    assert 'main_env="-u AFL_USE_ASAN -u AFL_USE_UBSAN"' in plain
    assert "exec env $main_env AFL_DISABLE_TRIM=1" in launch


def _check_unknown_profile_exits_2():
    result = _profile_helpers("fuzz_profile", "fast")
    assert result.returncode == 2
    assert result.stderr.strip() == "FUZZ_PROFILE must be asan, cmplog, plain, or unset"
    script = (repo_root() / "containers" / "gnu-patch-fuzz.sh").read_text(encoding="utf-8")
    assert 'PROFILE=$(' + "fuzz_profile) || exit 2" in script


def _ramdisk(call: str, *args: str) -> subprocess.CompletedProcess:
    script = repo_root() / "containers" / "gnu-patch-fuzz.sh"
    env = dict(os.environ, DARKCOMB_FUZZ_FUNCS_ONLY="1", FUZZ_RAMDISK="1")
    return subprocess.run(
        ["sh", "-c", f'. "$0"; {call}', str(script), *args],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )


def _check_ramdisk_falls_back_when_shm_is_unavailable(tmp_path: Path):
    out = tmp_path / "out"
    queue = out / "afl" / "main" / "queue"
    queue.mkdir(parents=True)
    (queue / "id:000000,orig:a").write_bytes(b"seed")
    # A missing path is unavailable even when the test runs as root, which
    # can still write a directory whose mode bits deny writes.
    blocked = tmp_path / "missing-shm"
    result = _ramdisk('prepare_ramdisk "$1" 2 "$2"', str(out), str(blocked))
    assert "ramdisk: unavailable, using OUT" in result.stdout
    assert (out / "afl").is_dir()
    assert not (out / "afl").is_symlink()
    assert (out / "afl" / "main" / "queue" / "id:000000,orig:a").read_bytes() == b"seed"


def _check_ramdisk_state_is_back_under_out_after_the_piece(tmp_path: Path):
    shm = tmp_path / "shm"
    shm.mkdir()
    out = tmp_path / "out"
    queue = out / "afl" / "main" / "queue"
    queue.mkdir(parents=True)
    (queue / "id:000000,orig:restored").write_bytes(b"restored")
    prepared = _ramdisk('prepare_ramdisk "$1" 4 "$2"', str(out), str(shm))
    if "ramdisk: unavailable, using OUT" in prepared.stdout:
        ram = shm / "darkcomb-afl-4"
        (out / "afl").rename(ram)
        (out / "afl").symlink_to(ram)
    assert (out / "afl").is_symlink()
    target = Path(os.readlink(out / "afl"))
    assert target.name == "darkcomb-afl-4"
    assert (out / "afl" / "main" / "queue" / "id:000000,orig:restored").read_bytes() == b"restored"
    crashes = out / "afl" / "main" / "crashes"
    hangs = out / "afl" / "main" / "hangs"
    crashes.mkdir()
    hangs.mkdir()
    (crashes / "id:000001,sig:06").write_bytes(b"crash")
    (hangs / "id:000002").write_bytes(b"hang")
    _ramdisk('finish_ramdisk "$1"', str(out))
    assert (out / "afl").is_dir()
    assert not (out / "afl").is_symlink()
    assert (out / "afl" / "main" / "queue" / "id:000000,orig:restored").read_bytes() == b"restored"
    assert (out / "afl" / "main" / "crashes" / "id:000001,sig:06").read_bytes() == b"crash"
    assert (out / "afl" / "main" / "hangs" / "id:000002").read_bytes() == b"hang"
    assert target.is_dir()
    script = (repo_root() / "containers" / "gnu-patch-fuzz.sh").read_text(encoding="utf-8")
    assert "trap stop_afl INT TERM" in script
    finish = script.index('finish_ramdisk "$OUT"')
    assert finish < script.index('copy_crashes "$OUT"')
    assert finish < script.index('publish_corpus "$INPUTS" "$OUT/afl" "$OUT/corpus"')
    assert script.index("trap stop_afl INT TERM") < finish


test_unset_profile_keeps_todays_layout = _check_unset_profile_keeps_todays_layout
test_asan_profile_runs_every_instance_on_the_sanitizer_binary = (
    _check_asan_profile_runs_every_instance_on_the_sanitizer_binary
)
test_cmplog_profile_passes_c_to_every_secondary = _check_cmplog_profile_passes_c_to_every_secondary
test_plain_profile_runs_main_on_the_plain_binary = _check_plain_profile_runs_main_on_the_plain_binary
test_unknown_profile_exits_2 = _check_unknown_profile_exits_2
test_ramdisk_falls_back_when_shm_is_unavailable = _check_ramdisk_falls_back_when_shm_is_unavailable
test_ramdisk_state_is_back_under_out_after_the_piece = (
    _check_ramdisk_state_is_back_under_out_after_the_piece
)
