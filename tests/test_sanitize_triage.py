"""Incremental ASan/UBSan crash triage (#172). Fake replays only: no network,
no sanitizer build, no real binaries."""

import hashlib
import json
from pathlib import Path

from darkcomb.crashes.sanitize import (
    Replay,
    classify_replay,
    load_known,
    merge_shards,
    parse_shard,
    shard_of,
    top_frames,
    triage_shard,
)

ASAN = """==12==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000018
READ of size 1 at 0x602000000018 thread T0
    #0 0x55d1 in __asan_memcpy (/opt/gnu/patch+0x1111)
    #1 0x55d2 in pch_swap /src/patch-2.8.1/src/pch.c:1234:5
    #2 0x55d3 in another_hunk /src/patch-2.8.1/src/pch.c:1500:3
    #3 0x55d4 in main /src/patch-2.8.1/src/patch.c:400:1
    #4 0x7f00 in __libc_start_call_main ../sysdeps/nptl/libc_start_call_main.h:58:16
"""

ASAN_OTHER_ADDR = ASAN.replace("0x602000000018", "0x603000000099").replace("0x55d2", "0x9999")

UBSAN = """/src/patch-2.8.1/src/inp.c:42:7: runtime error: signed integer overflow: 2147483647 + 1
    #0 0x1 in get_line /src/patch-2.8.1/src/inp.c:42:7
    #1 0x2 in main /src/patch-2.8.1/src/patch.c:300:2
"""


def _crash(sig_output: str) -> Replay:
    return classify_replay(-6, sig_output, False)


class FakeRun:
    def __init__(self):
        self.calls = []

    def __call__(self, data: bytes, args: tuple[str, ...]) -> Replay:
        self.calls.append(data)
        if b"BOOM" in data:
            return _crash(ASAN if b"ALT" not in data else ASAN_OTHER_ADDR)
        if b"WRAP" in data:
            return classify_replay(1, UBSAN, False)
        if b"SPIN" in data:
            return classify_replay(0, "", True)
        return classify_replay(0, "", False)


def _corpus(tmp_path: Path, files: dict[str, bytes]) -> Path:
    folder = tmp_path / "corpus" / "targets" / "patch" / "crashes"
    folder.mkdir(parents=True)
    for name, data in files.items():
        (folder / name).write_bytes(data)
    return tmp_path / "corpus"


def _rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_stack_signature_buckets_ignore_addresses_and_split_bug_classes():
    a = _crash(ASAN)
    b = _crash(ASAN_OTHER_ADDR)
    assert a.kind == "crash"
    assert a.signature == b.signature
    assert a.frames == (
        "pch_swap pch.c:1234",
        "another_hunk pch.c:1500",
        "main patch.c:400",
    )
    assert top_frames(ASAN)[0] == "pch_swap pch.c:1234"
    u = classify_replay(1, UBSAN, False)
    assert u.kind == "crash" and u.signature != a.signature
    assert u.bug_class.startswith("ubsan:")
    assert classify_replay(0, "", True).kind == "hang"
    assert classify_replay(124, "", False).kind == "hang"
    assert classify_replay(0, "patch: **** malformed patch", False).kind == "no-repro"
    assert "/" not in a.signature


def test_shard_parsing_and_stable_slices():
    assert parse_shard("2/6") == (2, 6)
    digest = hashlib.sha256(b"x").hexdigest()
    assert 1 <= shard_of(digest, 6) <= 6
    assert shard_of(digest, 6) == shard_of(digest, 6)


def test_shard_writes_buckets_and_merge_dedupes(tmp_path):
    corpus = _corpus(
        tmp_path,
        {
            "c1": b"BOOM one",
            "c2": b"xxBOOM ALT two longer",
            "u1": b"WRAP",
            "h1": b"SPIN",
            "ok": b"fine",
            "c1.argv": b"cwd=/x\nargv=/bin/patch --dry-run -p0\n",
        },
    )
    run = FakeRun()
    counts = triage_shard(corpus, "patch", run, (1, 1), max_calls=50)
    assert counts["replayed"] == 5
    assert counts["crash"] == 3
    assert counts["hang"] == 1
    assert counts["no_repro"] == 1
    triage = corpus / "targets" / "patch" / "triage"
    shard = triage / "shards" / "1-of-1"
    rows = _rows(shard / "triaged.jsonl")
    assert len(rows) == 5
    classes = sorted(r["class"] for r in rows)
    assert classes.count("hang") == 1 and classes.count("no-repro") == 1
    buckets = sorted(p.name for p in shard.iterdir() if p.is_dir())
    assert len(buckets) == 3  # two crash buckets plus the hang bucket (#178)
    merged = merge_shards(corpus, "patch")
    assert merged["added"] == 5 and merged["new_buckets"] == 3
    assert not (triage / "shards").exists()
    assert len(_rows(triage / "triaged.jsonl")) == 5
    for b in buckets:
        assert (triage / b / "repro").is_file()
        assert (triage / b / "trace.txt").is_file()
        meta = json.loads((triage / b / "meta.json").read_text())
        assert meta["signature"] == b
        assert meta["repro_size"] <= meta["source_size"]
    boom = next(b for b in buckets if "heap-buffer-overflow" in b)
    assert b"BOOM" in (triage / boom / "repro").read_bytes()


def test_incremental_skips_triaged_hashes(tmp_path):
    corpus = _corpus(tmp_path, {"c1": b"BOOM one", "ok": b"fine"})
    triage_shard(corpus, "patch", FakeRun(), (1, 1), max_calls=20)
    merge_shards(corpus, "patch")
    crashes = corpus / "targets" / "patch" / "crashes"
    (crashes / "c9").write_bytes(b"WRAP new")
    run = FakeRun()
    counts = triage_shard(corpus, "patch", run, (1, 1), max_calls=20)
    assert counts["already_triaged"] == 2
    assert counts["replayed"] == 1
    assert b"BOOM one" not in run.calls
    merged = merge_shards(corpus, "patch")
    assert merged["added"] == 1 and merged["triaged"] == 3
    # A signature that already has a bucket is not minimized again.
    (crashes / "c10").write_bytes(b"BOOM again")
    counts = triage_shard(corpus, "patch", FakeRun(), (1, 1), max_calls=20)
    assert counts["replayed"] == 1 and counts["buckets"] == 0


def test_known_toml_filtering(tmp_path):
    corpus = _corpus(tmp_path, {"known-input": b"BOOM known", "u1": b"WRAP"})
    root = corpus / "targets" / "patch"
    (root / "known.toml").write_text(
        '[[crash]]\ninput = "known-input"\nreason = "filed"\n'
    )
    known = load_known(root / "known.toml")
    assert "known-input" in known.names
    counts = triage_shard(corpus, "patch", FakeRun(), (1, 1), max_calls=20)
    assert counts["known"] == 1
    assert counts["buckets"] == 1
    shard = root / "triage" / "shards" / "1-of-1"
    rows = {r["file"]: r for r in _rows(shard / "triaged.jsonl")}
    assert rows["known-input"]["known"] is True
    assert rows["u1"]["known"] is False
    buckets = [p.name for p in shard.iterdir() if p.is_dir()]
    assert len(buckets) == 1 and "heap-buffer-overflow" not in buckets[0]


def test_known_signature_filtering(tmp_path):
    corpus = _corpus(tmp_path, {"u1": b"WRAP"})
    root = corpus / "targets" / "patch"
    sig = classify_replay(1, UBSAN, False).signature
    (root / "known.toml").write_text(f'signatures = ["{sig}"]\n')
    counts = triage_shard(corpus, "patch", FakeRun(), (1, 1), max_calls=20)
    assert counts["known"] == 1 and counts["buckets"] == 0


def test_shards_split_inputs_without_overlap(tmp_path):
    files = {f"f{i}": b"BOOM %d" % i for i in range(12)}
    corpus = _corpus(tmp_path, files)
    total = 0
    for n in (1, 2, 3):
        counts = triage_shard(corpus, "patch", FakeRun(), (n, 3), minimize=False)
        total += counts["in_shard"]
    assert total == 12
    merged = merge_shards(corpus, "patch")
    assert merged["shards"] == 3 and merged["triaged"] == 12
    buckets = [
        p for p in (corpus / "targets" / "patch" / "triage").iterdir() if p.is_dir()
    ]
    assert len(buckets) == 1



class TestMaintainerReadyBuckets:
    """Maintainer-ready crash and hang buckets (#178)."""

    def _bucket_dirs(self, folder: Path) -> list[Path]:
        return sorted(p for p in folder.iterdir() if p.is_dir())


    def _stub_tmin(self, tmp_path: Path, monkeypatch, body: str) -> None:
        bindir = tmp_path / "bin"
        bindir.mkdir(exist_ok=True)
        stub = bindir / "afl-tmin"
        stub.write_text("#!/bin/sh\n" + body)
        stub.chmod(0o755)
        monkeypatch.setenv("PATH", f"{bindir}:{__import__('os').environ['PATH']}")


    # Stub afl-tmin: copy a fixed smaller output from -i to -o.
    _TMIN_SMALLER = '''
    in=""; out=""
    while [ $# -gt 0 ]; do
      case "$1" in
        -i) in="$2"; shift 2 ;;
        -o) out="$2"; shift 2 ;;
        --) shift; break ;;
        *) shift ;;
      esac
    done
    printf 'BOOM' > "$out"
    '''

    _TMIN_OTHER = _TMIN_SMALLER.replace("printf 'BOOM'", "printf 'WRAP'")


    def test_hang_inputs_get_their_own_buckets(self, tmp_path):
        corpus = _corpus(
            tmp_path,
            {
                "h1": b"SPIN one longer",
                "h2": b"SPIN",
                "h3": b"SPIN --dry-run",
                "h3.argv": b"cwd=/x\nargv=/bin/patch --dry-run -p1\n",
                "known-hang": b"SPIN known",
            },
        )
        root = corpus / "targets" / "patch"
        (root / "known.toml").write_text('[[crash]]\ninput = "known-hang"\n')
        counts = triage_shard(corpus, "patch", FakeRun(), (1, 1), max_calls=30)
        assert counts["hang"] == 4 and counts["known"] == 1
        merge_shards(corpus, "patch")
        triage = root / "triage"
        hangs = [p for p in self._bucket_dirs(triage) if p.name.startswith("hang-")]
        assert sorted(p.name for p in hangs) == ["hang-timeout-dry-run--p1", "hang-timeout-p0"]
        for b in hangs:
            assert (b / "repro").is_file()
            assert (b / "trace.txt").is_file()
            meta = json.loads((b / "meta.json").read_text())
            assert meta["kind"] == "hang"
            assert meta["signature"] == b.name
        p0 = triage / "hang-timeout-p0"
        assert (p0 / "repro").read_bytes() == b"SPIN"


    def test_hang_with_frames_uses_frames_in_signature(self):
        from darkcomb.crashes.sanitize import hang_signature

        assert hang_signature(ASAN, ()) == (
            "hang-pch_swap-pch.c-1234_another_hunk-pch.c-1500_main-patch.c-400"
        )
        assert hang_signature("", ()) == "hang-timeout-p0"


    def test_afl_tmin_result_kept_only_when_signature_matches(self, tmp_path, monkeypatch):
        plain = tmp_path / "plain-patch"
        plain.write_text("#!/bin/sh\n")
        plain.chmod(0o755)
        self._stub_tmin(tmp_path, monkeypatch, self._TMIN_SMALLER)
        corpus = _corpus(tmp_path / "a", {"c1": b"xxBOOM padding padding"})
        triage_shard(corpus, "patch", FakeRun(), (1, 1), max_calls=30, tmin_binary=str(plain))
        merge_shards(corpus, "patch")
        triage = corpus / "targets" / "patch" / "triage"
        (bucket,) = self._bucket_dirs(triage)
        meta = json.loads((bucket / "meta.json").read_text())
        assert meta["minimizer"] == "afl-tmin"
        assert (bucket / "repro").read_bytes() == b"BOOM"

        self._stub_tmin(tmp_path, monkeypatch, self._TMIN_OTHER)
        corpus = _corpus(tmp_path / "b", {"c1": b"xxBOOM padding padding"})
        triage_shard(corpus, "patch", FakeRun(), (1, 1), max_calls=30, tmin_binary=str(plain))
        merge_shards(corpus, "patch")
        triage = corpus / "targets" / "patch" / "triage"
        (bucket,) = self._bucket_dirs(triage)
        meta = json.loads((bucket / "meta.json").read_text())
        assert meta["minimizer"] == "shrink"
        assert b"BOOM" in (bucket / "repro").read_bytes()
        assert b"WRAP" not in (bucket / "repro").read_bytes()


    def test_missing_afl_tmin_falls_back_to_shrink(self, tmp_path, monkeypatch):
        empty = tmp_path / "nobin"
        empty.mkdir()
        monkeypatch.setenv("PATH", str(empty))
        corpus = _corpus(tmp_path, {"c1": b"xxBOOM padding padding"})
        triage_shard(
            corpus, "patch", FakeRun(), (1, 1), max_calls=30, tmin_binary=str(tmp_path / "plain")
        )
        shard = corpus / "targets" / "patch" / "triage" / "shards" / "1-of-1"
        (bucket,) = self._bucket_dirs(shard)
        meta = json.loads((bucket / "meta.json").read_text())
        assert meta["minimizer"] == "shrink"
        assert b"BOOM" in (bucket / "repro").read_bytes()


    def test_meta_records_command_and_upstream_version(self, tmp_path):
        corpus = _corpus(
            tmp_path,
            {
                "c1": b"BOOM one",
                "c1.argv": b"cwd=/x\nargv=/bin/patch --dry-run -o {out} -p1\n",
                "c2": b"WRAP",
            },
        )
        triage_shard(corpus, "patch", FakeRun(), (1, 1), max_calls=30, upstream_version="2.8.1")
        merge_shards(corpus, "patch")
        triage = corpus / "targets" / "patch" / "triage"
        boom = next(p for p in self._bucket_dirs(triage) if "heap-buffer-overflow" in p.name)
        meta = json.loads((boom / "meta.json").read_text())
        assert meta["command"] == ["patch", "--dry-run", "-o", "{out}", "-p1"]
        assert meta["upstream_version"] == "2.8.1"
        assert meta["kind"] == "crash"
        assert meta["rust_reproduces"] is None
        assert (boom / "command.txt").read_text() == "patch --dry-run -o {out} -p1 < repro\n"
        wrap = next(p for p in self._bucket_dirs(triage) if "ubsan" in p.name)
        meta = json.loads((wrap / "meta.json").read_text())
        assert meta["command"] == ["patch", "-p0"]
        assert (wrap / "command.txt").read_text() == "patch -p0 < repro\n"


    def test_rust_replay_recorded_when_rust_binary_given(self, tmp_path):
        rust = tmp_path / "patch-rs"
        rust.write_text(
            "#!/bin/sh\ncat > /dev/null\necho \"thread 'main' panicked at src/pch.rs:1: boom\" >&2\nexit 101\n"
        )
        rust.chmod(0o755)
        corpus = _corpus(tmp_path, {"c1": b"BOOM one"})
        triage_shard(corpus, "patch", FakeRun(), (1, 1), max_calls=30, rust_binary=str(rust))
        merge_shards(corpus, "patch")
        triage = corpus / "targets" / "patch" / "triage"
        (bucket,) = self._bucket_dirs(triage)
        meta = json.loads((bucket / "meta.json").read_text())
        assert meta["rust_reproduces"] is True
        assert "panicked at" in (bucket / "rust-trace.txt").read_text()

        rust.write_text("#!/bin/sh\ncat > /dev/null\nexit 0\n")
        corpus = _corpus(tmp_path / "b", {"c1": b"BOOM one"})
        triage_shard(corpus, "patch", FakeRun(), (1, 1), max_calls=30, rust_binary=str(rust))
        shard = corpus / "targets" / "patch" / "triage" / "shards" / "1-of-1"
        (bucket,) = self._bucket_dirs(shard)
        assert json.loads((bucket / "meta.json").read_text())["rust_reproduces"] is False


    def test_merge_shards_keeps_smallest_hang_repro_and_new_files(self, tmp_path):
        corpus = _corpus(tmp_path, {"seed": b"fine"})
        triage = corpus / "targets" / "patch" / "triage"
        big = triage / "shards" / "1-of-2" / "hang-timeout-p0"
        small = triage / "shards" / "2-of-2" / "hang-timeout-p0"
        for folder, data, tag in ((big, b"SPIN bigger", "big"), (small, b"SPIN", "small")):
            folder.mkdir(parents=True)
            (folder / "repro").write_bytes(data)
            (folder / "trace.txt").write_text(tag)
            (folder / "meta.json").write_text(json.dumps({"signature": "hang-timeout-p0", "tag": tag}))
            (folder / "command.txt").write_text("patch -p0 < repro\n")
            (folder / "rust-trace.txt").write_text(tag)
        for n in (1, 2):
            (triage / "shards" / f"{n}-of-2" / "triaged.jsonl").write_text("")
        merged = merge_shards(corpus, "patch")
        assert merged["new_buckets"] == 1
        target = triage / "hang-timeout-p0"
        assert (target / "repro").read_bytes() == b"SPIN"
        assert (target / "trace.txt").read_text() == "small"
        assert (target / "command.txt").read_text() == "patch -p0 < repro\n"
        assert (target / "rust-trace.txt").read_text() == "small"
        assert not (triage / "shards").exists()


    def test_old_triaged_rows_without_new_fields_still_load(self, tmp_path):
        from darkcomb.crashes.sanitize import load_triaged

        path = tmp_path / "triaged.jsonl"
        digest = hashlib.sha256(b"BOOM one").hexdigest()
        path.write_text(json.dumps({"sha256": digest, "class": "hang"}) + "\n")
        assert digest in load_triaged(path)


_STUB = '''#!/bin/sh
d=$(cat)
case "$d" in
  *EATER*)
    echo "==1==ERROR: AddressSanitizer: hard rss limit exhausted" >&2
    exit 1 ;;
  *BOOM*)
    echo "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1" >&2
    echo "    #1 0x1 in pch_swap /src/patch-2.8.1/src/pch.c:12:5" >&2
    kill -ABRT $$ ;;
esac
exit 0
'''


def _stub_binary(tmp_path: Path) -> Path:
    stub = tmp_path / "stub-patch"
    stub.write_text(_STUB)
    stub.chmod(0o755)
    return stub


def _cli(corpus: Path, stub: Path, *extra: str, run=None):
    """Run crashes sanitize in this process and capture its stdout.

    run replaces the binary replay, so a test can hand in FakeRun instead of
    starting the stub.
    """
    import contextlib
    import io
    import os
    from types import SimpleNamespace

    from darkcomb.crashes.sanitize import run_sanitize

    args = SimpleNamespace(
        corpus=str(corpus),
        tool="patch",
        binary=str(stub),
        shard="1/1",
        merge_shards=False,
        no_minimize=True,
        max_calls=300,
        tmin_binary=None,
        rust_binary=None,
        upstream_version="2.8.1",
        tmin_timeout=60.0,
        timeout=5.0,
        batch_size=None,
        memory_mb=None,
    )
    rest = list(extra)
    while rest:
        flag = rest.pop(0)
        value = rest.pop(0)
        if flag == "--batch-size":
            args.batch_size = int(value)
        elif flag == "--memory-mb":
            args.memory_mb = int(value)
        elif flag == "--timeout":
            args.timeout = float(value)
        else:
            raise AssertionError(f"unknown flag {flag}")
    out = io.StringIO()
    old = os.environ.get("DARKCOMB_ONE_OFF_PROOF")
    os.environ["DARKCOMB_ONE_OFF_PROOF"] = "1"
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = run_sanitize(args, run=run)
    finally:
        if old is None:
            os.environ.pop("DARKCOMB_ONE_OFF_PROOF", None)
        else:
            os.environ["DARKCOMB_ONE_OFF_PROOF"] = old
    assert code == 0
    return SimpleNamespace(stdout=out.getvalue())


def test_batch_size_limits_one_call_and_reports_remaining(tmp_path):
    corpus = _corpus(tmp_path, {f"f{i}": b"input %d" % i for i in range(5)})
    stub = _stub_binary(tmp_path)
    shard = corpus / "targets" / "patch" / "triage" / "shards" / "1-of-1"
    first = _cli(corpus, stub, "--batch-size", "2")
    assert "replayed 2" in first.stdout and "remaining 3" in first.stdout
    rows = _rows(shard / "triaged.jsonl")
    assert len(rows) == 2
    done_first = {r["sha256"] for r in rows}
    second = _cli(corpus, stub, "--batch-size", "2")
    assert "replayed 2" in second.stdout and "remaining 1" in second.stdout
    rows = _rows(shard / "triaged.jsonl")
    assert len(rows) == 4
    assert done_first < {r["sha256"] for r in rows}
    third = _cli(corpus, stub, "--batch-size", "9")
    assert "replayed 1" in third.stdout and "remaining 0" in third.stdout
    assert len(_rows(shard / "triaged.jsonl")) == 5
    # Without --batch-size the output keeps its old shape.
    plain = _cli(corpus, stub)
    assert "remaining" not in plain.stdout


def test_shard_resumes_from_its_own_partial_triaged_file(tmp_path):
    corpus = _corpus(tmp_path, {"c1": b"BOOM one", "c2": b"BOOM two", "ok": b"fine"})
    shard = corpus / "targets" / "patch" / "triage" / "shards" / "1-of-1"
    triage_shard(corpus, "patch", FakeRun(), (1, 1), minimize=False, batch_size=1)
    before = _rows(shard / "triaged.jsonl")
    assert len(before) == 1
    marker = shard / "marker"
    marker.write_text("kept")
    run = FakeRun()
    counts = triage_shard(corpus, "patch", run, (1, 1), minimize=False)
    assert counts["replayed"] == 2
    assert marker.read_text() == "kept"
    after = _rows(shard / "triaged.jsonl")
    assert after[:1] == before and len(after) == 3
    replayed = {hashlib.sha256(d).hexdigest() for d in run.calls}
    assert before[0]["sha256"] not in replayed


def test_batches_write_shared_fingerprints_and_row_fingerprint(tmp_path):
    import subprocess

    from darkcomb.crashes.memory import shared_fingerprint
    from darkcomb.crashes.sanitize import binary_runner, hang_signature

    corpus = _corpus(tmp_path, {"c1": b"BOOM one", "h1": b"SPIN", "ok": b"fine"})
    stub = _stub_binary(tmp_path)
    _cli(corpus, stub, "--batch-size", "3", run=FakeRun())
    shared = json.loads((corpus / "shared" / "fingerprints.json").read_text())
    assert shared["schema"] == "darkcomb.shared-fingerprints.v1"
    kinds = sorted(k for e in shared["fingerprints"].values() for k in e["kinds"])
    assert kinds == ["crash", "hang"]
    hang_fp = shared_fingerprint(hang_signature("", ()), "timeout")
    assert shared["fingerprints"][hang_fp]["kinds"] == ["hang"]
    crash = [e for e in shared["fingerprints"].values() if e["kinds"] == ["crash"]]
    assert crash[0]["location"] == "pch_swap pch.c:1234"
    assert crash[0]["failure_type"] == "asan:heap-buffer-overflow"
    assert crash[0]["tools"] == ["patch"]
    rows = {
        r["file"]: r
        for r in _rows(corpus / "targets" / "patch" / "triage" / "shards" / "1-of-1" / "triaged.jsonl")
    }
    assert all("fingerprint" in r for r in rows.values())
    assert rows["h1"]["fingerprint"] == hang_fp
    assert rows["c1"]["fingerprint"] in shared["fingerprints"]
    assert rows["ok"]["fingerprint"] is None
    merged = merge_shards(corpus, "patch")
    assert merged["added"] == 3
    kept = _rows(corpus / "targets" / "patch" / "triage" / "triaged.jsonl")
    assert all("fingerprint" in r for r in kept)

    # The replay timeout is injected: the wait reports the timeout at once,
    # so this checks the hang path without waiting on real time.
    waits = []

    def timed_out(proc, data, timeout):
        waits.append(timeout)
        raise subprocess.TimeoutExpired(proc.args, timeout)

    blocker = tmp_path / "stub-blocks"
    blocker.write_text("#!/bin/sh\ncat > /dev/null\nexec tail -f /dev/null\n")
    blocker.chmod(0o755)
    replay = binary_runner(str(blocker), 5.0, wait=timed_out)(b"fine", ())
    assert waits == [5.0]
    assert replay.kind == "hang"


class _FakeProc:
    """A replay process that stays alive until the watchdog kills it."""

    def __init__(self):
        self.pid = 4242
        self.returncode = None

    def poll(self):
        return self.returncode


def test_memory_limit_records_oom_and_continues(tmp_path, monkeypatch):
    import signal

    from darkcomb.crashes import sanitize

    corpus = _corpus(tmp_path, {"a-eater": b"EATER", "b-fine": b"fine"})
    stub = _stub_binary(tmp_path)
    done = _cli(corpus, stub, "--memory-mb", "200")
    assert "replayed 2" in done.stdout
    rows = {
        r["file"]: r
        for r in _rows(corpus / "targets" / "patch" / "triage" / "shards" / "1-of-1" / "triaged.jsonl")
    }
    assert rows["a-eater"]["class"] == "crash:oom"
    assert rows["a-eater"]["signature"] == "crash-oom"
    assert rows["b-fine"]["class"] == "no-repro"
    # Recorded once: a later call does not replay it again.
    again = _cli(corpus, stub, "--memory-mb", "200")
    assert "replayed 0" in again.stdout

    # The watchdog reads an injected resident-memory value and is sampled
    # directly, so no polling thread and no real-time wait are involved.
    killed = []
    monkeypatch.setattr(sanitize.os, "killpg", lambda pid, sig: killed.append((pid, sig)))
    under = sanitize.MemoryWatch(
        _FakeProc(), 200, rss_kb=lambda pid: 150 * 1024, threaded=False
    )
    assert under.sample() is False
    assert under.exceeded is False
    assert killed == []
    over = sanitize.MemoryWatch(
        _FakeProc(), 200, rss_kb=lambda pid: 600 * 1024, threaded=False
    )
    assert over.sample() is True
    assert over.exceeded is True
    assert killed == [(4242, signal.SIGKILL)]
