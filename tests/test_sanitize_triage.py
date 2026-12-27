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
    assert len(buckets) == 2
    merged = merge_shards(corpus, "patch")
    assert merged["added"] == 5 and merged["new_buckets"] == 2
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
