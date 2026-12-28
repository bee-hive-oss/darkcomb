"""Upstream HEAD recheck of triage buckets (#181). Fake shell binaries only."""

import json
import os
from pathlib import Path

from darkcomb.crashes.sanitize import classify_replay
from darkcomb.upstream_triage.recheck import run_upstream_triage

ASAN = """==12==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000018
READ of size 1 at 0x602000000018 thread T0
    #0 0x55d1 in __asan_memcpy (/opt/gnu/patch+0x1111)
    #1 0x55d2 in pch_swap /src/patch-2.8.1/src/pch.c:1234:5
    #2 0x55d3 in another_hunk /src/patch-2.8.1/src/pch.c:1500:3
    #3 0x55d4 in main /src/patch-2.8.1/src/patch.c:400:1
"""

DRAFT = "DRAFT, NOT SENT. A person must review this first."
HEAD = "abc123def456"


def _script(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\ncat > /dev/null\n" + body)
    path.chmod(0o755)
    return path


def _crash_body() -> str:
    return "cat <<'EOF' >&2\n" + ASAN + "EOF\nkill -ABRT $$\n"


class Args:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def _bucket(triage: Path, name: str, kind: str, signature: str, command: str) -> Path:
    folder = triage / name
    folder.mkdir(parents=True)
    (folder / "repro").write_bytes(b"BOOM repro")
    (folder / "trace.txt").write_text(ASAN)
    (folder / "command.txt").write_text(command + "\n")
    meta = {
        "schema": "darkcomb.crash-triage.v1",
        "tool": "patch",
        "signature": signature,
        "bug_class": "asan:heap-buffer-overflow" if kind == "crash" else "timeout",
        "frames": ["pch_swap pch.c:1234"],
        "kind": kind,
        "upstream_version": "2.8.1",
        "command": command.split(" < ")[0].split(),
        "repro_sha256": "00",
    }
    (folder / "meta.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
    return folder


def _setup(tmp_path: Path, monkeypatch, head_body: str, release_body: str | None = None):
    monkeypatch.setenv("DARKCOMB_ONE_OFF_PROOF", "1")
    corpus = tmp_path / "corpus"
    triage = corpus / "targets" / "patch" / "triage"
    triage.mkdir(parents=True)
    crash_sig = classify_replay(-6, ASAN, False).signature
    crash = _bucket(triage, crash_sig, "crash", crash_sig, "patch -p0 < repro")
    hang = _bucket(triage, "hang-timeout-p0", "hang", "hang-timeout-p0", "patch -p0 < repro")
    release = _script(tmp_path / "release-patch", release_body or _crash_body())
    head = _script(tmp_path / "head-patch", head_body)
    args = Args(
        corpus=str(corpus),
        tool="patch",
        release_binary=str(release),
        head_binary=str(head),
        head_commit=HEAD,
        head_commit_file=None,
        distro_results=None,
        timeout=2.0,
    )
    return corpus, triage, crash, hang, args


def _meta(bucket: Path) -> dict:
    return json.loads((bucket / "meta.json").read_text())


def _distro(tmp_path: Path, signatures: list[str]) -> str:
    path = tmp_path / "distro.json"
    path.write_text(
        json.dumps(
            {
                sig: [{"kind": "distro", "fails": True}, {"kind": "distro", "fails": True}]
                for sig in signatures
            }
        )
    )
    return str(path)


class TestUpstreamTriage:
    def test_bucket_still_failing_on_head_records_commit_and_label(self, tmp_path, monkeypatch):
        _, _, crash, _, args = _setup(tmp_path, monkeypatch, _crash_body())
        assert run_upstream_triage(args) == 0
        meta = _meta(crash)
        assert meta["still_on_head"] is True
        assert meta["head_commit"] == HEAD
        assert meta["githead"] == "candidate_new_bug"
        assert meta["schema"] == "darkcomb.crash-triage.v1"

    def test_bucket_fixed_on_head_gets_no_draft_and_stale_draft_is_removed(
        self, tmp_path, monkeypatch
    ):
        _, _, crash, _, args = _setup(tmp_path, monkeypatch, "exit 0\n")
        (crash / "upstream_report.md").write_text("stale\n")
        args.distro_results = _distro(tmp_path, [crash.name])
        assert run_upstream_triage(args) == 0
        meta = _meta(crash)
        assert meta["still_on_head"] is False
        assert meta["githead"] == "fixed_upstream_not_shipped"
        assert not (crash / "upstream_report.md").exists()
        assert "draft_removed" in meta

    def test_hang_bucket_is_rechecked_like_a_crash_bucket(self, tmp_path, monkeypatch):
        hang_release = "sleep 30\n"
        _, _, _, hang, args = _setup(
            tmp_path, monkeypatch, hang_release, release_body=hang_release
        )
        args.timeout = 0.5
        assert run_upstream_triage(args) == 0
        meta = _meta(hang)
        assert meta["still_on_head"] is True
        assert meta["head_kind"] == "hang"
        assert meta["githead"] == "candidate_new_bug"

    def test_gate_incomplete_without_distro_results_writes_no_draft(self, tmp_path, monkeypatch):
        _, _, crash, _, args = _setup(tmp_path, monkeypatch, _crash_body())
        assert run_upstream_triage(args) == 0
        meta = _meta(crash)
        assert meta["gate"] == "incomplete"
        assert not (crash / "upstream_report.md").exists()

    def test_gate_report_and_still_on_head_writes_upstream_report_md(self, tmp_path, monkeypatch):
        _, _, crash, _, args = _setup(tmp_path, monkeypatch, _crash_body())
        args.distro_results = _distro(tmp_path, [crash.name])
        assert run_upstream_triage(args) == 0
        meta = _meta(crash)
        assert meta["gate"] == "report"
        text = (crash / "upstream_report.md").read_text()
        assert text.startswith(DRAFT)
        assert "patch -p0 < repro" in text
        assert HEAD in text
        assert "AddressSanitizer: heap-buffer-overflow" in text
        assert "Kind: crash" in text

    def test_known_toml_bucket_is_gated_out(self, tmp_path, monkeypatch):
        corpus, _, crash, _, args = _setup(tmp_path, monkeypatch, _crash_body())
        args.distro_results = _distro(tmp_path, [crash.name])
        (corpus / "targets" / "patch" / "known.toml").write_text(
            f'signatures = ["{crash.name}"]\n'
        )
        assert run_upstream_triage(args) == 0
        assert not (crash / "upstream_report.md").exists()
        assert _meta(crash)["known"] is True

    def test_recorded_command_is_used_for_replay(self, tmp_path, monkeypatch):
        only_dry = (
            "for a in \"$@\"; do\n"
            "  if [ \"$a\" = \"--dry-run\" ]; then\n"
            + _crash_body()
            + "  fi\n"
            "done\n"
            "exit 0\n"
        )
        _, _, crash, _, args = _setup(tmp_path, monkeypatch, only_dry, release_body=only_dry)
        (crash / "command.txt").write_text("patch --dry-run -p1 < repro\n")
        assert run_upstream_triage(args) == 0
        meta = _meta(crash)
        assert meta["release_kind"] == "crash"
        assert meta["still_on_head"] is True

    def test_missing_head_binary_or_commit_exits_2_without_changes(self, tmp_path, monkeypatch):
        _, _, crash, _, args = _setup(tmp_path, monkeypatch, _crash_body())
        before = (crash / "meta.json").read_text()
        args.head_binary = str(tmp_path / "missing-head")
        try:
            run_upstream_triage(args)
            raised = None
        except SystemExit as exc:
            raised = exc.code
        assert raised == 2
        assert (crash / "meta.json").read_text() == before

        args.head_binary = str(tmp_path / "head-patch")
        args.head_commit = None
        try:
            run_upstream_triage(args)
            raised = None
        except SystemExit as exc:
            raised = exc.code
        assert raised == 2
        assert (crash / "meta.json").read_text() == before

    def test_stdout_prints_counts_only(self, tmp_path, monkeypatch, capsys):
        _, _, crash, hang, args = _setup(tmp_path, monkeypatch, _crash_body())
        capsys.readouterr()
        assert run_upstream_triage(args) == 0
        out = capsys.readouterr().out
        lines = [line for line in out.splitlines() if line.strip()]
        assert len(lines) == 1
        assert lines[0].startswith("upstream triage: buckets ")
        assert "BOOM" not in out
        assert crash.name not in out
        assert hang.name not in out
        assert os.environ.get("DARKCOMB_ONE_OFF_PROOF") == "1"
