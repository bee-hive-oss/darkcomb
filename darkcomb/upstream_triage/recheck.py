"""Recheck each triage bucket on the release build and upstream HEAD (#181)."""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

from darkcomb.crashes.sanitize import (
    binary_runner,
    hang_signature,
    is_known,
    load_known,
    tool_root,
)
from darkcomb.crashes.triage import refuse_inside_repo
from darkcomb.draft_upstream.upstream_report import render_tracker
from darkcomb.gate.dont_report import gate
from darkcomb.githead.compare import compare
from darkcomb.guard import require_actions

DRAFT_LINE = "DRAFT, NOT SENT. A person must review this first."
DRAFT_NAME = "upstream_report.md"


def _exit2(message: str) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(2)


def _require_start(binary: Path) -> None:
    """A build that cannot start, say without a library, would look like a fix upstream."""
    try:
        done = subprocess.run(
            [binary.resolve(), "--version"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        _exit2(f"binary does not start: {exc}")
    if done.returncode in (126, 127):
        _exit2(f"binary does not start: {done.stderr.decode('utf-8', 'replace').strip()}")


def _head_commit(args) -> str:
    if args.head_commit:
        return str(args.head_commit).strip()
    if args.head_commit_file:
        path = Path(args.head_commit_file).expanduser()
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace").strip()
            if text:
                return text.splitlines()[0].strip()
    return ""


def _args_from_command_txt(path: Path) -> tuple[str, ...] | None:
    if not path.is_file():
        return None
    line = path.read_text(encoding="utf-8", errors="replace").strip()
    if not line:
        return None
    try:
        words = shlex.split(line)
    except ValueError:
        words = line.split()
    if len(words) >= 2 and words[-2] == "<" and words[-1] == "repro":
        words = words[:-2]
    if words and words[0] == "patch":
        words = words[1:]
    return tuple(words)


def bucket_args(bucket: Path, meta: dict[str, Any]) -> tuple[str, ...]:
    """Recorded replay arguments: command.txt, else meta command, else -p0."""
    recorded = _args_from_command_txt(bucket / "command.txt")
    if recorded is not None:
        return recorded or ("-p0",)
    command = meta.get("command")
    if isinstance(command, list) and all(isinstance(w, str) for w in command):
        words = list(command)
        if words and words[0] == "patch":
            words = words[1:]
        return tuple(words) or ("-p0",)
    if isinstance(command, str) and command.strip():
        words = shlex.split(command)
        if words and words[0] == "patch":
            words = words[1:]
        return tuple(words) or ("-p0",)
    return ("-p0",)


def list_buckets(triage_dir: Path) -> list[Path]:
    if not triage_dir.is_dir():
        return []
    return sorted(
        p for p in triage_dir.iterdir() if p.is_dir() and p.name != "shards"
    )


def _replay_signature(result, args: tuple[str, ...]) -> str:
    if result.kind == "hang":
        return hang_signature(result.output, args)
    return result.signature


def _fails(result, kind: str, signature: str, args: tuple[str, ...], same_signature: bool) -> bool:
    if kind == "hang":
        return result.kind == "hang"
    if result.kind != "crash":
        return False
    return not (same_signature and _replay_signature(result, args) != signature)


def _repro_text(data: bytes) -> str:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data.hex()
    if "\x00" in text:
        return data.hex()
    return text


def _command_text(bucket: Path, meta: dict[str, Any], args: tuple[str, ...]) -> str:
    path = bucket / "command.txt"
    if path.is_file() and path.read_text(encoding="utf-8", errors="replace").strip():
        return path.read_text(encoding="utf-8", errors="replace").strip()
    return " ".join(["patch", *args]) + " < repro"


def _sanitizer_line(trace: str, meta: dict[str, Any]) -> str:
    for line in trace.splitlines():
        if "ERROR: " in line or "runtime error:" in line:
            return line.strip()
    for line in trace.splitlines():
        if line.strip():
            return line.strip()
    return str(meta.get("bug_class") or "not recorded")


def _draft_text(
    bucket: Path,
    meta: dict[str, Any],
    tool: str,
    args: tuple[str, ...],
    head_commit: str,
    kind: str,
) -> str:
    repro = (bucket / "repro").read_bytes()
    trace_path = bucket / "trace.txt"
    trace = trace_path.read_text(encoding="utf-8", errors="replace") if trace_path.is_file() else ""
    frames = meta.get("frames") if isinstance(meta.get("frames"), list) else []
    bug_class = str(meta.get("bug_class") or kind)
    summary = bug_class + (f" at {frames[0]}" if frames else "")
    command = _command_text(bucket, meta, args)
    sanitizer = _sanitizer_line(trace, meta)
    finding = {
        "class": "GNU bug",
        "tool": tool,
        "checks": {"ready_for_report": True},
        "gnu_version": str(meta.get("upstream_version") or "2.8.1"),
        "summary": summary,
        "reproducer": command + "\n" + _repro_text(repro),
        "expected": "The tool finishes without crashing or hanging.",
        "actual": f"The {kind} reproduces on the release build and on upstream HEAD.",
        "sanitizer": sanitizer,
    }
    rendered = render_tracker(finding)
    body = rendered.split("\n", 1)[1] if rendered.startswith(DRAFT_LINE) else rendered
    return (
        DRAFT_LINE
        + "\n"
        + body.lstrip("\n")
        + f"Upstream HEAD commit: {head_commit}\n"
        + "Still fails on HEAD: yes\n"
        + f"Kind: {kind}\n"
    )


def _write_meta(path: Path, meta: dict[str, Any]) -> None:
    text = json.dumps(meta, indent=2, sort_keys=True) + "\n"
    if not path.is_file() or path.read_text(encoding="utf-8") != text:
        path.write_text(text, encoding="utf-8")


def _load_distro(path: str | None) -> dict[str, list[dict[str, Any]]]:
    if not path:
        return {}
    file = Path(path).expanduser()
    if not file.is_file():
        _exit2(f"distro results not found: {path}")
    data = json.loads(file.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def run_upstream_triage(args) -> int:
    require_actions("upstream-triage")
    corpus = Path(args.corpus).expanduser()
    if not corpus.is_dir():
        raise SystemExit(f"corpus checkout not found: {corpus}")
    tool = args.tool
    head = Path(args.head_binary).expanduser() if args.head_binary else None
    if head is None or not head.is_file() or not os.access(head, os.X_OK):
        _exit2(f"head binary not found: {args.head_binary}")
    release = Path(args.release_binary).expanduser() if args.release_binary else None
    if release is None or not release.is_file() or not os.access(release, os.X_OK):
        _exit2(f"release binary not found: {args.release_binary}")
    for path in (release, head):
        _require_start(path)
    head_commit = _head_commit(args)
    if not head_commit:
        _exit2("head commit not given: pass --head-commit or --head-commit-file")
    distro = _load_distro(args.distro_results)

    root = tool_root(corpus, tool)
    triage_dir = root / "triage"
    refuse_inside_repo(triage_dir)
    known = load_known(root / "known.toml")
    run_release = binary_runner(str(release), args.timeout)
    run_head = binary_runner(str(head), args.timeout)

    buckets = still = gated = drafts = 0
    for bucket in list_buckets(triage_dir):
        repro_path = bucket / "repro"
        meta_path = bucket / "meta.json"
        if not repro_path.is_file() or not meta_path.is_file():
            continue
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        if not isinstance(meta, dict):
            continue
        buckets += 1
        signature = str(meta.get("signature") or bucket.name)
        kind = meta.get("kind")
        if kind not in ("crash", "hang"):
            kind = "hang" if bucket.name.startswith("hang-") else "crash"
        data = repro_path.read_bytes()
        replay_args = bucket_args(bucket, meta)
        release_result = run_release(data, replay_args)
        head_result = run_head(data, replay_args)
        release_fails = _fails(release_result, kind, signature, replay_args, False)
        head_fails = _fails(head_result, kind, signature, replay_args, True)
        label = compare(release_fails, head_fails)

        meta["still_on_head"] = head_fails
        meta["head_commit"] = head_commit
        meta["head_kind"] = head_result.kind
        meta["release_kind"] = release_result.kind
        meta["githead"] = label
        if kind == "crash" and head_result.kind == "crash" and head_result.signature != signature:
            meta["head_signature"] = head_result.signature
        else:
            meta.pop("head_signature", None)

        repro_sha = hashlib.sha256(data).hexdigest()
        known_hit = is_known(known, bucket.name, repro_sha, signature) or is_known(
            known, bucket.name, str(meta.get("source_sha256") or ""), signature
        )
        results: list[dict[str, Any]] = [{"kind": "upstream", "fails": release_fails}]
        extra = distro.get(signature)
        if isinstance(extra, list):
            results.extend(item for item in extra if isinstance(item, dict))
        verdict = gate(results)
        meta["gate"] = verdict["answer"]
        meta["gate_reason"] = verdict["reason"]
        meta["known"] = known_hit

        if head_fails:
            still += 1
        if known_hit or verdict["answer"] != "report":
            gated += 1

        qualifies = head_fails and verdict["answer"] == "report" and not known_hit
        draft_path = bucket / DRAFT_NAME
        if qualifies:
            try:
                text = _draft_text(bucket, meta, tool, replay_args, head_commit, kind)
            except ValueError as exc:
                meta["draft_error"] = str(exc)
                qualifies = False
            else:
                meta.pop("draft_error", None)
                if not draft_path.is_file() or draft_path.read_text(encoding="utf-8") != text:
                    draft_path.write_text(text, encoding="utf-8")
                meta.pop("draft_removed", None)
                drafts += 1
        if not qualifies and draft_path.is_file():
            draft_path.unlink()
            if not head_fails:
                why = f"no longer fails on upstream HEAD ({label})"
            elif known_hit:
                why = "listed in known.toml"
            elif meta.get("draft_error"):
                why = str(meta["draft_error"])
            else:
                why = f"gate is {verdict['answer']}"
            meta["draft_removed"] = why
        _write_meta(meta_path, meta)

    print(
        f"upstream triage: buckets {buckets}, still on head {still}, "
        f"gated out {gated}, drafts {drafts}"
    )
    return 0
