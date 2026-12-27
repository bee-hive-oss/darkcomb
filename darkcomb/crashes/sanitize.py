"""Incremental ASan/UBSan crash triage for the private corpus (darkcomb #172).

`darkcomb crashes sanitize <corpus>` replays the crash and hang inputs in
`targets/<tool>/crashes/` against stock upstream GNU patch built with
ASan + UBSan, with a tight timeout per input. Every input is classified as
`crash:<stack-signature>`, `hang` or `no-repro`. The signature is the
normalized bug class plus the top stack frames.

Already-processed input hashes are kept in `targets/<tool>/triage/triaged.jsonl`,
so a later run only replays new files. `--shard N/M` gives each shard a fixed
slice of the hashes, for a backfill fanned out over several runners. Each shard
writes only its own files under `targets/<tool>/triage/shards/<N>-of-<M>/`.
`--merge-shards` folds those shard files into `triaged.jsonl` and keeps one
minimized reproducer per unique crash signature in
`targets/<tool>/triage/<signature>/` (`repro`, `trace.txt`, `meta.json`).

`targets/<tool>/known.toml` is cross-referenced: an input or signature listed
there is recorded as known and gets no new bucket.

Everything is written inside the private corpus checkout, never inside this
repo, and stdout gets aggregate counts only.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple

from darkcomb.crashes import memory
from darkcomb.crashes.triage import (
    MAX_INPUT,
    NOT_INPUTS,
    classify,
    legacy_tool_dir,
    refuse_inside_repo,
)
from darkcomb.guard import require_actions
from darkcomb.shrink.shrink import shrink

SCHEMA = "darkcomb.crash-triage.v1"
DEFAULT_TIMEOUT = 5.0
DEFAULT_MAX_CALLS = 300
TOP_FRAMES = 3
_SHARD = re.compile(r"([1-9][0-9]*)/([1-9][0-9]*)")
_SKIP_FRAME = ("__interceptor_", "__asan", "__sanitizer", "__ubsan", "__libc_", "_start")
_SKIP_WHERE = ("libasan", "libclang_rt", "compiler-rt", "sanitizer_common", "libc.so")
_FRAME = re.compile(r"^\s*#\d+\s+0x[0-9a-f]+\s+in\s+(\S+)\s+(\S+)")
_BARE_FRAME = re.compile(r"^\s*#\d+\s+0x[0-9a-f]+\s+\(([^)+]+)\+(0x[0-9a-f]+)\)")


class Replay(NamedTuple):
    """One replay: its class, bucket signature, frames and raw sanitizer output."""

    kind: str  # "crash", "hang" or "no-repro"
    signature: str  # bucket folder name, "" for no-repro
    bug_class: str
    frames: tuple[str, ...]
    output: str


Runner = Callable[[bytes, tuple[str, ...]], Replay]


def parse_shard(text: str) -> tuple[int, int]:
    match = _SHARD.fullmatch(text or "")
    if not match:
        raise SystemExit(f"--shard must be N/M with 1 <= N <= M, got {text!r}")
    n, m = int(match.group(1)), int(match.group(2))
    if n > m:
        raise SystemExit(f"--shard must be N/M with 1 <= N <= M, got {text!r}")
    return n, m


def shard_of(digest: str, m: int) -> int:
    """1-based shard for an input hash. Stable across runs and shard counts."""
    return int(digest[:16], 16) % m + 1


def _norm_frame(func: str, where: str) -> str:
    parts = where.split(":")
    name = os.path.basename(parts[0])
    line_no = f":{parts[1]}" if len(parts) > 1 and parts[1].isdigit() else ""
    func = re.sub(r"\.\w+$", "", func)  # clone suffixes such as .isra.0
    return f"{func} {name}{line_no}"


def top_frames(output: str, limit: int = TOP_FRAMES) -> tuple[str, ...]:
    frames: list[str] = []
    for line in output.splitlines():
        frame = _FRAME.match(line)
        if frame:
            func, where = frame.groups()
            if func.startswith(_SKIP_FRAME) or any(b in where for b in _SKIP_WHERE):
                continue
            frames.append(_norm_frame(func, where))
        else:
            bare = _BARE_FRAME.match(line)
            if bare and not any(b in bare.group(1) for b in _SKIP_WHERE):
                frames.append(f"{os.path.basename(bare.group(1))}+{bare.group(2)}")
        if len(frames) >= limit:
            break
    return tuple(frames)


def slug(text: str) -> str:
    out = re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-.")
    return out[:120] or "unknown"


def classify_replay(returncode: int, output: str, timed_out: bool) -> Replay:
    """Turn one replay result into a crash, hang or no-repro."""
    found = classify(returncode, output, timed_out)
    if found is None:
        return Replay("no-repro", "", "", (), output)
    if found.failure_type == "timeout":
        return Replay("hang", "hang", "timeout", (), output)
    bug = slug(found.failure_type.replace(":", "-"))
    frames = top_frames(output)
    if not frames and found.location:
        frames = (found.location,)
    sig = "crash-" + bug + ("-" + slug("_".join(frames)) if frames else "")
    return Replay("crash", sig, found.failure_type, frames, output)


def binary_runner(
    binary: str, timeout: float, default_args: tuple[str, ...] = ("-p0",)
) -> Runner:
    """Run the sanitizer build of the tool on each input, fed on stdin."""
    binary = str(Path(binary).expanduser().resolve())  # runs with cwd in a temp dir

    def run(data: bytes, args: tuple[str, ...]) -> Replay:
        with tempfile.TemporaryDirectory(prefix="darkcomb-triage-") as tmp:
            work = Path(tmp)
            argv = [binary]
            for arg in args or default_args:
                argv.append(
                    arg.replace("{out}", str(work / "out.txt")).replace(
                        "{rej}", str(work / "rej.txt")
                    )
                )
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "abort_on_error=1:detect_leaks=0:symbolize=1"
            env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1:symbolize=1"
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                cwd=work,
                env=env,
                start_new_session=True,
            )
            timed_out = False
            try:
                _, err = proc.communicate(data, timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                _, err = proc.communicate()
                timed_out = True
        text = (err or b"")[:MAX_INPUT].decode("utf-8", "replace")
        return classify_replay(proc.returncode, text, timed_out)

    return run


def read_args(sidecar: Path) -> tuple[str, ...]:
    """Patch arguments from a crash's `.argv` sidecar (without the binary)."""
    if not sidecar.is_file():
        return ()
    for line in sidecar.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("argv="):
            parts = shlex.split(line[5:])
            return tuple(parts[1:])
    return ()


def tool_root(corpus: Path, tool: str) -> Path:
    wanted = corpus / "targets" / tool
    if wanted.is_dir():
        return wanted
    old = legacy_tool_dir(tool)
    if old and (corpus / old).is_dir():
        return corpus / old
    return wanted


def list_inputs(corpus: Path, tool: str) -> list[tuple[str, Path]]:
    folder = tool_root(corpus, tool) / "crashes"
    found: list[tuple[str, Path]] = []
    if not folder.is_dir():
        return found
    for path in sorted(folder.iterdir()):
        if (
            not path.is_file()
            or path.name.startswith(("README", "."))
            or path.name in NOT_INPUTS
            or path.name.endswith(".argv")
            or path.stat().st_size > MAX_INPUT
        ):
            continue
        found.append((path.name, path))
    return found


def load_triaged(path: Path) -> dict[str, dict[str, Any]]:
    rows: dict[str, dict[str, Any]] = {}
    if not path.is_file():
        return rows
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if isinstance(row, dict) and isinstance(row.get("sha256"), str):
            rows[row["sha256"]] = row
    return rows


def dump_rows(rows: list[dict[str, Any]]) -> str:
    ordered = sorted(rows, key=lambda r: r["sha256"])
    return "".join(json.dumps(r, sort_keys=True) + "\n" for r in ordered)


class Known(NamedTuple):
    names: frozenset[str]
    signatures: frozenset[str]


def load_known(path: Path) -> Known:
    """Names, hashes and signatures listed in known.toml, at any nesting."""
    names: set[str] = set()
    sigs: set[str] = set()
    if not path.is_file():
        return Known(frozenset(), frozenset())
    data = tomllib.loads(path.read_text(encoding="utf-8"))

    def walk(node: Any, key: str = "") -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, str):
                    names.add(k)
                walk(v, k)
        elif isinstance(node, list):
            for item in node:
                walk(item, key)
        elif isinstance(node, str):
            if key in ("signature", "signatures", "bucket", "buckets"):
                sigs.add(node)
            else:
                names.add(node)

    walk(data)
    return Known(frozenset(names), frozenset(sigs))


def is_known(known: Known, name: str, digest: str, signature: str) -> bool:
    if name in known.names or digest in known.names:
        return True
    return bool(signature) and (
        signature in known.signatures or signature in known.names
    )


def _same_bucket(run: Runner, args: tuple[str, ...], signature: str):
    def still(candidate: bytes) -> bool:
        return run(candidate, args).signature == signature

    return still


def _bucket_names(triage_dir: Path) -> set[str]:
    if not triage_dir.is_dir():
        return set()
    return {
        p.name for p in triage_dir.iterdir() if p.is_dir() and p.name.startswith("crash-")
    }


def triage_shard(
    corpus: Path,
    tool: str,
    run: Runner,
    shard: tuple[int, int] = (1, 1),
    *,
    minimize: bool = True,
    max_calls: int = DEFAULT_MAX_CALLS,
) -> dict[str, int]:
    """Replay this shard's new inputs and write only this shard's files."""
    n, m = shard
    root = tool_root(corpus, tool)
    triage_dir = root / "triage"
    refuse_inside_repo(triage_dir)
    done = load_triaged(triage_dir / "triaged.jsonl")
    known = load_known(root / "known.toml")
    out = triage_dir / "shards" / f"{n}-of-{m}"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    counts = {
        "inputs": 0,
        "in_shard": 0,
        "already_triaged": 0,
        "replayed": 0,
        "crash": 0,
        "hang": 0,
        "no_repro": 0,
        "known": 0,
        "buckets": 0,
    }
    rows: list[dict[str, Any]] = []
    best: dict[str, tuple[bytes, Replay, str, tuple[str, ...]]] = {}
    seen: set[str] = set()
    for name, path in list_inputs(corpus, tool):
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        counts["inputs"] += 1
        if shard_of(digest, m) != n or digest in seen:
            continue
        seen.add(digest)
        counts["in_shard"] += 1
        if digest in done:
            counts["already_triaged"] += 1
            continue
        args = read_args(path.with_name(path.name + ".argv"))
        result = run(data, args)
        counts["replayed"] += 1
        known_hit = is_known(known, name, digest, result.signature)
        rows.append(
            {
                "schema": SCHEMA,
                "sha256": digest,
                "file": name,
                "class": (
                    f"crash:{result.signature}"
                    if result.kind == "crash"
                    else result.kind
                ),
                "signature": result.signature,
                "known": known_hit,
            }
        )
        if result.kind == "crash":
            counts["crash"] += 1
        elif result.kind == "hang":
            counts["hang"] += 1
        else:
            counts["no_repro"] += 1
        if known_hit:
            counts["known"] += 1
        if result.kind == "crash" and not known_hit:
            prev = best.get(result.signature)
            if prev is None or len(data) < len(prev[0]):
                best[result.signature] = (data, result, digest, args)
    existing = _bucket_names(triage_dir)
    for signature, (data, result, digest, args) in sorted(best.items()):
        if signature in existing:
            continue
        small, final = data, result
        if minimize:
            shrunk = shrink(
                data, _same_bucket(run, args, signature), max_calls=max_calls
            )
            candidate = shrunk["data"]
            if candidate and len(candidate) <= len(data):
                check = run(candidate, args)
                if check.signature == signature:
                    small, final = candidate, check
        bucket = out / signature
        bucket.mkdir(parents=True, exist_ok=True)
        (bucket / "repro").write_bytes(small)
        (bucket / "trace.txt").write_text(final.output, encoding="utf-8")
        meta = {
            "schema": SCHEMA,
            "tool": tool,
            "signature": signature,
            "bug_class": final.bug_class,
            "frames": list(final.frames),
            "source_sha256": digest,
            "source_size": len(data),
            "repro_sha256": hashlib.sha256(small).hexdigest(),
            "repro_size": len(small),
        }
        (bucket / "meta.json").write_text(
            json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        counts["buckets"] += 1
    (out / "triaged.jsonl").write_text(dump_rows(rows), encoding="utf-8")
    return counts


def merge_shards(corpus: Path, tool: str) -> dict[str, int]:
    """Fold shard results into triaged.jsonl and one bucket per signature."""
    triage_dir = tool_root(corpus, tool) / "triage"
    refuse_inside_repo(triage_dir)
    done = load_triaged(triage_dir / "triaged.jsonl")
    before = len(done)
    shards = triage_dir / "shards"
    counts = {"shards": 0, "added": 0, "new_buckets": 0, "triaged": 0}
    if shards.is_dir():
        for shard in sorted(p for p in shards.iterdir() if p.is_dir()):
            counts["shards"] += 1
            for digest, row in load_triaged(shard / "triaged.jsonl").items():
                done.setdefault(digest, row)
            for bucket in sorted(p for p in shard.iterdir() if p.is_dir()):
                repro = bucket / "repro"
                if not repro.is_file():
                    continue
                target = triage_dir / bucket.name
                if target.is_dir() and (target / "repro").is_file():
                    if repro.stat().st_size >= (target / "repro").stat().st_size:
                        continue
                elif not target.is_dir():
                    counts["new_buckets"] += 1
                target.mkdir(parents=True, exist_ok=True)
                for fname in ("repro", "trace.txt", "meta.json"):
                    if (bucket / fname).is_file():
                        shutil.copyfile(bucket / fname, target / fname)
        shutil.rmtree(shards)
    triage_dir.mkdir(parents=True, exist_ok=True)
    (triage_dir / "triaged.jsonl").write_text(
        dump_rows(list(done.values())), encoding="utf-8"
    )
    counts["added"] = len(done) - before
    counts["triaged"] = len(done)
    return counts


def run_sanitize(args) -> int:
    require_actions("crashes-sanitize")
    corpus = Path(args.corpus).expanduser()
    tool = memory.check_tool(args.tool)
    if not corpus.is_dir():
        raise SystemExit(f"corpus checkout not found: {corpus}")
    if args.merge_shards:
        counts = merge_shards(corpus, tool)
        print("triage merge: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
        return 0
    shard = parse_shard(args.shard)
    if not args.binary or not Path(args.binary).is_file():
        raise SystemExit(f"sanitizer binary not found: {args.binary}")
    run = binary_runner(args.binary, args.timeout)
    counts = triage_shard(
        corpus,
        tool,
        run,
        shard,
        minimize=not args.no_minimize,
        max_calls=args.max_calls,
    )
    print(
        f"triage shard {shard[0]}/{shard[1]}: "
        + ", ".join(f"{k} {v}" for k, v in counts.items())
    )
    return 0
