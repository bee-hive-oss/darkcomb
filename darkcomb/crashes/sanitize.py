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
minimized reproducer per unique crash or hang signature in
`targets/<tool>/triage/<signature>/` (`repro`, `trace.txt`, `meta.json`,
`command.txt`, and `rust-trace.txt` when a Rust build was replayed).

Buckets are maintainer-ready (#178): hangs get their own buckets, the
representative is minimized with `afl-tmin` on the plain upstream binary when
that works and keeps the signature (otherwise with the Python shrinker), and
`meta.json` records the exact command, the upstream version, the kind, the
minimizer and whether a debug Rust build reproduces it.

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
import threading
import tomllib
from collections.abc import Callable
from functools import partial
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
# `docker exec` says this and exits 1, 126 or 127 when it could not start the binary.
_NOT_STARTED = re.compile(
    r"Error response from daemon|OCI runtime exec failed|error during connect"
    r"|Cannot connect to the Docker daemon"
)
DEFAULT_TIMEOUT = 5.0
DEFAULT_MAX_CALLS = 300
DEFAULT_UPSTREAM_VERSION = "2.8.1"
DEFAULT_TMIN_TIMEOUT = 60.0
DEFAULT_ARGS = ("-p0",)
BUCKET_FILES = ("repro", "trace.txt", "meta.json", "command.txt", "rust-trace.txt")
TOP_FRAMES = 3
_SHARD = re.compile(r"([1-9][0-9]*)/([1-9][0-9]*)")
_SKIP_FRAME = ("__interceptor_", "__asan", "__sanitizer", "__ubsan", "__libc_", "_start")
_SKIP_WHERE = ("libasan", "libclang_rt", "compiler-rt", "sanitizer_common", "libc.so")
_FRAME = re.compile(r"^\s*#\d+\s+0x[0-9a-f]+\s+in\s+(\S+)\s+(\S+)")
_BARE_FRAME = re.compile(r"^\s*#\d+\s+0x[0-9a-f]+\s+\(([^)+]+)\+(0x[0-9a-f]+)\)")


class Replay(NamedTuple):
    """One replay: its class, bucket signature, frames and raw sanitizer output."""

    kind: str  # "crash", "hang", "no-repro" or "oom"
    signature: str  # bucket folder name, "" for no-repro
    bug_class: str
    frames: tuple[str, ...]
    output: str
    location: str = ""  # crash location from classify, for the shared fingerprint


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


OOM_SIGNATURE = "crash-oom"
OOM_TEXT = "hard rss limit exhausted"
_RSS_POLL = 0.05


def oom_replay(output: str = "") -> Replay:
    """An input that went over the --memory-mb limit."""
    return Replay("oom", OOM_SIGNATURE, "oom", (), output, "oom")


def _tree_rss_kb(root: int) -> int:
    """Resident memory of root and all its descendants, in KiB."""
    children: dict[int, list[int]] = {}
    rss: dict[int, int] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/status", encoding="ascii", errors="replace") as fh:
                ppid = 0
                kb = 0
                for line in fh:
                    if line.startswith("PPid:"):
                        ppid = int(line.split()[1])
                    elif line.startswith("VmRSS:"):
                        kb = int(line.split()[1])
        except (OSError, ValueError, IndexError):
            continue
        pid = int(entry)
        children.setdefault(ppid, []).append(pid)
        rss[pid] = kb
    total = 0
    stack = [root]
    while stack:
        pid = stack.pop()
        total += rss.get(pid, 0)
        stack.extend(children.get(pid, ()))
    return total


class MemoryWatch:
    """Kill a replay's process group when its resident memory passes a limit.

    The sanitizer builds are ASan builds, and ASan reserves terabytes of shadow
    address space at startup, so an address-space limit (ulimit -v, RLIMIT_AS
    or RLIMIT_DATA) makes every ASan replay abort before it reads the input.
    Resident memory is what runs a runner out of memory, so the limit is
    enforced on resident memory instead: ASan's own hard_rss_limit_mb (passed
    in ASAN_OPTIONS, which also reaches a binary started through docker exec)
    plus this watchdog on the replay process and its children.
    """

    def __init__(
        self,
        proc: subprocess.Popen,
        memory_mb: int | None,
        *,
        rss_kb: Callable[[int], int] | None = None,
        threaded: bool = True,
    ):
        self.proc = proc
        self.limit_kb = memory_mb * 1024 if memory_mb else 0
        self.exceeded = False
        self._rss_kb = rss_kb or _tree_rss_kb
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        if self.limit_kb and threaded:
            self._thread = threading.Thread(target=self._watch, daemon=True)
            self._thread.start()

    def sample(self) -> bool:
        """Check resident memory once. Kill the replay when it is over the limit.

        Returns True when watching is finished: the replay exited, or it went
        over the limit and was killed. Tests call this directly, so they need
        no polling thread and no real-time wait.
        """
        if self.proc.poll() is not None:
            return True
        if self._rss_kb(self.proc.pid) > self.limit_kb:
            self.exceeded = True
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except OSError:
                pass
            return True
        return False

    def _watch(self) -> None:
        while not self._stop.wait(_RSS_POLL):
            if self.sample():
                return

    def close(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)


def memory_env(env: dict[str, str], memory_mb: int | None) -> dict[str, str]:
    """ASAN_OPTIONS with ASan's resident memory limit set."""
    if not memory_mb:
        return env
    opts = env.get("ASAN_OPTIONS", "")
    parts = [p for p in opts.split(":") if p and not p.startswith("hard_rss_limit_mb=")]
    parts.append(f"hard_rss_limit_mb={memory_mb}")
    env["ASAN_OPTIONS"] = ":".join(parts)
    return env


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
    return Replay("crash", sig, found.failure_type, frames, output, found.location or "")


def hang_signature(output: str, args: tuple[str, ...]) -> str:
    """Bucket name for a hang: top frames, else the timeout plus the argv group."""
    frames = top_frames(output)
    if frames:
        return "hang-" + slug("_".join(frames))
    group = slug(" ".join(args or DEFAULT_ARGS))
    return "hang-timeout-" + group


def command_argv(args: tuple[str, ...]) -> list[str]:
    """The exact replay argv with the binary shown as `patch`."""
    return ["patch", *(args or DEFAULT_ARGS)]


def command_line(args: tuple[str, ...]) -> str:
    """One line `patch <args> < repro`, with `{out}` and `{rej}` left as written."""
    words = []
    for word in command_argv(args):
        if shlex.quote(word) != word and "{" not in word and "}" not in word:
            words.append(shlex.quote(word))
        else:
            words.append(word)
    return " ".join(words) + " < repro"


def _communicate(
    proc: subprocess.Popen, data: bytes, timeout: float
) -> tuple[bytes | None, bytes | None]:
    """Wait for one replay to finish, up to timeout seconds."""
    return proc.communicate(data, timeout=timeout)


def binary_runner(
    binary: str,
    timeout: float,
    default_args: tuple[str, ...] = ("-p0",),
    memory_mb: int | None = None,
    *,
    wait: Callable[..., tuple[bytes | None, bytes | None]] | None = None,
    watch_factory: Callable[..., MemoryWatch] | None = None,
) -> Runner:
    """Run the sanitizer build of the tool on each input, fed on stdin.

    wait replaces proc.communicate and watch_factory replaces MemoryWatch,
    so a test can drive the replay timeout and the memory watchdog itself
    instead of waiting on real time.
    """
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
            env = memory_env(env, memory_mb)
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                cwd=work,
                env=env,
                start_new_session=True,
            )
            watch = (watch_factory or MemoryWatch)(proc, memory_mb)
            timed_out = False
            try:
                _, err = (wait or _communicate)(proc, data, timeout)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                _, err = proc.communicate()
                timed_out = True
            finally:
                watch.close()
        text = (err or b"")[:MAX_INPUT].decode("utf-8", "replace")
        if memory_mb and not timed_out and (watch.exceeded or OOM_TEXT in text):
            return oom_replay(text)
        return classify_replay(proc.returncode, text, timed_out)

    return run


def require_running(binary: str) -> None:
    """Stop when the binary cannot start, for example because its container is gone.

    Every replay then comes back as no-repro, and most no-repro inputs are deleted later.
    """
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0")
    argv = [str(Path(binary).expanduser().resolve()), "--version"]
    try:
        done = subprocess.run(
            argv, stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=60, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(f"the binary does not run, nothing recorded: {exc}") from exc
    if done.returncode != 0:
        said = done.stderr[-500:].decode("utf-8", "replace").strip()
        raise SystemExit(
            f"the binary does not run, nothing recorded: exit {done.returncode} {said}"
        )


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


def _same_bucket_kind(run: Runner, args: tuple[str, ...], signature: str, kind: str):
    def still(candidate: bytes) -> bool:
        check = run(candidate, args)
        if check.kind != kind:
            return False
        if kind == "hang":
            return hang_signature(check.output, args) == signature
        return check.signature == signature

    return still


def _bucket_names(triage_dir: Path) -> set[str]:
    if not triage_dir.is_dir():
        return set()
    return {
        p.name
        for p in triage_dir.iterdir()
        if p.is_dir() and p.name.startswith(("crash-", "hang-"))
    }


def _resolved_args(args: tuple[str, ...], work: Path) -> list[str]:
    return [
        arg.replace("{out}", str(work / "out.txt")).replace("{rej}", str(work / "rej.txt"))
        for arg in (args or DEFAULT_ARGS)
    ]


def afl_tmin(
    data: bytes,
    plain_binary: str | None,
    args: tuple[str, ...],
    timeout: float = DEFAULT_TMIN_TIMEOUT,
) -> bytes | None:
    """Minimize with afl-tmin on the plain binary, or None when that fails."""
    exe = shutil.which("afl-tmin")
    if not exe or not plain_binary or not data:
        return None
    plain = str(Path(plain_binary).expanduser().resolve())
    with tempfile.TemporaryDirectory(prefix="darkcomb-tmin-") as tmp:
        work = Path(tmp)
        src = work / "in.bin"
        dst = work / "out.bin"
        src.write_bytes(data)
        argv = [
            exe,
            "-i",
            str(src),
            "-o",
            str(dst),
            "-m",
            "none",
            "-t",
            str(max(1, int(timeout * 1000))),
            "--",
            plain,
            *_resolved_args(args, work),
        ]
        env = dict(os.environ)
        env.setdefault("AFL_NO_UI", "1")
        try:
            subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                cwd=work,
                env=env,
                timeout=max(timeout * 4, timeout + 30),
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError):
            return None
        if not dst.is_file():
            return None
        out = dst.read_bytes()
    if not out or len(out) > len(data):
        return None
    return out


def rust_replay(
    rust_binary: str | None,
    data: bytes,
    args: tuple[str, ...],
    timeout: float,
    kind: str,
    memory_mb: int | None = None,
) -> tuple[bool | None, str | None]:
    """Replay on a debug Rust build: (reproduces, trace) or (None, None)."""
    if not rust_binary:
        return None, None
    binary = str(Path(rust_binary).expanduser().resolve())
    with tempfile.TemporaryDirectory(prefix="darkcomb-rust-") as tmp:
        work = Path(tmp)
        argv = [binary, *_resolved_args(args, work)]
        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=work,
                env=memory_env(dict(os.environ), memory_mb),
                start_new_session=True,
            )
        except OSError as exc:
            return False, f"rust binary failed to start: {exc}\n"
        watch = MemoryWatch(proc, memory_mb)
        timed_out = False
        try:
            out, err = proc.communicate(data, timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            out, err = proc.communicate()
            timed_out = True
        finally:
            watch.close()
        rust_err = (err or b"").decode("utf-8", "replace")
        if memory_mb and (watch.exceeded or OOM_TEXT in rust_err):
            return False, "out of memory: went over the --memory-mb limit\n"
    text = ((err or b"") + (out or b""))[:MAX_INPUT].decode("utf-8", "replace")
    if timed_out:
        return kind == "hang", "timeout\n" + text
    crashed = proc.returncode is not None and (
        proc.returncode < 0 or "panicked at" in text
    )
    if kind == "hang":
        return False, text
    return crashed, text


def row_fingerprint(result: Replay, signature: str) -> str | None:
    """Shared fingerprint of a crash, hang or oom row; None for no-repro."""
    if result.kind == "crash":
        location = result.location or (result.frames[0] if result.frames else "no-frame")
        return memory.shared_fingerprint(location.replace("\n", " "), result.bug_class)
    if result.kind == "hang":
        return memory.shared_fingerprint(signature, "timeout")
    if result.kind == "oom":
        return memory.shared_fingerprint("oom", "oom")
    return None


def record_shared(corpus: Path, tool: str, notes: list[tuple[str, str, str]]) -> None:
    """Fold (fingerprint, kind, location, failure_type) notes into shared/fingerprints.json."""
    if not notes:
        return
    shared = memory.load_shared(corpus)
    for fp, kind, location, failure_type in notes:
        memory._note(
            shared, fp, tool, kind, {"location": location, "failure_type": failure_type}
        )
    path = corpus / memory.SHARED_INDEX
    refuse_inside_repo(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    shared["fingerprints"] = dict(sorted(shared["fingerprints"].items()))
    path.write_text(json.dumps(shared, indent=2) + "\n", encoding="utf-8")


def triage_shard(
    corpus: Path,
    tool: str,
    run: Runner,
    shard: tuple[int, int] = (1, 1),
    *,
    minimize: bool = True,
    max_calls: int = DEFAULT_MAX_CALLS,
    tmin_binary: str | None = None,
    rust_binary: str | None = None,
    upstream_version: str = DEFAULT_UPSTREAM_VERSION,
    tmin_timeout: float = DEFAULT_TMIN_TIMEOUT,
    timeout: float = DEFAULT_TIMEOUT,
    batch_size: int | None = None,
    check: Callable[[], None] | None = None,
    memory_mb: int | None = None,
) -> dict[str, int]:
    """Replay this shard's new inputs and write only this shard's files.

    Inputs already listed in the merged triaged.jsonl or in this shard's own
    triaged.jsonl are skipped, so a shard continues from its earlier partial
    output. With batch_size, at most that many new inputs are replayed and
    counts["remaining"] says how many new inputs of this shard are left.
    Inputs are read one at a time, never all at once.
    """
    n, m = shard
    root = tool_root(corpus, tool)
    triage_dir = root / "triage"
    refuse_inside_repo(triage_dir)
    done = load_triaged(triage_dir / "triaged.jsonl")
    known = load_known(root / "known.toml")
    out = triage_dir / "shards" / f"{n}-of-{m}"
    out.mkdir(parents=True, exist_ok=True)
    shard_file = out / "triaged.jsonl"
    earlier = load_triaged(shard_file)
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
    if batch_size is not None:
        counts["remaining"] = 0
    rows: list[dict[str, Any]] = []
    notes: list[tuple[str, str, str, str]] = []
    best: dict[str, tuple[bytes, Replay, str, tuple[str, ...]]] = {}
    seen: set[str] = set()
    not_started = 0
    for name, path in list_inputs(corpus, tool):
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        counts["inputs"] += 1
        if shard_of(digest, m) != n or digest in seen:
            del data
            continue
        seen.add(digest)
        counts["in_shard"] += 1
        if digest in done:
            counts["already_triaged"] += 1
            continue
        if digest in earlier:
            continue
        if batch_size is not None and counts["replayed"] >= batch_size:
            counts["remaining"] += 1
            continue
        args = read_args(path.with_name(path.name + ".argv"))
        result = run(data, args)
        if result.kind == "no-repro" and _NOT_STARTED.match(result.output):
            # Nothing is known about this input, so the next run tries it again.
            not_started += 1
            continue
        counts["replayed"] += 1
        signature = result.signature
        if result.kind == "hang":
            signature = hang_signature(result.output, args)
            result = result._replace(signature=signature, frames=top_frames(result.output))
        known_hit = is_known(known, name, digest, signature)
        fp = row_fingerprint(result, signature)
        if result.kind == "oom":
            row_class = "crash:oom"
        elif result.kind == "crash":
            row_class = f"crash:{result.signature}"
        else:
            row_class = result.kind
        rows.append(
            {
                "schema": SCHEMA,
                "sha256": digest,
                "file": name,
                "class": row_class,
                "signature": signature,
                "known": known_hit,
                "fingerprint": fp,
            }
        )
        if fp is not None:
            if result.kind == "crash":
                location = result.location or (result.frames[0] if result.frames else "no-frame")
                notes.append((fp, "crash", location.replace("\n", " "), result.bug_class))
            elif result.kind == "hang":
                notes.append((fp, "hang", signature, "timeout"))
            else:
                notes.append((fp, "crash", "oom", "oom"))
        if result.kind in ("crash", "oom"):
            counts["crash"] += 1
        elif result.kind == "hang":
            counts["hang"] += 1
        else:
            counts["no_repro"] += 1
        if known_hit:
            counts["known"] += 1
        if result.kind in ("crash", "hang", "oom") and not known_hit:
            prev = best.get(signature)
            if prev is None or len(data) < len(prev[0]):
                best[signature] = (data, result, digest, args)
    if (rows or not_started) and check is not None:
        check()
    if not_started:
        counts["not_started"] = not_started
    for signature, (data, result, digest, args) in sorted(best.items()):
        if (triage_dir / signature).is_dir() or (out / signature).is_dir():
            # A bucket already exists here or in this shard's folder: do not minimize again.
            continue
        existing = triage_dir / signature / "repro"
        small, final, minimizer = data, result, "none"
        if minimize:
            tmin = afl_tmin(data, tmin_binary, args, tmin_timeout)
            kept = False
            if tmin is not None:
                check = run(tmin, args)
                check_sig = (
                    hang_signature(check.output, args)
                    if check.kind == "hang"
                    else check.signature
                )
                if check.kind == result.kind and check_sig == signature:
                    small = tmin
                    final = check._replace(signature=signature)
                    minimizer = "afl-tmin"
                    kept = True
            if not kept:
                shrunk = shrink(
                    data, _same_bucket_kind(run, args, signature, result.kind), max_calls=max_calls
                )
                candidate = shrunk["data"]
                minimizer = "shrink"
                if candidate and len(candidate) <= len(data):
                    check = run(candidate, args)
                    check_sig = (
                        hang_signature(check.output, args)
                        if check.kind == "hang"
                        else check.signature
                    )
                    if check.kind == result.kind and check_sig == signature:
                        small, final = candidate, check._replace(signature=signature)
        if existing.is_file() and existing.stat().st_size <= len(small):
            continue
        rust_ok, rust_text = rust_replay(
            rust_binary, small, args, timeout, result.kind, memory_mb=memory_mb
        )
        bucket = out / signature
        bucket.mkdir(parents=True, exist_ok=True)
        (bucket / "repro").write_bytes(small)
        (bucket / "trace.txt").write_text(final.output, encoding="utf-8")
        (bucket / "command.txt").write_text(command_line(args) + "\n", encoding="utf-8")
        if rust_text is not None:
            (bucket / "rust-trace.txt").write_text(rust_text, encoding="utf-8")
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
            "command": command_argv(args),
            "upstream_version": upstream_version,
            "kind": result.kind,
            "minimizer": minimizer,
            "rust_reproduces": rust_ok,
        }
        (bucket / "meta.json").write_text(
            json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        counts["buckets"] += 1
    if rows or not shard_file.exists():
        with shard_file.open("a", encoding="utf-8") as fh:
            fh.write(dump_rows(rows))
    record_shared(corpus, tool, notes)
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
                for fname in BUCKET_FILES:
                    if (bucket / fname).is_file():
                        shutil.copyfile(bucket / fname, target / fname)
                    elif fname in ("command.txt", "rust-trace.txt") and (target / fname).exists():
                        (target / fname).unlink()
        shutil.rmtree(shards)
    triage_dir.mkdir(parents=True, exist_ok=True)
    (triage_dir / "triaged.jsonl").write_text(
        dump_rows(list(done.values())), encoding="utf-8"
    )
    counts["added"] = len(done) - before
    counts["triaged"] = len(done)
    return counts


def run_sanitize(args, run: Runner | None = None) -> int:
    """Run one sanitize command. run replaces the binary replay, for tests."""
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
    check = partial(require_running, args.binary) if run is None else None
    batch_size = getattr(args, "batch_size", None)
    memory_mb = getattr(args, "memory_mb", None)
    if batch_size is not None and batch_size < 1:
        raise SystemExit("--batch-size must be 1 or more")
    if memory_mb is not None and memory_mb < 1:
        raise SystemExit("--memory-mb must be 1 or more")
    if run is None:
        run = binary_runner(args.binary, args.timeout, memory_mb=memory_mb)
    counts = triage_shard(
        corpus,
        tool,
        run,
        shard,
        minimize=not args.no_minimize,
        max_calls=args.max_calls,
        tmin_binary=args.tmin_binary,
        rust_binary=args.rust_binary,
        upstream_version=args.upstream_version,
        tmin_timeout=args.tmin_timeout,
        timeout=args.timeout,
        batch_size=batch_size,
        check=check,
        memory_mb=memory_mb,
    )
    print(
        f"triage shard {shard[0]}/{shard[1]}: "
        + ", ".join(f"{k} {v}" for k, v in counts.items())
    )
    return 0
