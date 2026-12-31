"""Run one input through GNU and the port, in a fresh directory, with a timeout."""

from __future__ import annotations

import hashlib
import os
import resource
import shutil
import signal
import stat
import subprocess
import tempfile
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from darkcomb.config import load_target, require_role
from darkcomb.diff.compare import (
    differences,
    divergence_signature,
    load_divergences,
    suggest_class,
)

# GNU patch 2.8.1 hangs on this shape only as `patch -i INPUT f`. The same
# bytes on stdin with -p0 exit immediately. `a`, `b`, `c` is the file that
# reaches that hang for a `3d2` / `.` fragment. The hang also needs `ed`
# on PATH; without it GNU exits 2 instead of looping.
_HEADERLESS_SEED = b"a\nb\nc\n"
# Bytes one run may write to one file. AFL inputs are at most 1 MB.
_WRITE_LIMIT = 16 << 20
_HEADER_PREFIXES = (b"--- ", b"+++ ", b"diff ", b"*** ", b"Index:")


@dataclass(frozen=True)
class Plan:
    args: tuple[str, ...]
    stdin_path: Path | None
    seeds: tuple[tuple[str, bytes], ...]


def plan_input(path: Path, config: dict[str, Any]) -> Plan:
    """Choose argv and seed files for one input."""
    sidecar = path.with_suffix(".args")
    if sidecar.is_file():
        return _plan_from_sidecar(path, sidecar)
    if not has_diff_header(path.read_bytes()):
        return Plan(
            args=("-i", str(path.resolve()), "f"),
            stdin_path=None,
            seeds=(("f", _HEADERLESS_SEED),),
        )
    args = tuple(
        part.replace("{input}", str(path.resolve()))
        for part in config["invoke"]
        if part != "{binary}"
    )
    stdin_path = path if config.get("input") == "stdin" else None
    return Plan(args=args, stdin_path=stdin_path, seeds=())


def has_diff_header(data: bytes) -> bool:
    """True when the first non-empty line looks like a unified, context, or git diff."""
    for line in data.splitlines():
        if not line.strip():
            continue
        return line.startswith(_HEADER_PREFIXES)
    return False


def run_folder(
    root: Path,
    target: str,
    inputs: Path,
    *,
    timeout: float | None = None,
    gnu_binary: str | None = None,
    port_binary: str | None = None,
    jobs: int = 1,
) -> dict[str, Any]:
    """Run every input and return a JSON-ready report. A hang is a timeout.

    ``jobs`` 1 keeps the serial list. A larger pool uses more than one core.
    """
    if isinstance(jobs, bool) or not isinstance(jobs, int) or jobs < 1:
        raise SystemExit("jobs must be a positive integer")
    config = load_target(root, target)
    require_role(config, "compare")
    gnu = gnu_binary or os.environ.get("DARKCOMB_GNU_BINARY") or config["gnu_binary"]
    port = (
        port_binary or os.environ.get("DARKCOMB_PORT_BINARY") or config["port_binary"]
    )
    limit = float(config["timeout_seconds"] if timeout is None else timeout)
    _require_binary(gnu)
    _require_binary(port)
    files = _input_files(inputs)
    if not files:
        raise SystemExit(f"no inputs in {inputs}")
    approved = load_divergences(root, target)
    if jobs == 1:
        cases = [_run_case(path, config, gnu, port, limit, approved) for path in files]
    else:
        cases = _run_cases_parallel(files, config, gnu, port, limit, approved, jobs)
    return {"schema": "darkcomb.diff.v1", "target": target, "cases": cases}


def _run_cases_parallel(
    files: list[Path],
    config: dict[str, Any],
    gnu: str,
    port: str,
    timeout: float,
    approved: dict[str, str],
    jobs: int,
) -> list[dict[str, Any]]:
    def one(path: Path) -> dict[str, Any]:
        return _run_case(path, config, gnu, port, timeout, approved)

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        return list(pool.map(one, files))


def run_planned(
    name: str,
    plan: Plan,
    gnu: str,
    port: str,
    timeout: float,
    approved: dict[str, str],
) -> dict[str, Any]:
    """Run one already-planned input and return the case record."""
    _require_binary(gnu)
    _require_binary(port)
    gnu_run = _run_binary(gnu, plan, timeout)
    port_run = _run_binary(port, plan, timeout)
    label = suggest_class(name, gnu_run, port_run, approved)
    case: dict[str, Any] = {
        "input": name,
        "class": label,
        "confirmed": label == "intended divergence",
        "agree": label == "agree",
        "differences": differences(gnu_run, port_run),
        "gnu": _public_run(gnu, plan, gnu_run),
        "port": _public_run(port, plan, port_run),
        "signature": divergence_signature(gnu_run, port_run),
    }
    if name in approved:
        case["divergence_reason"] = approved[name]
    return case


def _run_case(
    path: Path,
    config: dict[str, Any],
    gnu: str,
    port: str,
    timeout: float,
    approved: dict[str, str],
) -> dict[str, Any]:
    return run_planned(
        path.name, plan_input(path, config), gnu, port, timeout, approved
    )


def _run_binary(binary: str, plan: Plan, timeout: float) -> dict[str, Any]:
    work = Path(tempfile.mkdtemp(prefix="darkcomb-diff-"))
    try:
        for name, content in plan.seeds:
            dest = work / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)
        timed_out, code, stdout, stderr = _execute(
            [binary, *plan.args],
            work,
            plan.stdin_path,
            timeout,
        )
        return {
            "timeout": timed_out,
            "exit_code": code,
            "stdout": stdout,
            "stderr": stderr,
            "modes": file_modes(work),
            "files": _snapshot(work),
        }
    finally:
        shutil.rmtree(work)


def _execute(
    argv: list[str],
    cwd: Path,
    stdin_path: Path | None,
    timeout: float,
    env: dict[str, str] | None = None,
) -> tuple[bool, int | None, bytes, bytes]:
    binary = argv[0]
    # Same argv[0], locale, and PATH for both binaries. ed stays on PATH
    # when it is already there, so one side is not missing it.
    env = dict(os.environ if env is None else env, LC_ALL="C")
    with (
        open(stdin_path or os.devnull, "rb") as stdin,
        tempfile.TemporaryFile() as out,
        tempfile.TemporaryFile() as err,
    ):
        proc = subprocess.Popen(
            ["patch", *argv[1:]],
            executable=binary,
            cwd=cwd,
            env=env,
            stdin=stdin,
            stdout=out,
            stderr=err,
            start_new_session=True,
        )
        # A hang that prints must not fill the memory or the disk. The kernel
        # stops it with SIGXFSZ, so it counts as a crash.
        resource.prlimit(proc.pid, resource.RLIMIT_FSIZE, (_WRITE_LIMIT, _WRITE_LIMIT))
        try:
            code: int | None = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_group(proc)
            proc.wait()
            code = None
        out.seek(0)
        err.seek(0)
        return code is None, code, out.read(), err.read()


def _kill_group(proc: subprocess.Popen[bytes]) -> None:
    """Stop the binary and every child. A hang must not stay running."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        return


def file_modes(work: Path) -> dict[str, str]:
    """Permission bits of every file and every empty folder."""
    return {
        path.relative_to(work).as_posix(): oct(stat.S_IMODE(path.stat().st_mode))
        for path in work.rglob("*")
        if not path.is_symlink() and not (path.is_dir() and any(path.iterdir()))
    }


def _snapshot(work: Path) -> dict[str, bytes]:
    found: dict[str, bytes] = {}
    for dirpath, dirnames, filenames in os.walk(work):
        dirnames.sort()
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = path.relative_to(work).as_posix()
            if path.is_symlink():
                found[rel] = b"symlink:" + os.readlink(path).encode()
                continue
            found[rel] = path.read_bytes()
    return found


def _public_run(binary: str, plan: Plan, run: dict[str, Any]) -> dict[str, Any]:
    return {
        "argv": [binary, *plan.args],
        "timeout": run["timeout"],
        "exit_code": run["exit_code"],
        "stdout": _text(run["stdout"]),
        "stderr": _text(run["stderr"]),
        "files": [
            {"path": name, "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in sorted(run["files"].items())
        ],
    }


def _text(data: bytes) -> str:
    shown = data[:4000]
    text = shown.decode("utf-8", errors="replace")
    if len(data) > 4000:
        return text + "\n... truncated"
    return text


def _input_files(folder: Path) -> list[Path]:
    if not folder.is_dir():
        raise SystemExit(f"inputs directory is missing: {folder}")
    return sorted(
        path
        for path in folder.iterdir()
        if path.is_file() and not path.name.endswith(".args")
    )


def _plan_from_sidecar(path: Path, sidecar: Path) -> Plan:
    try:
        data = tomllib.loads(sidecar.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise SystemExit(f"bad args file: {sidecar}: {exc}") from exc
    raw_args = data.get("args", [])
    if type(raw_args) is not list or any(type(item) is not str for item in raw_args):
        raise SystemExit(f"bad args file: {sidecar}: args must be a list of strings")
    seeds_table = data.get("seed", {})
    if type(seeds_table) is not dict:
        raise SystemExit(f"bad args file: {sidecar}: seed must be a table")
    seeds: list[tuple[str, bytes]] = []
    for name, text in seeds_table.items():
        _check_seed_name(name)
        if type(text) is not str:
            raise SystemExit(f"bad args file: {sidecar}: seed {name} must be a string")
        seeds.append((name, text.encode("utf-8")))
    use_stdin = data.get("stdin", True)
    if type(use_stdin) is not bool:
        raise SystemExit(f"bad args file: {sidecar}: stdin must be a boolean")
    args = tuple(part.replace("{input}", str(path.resolve())) for part in raw_args)
    return Plan(
        args=args,
        stdin_path=path if use_stdin else None,
        seeds=tuple(sorted(seeds)),
    )


def _check_seed_name(name: str) -> None:
    path = Path(name)
    if name == "" or path.is_absolute() or ".." in path.parts:
        raise SystemExit(f"seed path is not inside the work dir: {name}")


def _require_binary(path: str) -> None:
    binary = Path(path)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise SystemExit(f"binary is missing or not executable: {path}")
