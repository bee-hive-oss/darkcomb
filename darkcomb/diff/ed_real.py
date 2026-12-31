"""Real-run differential check for ed-style patches.

darkcomb diff <target> <corpus> --corpus --ed-real applies each corpus
input for real (modes.compare_apply, never --dry-run) inside a fresh
sandbox per side. A recording fake ed is first on PATH for that run only
and logs its argv and the exact script bytes it receives. The two logs are
compared byte for byte: a difference is "ed script differs". The whole
sandbox is snapshotted before and after each run: a path created or changed
other than the target file, its backup, reject and output files, the staged
originals and the fake ed log is "file outside target".

The fake ed drops shell escape lines before it hands the script to the
real ed, so the check never runs a recorded shell escape itself.
The dry-run compare and its ledger are not touched here.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from darkcomb.config import load_target, require_role, string_map, text_setting
from darkcomb.diff import runner
from darkcomb.diff.compare import (
    clustered_drafts,
    differences,
    divergence_signature,
    load_divergences,
    suggest_class,
)
from darkcomb.diff.corpus import (
    _input_files,
    _write_divergences,
    known_label,
    mode_argv,
    seed_originals,
)
from darkcomb.diff.ledger import (
    content_hash,
    load_ledger,
    refuse_inside_repo,
    save_ledger,
)
from darkcomb.diff.runner import _require_binary

ED_SCRIPT_DIFFERS = "ed script differs"
FILE_OUTSIDE_TARGET = "file outside target"

LOG_NAME = "ed-record.log"

_FAKE_ED = r'''#!__PYTHON__
import os
import shutil
import subprocess
import sys

def stable_argv(argv):
    # GNU patch gives ed a random temp output name, and the port gives it
    # its own temp name. Those names differ on every run, so the file
    # operand is recorded as <file>. "-" is the old spelling of "-s", which
    # GNU patch still uses. The other flags and the script stay exact.
    out = ["-s" if arg == "-" else arg for arg in argv]
    if out and not out[-1].startswith("-"):
        out[-1] = "<file>"
    return out


log = os.environ.get("DARKCOMB_ED_LOG", "")
argv = sys.argv[1:]
data = sys.stdin.buffer.read()
if log:
    with open(log, "ab") as fh:
        fh.write(b"argv: " + repr(stable_argv(argv)).encode("utf-8", "replace") + b"\n")
        fh.write(b"stdin-bytes: " + str(len(data)).encode() + b"\n")
        fh.write(data)
        if data and not data.endswith(b"\n"):
            fh.write(b"\n")
        fh.write(b"end-record\n")



def shell_escape(line):
    s = line.rstrip(b"\r\n").lstrip(b" \t")
    i = 0
    while i < len(s) and (
        s[i:i + 1].isdigit()
        or s[i:i + 1] in (b",", b"$", b".", b"+", b"-", b";", b"'", b"/")
    ):
        i += 1
    rest = s[i:].lstrip(b" \t")
    if rest.startswith(b"!"):
        return True
    if rest[:1] in (b"w", b"W", b"r", b"e", b"E"):
        return rest[1:].lstrip(b" \t").startswith(b"!")
    return False


kept = b"".join(
    line for line in data.splitlines(keepends=True) if not shell_escape(line)
)
# Do not let the preload redirect the real ed back to this fake ed.
os.environ.pop("LD_PRELOAD", None)
real = shutil.which("ed", path=os.environ.get("DARKCOMB_REAL_PATH", ""))
if real is None:
    sys.exit(0)
proc = subprocess.run([real, *argv], input=kept)
sys.exit(proc.returncode)
'''



_PRELOAD_C = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
static const char *pick(const char *p) {
    const char *fake = getenv("DARKCOMB_FAKE_ED");
    const char *base;
    if (!fake || !p) return p;
    base = strrchr(p, '/');
    base = base ? base + 1 : p;
    return strcmp(base, "ed") == 0 ? fake : p;
}
int execve(const char *p, char *const a[], char *const e[]) {
    static int (*real)(const char *, char *const[], char *const[]);
    if (!real) real = dlsym(RTLD_NEXT, "execve");
    return real(pick(p), a, e);
}
int execv(const char *p, char *const a[]) {
    static int (*real)(const char *, char *const[]);
    if (!real) real = dlsym(RTLD_NEXT, "execv");
    return real(pick(p), a);
}
"""

_PRELOAD_CACHE: dict[str, str] = {}


def preload_library() -> str | None:
    """Build the execve redirect once. GNU patch runs /usr/bin/ed by absolute path."""
    if "path" in _PRELOAD_CACHE:
        return _PRELOAD_CACHE["path"] or None
    gcc = shutil.which("gcc") or shutil.which("cc")
    if gcc is None:
        _PRELOAD_CACHE["path"] = ""
        return None
    folder = Path(tempfile.mkdtemp(prefix="darkcomb-ed-preload-"))
    src = folder / "redirect.c"
    lib = folder / "redirect.so"
    src.write_text(_PRELOAD_C, encoding="utf-8")
    proc = subprocess.run(
        [gcc, "-shared", "-fPIC", "-o", str(lib), str(src), "-ldl"],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0 or not lib.is_file():
        _PRELOAD_CACHE["path"] = ""
        return None
    _PRELOAD_CACHE["path"] = str(lib)
    return str(lib)


def header_names(data: bytes) -> set[str]:
    """File names the patch header names, with and without the first path part."""
    names: set[str] = set()
    for raw in data.splitlines():
        line = raw.strip()
        for prefix in (b"Index:", b"--- ", b"+++ ", b"*** "):
            if line.startswith(prefix):
                rest = line[len(prefix):].strip()
                if not rest:
                    continue
                token = rest.split()[0].decode("utf-8", "replace")
                if token == "/dev/null":
                    continue
                names.add(token)
                parts = token.split("/")
                if len(parts) > 1:
                    names.add("/".join(parts[1:]))
                names.add(parts[-1])
    return names


def _allowed(rel: str, targets: set[str], staged: set[str]) -> bool:
    if rel in {"bin", "work", "tmp", LOG_NAME, "bin/ed"}:
        return True
    if not rel.startswith("work/"):
        # Anything outside work, other than the log, is not the patch target.
        return False
    inner = rel[len("work/"):]
    if inner in staged or inner in targets:
        return True
    for target in targets:
        if inner in {target + ".orig", target + ".rej"}:
            return True
        if inner.startswith(target + ".orig.") and inner[len(target) + 6:].isdigit():
            return True
    for name in staged | targets:
        if name.startswith(inner + "/"):
            return True
    return False


def _snapshot(root: Path) -> dict[str, tuple[Any, ...]]:
    found: dict[str, tuple[Any, ...]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(dirnames):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                found[rel] = ("symlink", os.readlink(path))
            else:
                found[rel] = ("dir",)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                found[rel] = ("symlink", os.readlink(path))
            elif path.is_file():
                found[rel] = ("file", path.read_bytes())
            else:
                found[rel] = ("other",)
    return found


def _kill_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        return


def run_side(
    binary: str,
    data: bytes,
    originals: tuple[tuple[str, bytes], ...],
    argv: tuple[str, ...],
    timeout: float,
    targets: set[str],
) -> dict[str, Any]:
    """Apply one input with one binary in a fresh sandbox and record ed."""
    sandbox = Path(tempfile.mkdtemp(prefix="darkcomb-ed-real-"))
    try:
        bin_dir = sandbox / "bin"
        work = sandbox / "work"
        tmp = sandbox / "tmp"
        for folder in (bin_dir, work, tmp):
            folder.mkdir()
        staged: set[str] = set()
        for name, content in originals:
            dest = work / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)
            staged.add(name)
        fake = bin_dir / "ed"
        fake.write_text(_FAKE_ED.replace("__PYTHON__", sys.executable), encoding="utf-8")
        fake.chmod(0o755)
        log = sandbox / LOG_NAME
        before = _snapshot(sandbox)
        original_path = os.environ.get("PATH", os.defpath)
        env = os.environ.copy()
        env["LC_ALL"] = "C"
        env["PATH"] = str(bin_dir) + os.pathsep + original_path
        env["TMPDIR"] = str(tmp)
        env["HOME"] = str(tmp)
        env["DARKCOMB_ED_LOG"] = str(log)
        env["DARKCOMB_REAL_PATH"] = original_path
        env["DARKCOMB_FAKE_ED"] = str(fake)
        # GNU patch runs /usr/bin/ed by absolute path, so PATH alone misses it.
        preload = preload_library()
        if preload:
            env["LD_PRELOAD"] = preload
        proc = subprocess.Popen(
            ["patch", *argv],
            executable=binary,
            cwd=work,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        timed_out = False
        try:
            stdout, stderr = proc.communicate(input=data, timeout=timeout)
            code: int | None = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_group(proc)
            stdout, stderr = proc.communicate()
            code = None
        after = _snapshot(sandbox)
        outside: list[str] = []
        for rel in sorted(set(before) | set(after)):
            if before.get(rel) == after.get(rel):
                continue
            if _allowed(rel, targets, staged):
                continue
            outside.append(rel)
        record = log.read_bytes() if log.is_file() else b""
        files: dict[str, bytes] = {}
        for dirpath, dirnames, filenames in os.walk(work):
            dirnames.sort()
            for name in sorted(filenames):
                path = Path(dirpath) / name
                rel = path.relative_to(work).as_posix()
                if path.is_symlink():
                    files[rel] = b"symlink:" + os.readlink(path).encode()
                elif path.is_file():
                    files[rel] = path.read_bytes()
        return {
            "timeout": timed_out,
            "exit_code": code,
            "stdout": stdout,
            "stderr": stderr,
            "files": files,
            "modes": runner.file_modes(work),
            "ed_log": record,
            "outside": outside,
        }
    finally:
        shutil.rmtree(sandbox, ignore_errors=True)


def compare_case(
    name: str,
    data: bytes,
    originals: tuple[tuple[str, bytes], ...],
    argv: tuple[str, ...],
    gnu: str,
    port: str,
    timeout: float,
    approved: dict[str, str],
) -> dict[str, Any]:
    targets = header_names(data)
    gnu_run = run_side(gnu, data, originals, argv, timeout, targets)
    port_run = run_side(port, data, originals, argv, timeout, targets)
    diffs = differences(gnu_run, port_run)
    label = suggest_class(name, gnu_run, port_run, approved)
    extra: list[str] = []
    if not (gnu_run["timeout"] or port_run["timeout"]):
        # A timeout stays a timeout.
        if gnu_run["ed_log"] != port_run["ed_log"]:
            extra.append(ED_SCRIPT_DIFFERS)
        if gnu_run["outside"] or port_run["outside"]:
            extra.append(FILE_OUTSIDE_TARGET)
    diffs = diffs + extra
    if extra:
        label = extra[0]
    signature = divergence_signature(gnu_run, port_run)
    if extra:
        signature = signature + "|ed=" + ",".join(extra)
    if ED_SCRIPT_DIFFERS in extra:
        signature += _ed_difference(gnu_run["ed_log"], port_run["ed_log"])
    return {
        "input": name,
        "class": label,
        "confirmed": False,
        "agree": not diffs and label == "agree",
        "differences": diffs,
        "gnu": _public(gnu_run),
        "port": _public(port_run),
        "signature": signature,
    }


def _ed_line(lines: list[bytes], index: int) -> str:
    if index >= len(lines):
        return "nothing"
    line = lines[index]
    if re.fullmatch(rb"[\d,]+[acdi]", line):
        return "command"
    if re.match(rb"[\s\d,$.+;'/-]*(?:[wWreE]\s*)?!", line):
        return "shell escape"
    if line.startswith(b"argv: ") or line in {b"w", b"q", b".", b"s/.//", b"end-record"}:
        return line.decode("utf-8", "replace")
    return "text"


def _ed_difference(gnu_log: bytes, port_log: bytes) -> str:
    """What kind of line differs first, so one ed finding does not hide the next."""
    gnu, port = (
        [line for line in log.splitlines() if not line.startswith(b"stdin-bytes: ")]
        for log in (gnu_log, port_log)
    )
    index = 0
    while index < min(len(gnu), len(port)) and gnu[index] == port[index]:
        index += 1
    return f"|gnu-ed={_ed_line(gnu, index)}|port-ed={_ed_line(port, index)}"


def _public(run: dict[str, Any]) -> dict[str, Any]:
    return {
        "timeout": run["timeout"],
        "exit_code": run["exit_code"],
        "ed_log_bytes": len(run["ed_log"]),
        "outside": list(run["outside"]),
        "files": sorted(run["files"]),
    }


def run_ed_real(
    root: Path,
    target: str,
    folder: Path,
    *,
    ledger: Path | None = None,
    divergences: Path | None = None,
    jobs: int = 1,
    gnu_binary: str | None = None,
    port_binary: str | None = None,
) -> dict[str, Any]:
    """Real-apply corpus compare that records what each side sends to ed."""
    if isinstance(jobs, bool) or not isinstance(jobs, int) or jobs < 1:
        raise SystemExit("jobs must be a positive integer")
    config = load_target(root, target)
    require_role(config, "compare")
    gnu = gnu_binary or os.environ.get("DARKCOMB_GNU_BINARY") or config["gnu_binary"]
    port = port_binary or os.environ.get("DARKCOMB_PORT_BINARY") or config["port_binary"]
    _require_binary(gnu)
    _require_binary(port)
    limit = float(config["timeout_seconds"])
    originals = seed_originals(root, text_setting(config, "stage", "originals"))
    approved = load_divergences(root, target)
    names = string_map(config, "known")
    argv = mode_argv(config, "apply")
    if any(arg == "--dry-run" for arg in argv):
        raise SystemExit("modes.compare_apply must not use --dry-run")
    files = _input_files(folder)
    if not files:
        raise SystemExit(f"no inputs in {folder}")
    seen: set[str] = set()
    skipped = 0
    if divergences is not None:
        refuse_inside_repo(divergences)
    if ledger is not None:
        refuse_inside_repo(ledger)
        seen = load_ledger(ledger)
    pending: list[tuple[Path, bytes, str]] = []
    for path in files:
        data = path.read_bytes()
        digest = content_hash(data)
        if ledger is not None and digest in seen:
            skipped += 1
            continue
        pending.append((path, data, digest))

    def one(item: tuple[Path, bytes, str]) -> tuple[str, bytes, dict[str, Any]]:
        path, data, digest = item
        case = compare_case(path.name, data, originals, argv, gnu, port, limit, approved)
        return digest, data, case

    if jobs == 1:
        ran = [one(item) for item in pending]
    else:
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            ran = list(pool.map(one, pending))
    fresh: list[tuple[dict[str, Any], bytes]] = []
    cases: list[dict[str, Any]] = []
    known: list[dict[str, str]] = []
    matched = 0
    for digest, data, case in ran:
        cases.append(case)
        label = known_label(root, target, case["input"], data, case, approved, names)
        special = case["class"] in {ED_SCRIPT_DIFFERS, FILE_OUTSIDE_TARGET}
        if label is not None and not special:
            case["known"] = label
            known.append({"input": case["input"], "case": label})
        elif case["agree"]:
            matched += 1
        else:
            fresh.append((case, data))
            if divergences is None:
                # Written nowhere, so the next run has to find it again.
                continue
        seen.add(digest)
    drafts = clustered_drafts(fresh)
    if divergences is not None and drafts:
        _write_divergences(divergences, drafts)
    # Last: an input in the ledger is never looked at again.
    if ledger is not None:
        save_ledger(ledger, seen)
    report: dict[str, Any] = {
        "schema": "darkcomb.diff.v1",
        "target": target,
        "mode": "ed-real",
        "counts": {
            "ran": len(pending),
            "matched": matched,
            "known": len(known),
            "divergences": len(drafts),
        },
        "known": known,
        "cases": cases,
    }
    if ledger is not None:
        report["skipped"] = skipped
        report["compared"] = len(ran)
        report["divergences"] = len(drafts)
        report["ledger_hashes"] = len(seen)
    return report
