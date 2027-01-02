"""Replay, shrink and dedupe fuzz crashes into ticket drafts.

The checkout of the private corpus is the input. Drafts and the index are
written to folders the caller names, never inside this repo, because this
repo is mirrored to a public one. Nothing here talks to a network. A draft is
text and a minimized input; filing is ``file_tickets``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple

from darkcomb import private_corpus, repo_root
from darkcomb.config import ConfigError, load_target, string_map
from darkcomb.findings.fingerprint import empty_document, fingerprint, observe
from darkcomb.guard import require_actions
from darkcomb.shrink.shrink import shrink, shrink_report

TARGET = "patch"
TOOL_DIR = "targets/patch"  # shared layout in the private corpus (darkcomb #122)
OLD_TOOL_DIR = (
    "gnu-patch"  # read until the old paths are removed after the first passing run
)
KINDS = ("crashes", "hangs")
TAG_LEN = 16
MAX_INPUT = 1 << 20
# Per input, not per replay. A starting default, not a measured optimum.
DEFAULT_BUDGET = 60.0
_SIGNALS = {132: "SIGILL", 134: "SIGABRT", 136: "SIGFPE", 139: "SIGSEGV"}
_SKIP_FRAME = ("__interceptor_", "__asan", "__sanitizer", "__ubsan")
_SKIP_WHERE = (
    "libasan",
    "libclang_rt",
    "compiler-rt",
    "libsanitizer",
    "sanitizer_common",
)
# "attempting double-free" and "attempting free on address ..." are two bugs.
_ASAN = re.compile(r"ERROR: AddressSanitizer: (?:attempting )?([A-Za-z0-9_-]+)")
_UBSAN = re.compile(r"(\S+?):(\d+):\d+: runtime error: (.*)")
_FRAME = re.compile(r"^\s*#\d+\s+0x[0-9a-f]+\s+in\s+(\S+)\s+(\S+)")
_BARE_FRAME = re.compile(r"^\s*#\d+\s+0x[0-9a-f]+\s+\(([^)+]+)\+(0x[0-9a-f]+)\)")


class Outcome(NamedTuple):
    """One failure. ``location`` is None for a hang until it is shrunk."""

    failure_type: str
    location: str | None
    stack: str


Run = Callable[[bytes], "Outcome | None"]


def classify(returncode: int, output: str, timed_out: bool) -> Outcome | None:
    """Name a replay's failure, or None when the input does not crash or hang."""
    if timed_out or returncode == 124:
        return Outcome("timeout", None, "")
    asan = _ASAN.search(output)
    if asan:
        return Outcome(f"asan:{asan.group(1)}", _top_frame(output), _stack(output))
    ubsan = _UBSAN.search(output)
    if ubsan:
        text = re.sub(r"0x[0-9a-f]+|\d+", "N", ubsan.group(3)).split(":")[0].strip()
        where = f"{os.path.basename(ubsan.group(1))}:{ubsan.group(2)}"
        return Outcome(f"ubsan:{text[:80]}", where, _stack(output))
    code = -returncode if returncode < 0 else returncode
    name = signal.Signals(code).name if returncode < 0 else _SIGNALS.get(returncode)
    if name:
        return Outcome(f"signal:{name}", "no-stack", _stack(output))
    return None


def triage(
    inputs: list[tuple[str, bytes]],
    run: Run,
    index: dict[str, Any],
    *,
    max_calls: int = 2000,
    budget: float | None = DEFAULT_BUDGET,
) -> list[dict[str, Any]]:
    """Fold ``inputs`` into ``index`` and return one draft per new fingerprint.

    Identical bytes are replayed once. A fingerprint already in ``index``,
    or an input whose sha256 is already the stored example, is not shrunk
    again. ``budget`` is the wall-clock seconds allowed for one shrink.
    None disables that cap. 60 seconds is a starting default, not a measured
    optimum. The issue 19 GNU hang is not refiled.
    """
    if budget is not None and (
        isinstance(budget, bool) or not isinstance(budget, (int, float))
    ):
        raise TypeError("budget must be seconds or None")
    if budget is not None and budget < 0:
        raise SystemExit("budget must be zero or more")
    drafts: list[dict[str, Any]] = []
    seen: set[str] = set()
    issue_19 = _issue_19_bytes()
    for _name, data in inputs:
        if not isinstance(data, bytes):
            raise TypeError("crash inputs must be bytes")
        digest = hashlib.sha256(data).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        if issue_19 is not None and data == issue_19:
            continue
        known_bytes = _by_hash(index, digest)
        if known_bytes is not None:
            observe(
                index,
                location=known_bytes["location"],
                failure_type=known_bytes["failure_type"],
                input_bytes=data,
            )
            continue
        found = run(data)
        if found is None:
            continue
        if found.location is not None:
            fp = fingerprint(found.location, found.failure_type)
            if _known(index, fp):
                observe(
                    index,
                    location=found.location,
                    failure_type=found.failure_type,
                    input_bytes=data,
                )
                continue
        if found.location is None and _known_hang(index, data, found.failure_type):
            observe(
                index,
                location=_hang_location(data),
                failure_type=found.failure_type,
                input_bytes=data,
            )
            continue
        deadline = None if budget is None else time.monotonic() + float(budget)
        small = shrink(data, _same(run, found), max_calls=max_calls, deadline=deadline)
        past = deadline is not None and time.monotonic() >= deadline
        if found.location is None and small["limited"] and past:
            final = Outcome(
                found.failure_type, _hang_location(small["data"]), found.stack
            )
        else:
            final = _settle(run, small["data"], found)
        fp = fingerprint(final.location, final.failure_type)
        known = _known(index, fp)
        observe(
            index,
            location=final.location,
            failure_type=final.failure_type,
            input_bytes=data,
        )
        if not known:
            drafts.append(_draft(fp, final, small["data"], shrink_report(data, small)))
    return drafts


def write_drafts(drafts: list[dict[str, Any]], folder: Path) -> None:
    """Write ``<fp>.json`` (title and body) and ``<fp>.repro`` for each draft."""
    refuse_inside_repo(folder)
    folder.mkdir(parents=True, exist_ok=True)
    for draft in drafts:
        stem = draft["fingerprint"][:TAG_LEN]
        meta = {
            key: draft[key]
            for key in ("fingerprint", "location", "failure_type", "title", "body")
        }
        (folder / f"{stem}.json").write_text(
            json.dumps(meta, indent=2) + "\n", encoding="utf-8"
        )
        (folder / f"{stem}.repro").write_bytes(draft["repro"])


def load_index(path: Path, tool: str = TARGET) -> dict[str, Any]:
    if not path.is_file():
        return empty_document(tool)
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("target") != tool or not isinstance(document.get("findings"), list):
        raise SystemExit(f"unexpected crash index: {path}")
    return document


def save_index(path: Path, document: dict[str, Any]) -> None:
    refuse_inside_repo(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def shell_runner(template: str, timeout: int) -> Run:
    """Run ``template`` (``{input}`` is a temp file) for each input."""
    if "{input}" not in template:
        raise SystemExit("--replay needs {input}")

    def run(data: bytes) -> Outcome | None:
        with tempfile.NamedTemporaryFile(prefix="darkcomb-crash-") as handle:
            handle.write(data)
            handle.flush()
            command = template.replace("{input}", shlex.quote(handle.name))
            proc = subprocess.Popen(
                ["sh", "-c", command],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            try:
                out, _ = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.communicate()
                return classify(0, "", True)
        return classify(
            proc.returncode, out[:MAX_INPUT].decode("utf-8", "replace"), False
        )

    return run


def run_triage(args) -> int:
    """The ``darkcomb crashes triage`` command."""
    require_actions("crashes-triage")
    from darkcomb.crashes import memory

    corpus = Path(args.corpus).expanduser()
    tool = memory.check_tool(args.tool)
    drafts_dir = Path(args.drafts).expanduser()
    # The crash index lives in the private corpus checkout (darkcomb #125),
    # not in Levo local state. --index still names another file when asked.
    if args.index:
        index_path = Path(args.index).expanduser()
    else:
        index_path = memory.index_path(corpus, tool)
    refuse_inside_repo(drafts_dir)
    refuse_inside_repo(index_path)
    inputs = read_inputs(corpus, tool)
    index = load_index(index_path, tool)
    drafts = triage(
        inputs, shell_runner(args.replay, args.timeout), index, max_calls=args.max_calls
    )
    write_drafts(drafts, drafts_dir)
    save_index(index_path, index)
    memory.link_shared(corpus, tool, index)
    save_index(index_path, index)
    lessons = memory.shared_lessons(corpus, tool)
    if args.push:
        pushed = memory.push_memory(
            corpus,
            [index_path, corpus / memory.SHARED_INDEX],
            f"crash memory for {tool} (darkcomb #125)",
        )
        print(
            f"private corpus memory {'pushed' if pushed else 'unchanged'}",
            file=sys.stderr,
        )
    pulled = sum(len(v) for v in lessons.values())
    print(
        f"crashes: {len(inputs)} inputs, {len(drafts)} new drafts, {pulled} shared files pulled in",
        file=sys.stderr,
    )
    return 0


NOT_INPUTS = ("index.json",)  # the crash index lives in crashes/ (darkcomb #125)


def legacy_tool_dir(tool: str) -> str:
    """Old corpus folder from the settings file, else the patch fallback."""
    try:
        config = load_target(repo_root(), tool)
    except ConfigError:
        return OLD_TOOL_DIR if tool == TARGET else ""
    triage = config.get("triage")
    if type(triage) is not dict or "old_tool_dir" not in triage:
        return OLD_TOOL_DIR if tool == TARGET else ""
    value = triage["old_tool_dir"]
    if type(value) is not str:
        return ""
    return value


def read_inputs(
    corpus: Path, tool: str = TARGET, old_dir: str | None = None
) -> list[tuple[str, bytes]]:
    found: list[tuple[str, bytes]] = []
    wanted = f"targets/{tool}"
    if old_dir is None:
        old_dir = legacy_tool_dir(tool)
    if (corpus / wanted).is_dir():
        tool_dir = wanted
    elif old_dir and (corpus / old_dir).is_dir():
        tool_dir = old_dir
    else:
        tool_dir = wanted
    for kind in KINDS:
        folder = corpus / tool_dir / kind
        if not folder.is_dir():
            continue
        for path in sorted(folder.iterdir()):
            skip = (
                not path.is_file()
                or path.name.startswith(("README", "."))
                or path.name in NOT_INPUTS
            )
            if not skip and path.stat().st_size <= MAX_INPUT:
                found.append((f"{kind}/{path.name}", path.read_bytes()))
    return found


def _same(run: Run, first: Outcome) -> Callable[[bytes], bool]:
    def still_fails(candidate: bytes) -> bool:
        now = run(candidate)
        if now is None or now.failure_type != first.failure_type:
            return False
        return first.location is None or now.location == first.location

    return still_fails


def _settle(run: Run, small: bytes, first: Outcome) -> Outcome:
    """The outcome for the minimized input. A hang is named after its input."""
    now = run(small) or first
    if now.location is None:
        return Outcome(now.failure_type, _hang_location(small), now.stack)
    return now


def _known(index: dict[str, Any], fp: str) -> bool:
    return any(item["fingerprint"] == fp for item in index["findings"])


def _hang_location(data: bytes) -> str:
    return f"hang:{hashlib.sha256(data).hexdigest()[:TAG_LEN]}"


def _by_hash(index: dict[str, Any], digest: str) -> dict[str, Any] | None:
    for item in index["findings"]:
        if item.get("example_sha256") == digest:
            return item
    return None


def _known_hang(index: dict[str, Any], data: bytes, failure_type: str) -> bool:
    return _known(index, fingerprint(_hang_location(data), failure_type))


def _known_hang_name() -> str:
    """Filename of the known hang in the settings file, else the patch name."""
    fallback = "issue-19-hang.diff"
    try:
        config = load_target(repo_root(), TARGET)
    except ConfigError:
        return fallback
    for filename, label in string_map(config, "known").items():
        if label == "issue-19":
            return filename
    return fallback


def _issue_19_bytes() -> bytes | None:
    """The checked-in GNU hang. Compare already knows it; do not refile it."""
    # Moved to the private corpus (darkcomb #123); the old public path is a fallback.
    name = _known_hang_name()
    path = private_corpus.locate(
        repo_root() / "tests" / "inputs" / "patch" / name,
        *(private_corpus.INPUTS / name).parts,
    )
    if path is None:
        return None
    return path.read_bytes()


def _top_frame(output: str) -> str:
    """The first frame with a source line, else the first frame of all.

    The sanitizer's own free or strlen has no source line, only a module. It
    tops every bug that goes through it, so it does not name one.
    """
    first = ""
    for line in output.splitlines():
        frame = _FRAME.match(line)
        if frame:
            func, where = frame.groups()
            if func.startswith(_SKIP_FRAME) or any(bit in where for bit in _SKIP_WHERE):
                continue
            parts = where.split(":")
            name = os.path.basename(parts[0])
            line_no = f":{parts[1]}" if len(parts) > 1 and parts[1].isdigit() else ""
            if not where.startswith("("):
                return f"{func} {name}{line_no}"
            first = first or f"{func} {name}{line_no}"
            continue
        bare = _BARE_FRAME.match(line)
        if bare and not any(bit in bare.group(1) for bit in _SKIP_WHERE):
            first = first or f"{os.path.basename(bare.group(1))}+{bare.group(2)}"
    return first or "no-frame"


def _stack(output: str) -> str:
    lines = [
        line.strip() for line in output.splitlines() if line.strip().startswith("#")
    ]
    return "\n".join(lines[:8])


def refuse_inside_repo(path: Path) -> None:
    """Refuse a path inside this repo: the repo is mirrored to a public one."""
    resolved = path.expanduser().resolve()
    root = repo_root().resolve()
    if resolved == root or root in resolved.parents:
        raise SystemExit(f"refusing to write crash details inside the repo: {path}")


def _draft(
    fp: str, found: Outcome, small: bytes, report: dict[str, Any]
) -> dict[str, Any]:
    tag = fp[:TAG_LEN]
    title = f"Fuzz {found.failure_type} at {found.location} [fp:{tag}]"
    return {
        "fingerprint": fp,
        "location": found.location,
        "failure_type": found.failure_type,
        "title": _ascii(title),
        "body": _body(fp, found, small, report),
        "repro": small,
    }


def _body(fp: str, found: Outcome, small: bytes, report: dict[str, Any]) -> str:
    lines = [
        "## Goal",
        "",
        (
            "GNU patch 2.8.1 failed on a fuzz input. Decide whether it is a real GNU "
            "bug, a distro patch, or noise, and check that patch-rs handles the same "
            "input without a crash and without differing from GNU. Nothing is "
            "reported upstream from here (#35 and #37 stay draft only)."
        ),
        "",
        "## Stack on",
        "",
        "main",
        "",
        "## Needs",
        "",
        "Needs: none",
        "",
        "## Scope",
        "",
        (
            "No files are listed yet, so the ticket runner will not pick this up. "
            "Bee scopes the fix and adds the file list."
        ),
        "",
        "## Proof",
        "",
        f"- Fingerprint: `{fp}`",
        f"- Failure: {found.failure_type}",
        f"- Location: {found.location}",
        (
            f"- Input: {len(small)} bytes after shrinking, from "
            f"{report['original_size']} bytes ({report['calls']} replays"
            f"{', stopped at the replay limit' if report['limited'] else ''})"
        ),
        f"- sha256: `{hashlib.sha256(small).hexdigest()}`",
    ]
    if found.stack:
        lines += ["", "Top of the stack:", "", "```", found.stack, "```"]
    lines += ["", "Minimized reproducer:", "", *_repro_block(small), ""]
    lines += [
        "## Done when",
        "",
        "1. Bee has decided what this is (GNU bug, port bug, distro patch, or noise).",
        (
            "2. A fix, if any, lands with a locked regression case, with Bee's OK "
            "for any new test and the count lock."
        ),
        "",
    ]
    return _ascii("\n".join(lines))


def _repro_block(data: bytes) -> list[str]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if (
        text is not None
        and "```" not in text
        and all(char in "\n\t" or char.isprintable() for char in text)
    ):
        return ["```", text.rstrip("\n"), "```"]
    return ["Bytes as hex:", "", "```", data.hex(), "```"]


def _ascii(text: str) -> str:
    if "\u2014" in text or "\u2013" in text:
        raise ValueError("draft text contains a non-ascii dash")
    return text
