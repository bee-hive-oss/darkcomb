"""Read an AFL corpus the way the tool's settings file stages it.

Each file is one input on stdin. Originals come from the ``stage.originals``
directory in ``targets/<tool>.toml``. ``--dry-run`` uses ``modes.compare_dry_run``.
``--apply`` uses ``modes.compare_apply``. The port pin is not moved here.

Names in the settings file's ``[known]`` table are not written as new
divergence drafts. Draft JSON uses the #106 triage fields
(``fingerprint``, ``location``, ``failure_type``, ``title``, ``body``) plus
a ``.repro`` file. Nothing is written inside this repo.
"""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from darkcomb import private_corpus
from darkcomb.config import (
    list_setting,
    load_target,
    repo_path,
    require_role,
    string_map,
    text_setting,
)
from darkcomb.diff.compare import clustered_drafts, load_divergences
from darkcomb.diff.runner import Plan, has_diff_header, run_planned
from darkcomb.findings.fingerprint import fingerprint

_AFL_ID = re.compile(r"id:\d+")
_HASH_NAME = re.compile(r"[0-9a-f]{64}")


# Same seed runner.plan_input stages for a headerless input.
_HEADERLESS_SEED = b"a\nb\nc\n"


def candidate_replay(
    originals: tuple[tuple[str, bytes], ...],
    mode: str,
    argv: tuple[str, ...],
    gnu: str,
    port: str,
    limit: float,
    approved: dict[str, str],
):
    """Replay callable for buckets: plan each candidate from its own bytes.

    A candidate with a diff header uses ``corpus_plan``, like the corpus
    compare. A headerless candidate uses the ``plan_input`` rule,
    ``patch -i INPUT f`` with the ``a\\nb\\nc\\n`` seed.
    """

    def replay(candidate: bytes) -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix="darkcomb-bucket-") as tmp:
            path = Path(tmp) / "candidate"
            path.write_bytes(candidate)
            if has_diff_header(candidate):
                plan = corpus_plan(path, originals, mode, argv)
            else:
                plan = Plan(
                    args=("-i", str(path.resolve()), "f"),
                    stdin_path=None,
                    seeds=(("f", _HEADERLESS_SEED),),
                )
            return run_planned("candidate", plan, gnu, port, limit, approved)

    return replay


def bucket_new_divergences(
    divergences: Path,
    fresh: list[tuple[dict[str, Any], bytes]],
    replay,
    max_calls: int,
) -> int:
    """Build and write buckets for this run's new divergences."""
    from darkcomb.crashes.triage import refuse_inside_repo
    from darkcomb.diff.buckets import build_buckets, write_buckets

    refuse_inside_repo(divergences)
    if not fresh:
        return 0
    buckets = build_buckets(fresh, replay, max_calls=max_calls)
    return write_buckets(divergences, buckets)


def looks_like_corpus(folder: Path) -> bool:
    """True when a directory holds AFL queue names or sha256 file names."""
    if not isinstance(folder, Path) or not folder.is_dir():
        return False
    for path in _input_files(folder):
        if _AFL_ID.match(path.name) or _HASH_NAME.fullmatch(path.name):
            return True
    return False


def seed_originals(root: Path, relative: str) -> tuple[tuple[str, bytes], ...]:
    """Originals staged beside the fuzzer's stdin, from the settings file."""
    if not isinstance(root, Path):
        raise TypeError("root must be a Path")
    if not isinstance(relative, str) or relative == "":
        raise SystemExit("settings file does not name stage.originals")
    folder = repo_path(root, relative)
    if not folder.is_dir():
        raise SystemExit(f"missing seed originals: {folder}")
    found: list[tuple[str, bytes]] = []
    for path in sorted(folder.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(folder).as_posix()
        if rel == "" or Path(rel).is_absolute() or ".." in Path(rel).parts:
            raise SystemExit(f"seed path is not inside the work dir: {rel}")
        found.append((rel, path.read_bytes()))
    if not found:
        raise SystemExit(f"missing seed originals: {folder}")
    return tuple(found)


def mode_argv(config: dict[str, Any], mode: str) -> tuple[str, ...]:
    """Argv for one corpus mode, from the settings file."""
    if mode == "dry-run":
        key = "compare_dry_run"
    elif mode == "apply":
        key = "compare_apply"
    else:
        raise SystemExit("mode must be dry-run or apply")
    return tuple(list_setting(config, "modes", key))


def corpus_plan(
    path: Path,
    originals: tuple[tuple[str, bytes], ...],
    mode: str,
    args: tuple[str, ...],
) -> Plan:
    """Stdin plan for one corpus file. ``mode`` is ``dry-run`` or ``apply``."""
    if mode not in {"dry-run", "apply"}:
        raise SystemExit("mode must be dry-run or apply")
    return Plan(args=tuple(args), stdin_path=path, seeds=originals)


def known_label(
    root: Path,
    target: str,
    name: str,
    data: bytes,
    case: dict[str, Any],
    approved: dict[str, str],
    names: dict[str, str],
) -> str | None:
    """Return the settings-file label when this input must not be refiled."""
    blobs = _known_bytes(root, target, names)
    for filename, label in names.items():
        blob = blobs.get(filename)
        if blob is not None and blob == data:
            return label
    if name in approved or case.get("class") == "intended divergence":
        return "issue-75"
    return None


def run_corpus_dir(
    root: Path,
    target: str,
    folder: Path,
    *,
    mode: str = "dry-run",
    divergences: Path | None = None,
    timeout: float | None = None,
    gnu_binary: str | None = None,
    port_binary: str | None = None,
    shrink_and_dedupe: bool = False,
    shrink_max_calls: int = 300,
) -> dict[str, Any]:
    """Compare every corpus file. Write only new divergences, and only outside the repo."""
    if not isinstance(folder, Path):
        raise TypeError("folder must be a Path")
    config = load_target(root, target)
    require_role(config, "compare")
    gnu = gnu_binary or os.environ.get("DARKCOMB_GNU_BINARY") or config["gnu_binary"]
    port = (
        port_binary or os.environ.get("DARKCOMB_PORT_BINARY") or config["port_binary"]
    )
    limit = float(config["timeout_seconds"] if timeout is None else timeout)
    originals = seed_originals(root, text_setting(config, "stage", "originals"))
    approved = load_divergences(root, target)
    names = string_map(config, "known")
    argv = mode_argv(config, mode)
    files = _input_files(folder)
    if not files:
        raise SystemExit(f"no inputs in {folder}")
    cases: list[dict[str, Any]] = []
    known: list[dict[str, str]] = []
    fresh: list[tuple[dict[str, Any], bytes]] = []
    matched = 0
    for path in files:
        data = path.read_bytes()
        plan = corpus_plan(path, originals, mode, argv)
        case = run_planned(path.name, plan, gnu, port, limit, approved)
        label = known_label(root, target, path.name, data, case, approved, names)
        if label is not None:
            case["known"] = label
            known.append({"input": path.name, "case": label})
        elif case["agree"]:
            matched += 1
        else:
            fresh.append((case, data))
        cases.append(case)
    drafts = clustered_drafts(fresh)
    if divergences is not None and drafts:
        _write_divergences(divergences, drafts)
    report: dict[str, Any] = {
        "schema": "darkcomb.diff.v1",
        "target": target,
        "mode": mode,
        "counts": {
            "ran": len(files),
            "matched": matched,
            "known": len(known),
            "divergences": len(drafts),
        },
        "known": known,
        "cases": cases,
    }
    if shrink_and_dedupe and divergences is not None:
        replay = candidate_replay(originals, mode, argv, gnu, port, limit, approved)
        report["buckets"] = bucket_new_divergences(
            divergences, fresh, replay, shrink_max_calls
        )
    return report


def _input_files(folder: Path) -> list[Path]:
    if not folder.is_dir():
        return []
    found: list[Path] = []
    for path in sorted(folder.iterdir()):
        if (
            path.is_file()
            and not path.name.endswith(".args")
            and path.name != "README.txt"
        ):
            found.append(path)
        elif path.is_dir() and path.name == "queue":
            found.extend(
                child
                for child in sorted(path.iterdir())
                if child.is_file() and not child.name.startswith("README")
            )
    return found


def _known_bytes(root: Path, target: str, names: dict[str, str]) -> dict[str, bytes]:
    # Moved to the private corpus (darkcomb #123); the old public path is a fallback.
    folder = root / "tests" / "inputs" / target
    private_inputs = Path("targets") / target / "inputs"
    found: dict[str, bytes] = {}
    for name in names:
        path = private_corpus.locate(folder / name, *(private_inputs / name).parts)
        if path is not None:
            found[name] = path.read_bytes()
    return found


def _draft(case: dict[str, Any], data: bytes) -> dict[str, Any]:
    location = f"diff:{hashlib.sha256(data).hexdigest()[:16]}"
    failure = str(case["class"])
    fp = fingerprint(location, failure if failure else "diff")
    fields = ", ".join(str(item) for item in case["differences"]) or "output"
    title = f"Fuzz {failure} at {location} [fp:{fp[:16]}]"
    body = "\n".join(
        [
            "## Goal",
            "",
            f"The upstream tool and the port disagree on a corpus input ({fields}).",
            "Nothing is reported upstream from here.",
            "",
            "## Proof",
            "",
            f"- Fingerprint: `{fp}`",
            f"- Input: {case['input']}",
            f"- Class: {failure}",
            f"- sha256: `{hashlib.sha256(data).hexdigest()}`",
            "",
        ]
    )
    return {
        "fingerprint": fp,
        "location": location,
        "failure_type": failure,
        "title": title,
        "body": body,
        "repro": data,
    }


def _write_divergences(folder: Path, drafts: list[dict[str, Any]]) -> None:
    from darkcomb.crashes.triage import refuse_inside_repo, write_drafts

    refuse_inside_repo(folder)
    write_drafts(drafts, folder)
