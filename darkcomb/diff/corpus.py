"""Read an AFL corpus the way the GNU patch fuzzer stages it.

Each file is one patch on stdin. Originals come from
``containers/gnu-patch-seeds/orig``, the same files ``gnu-patch-fuzz.sh``
copies into the work directory. ``--dry-run`` matches the C fuzzer (#103).
``--apply`` compares the files a real apply writes. Bee has not picked the
night-run default. Dry-run is the stand-in until that decision, because it
is what the fuzzer runs. The patch-rs pin is not moved here.

Known inputs are not written as new divergence drafts: issue 19 (the GNU
hang bytes) and issue 75 (the approved dry-run bytes, or that file name in
``targets/patch-divergences.toml``). Draft JSON uses the #106 triage fields
(``fingerprint``, ``location``, ``failure_type``, ``title``, ``body``) plus
a ``.repro`` file. Nothing is written inside this repo.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any

from darkcomb import private_corpus
from darkcomb.config import load_target
from darkcomb.diff.compare import clustered_drafts, load_divergences
from darkcomb.diff.runner import Plan, run_planned
from darkcomb.findings.fingerprint import fingerprint

_AFL_ID = re.compile(r"id:\d+")
_HASH_NAME = re.compile(r"[0-9a-f]{64}")
_KNOWN_FILES = {
    "issue-19-hang.diff": "issue-19",
    "issue-75-dry-run.diff": "issue-75",
}


def looks_like_corpus(folder: Path) -> bool:
    """True when a directory holds AFL queue names or sha256 file names."""
    if not isinstance(folder, Path) or not folder.is_dir():
        return False
    for path in _input_files(folder):
        if _AFL_ID.match(path.name) or _HASH_NAME.fullmatch(path.name):
            return True
    return False


def seed_originals(root: Path) -> tuple[tuple[str, bytes], ...]:
    """Originals staged beside the fuzzer's ``--dry-run -p0`` stdin."""
    if not isinstance(root, Path):
        raise TypeError("root must be a Path")
    folder = root / "containers" / "gnu-patch-seeds" / "orig"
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


def corpus_plan(path: Path, originals: tuple[tuple[str, bytes], ...], mode: str) -> Plan:
    """Stdin plan for one corpus file. ``mode`` is ``dry-run`` or ``apply``."""
    if mode == "dry-run":
        args = ("--dry-run", "-p0")
    elif mode == "apply":
        args = ("-p0",)
    else:
        raise SystemExit("mode must be dry-run or apply")
    return Plan(args=args, stdin_path=path, seeds=originals)


def known_label(
    root: Path,
    name: str,
    data: bytes,
    case: dict[str, Any],
    approved: dict[str, str],
) -> str | None:
    """Return ``issue-19`` or ``issue-75`` when this input must not be refiled."""
    blobs = _known_bytes(root)
    for filename, label in _KNOWN_FILES.items():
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
) -> dict[str, Any]:
    """Compare every corpus file. Write only new divergences, and only outside the repo."""
    if not isinstance(folder, Path):
        raise TypeError("folder must be a Path")
    config = load_target(root, target)
    gnu = gnu_binary or os.environ.get("DARKCOMB_GNU_BINARY") or config["gnu_binary"]
    port = port_binary or os.environ.get("DARKCOMB_PORT_BINARY") or config["port_binary"]
    limit = float(config["timeout_seconds"] if timeout is None else timeout)
    originals = seed_originals(root)
    approved = load_divergences(root, target)
    files = _input_files(folder)
    if not files:
        raise SystemExit(f"no inputs in {folder}")
    cases: list[dict[str, Any]] = []
    known: list[dict[str, str]] = []
    fresh: list[tuple[dict[str, Any], bytes]] = []
    matched = 0
    for path in files:
        data = path.read_bytes()
        plan = corpus_plan(path, originals, mode)
        case = run_planned(path.name, plan, gnu, port, limit, approved)
        label = known_label(root, path.name, data, case, approved)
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
    return {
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


def _input_files(folder: Path) -> list[Path]:
    if not folder.is_dir():
        return []
    found: list[Path] = []
    for path in sorted(folder.iterdir()):
        if path.is_file() and not path.name.endswith(".args") and path.name != "README.txt":
            found.append(path)
        elif path.is_dir() and path.name == "queue":
            found.extend(
                child
                for child in sorted(path.iterdir())
                if child.is_file() and not child.name.startswith("README")
            )
    return found


def _known_bytes(root: Path) -> dict[str, bytes]:
    # Moved to the private corpus (darkcomb #123); the old public path is a fallback.
    folder = root / "tests" / "inputs" / "patch"
    found: dict[str, bytes] = {}
    for name in _KNOWN_FILES:
        path = private_corpus.locate(folder / name, *(private_corpus.INPUTS / name).parts)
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
            f"GNU patch and the port disagree on a corpus input ({fields}).",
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
