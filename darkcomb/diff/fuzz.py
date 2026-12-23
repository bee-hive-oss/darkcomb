"""Run the differential harness on the fuzz corpus named in the settings file.

Locked cases under ``stage.locked`` choose the inputs when any exist.
Until they do, the seeds under ``stage.seeds`` are the corpus. Original
files are staged with the existing ``.args`` planner. A port bug is copied
under ``stage.regressions`` and a draft ticket is rendered. Nothing is filed
or sent.

``python3 -m darkcomb.diff.fuzz`` is the entry. It refuses to launch the
real binaries unless this is GitHub Actions or a one-off proof.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from darkcomb import repo_root
from darkcomb.config import list_setting, load_target, repo_path, text_setting
from darkcomb.diff.runner import run_folder
from darkcomb.draft_port.port_ticket import render
from darkcomb.guard import require_actions


def _settings(root: Path, target: str) -> dict[str, Any]:
    return load_target(root, target)


def corpus_files(root: Path, target: str = "patch") -> list[Path]:
    """Seed diffs to run. A locked case name wins when any lock is present."""
    if not isinstance(root, Path):
        raise TypeError("root must be a Path")
    config = _settings(root, target)
    seeds = repo_path(root, text_setting(config, "stage", "seeds"))
    locked = repo_path(root, text_setting(config, "stage", "locked"))
    if not seeds.is_dir():
        raise SystemExit(f"missing seed corpus: {seeds}")
    chosen = [seeds / name for name in _locked_names(locked)]
    chosen = [path for path in chosen if path.is_file()]
    if chosen:
        return chosen
    return _top_files(seeds)


def stage_corpus(root: Path, dest: Path, target: str = "patch") -> list[Path]:
    """Copy the corpus into ``dest`` and write one ``.args`` sidecar per diff."""
    if not isinstance(root, Path) or not isinstance(dest, Path):
        raise TypeError("root and dest must be Paths")
    config = _settings(root, target)
    dest.mkdir(parents=True, exist_ok=True)
    originals = _originals(repo_path(root, text_setting(config, "stage", "originals")))
    args = list_setting(config, "modes", "compare_apply")
    staged: list[Path] = []
    for src in corpus_files(root, target):
        copied = dest / src.name
        copied.write_bytes(src.read_bytes())
        _write_sidecar(copied, originals, args)
        staged.append(copied)
    if not staged:
        seeds = repo_path(root, text_setting(config, "stage", "seeds"))
        raise SystemExit(f"corpus has no files: {seeds}")
    return staged


def record_port_bug(
    inputs_dir: Path,
    source: Path,
    *,
    label: str,
    differences: list[str],
    allowed: list[str],
    tool: str,
    target_name: str,
    regressions: str,
) -> str | None:
    """Copy a port-bug input into ``inputs_dir`` and return draft ticket text.

    Any other class returns None and writes nothing. The draft is not filed
    or sent.
    """
    if not isinstance(inputs_dir, Path) or not isinstance(source, Path):
        raise TypeError("inputs_dir and source must be Paths")
    if not isinstance(label, str):
        raise TypeError("label must be a str")
    if not isinstance(differences, list):
        raise TypeError("differences must be a list")
    if label != "port bug":
        return None
    if not source.is_file():
        raise SystemExit(f"missing regression input: {source}")
    inputs_dir.mkdir(parents=True, exist_ok=True)
    dest = _unique_dest(inputs_dir, source)
    dest.write_bytes(source.read_bytes())
    sidecar = source.with_suffix(".args")
    if sidecar.is_file():
        dest.with_suffix(".args").write_bytes(sidecar.read_bytes())
    finding = {
        "summary": _summary(dest.name, differences, tool),
        "reproducer": _reproducer(source, target_name, regressions),
    }
    return render(finding, list(allowed), None)


def run_corpus(root: Path, target: str = "patch") -> dict[str, Any]:
    """Run the harness on the corpus. Real binaries stay on GitHub Actions."""
    if not isinstance(root, Path):
        raise TypeError("root must be a Path")
    if not isinstance(target, str):
        raise TypeError("target must be a str")
    require_actions("diff-run")
    work = Path(tempfile.mkdtemp(prefix="darkcomb-corpus-"))
    try:
        staged = stage_corpus(root, work, target)
        report = run_folder(root, target, work)
        config = _settings(root, target)
        regressions = repo_path(root, text_setting(config, "stage", "regressions"))
        allowed = list_setting(config, "port", "draft_paths")
        by_name = {path.name: path for path in staged}
        drafts: list[dict[str, str]] = []
        for case in report["cases"]:
            src = by_name.get(case["input"])
            if src is None:
                continue
            text = record_port_bug(
                regressions,
                src,
                label=case["class"],
                differences=case["differences"],
                allowed=allowed,
                tool=text_setting(config, "source", "upstream_name"),
                target_name=str(config["name"]),
                regressions=text_setting(config, "stage", "regressions"),
            )
            if text is not None:
                drafts.append({"input": case["input"], "draft": text})
        full = dict(report)
        full["drafts"] = drafts
        return full
    finally:
        shutil.rmtree(work)


def main(argv: list[str] | None = None) -> int:
    """Print the corpus report as JSON. Drafts are in the report, not filed."""
    if argv not in (None, []):
        raise SystemExit("darkcomb.diff.fuzz takes no arguments")
    report = run_corpus(repo_root())
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


def _locked_names(locked: Path) -> list[str]:
    if not locked.is_dir():
        return []
    names: list[str] = []
    for path in locked.iterdir():
        if path.is_dir() and (path / "exit_code").is_file():
            names.append(path.name)
    return sorted(names)


def _top_files(folder: Path) -> list[Path]:
    return sorted(
        path
        for path in folder.iterdir()
        if path.is_file() and not path.name.endswith(".args")
    )


def _originals(folder: Path) -> dict[str, bytes]:
    if not folder.is_dir():
        return {}
    found: dict[str, bytes] = {}
    for path in sorted(folder.iterdir()):
        if path.is_file():
            found[path.name] = path.read_bytes()
    return found


def _write_sidecar(diff: Path, originals: dict[str, bytes], args: list[str]) -> None:
    rendered = ", ".join(_toml_string(part.encode("utf-8")) for part in args)
    lines = [f"args = [{rendered}]", "stdin = true", ""]
    if originals:
        lines.append("[seed]")
        for name in sorted(originals):
            key = _toml_string(name.encode("utf-8"))
            value = _toml_string(originals[name])
            lines.append(f"{key} = {value}")
    diff.with_suffix(".args").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _toml_string(data: bytes) -> str:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SystemExit("corpus file is not utf-8") from exc
    escaped = (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\b", "\\b")
        .replace("\t", "\\t")
        .replace("\n", "\\n")
        .replace("\f", "\\f")
        .replace("\r", "\\r")
    )
    return f'"{escaped}"'


def _unique_dest(folder: Path, source: Path) -> Path:
    data = source.read_bytes()
    candidate = folder / f"fuzz-{source.name}"
    if not candidate.exists() or candidate.read_bytes() == data:
        return candidate
    digest = hashlib.sha256(data).hexdigest()[:8]
    return folder / f"fuzz-{source.stem}-{digest}{source.suffix}"


def _summary(name: str, fields: list[str], tool: str) -> str:
    shown = ", ".join(str(item) for item in fields) or "output"
    return _ascii_dashes(f"{name} does not match {tool} ({shown}).")


def _reproducer(source: Path, target_name: str, regressions: str) -> str:
    data = source.read_bytes()
    command = f"darkcomb diff {target_name} {regressions}"
    if len(data) > 2000:
        return command
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return command
    if text.strip() == "":
        return command
    return _ascii_dashes(text)


def _ascii_dashes(text: str) -> str:
    return text.replace("\u2014", "-").replace("\u2013", "-")


if __name__ == "__main__":
    sys.exit(main())
