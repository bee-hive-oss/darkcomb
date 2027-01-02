"""cargo-fuzz on the Rust port named in the tool's settings file.

``./check.sh`` only calls the command builder and the run.json writer.
The fuzz process itself runs on GitHub Actions. The repo, pin, and
workdir come from ``targets/<tool>.toml``. The checkout is
``port.fuzz_commit`` when that key is set, and ``port.commit`` otherwise.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from darkcomb.config import ConfigError, load_target, require_role, text_setting
from darkcomb.fuzz.afl import chunk_minutes, resolve_seeds
from darkcomb.guard import require_actions

ENGINE = "cargo-fuzz"


def run(root: Path, target: str, args: Any) -> int:
    require_actions("fuzz")
    try:
        config = load_target(root, target)
    except ConfigError as exc:
        raise SystemExit(str(exc)) from exc
    require_role(config, "rust_fuzz")
    commit = commit_from_summary(root, target)
    pinned = text_setting(config, "port", "commit")
    if pinned != commit:
        raise SystemExit("port.commit does not match the recorded coverage commit")
    commit = fuzz_commit(root, target)
    # cargo fuzz runs inside the checkout, so a relative path would miss.
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    seeds = resolve_seeds(args.seeds, bool(args.no_seeds), out / "seeds")
    minutes = chunk_minutes(args.minutes, config)
    write_run_json(out / "run.json", commit)
    source = os.environ.get("DARKCOMB_PATCH_RS", "").strip()
    if source == "":
        source = text_setting(config, "port", "mirror")
    workdir = text_setting(config, "port", "workdir")
    if "/" in workdir or workdir in {".", ".."}:
        raise SystemExit("port.workdir must be one directory name")
    dest = out / workdir
    for command in prepare_commands(source, str(dest), commit, dest.exists()):
        completed = subprocess.run(command, check=False)
        if completed.returncode != 0:
            return int(completed.returncode)
    names = fuzz_target_names(_target_paths(dest))
    fuzz_target = resolve_fuzz_target(
        os.environ.get("DARKCOMB_CARGO_FUZZ_TARGET"), names
    )
    crashes = out / "crashes"
    crashes.mkdir(parents=True, exist_ok=True)
    command = cargo_command(
        fuzz_target,
        str(seeds.resolve()),
        str(crashes),
        minutes * 60,
        timeout_seconds(config),
    )
    completed = subprocess.run(command, cwd=dest, check=False)
    return int(completed.returncode)


def fuzz_commit(root: Path, target: str) -> str:
    """The cargo-fuzz checkout for one tool.

    ``port.fuzz_commit`` wins when the settings file sets it. Otherwise the
    tool is checked out at ``port.commit``, so a tool with no separate fuzz
    pin never checks out patch's pin.
    """
    try:
        config = load_target(root, target)
    except ConfigError as exc:
        raise SystemExit(str(exc)) from exc
    port = config.get("port")
    if type(port) is dict and "fuzz_commit" in port:
        pin = port["fuzz_commit"]
        if type(pin) is not str or not _hex40(pin):
            raise SystemExit("port.fuzz_commit is not a full commit sha")
        return pin
    return text_setting(config, "port", "commit")


def commit_from_summary(root: Path, target: str) -> str:
    path = root / "results" / target / "rust-coverage-summary.json"
    if not path.is_file():
        raise SystemExit(f"patch_rs_commit is not recorded: {path}")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"patch_rs_commit is not recorded: {path}") from exc
    return patch_rs_commit(document)


def patch_rs_commit(document: object) -> str:
    """Return the full sha recorded on a coverage summary. Do not invent one."""
    if not isinstance(document, dict) or "patch_rs_commit" not in document:
        raise ValueError("patch_rs_commit is not recorded")
    commit = document["patch_rs_commit"]
    if not isinstance(commit, str) or not _hex40(commit):
        raise ValueError("patch_rs_commit is not recorded")
    return commit


def write_run_json(path: Path, commit: str) -> None:
    """Record the patch-rs commit this run used. The file is the only write."""
    if not _hex40(commit):
        raise ValueError("patch_rs_commit is not recorded")
    path.parent.mkdir(parents=True, exist_ok=True)
    document = {"engine": ENGINE, "patch_rs_commit": commit}
    path.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def prepare_commands(
    source: str, dest: str, commit: str, dest_exists: bool
) -> list[list[str]]:
    """Clone into the output tree, then detach at the recorded commit.

    The caller's patch-rs checkout is left alone. No remote URL is added.
    """
    if not _hex40(commit):
        raise ValueError("patch_rs_commit is not recorded")
    commands: list[list[str]] = []
    if not dest_exists:
        commands.append(["git", "clone", "--no-checkout", source, dest])
    commands.append(["git", "-C", dest, "checkout", "--detach", commit])
    return commands


def fuzz_target_names(paths: list[str]) -> list[str]:
    names = []
    for path in paths:
        leaf = path.replace("\\", "/").rsplit("/", 1)[-1]
        if leaf.endswith(".rs") and leaf not in {"lib.rs", ""}:
            names.append(leaf[: -len(".rs")])
    return sorted(set(names))


def resolve_fuzz_target(explicit: str | None, names: list[str]) -> str:
    """Use an explicit name, or the one target the repo records. Do not guess."""
    if explicit:
        return explicit
    if len(names) == 1:
        return names[0]
    raise SystemExit("cargo-fuzz target is not recorded")


def cargo_command(
    fuzz_target: str,
    corpus: str,
    artifact_dir: str,
    seconds: int,
    per_input_seconds: int,
) -> list[str]:
    """argv for cargo-fuzz. Crashes are raw inputs under the artifact prefix."""
    for name, value in (("seconds", seconds), ("per_input_seconds", per_input_seconds)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"{name} must be an int")
        if value < 1:
            raise ValueError(f"{name} must be at least 1")
    if fuzz_target == "":
        raise ValueError("cargo-fuzz target is not recorded")
    return [
        "cargo",
        "+nightly",
        "fuzz",
        "run",
        fuzz_target,
        "--",
        f"-max_total_time={seconds}",
        f"-timeout={per_input_seconds}",
        "-rss_limit_mb=0",
        f"-artifact_prefix={artifact_dir}/",
        corpus,
    ]


def timeout_seconds(config: dict[str, Any]) -> int:
    value = config["timeout_seconds"]
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("timeout_seconds must be an int")
    if value < 1:
        raise ValueError("timeout_seconds must be at least 1")
    return value


def _target_paths(repo: Path) -> list[str]:
    folder = repo / "fuzz" / "fuzz_targets"
    if not folder.is_dir():
        return []
    return [str(path) for path in sorted(folder.glob("*.rs"))]


def _hex40(commit: str) -> bool:
    if len(commit) != 40:
        return False
    return all(char in "0123456789abcdefABCDEF" for char in commit)
