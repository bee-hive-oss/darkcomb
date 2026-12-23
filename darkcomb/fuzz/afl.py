"""AFL++ on a sanitizer build of the tool named in its settings file.

``./check.sh`` only calls the pure helpers. The fuzz process itself runs on
GitHub Actions. The script path and the baseline argv live in
``targets/<tool>.toml``.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from darkcomb.config import (
    ConfigError,
    load_target,
    repo_path,
    require_role,
    text_setting,
)
from darkcomb.guard import require_actions

ENGINE = "afl"


def run(root: Path, target: str, args: Any) -> int:
    require_actions("fuzz")
    try:
        config = load_target(root, target)
    except ConfigError as exc:
        raise SystemExit(str(exc)) from exc
    require_role(config, "c_fuzz")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    seeds = resolve_seeds(args.seeds, bool(args.no_seeds), out / "seeds")
    minutes = chunk_minutes(args.minutes, config)
    script = repo_path(root, text_setting(config, "source", "fuzz_script"))
    if not script.is_file():
        raise SystemExit(f"missing {script}")
    completed = subprocess.run(
        [str(script), str(out), str(seeds), str(minutes)], check=False
    )
    return int(completed.returncode)


def program_args(invoke: list[str]) -> list[str]:
    """Drop the ``{binary}`` placeholder. The remaining words are the user command."""
    return [part for part in invoke if part != "{binary}"]


def chunk_minutes(explicit: int | None, config: dict[str, Any]) -> int:
    """Use ``--minutes`` when it is set, otherwise the target's chunk length."""
    if explicit is None:
        explicit = config["run"]["chunk_minutes"]
    if isinstance(explicit, bool) or not isinstance(explicit, int):
        raise TypeError("minutes must be an int")
    if explicit < 1:
        raise ValueError("minutes must be at least 1")
    return explicit


def resolve_seeds(seeds: str | None, no_seeds: bool, empty_dir: Path) -> Path:
    """Return the seed directory. ``--no-seeds`` is one empty file and nothing else."""
    if no_seeds and seeds:
        raise SystemExit("pass only one of --seeds and --no-seeds")
    if no_seeds:
        return write_empty_seed(empty_dir)
    if not seeds:
        raise SystemExit("fuzz needs --seeds DIR or --no-seeds")
    return Path(seeds)


def write_empty_seed(folder: Path) -> Path:
    """Create one empty input. AFL++ refuses a seed directory with no files."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "empty").write_bytes(b"")
    return folder


def afl_command(
    binary: str, seeds: str, out: str, minutes: int, extra: list[str]
) -> list[str]:
    """The argv a person would run. Input is stdin, so there is no ``@@`` path."""
    if isinstance(minutes, bool) or not isinstance(minutes, int):
        raise TypeError("minutes must be an int")
    if minutes < 1:
        raise ValueError("minutes must be at least 1")
    return [
        "afl-fuzz",
        "-i",
        seeds,
        "-o",
        out,
        "-V",
        str(minutes * 60),
        "-m",
        "none",
        "--",
        binary,
        *extra,
    ]


def classify_names(names: list[str]) -> dict[str, list[str]]:
    """Sort an AFL folder listing into crash, hang, and sanitizer inputs."""
    grouped = {"crash": [], "hang": [], "sanitizer": []}
    for name in names:
        if name.replace("\\", "/").rsplit("/", 1)[-1] == "README.txt":
            continue
        grouped[kind_of(name)].append(name)
    for items in grouped.values():
        items.sort()
    return grouped


def kind_of(name: str) -> str:
    parts = name.replace("\\", "/").split("/")
    leaf = parts[-1].lower()
    if "hangs" in parts or "hang" in leaf:
        return "hang"
    if any(token in leaf for token in ("sanitizer", "asan", "ubsan")):
        return "sanitizer"
    return "crash"
