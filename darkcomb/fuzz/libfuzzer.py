"""libFuzzer on the parser named in the tool's settings file.

``./check.sh`` only calls the pure helpers. Compile and run happen on
GitHub Actions. The hook path and the script path come from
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
from darkcomb.fuzz.afl import chunk_minutes, resolve_seeds
from darkcomb.guard import require_actions

ENGINE = "libfuzzer"

PARSER_SOURCES = (
    "src/inp.c",
    "src/pch.c",
    "src/safe.c",
    "src/util.c",
    "src/version.c",
    "src/patch.c",
)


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
    hook = repo_path(root, str(config["fuzz"]["libfuzzer_hook"]))
    script = repo_path(root, text_setting(config, "source", "libfuzzer_script"))
    if not hook.is_file():
        raise SystemExit(f"missing {hook}")
    if not script.is_file():
        raise SystemExit(f"missing {script}")
    completed = subprocess.run(
        [
            str(script),
            str(out),
            str(seeds),
            str(minutes),
            str(hook),
            str(timeout_seconds(config)),
        ],
        check=False,
    )
    return int(completed.returncode)


def timeout_seconds(config: dict[str, Any]) -> int:
    """The per-input cap from the target config."""
    value = config["timeout_seconds"]
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("timeout_seconds must be an int")
    if value < 1:
        raise ValueError("timeout_seconds must be at least 1")
    return value


def compile_command(
    compiler: str, hook: str, source_dir: str, output: str
) -> list[str]:
    """Clang argv that links the hook to the patch parser.

    ``-Dmain=unused_patch_main`` keeps patch.c's main out of the way so
    libFuzzer owns the process entry.
    """
    sources = [f"{source_dir}/{name}" for name in PARSER_SOURCES]
    return [
        compiler,
        "-fsanitize=fuzzer,address,undefined",
        "-O1",
        "-g",
        "-I",
        source_dir,
        "-I",
        f"{source_dir}/lib",
        "-I",
        f"{source_dir}/src",
        "-Dmain=unused_patch_main",
        "-o",
        output,
        hook,
        *sources,
        f"{source_dir}/lib/libpatch.a",
    ]


def run_command(
    binary: str,
    corpus: str,
    artifact_dir: str,
    seconds: int,
    per_input_seconds: int,
) -> list[str]:
    """The argv a person would run. Crashes land under the artifact prefix."""
    for name, value in (("seconds", seconds), ("per_input_seconds", per_input_seconds)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"{name} must be an int")
        if value < 1:
            raise ValueError(f"{name} must be at least 1")
    return [
        binary,
        f"-max_total_time={seconds}",
        f"-timeout={per_input_seconds}",
        "-rss_limit_mb=0",
        f"-artifact_prefix={artifact_dir}/",
        corpus,
    ]
