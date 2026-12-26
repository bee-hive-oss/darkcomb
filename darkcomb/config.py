"""Load a target TOML file and refuse anything the schema does not name."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

# Draft in docs/design.md, section "Example target config".
_TOP_TYPES: dict[str, type] = {
    "name": str,
    "gnu_version": str,
    "gnu_binary": str,
    "port_binary": str,
    "test_suite": str,
    "timeout_seconds": int,
    "invoke": list,
    "input": str,
}
_FUZZ_TYPES: dict[str, type] = {
    "afl": bool,
    "libfuzzer_hook": str,
    "cargo_fuzz": bool,
    "generator": str,
    "no_seed_side_run": bool,
    "directed": bool,
}
_RUN_TYPES: dict[str, type] = {
    "chunk_minutes": int,
}
_TABLES = {"fuzz": _FUZZ_TYPES, "run": _RUN_TYPES}
# Optional. A missing table still loads, so older files keep working.
# A present table must name every field below.
_OPTIONAL: dict[str, dict[str, type]] = {
    "source": {
        "url": str,
        "checksum": str,
        "upstream_name": str,
        "build": str,
        "fuzz_build": str,
        "coverage_build": str,
        "fuzz_script": str,
        "libfuzzer_script": str,
        "coverage_script": str,
        "coverage_image": str,
        "source_filter": str,
    },
    "port": {
        "repo": str,
        "mirror": str,
        "commit": str,
        "checkout": str,
        "workdir": str,
        "binary_name": str,
        "build": str,
        "fuzz_build": str,
        "coverage_build": str,
        "coverage_out": str,
        "suite": str,
        "suite_env": str,
        "commit_field": str,
        "draft_paths": list,
    },
    "roles": {
        "c_fuzz": bool,
        "rust_fuzz": bool,
        "compare": bool,
        "coverage": bool,
    },
    "stage": {
        "originals": str,
        "seeds": str,
        "regressions": str,
        "locked": str,
    },
    "modes": {
        "fuzz": list,
        "compare_dry_run": list,
        "compare_apply": list,
    },
    "scoreboard": {
        "c_lines": float,
        "c_branches": float,
        "rust_lines": float,
        "rust_branches": float,
    },
    "triage": {
        "tool_dir": str,
        "old_tool_dir": str,
    },
}
# Filename to label. Keys are the tool's own input names.
_FREE_TABLES = {"known"}
# A present table may omit these. A missing key stays out of the loaded dict.
# port.fuzz_commit is the optional cargo-fuzz checkout (#163). ed leaves it out.
_OPTIONAL_KEYS: dict[str, dict[str, type]] = {
    "port": {"fuzz_commit": str},
}
ENGINE_TABLES = ("source", "port", "roles", "stage", "modes")


class ConfigError(ValueError):
    """A target file is missing a field or names one this loader does not know."""

    def __init__(self, field: str, message: str) -> None:
        self.field = field
        super().__init__(message)


def _type_ok(value: Any, expected: type) -> bool:
    if expected is int:
        return type(value) is int
    if expected is float:
        return type(value) is float
    if expected is list:
        return type(value) is list and all(type(item) is str for item in value)
    return type(value) is expected


def _check_table(
    data: dict[str, Any],
    types: dict[str, type],
    prefix: str,
    optional: dict[str, type] | None = None,
) -> None:
    optional = {} if optional is None else optional
    allowed = set(types) | set(optional)
    for key in data:
        dotted = f"{prefix}.{key}" if prefix else key
        if key not in allowed:
            raise ConfigError(dotted, f"unknown field: {dotted}")
    for key, expected in types.items():
        dotted = f"{prefix}.{key}" if prefix else key
        if key not in data:
            raise ConfigError(dotted, f"missing field: {dotted}")
        if not _type_ok(data[key], expected):
            raise ConfigError(dotted, f"bad type for field: {dotted}")
    for key, expected in optional.items():
        if key not in data:
            continue
        dotted = f"{prefix}.{key}" if prefix else key
        if not _type_ok(data[key], expected):
            raise ConfigError(dotted, f"bad type for field: {dotted}")


def _check_string_map(data: object, name: str) -> None:
    if type(data) is not dict:
        raise ConfigError(name, f"bad type for field: {name}")
    for key, value in data.items():
        dotted = f"{name}.{key}"
        if type(key) is not str or key == "" or type(value) is not str or value == "":
            raise ConfigError(dotted, f"bad type for field: {dotted}")


def validate(data: object) -> dict[str, Any]:
    """Return ``data`` if it matches the target schema."""
    if type(data) is not dict:
        raise ConfigError("config", "unknown field: config")
    table_names = set(_TABLES) | set(_OPTIONAL) | set(_FREE_TABLES)
    for key in data:
        if key not in _TOP_TYPES and key not in table_names:
            raise ConfigError(key, f"unknown field: {key}")
    scalars = {key: value for key, value in data.items() if key not in table_names}
    _check_table(scalars, _TOP_TYPES, "")
    for name, types in _TABLES.items():
        child = data.get(name)
        if type(child) is not dict:
            raise ConfigError(name, f"bad type for field: {name}")
        _check_table(child, types, name)
    for name, types in _OPTIONAL.items():
        if name not in data:
            continue
        child = data[name]
        if type(child) is not dict:
            raise ConfigError(name, f"bad type for field: {name}")
        _check_table(child, types, name, _OPTIONAL_KEYS.get(name))
    for name in _FREE_TABLES:
        if name not in data:
            continue
        _check_string_map(data[name], name)
    return data


def load_config(path: Path) -> dict[str, Any]:
    """Read one TOML file and validate it."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(str(path), f"cannot read config: {path}") from exc
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(str(path), f"bad toml: {path}: {exc}") from exc
    return validate(data)


def load_target(root: Path, name: str) -> dict[str, Any]:
    """Load ``targets/<name>.toml`` under ``root``."""
    path = root / "targets" / f"{name}.toml"
    if not path.is_file():
        raise ConfigError(name, f"unknown target: {name}")
    return load_config(path)


def load_target_or_exit(root: Path, name: str) -> dict[str, Any]:
    """Load one settings file. A missing file is a ``SystemExit``."""
    try:
        return load_target(root, name)
    except ConfigError as exc:
        raise SystemExit(str(exc)) from exc


def repo_path(root: Path, relative: str) -> Path:
    """A path inside ``root``. Absolute paths and ``..`` are refused."""
    if type(relative) is not str or relative == "":
        raise SystemExit("settings path is empty")
    path = Path(relative)
    if path.is_absolute() or ".." in path.parts:
        raise SystemExit(f"settings path must stay inside the repo: {relative}")
    return root / path


def _child(config: dict[str, Any], table: str) -> dict[str, Any] | None:
    child = config.get(table)
    if child is None:
        return None
    if type(child) is not dict:
        raise SystemExit(f"settings file does not name {table}")
    return child


def text_setting(
    config: dict[str, Any], table: str, key: str, *, allow_empty: bool = False
) -> str:
    """One string from an optional table. Missing is an error."""
    child = _child(config, table)
    dotted = f"{table}.{key}"
    if child is None or key not in child:
        raise SystemExit(f"settings file does not name {dotted}")
    value = child[key]
    if type(value) is not str or (value == "" and not allow_empty):
        raise SystemExit(f"settings file does not name {dotted}")
    return value


def float_setting(config: dict[str, Any], table: str, key: str) -> float:
    """One float from an optional table. An int is not accepted."""
    child = _child(config, table)
    dotted = f"{table}.{key}"
    if child is None or type(child.get(key)) is not float:
        raise SystemExit(f"settings file does not name {dotted}")
    return child[key]


def list_setting(config: dict[str, Any], table: str, key: str) -> list[str]:
    """One list of strings from an optional table."""
    child = _child(config, table)
    dotted = f"{table}.{key}"
    if child is None or key not in child:
        raise SystemExit(f"settings file does not name {dotted}")
    value = child[key]
    if type(value) is not list or any(type(item) is not str for item in value):
        raise SystemExit(f"settings file does not name {dotted}")
    return list(value)


def string_map(config: dict[str, Any], table: str) -> dict[str, str]:
    """A filename-to-label table. Absence is an empty map."""
    child = _child(config, table)
    if child is None:
        return {}
    found: dict[str, str] = {}
    for key, value in child.items():
        if type(key) is not str or type(value) is not str:
            raise SystemExit(f"settings file does not name {table}.{key}")
        found[key] = value
    return found


def require_role(config: dict[str, Any], role: str) -> None:
    """Refuse a tool whose settings file turns this role off.

    A file with no ``[roles]`` table is left alone, so a minimal config
    still runs the commands it already ran.
    """
    roles = _child(config, "roles")
    if roles is None:
        return
    if type(roles.get(role)) is not bool:
        raise SystemExit(f"settings file does not name roles.{role}")
    if not roles[role]:
        raise SystemExit(f"settings file does not enable roles.{role}")


def missing_engine_tables(config: dict[str, Any]) -> list[str]:
    """Tables a tool needs before fuzz, compare, or coverage can run."""
    missing: list[str] = []
    for name in ENGINE_TABLES:
        if type(config.get(name)) is not dict:
            missing.append(name)
    return missing
