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


class ConfigError(ValueError):
    """A target file is missing a field or names one this loader does not know."""

    def __init__(self, field: str, message: str) -> None:
        self.field = field
        super().__init__(message)


def _type_ok(value: Any, expected: type) -> bool:
    if expected is int:
        return type(value) is int
    if expected is list:
        return type(value) is list and all(type(item) is str for item in value)
    return type(value) is expected


def _check_table(data: dict[str, Any], types: dict[str, type], prefix: str) -> None:
    allowed = set(types)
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


def validate(data: object) -> dict[str, Any]:
    """Return ``data`` if it matches the target schema."""
    if type(data) is not dict:
        raise ConfigError("config", "unknown field: config")
    table_names = set(_TABLES)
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
