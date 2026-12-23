"""The ``darkcomb`` command.

Built-in commands live here. Every other command comes from a package under
``darkcomb/`` that defines ``register(subparsers)``. A later ticket adds a
package and does not edit this file.
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections.abc import Callable
from pathlib import Path

from darkcomb import repo_root
from darkcomb.config import ConfigError, load_target, missing_engine_tables

Register = Callable[[argparse._SubParsersAction], None]


def discover_registers(package_dir: Path | None = None) -> list[Register]:
    """Import each subpackage that defines ``register``."""
    root = package_dir or Path(__file__).resolve().parent
    found: list[Register] = []
    for child in sorted(root.iterdir()):
        if not child.is_dir() or child.name.startswith("_"):
            continue
        if not (child / "__init__.py").is_file():
            continue
        module = importlib.import_module(f"darkcomb.{child.name}")
        register = getattr(module, "register", None)
        if callable(register):
            found.append(register)
    return found


def _cmd_targets_show(args: argparse.Namespace) -> int:
    try:
        config = load_target(repo_root(), args.name)
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        return 1
    json.dump(config, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


def _cmd_targets_check(args: argparse.Namespace) -> int:
    """Read one settings file and report whether the engine tables are present.

    This does not build or run the tool.
    """
    try:
        config = load_target(repo_root(), args.name)
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        return 1
    missing = missing_engine_tables(config)
    if missing:
        print(
            f"settings file is missing: {', '.join(missing)}",
            file=sys.stderr,
        )
        return 1
    roles = config.get("roles", {})
    enabled = sorted(name for name, on in roles.items() if on)
    print(f"{config['name']}: settings ok ({', '.join(enabled)})")
    return 0


def _register_builtin(subparsers: argparse._SubParsersAction) -> None:
    targets = subparsers.add_parser("targets", help="read a target config")
    nested = targets.add_subparsers(dest="targets_command", required=True)
    show = nested.add_parser("show", help="print one target as JSON")
    show.add_argument("name")
    show.set_defaults(func=_cmd_targets_show)
    check = nested.add_parser(
        "check", help="check one settings file without running it"
    )
    check.add_argument("name")
    check.set_defaults(func=_cmd_targets_check)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="darkcomb")
    subparsers = parser.add_subparsers(dest="command", required=True)
    _register_builtin(subparsers)
    for register in discover_registers():
        register(subparsers)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = getattr(args, "func", None)
    if func is None:
        parser.error("missing command")
    return int(func(args) or 0)
