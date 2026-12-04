"""``darkcomb coverage <target> --side c|rust``.

Sides are packages modules under this directory that set ``SIDE``. Adding the
Rust side is a new module; this file stays as it is.
"""

from __future__ import annotations

import importlib
from pathlib import Path

from darkcomb import repo_root
from darkcomb.guard import require_actions


def _modules() -> list[object]:
    found = []
    package = Path(__file__).resolve().parent
    for path in sorted(package.glob("*.py")):
        if path.stem in {"__init__", "cmd", "shape"}:
            continue
        module = importlib.import_module(f"darkcomb.coverage.{path.stem}")
        if getattr(module, "SIDE", None):
            found.append(module)
    return found


def side_names() -> list[str]:
    return [str(module.SIDE) for module in _modules()]


def side_module(name: str):
    for module in _modules():
        if module.SIDE == name:
            return module
    raise SystemExit(f"unknown coverage side: {name}")


def register(subparsers) -> None:
    command = subparsers.add_parser("coverage", help="write a coverage map for one side")
    command.add_argument("target")
    names = side_names()
    command.add_argument("--side", required=True, choices=names or None)
    command.set_defaults(func=_run)


def _run(args) -> int:
    require_actions("coverage")
    module = side_module(args.side)
    return int(module.run(repo_root(), args.target) or 0)
