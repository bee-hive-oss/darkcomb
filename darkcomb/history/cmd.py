"""``darkcomb history <target> --source git``.

Sources are modules under this directory that set ``SOURCE``. Adding the
mailing-list source is a new module; this file stays as it is.
"""

from __future__ import annotations

import importlib
from pathlib import Path

from darkcomb import repo_root


def _modules() -> list[object]:
    found = []
    package = Path(__file__).resolve().parent
    for path in sorted(package.glob("*.py")):
        if path.stem in {"__init__", "cmd"}:
            continue
        module = importlib.import_module(f"darkcomb.history.{path.stem}")
        if getattr(module, "SOURCE", None):
            found.append(module)
    return found


def source_names() -> list[str]:
    return [str(module.SOURCE) for module in _modules()]


def source_module(name: str):
    for module in _modules():
        if module.SOURCE == name:
            return module
    raise SystemExit(f"unknown history source: {name}")


def register(subparsers) -> None:
    command = subparsers.add_parser("history", help="mark dark spots from one history source")
    command.add_argument("target")
    names = source_names()
    command.add_argument("--source", required=True, choices=names or None)
    command.set_defaults(func=_run)


def _run(args) -> int:
    module = source_module(args.source)
    return int(module.run(repo_root(), args.target) or 0)
