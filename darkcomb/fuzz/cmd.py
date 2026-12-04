"""``darkcomb fuzz <target> --engine NAME``.

Engine modules live in this directory and set ``ENGINE``. Each defines
``run(root, target, args)``. Adding an engine is a new module; this file
stays as it is.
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
        if path.stem in {"__init__", "cmd"}:
            continue
        module = importlib.import_module(f"darkcomb.fuzz.{path.stem}")
        if getattr(module, "ENGINE", None):
            found.append(module)
    return found


def engine_names() -> list[str]:
    return [str(module.ENGINE) for module in _modules()]


def engine_module(name: str):
    for module in _modules():
        if module.ENGINE == name:
            return module
    raise SystemExit(f"unknown fuzz engine: {name}")


def register(subparsers) -> None:
    command = subparsers.add_parser("fuzz", help="fuzz one target with a discovered engine")
    command.add_argument("target")
    command.add_argument("--engine", required=True, choices=engine_names() or None)
    command.add_argument("--seeds", help="directory of seed files")
    command.add_argument("--no-seeds", action="store_true", help="start from one empty input")
    command.add_argument("--minutes", type=int, help="chunk length; default is the target run.chunk_minutes")
    command.add_argument("--out", required=True)
    command.set_defaults(func=_run)


def _run(args) -> int:
    require_actions("fuzz")
    module = engine_module(args.engine)
    return int(module.run(repo_root(), args.target, args) or 0)
