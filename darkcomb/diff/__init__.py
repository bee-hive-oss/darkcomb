"""Differential runs. ``darkcomb diff <target> <inputs>`` prints a JSON report."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def register(subparsers) -> None:
    command = subparsers.add_parser(
        "diff",
        help="run inputs through GNU and the port and suggest a class",
    )
    command.add_argument("target")
    command.add_argument("inputs")
    command.set_defaults(func=_run)


def _run(args) -> int:
    from darkcomb import repo_root
    from darkcomb.diff.runner import run_folder

    report = run_folder(repo_root(), args.target, Path(args.inputs))
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0
