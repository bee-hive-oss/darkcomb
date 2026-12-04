"""CVE databases. ``darkcomb history-cve patch``."""

from __future__ import annotations


def register(subparsers) -> None:
    command = subparsers.add_parser(
        "history-cve",
        help="mark dark spots from NVD and OSV CVE records",
    )
    command.add_argument("target")
    command.set_defaults(func=_run)


def _run(args) -> int:
    from darkcomb import repo_root
    from darkcomb.history_cve.cve import run

    return run(repo_root(), args.target)
