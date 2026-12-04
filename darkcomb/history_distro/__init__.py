"""Linux distro bug trackers. ``darkcomb history-distro patch``."""

from __future__ import annotations


def register(subparsers) -> None:
    command = subparsers.add_parser(
        "history-distro",
        help="mark dark spots from Linux distro bug trackers",
    )
    command.add_argument("target")
    command.set_defaults(func=_run)


def _run(args) -> int:
    from darkcomb import repo_root
    from darkcomb.history_distro.distro import run

    return run(repo_root(), args.target)
