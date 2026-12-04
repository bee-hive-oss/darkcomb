"""GNU Savannah tracker. ``darkcomb history-savannah patch``."""

from __future__ import annotations


def register(subparsers) -> None:
    command = subparsers.add_parser(
        "history-savannah",
        help="mark dark spots from the GNU Savannah bug tracker",
    )
    command.add_argument("target")
    command.set_defaults(func=_run)


def _run(args) -> int:
    from darkcomb import repo_root
    from darkcomb.history_savannah.savannah import run

    return run(repo_root(), args.target)
