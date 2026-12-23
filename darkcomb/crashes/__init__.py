"""Fuzz crashes and hangs become private ticket drafts, then Forgejo tickets.

``darkcomb crashes triage`` replays, shrinks and dedupes inputs from a checkout
of the private corpus and writes drafts. ``darkcomb crashes file`` shows the
tickets it would open and opens them only with ``--file``. ``darkcomb crashes
sync`` asks Forgejo to pull the private corpus mirror. Nothing is sent
upstream, and nothing is written inside this repo (it is mirrored publicly).
"""

from __future__ import annotations

from pathlib import Path

STATE = Path("~/.local/state/darkcomb")  # drafts only; the crash index moved to the private corpus (#125)
API = "http://localhost:3000/api/v1"
TOKEN_FILE = "~/.config/forgejo-grok-token"
TICKET_REPO = "bryan/darkcomb"
CORPUS_REPO = "bryan/darkcomb-corpus"


def register(subparsers) -> None:
    command = subparsers.add_parser(
        "crashes",
        help="turn fuzz crashes and hangs into private ticket drafts",
    )
    nested = command.add_subparsers(dest="crashes_command", required=True)

    triage = nested.add_parser("triage", help="replay, shrink and dedupe into drafts")
    triage.add_argument("corpus", help="checkout of the private corpus repo")
    triage.add_argument("--replay", required=True, help="shell command; {input} is the file")
    triage.add_argument("--drafts", default=str(STATE / "crash-drafts"))
    triage.add_argument(
        "--index",
        default=None,
        help="crash index file (default: targets/<tool>/crashes/index.json in the corpus checkout)",
    )
    triage.add_argument("--tool", default="patch", help="tool folder under targets/ in the corpus")
    triage.add_argument(
        "--push",
        action="store_true",
        help="commit and push the crash index and shared fingerprints to the private repo",
    )
    triage.add_argument("--timeout", type=int, default=2, help="seconds per replay")
    triage.add_argument("--max-calls", type=int, default=2000, help="replays per shrink")
    triage.set_defaults(func=_triage)

    filer = nested.add_parser("file", help="show, or with --file open, ticket drafts")
    filer.add_argument("--drafts", default=str(STATE / "crash-drafts"))
    filer.add_argument("corpus", nargs="?", help="checkout of the private corpus repo")
    filer.add_argument(
        "--index",
        default=None,
        help="crash index file (default: targets/<tool>/crashes/index.json in the corpus checkout)",
    )
    filer.add_argument("--tool", default="patch", help="tool folder under targets/ in the corpus")
    filer.add_argument(
        "--push",
        action="store_true",
        help="commit and push the crash index to the private repo after filing",
    )
    filer.add_argument("--repo", default=TICKET_REPO)
    filer.add_argument("--api", default=API)
    filer.add_argument("--token-file", default=TOKEN_FILE)
    filer.add_argument("--file", action="store_true", help="really open the tickets")
    filer.set_defaults(func=_file)

    sync = nested.add_parser("sync", help="ask Forgejo to pull the corpus mirror")
    sync.add_argument("--repo", default=CORPUS_REPO)
    sync.add_argument("--api", default=API)
    sync.add_argument("--token-file", default=TOKEN_FILE)
    sync.add_argument("--go", action="store_true", help="really trigger the sync")
    sync.set_defaults(func=_sync)


def _triage(args) -> int:
    from darkcomb.crashes.triage import run_triage

    return run_triage(args)


def _file(args) -> int:
    from darkcomb.crashes.file_tickets import run_file

    return run_file(args)


def _sync(args) -> int:
    from darkcomb.crashes.file_tickets import run_sync

    return run_sync(args)
