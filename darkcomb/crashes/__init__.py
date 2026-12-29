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

    sanitize = nested.add_parser(
        "sanitize",
        help="incremental ASan/UBSan crash triage into private unique buckets (#172)",
    )
    sanitize.add_argument("corpus", help="checkout of the private corpus repo")
    sanitize.add_argument("--tool", default="patch", help="tool folder under targets/ in the corpus")
    sanitize.add_argument(
        "--binary",
        default="/opt/gnu/patch-2.8.1/bin/patch",
        help="stock upstream tool built with ASan + UBSan",
    )
    sanitize.add_argument("--shard", default="1/1", help="this shard as N/M (1 <= N <= M)")
    sanitize.add_argument(
        "--timeout", type=float, default=5.0, help="seconds per replay before it counts as a hang"
    )
    sanitize.add_argument("--max-calls", type=int, default=300, help="replays per minimization")
    sanitize.add_argument("--no-minimize", action="store_true", help="keep the smallest raw input")
    sanitize.add_argument(
        "--tmin-binary",
        default=None,
        help="plain upstream tool for afl-tmin minimization (for example /opt/gnu/patch-2.8.1-plain/bin/patch)",
    )
    sanitize.add_argument(
        "--rust-binary",
        default=None,
        help="debug Rust build to replay each minimized reproducer on",
    )
    sanitize.add_argument(
        "--upstream-version", default="2.8.1", help="upstream release version recorded in each bucket"
    )
    sanitize.add_argument(
        "--tmin-timeout", type=float, default=60.0, help="seconds for afl-tmin per execution"
    )
    sanitize.add_argument(
        "--batch-size",
        type=int,
        default=None,
        help="replay at most this many new inputs of this shard, then print remaining <count>",
    )
    sanitize.add_argument(
        "--memory-mb",
        type=int,
        default=None,
        help="resident memory limit in MiB for each replay (default: no limit)",
    )
    sanitize.add_argument(
        "--merge-shards",
        action="store_true",
        help="fold triage/shards/* into triaged.jsonl and the per-signature buckets",
    )
    sanitize.set_defaults(func=_sanitize)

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


def _sanitize(args) -> int:
    from darkcomb.crashes.sanitize import run_sanitize

    return run_sanitize(args)
