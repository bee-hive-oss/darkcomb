"""Differential runs. ``darkcomb diff <target> <inputs>`` prints a JSON report.

``--corpus`` reads an AFL corpus (also chosen when file names look like AFL
queue ids or sha256 hex). Corpus mode defaults to ``--dry-run``, matching
the C fuzzer. ``--apply`` compares a real apply instead.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def register(subparsers) -> None:
    command = subparsers.add_parser(
        "diff",
        help="run inputs through GNU and the port and suggest a class",
    )
    command.add_argument("target")
    command.add_argument("inputs")
    command.add_argument(
        "--corpus",
        action="store_true",
        help="read an AFL corpus directory",
    )
    command.add_argument(
        "--dry-run",
        action="store_true",
        help="corpus mode: compare_dry_run argv from the settings file (the default)",
    )
    command.add_argument(
        "--apply",
        action="store_true",
        help="corpus mode: real apply, compare written files",
    )
    command.add_argument(
        "--ed-real",
        action="store_true",
        help="corpus mode: real apply that records the script each side sends to ed",
    )
    command.add_argument(
        "--divergences",
        default="",
        help="private directory for new divergence drafts",
    )
    command.add_argument(
        "--ledger",
        default="",
        help="private file of already-compared input hashes",
    )
    command.add_argument(
        "--shrink-and-dedupe",
        action="store_true",
        help="also write one shrunk bucket per new divergence signature",
    )
    command.add_argument(
        "--shrink-max-calls",
        type=int,
        default=300,
        help="replay cap for shrinking each bucket (default 300)",
    )
    command.add_argument(
        "--jobs",
        type=int,
        default=1,
        help="compare worker threads (1 keeps the serial runner)",
    )
    command.set_defaults(func=_run)


def _run(args) -> int:
    from darkcomb import repo_root
    from darkcomb.diff.corpus import looks_like_corpus, run_corpus_dir
    from darkcomb.diff.runner import run_folder

    root = repo_root()
    folder = Path(args.inputs)
    if args.dry_run and args.apply:
        raise SystemExit("pass only one of --dry-run and --apply")
    ed_real = bool(getattr(args, "ed_real", False))
    if ed_real and args.dry_run:
        raise SystemExit("--ed-real cannot be combined with --dry-run")
    if ed_real and args.apply:
        raise SystemExit("--ed-real cannot be combined with --apply")
    mode = "apply" if args.apply else "dry-run"
    dest = Path(args.divergences) if args.divergences else None
    dedupe = bool(getattr(args, "shrink_and_dedupe", False))
    if dedupe and dest is None:
        raise SystemExit("--shrink-and-dedupe needs --divergences")
    extra: dict[str, Any] = {}
    if dedupe:
        extra = {
            "shrink_and_dedupe": True,
            "shrink_max_calls": args.shrink_max_calls,
        }
    if ed_real:
        from darkcomb.diff.ed_real import run_ed_real

        if not (args.corpus or looks_like_corpus(folder) or folder.is_dir()):
            raise SystemExit("--ed-real needs a corpus directory")
        report = run_ed_real(
            root,
            args.target,
            folder,
            ledger=Path(args.ledger) if args.ledger else None,
            divergences=dest,
            jobs=args.jobs,
        )
        json.dump(report, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0
    if args.ledger:
        from darkcomb.diff.ledger import compare_unseen

        report = compare_unseen(
            root,
            args.target,
            folder,
            Path(args.ledger),
            jobs=args.jobs,
            mode=mode,
            divergences=dest,
            **extra,
        )
    elif args.corpus or looks_like_corpus(folder):
        report = run_corpus_dir(
            root, args.target, folder, mode=mode, divergences=dest, **extra
        )
    else:
        report = run_folder(root, args.target, folder, jobs=args.jobs)
        if dedupe:
            report["buckets"] = 0
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0
