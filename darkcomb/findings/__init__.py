"""Fold findings. ``darkcomb findings <target>`` reads JSON events on stdin."""

from __future__ import annotations

import json
import sys


def register(subparsers) -> None:
    command = subparsers.add_parser(
        "findings",
        help="fold findings by crash location and failure type",
    )
    command.add_argument("target")
    command.set_defaults(func=_run)


def _run(args) -> int:
    from darkcomb import repo_root
    from darkcomb.findings.fingerprint import record

    events = []
    for line in sys.stdin:
        if line.strip():
            events.append(json.loads(line))
    document = record(repo_root(), args.target, events)
    json.dump(document, sys.stdout, indent=2)
    sys.stdout.write("\n")
    print(
        f"findings: {len(document['findings'])} "
        f"({sum(item['count'] for item in document['findings'])} observations)",
        file=sys.stderr,
        flush=True,
    )
    return 0
