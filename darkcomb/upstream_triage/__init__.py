"""Recheck triage buckets on upstream GNU HEAD and draft local reports (#181).

`darkcomb upstream-triage CORPUS` replays each minimized bucket reproducer in
`targets/<tool>/triage/` on the release ASan + UBSan build and on the upstream
git HEAD ASan + UBSan build, labels it with `githead.compare`, runs the
do-not-report gate, and writes a local `upstream_report.md` only for buckets
that still fail on HEAD, pass the gate, and are not in `known.toml`.

Nothing is emailed, submitted, or filed. Everything is written inside the
private corpus checkout, and stdout gets one counts line only.
"""

from __future__ import annotations


def register(subparsers) -> None:
    command = subparsers.add_parser(
        "upstream-triage",
        help="recheck triage buckets on upstream HEAD and draft local reports (#181)",
    )
    command.add_argument("corpus", help="checkout of the private corpus repo")
    command.add_argument("--tool", default="patch", help="tool folder under targets/ in the corpus")
    command.add_argument(
        "--release-binary",
        required=True,
        help="the release ASan + UBSan build the buckets were triaged on",
    )
    command.add_argument(
        "--head-binary",
        required=True,
        help="the upstream git HEAD ASan + UBSan build",
    )
    command.add_argument("--head-commit", default=None, help="the upstream HEAD commit SHA")
    command.add_argument(
        "--head-commit-file",
        default=None,
        help="file holding the upstream HEAD commit SHA",
    )
    command.add_argument(
        "--distro-results",
        default=None,
        help='JSON {"<bucket signature>": [{"kind": "distro", "fails": true}, ...]}',
    )
    command.add_argument("--timeout", type=float, default=5.0, help="seconds per replay")
    command.add_argument(
        "--memory-mb", type=int, default=2048, help="resident memory limit in MiB for each replay"
    )
    command.set_defaults(func=_run)


def _run(args) -> int:
    from darkcomb.upstream_triage.recheck import run_upstream_triage

    return run_upstream_triage(args)
