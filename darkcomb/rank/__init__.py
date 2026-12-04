"""Rank dark spots. ``darkcomb rank <target>`` writes the JSON and the report."""

from __future__ import annotations

import json

from darkcomb import repo_root


def register(subparsers) -> None:
    command = subparsers.add_parser("rank", help="rank dark spots and write the report")
    command.add_argument("target")
    command.set_defaults(func=_run)


def _run(args) -> int:
    from darkcomb.rank.rank import rank_target
    from darkcomb.rank.report import render

    root = repo_root()
    if args.target != "patch":
        raise SystemExit(f"unknown target: {args.target}")
    ranked, counts, summaries = rank_target(root, args.target)
    report = render(summaries["c"], summaries["rust"], counts, ranked)
    out = root / "results" / args.target
    out.mkdir(parents=True, exist_ok=True)
    (out / "ranked.json").write_text(json.dumps(ranked, indent=2) + "\n", encoding="utf-8")
    (out / "REPORT.md").write_text(report, encoding="utf-8")
    print(
        f"ranked {len(ranked['spots'])} spots: "
        + ", ".join(f"rank {rank}={counts[rank]}" for rank in sorted(counts)),
        flush=True,
    )
    return 0
