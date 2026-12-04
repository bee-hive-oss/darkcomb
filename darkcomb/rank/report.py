"""The short report. Its coverage totals are copied from the summary files."""

from __future__ import annotations


def render(
    c_summary: dict,
    rust_summary: dict,
    counts: dict[int, int],
    ranked: dict | None = None,
) -> str:
    c_lines = _pair(c_summary["lines"])
    c_branches = _pair(c_summary["branches"])
    rust_lines = _pair(rust_summary["lines"])
    rust_branches = _pair(rust_summary["branches"])
    commit = rust_summary.get("patch_rs_commit", "")
    commit_text = f" `{commit[:12]}`" if commit else ""
    high = _examples(ranked, 1)
    lines = [
        "# patch dark spots",
        "",
        "## Coverage",
        "",
        (
            f"GNU patch {c_summary.get('gnu_version', '2.8.1')}: "
            f"{c_lines} lines, {c_branches} branches. "
            f"{c_summary['dark_spots']} dark spots."
        ),
        "",
        (
            f"patch-rs{commit_text}: {rust_lines} lines, {rust_branches} branches. "
            f"{rust_summary['dark_spots']} dark spots."
        ),
        "",
        "These totals are the coverage summaries.",
        "",
        "## Ranks",
        "",
        (
            "Rank 1 is the highest: untested and never reported. "
            "Rank 2 was touched by a fix or named on bug-patch. "
            "Rank 3 is other-system or out-of-memory code, marked and not chased."
        ),
        "",
        f"- Rank 1: {counts.get(1, 0)}",
        f"- Rank 2: {counts.get(2, 0)}",
        f"- Rank 3: {counts.get(3, 0)}",
        "",
        "## Highest",
        "",
    ]
    if high:
        lines.extend(f"- `{item}`" for item in high)
    else:
        lines.append("No rank 1 spots.")
    lines.append("")
    return "\n".join(lines)


def _pair(block: dict) -> str:
    return f"{block['percent']}% ({block['hit']} of {block['found']})"


def _examples(ranked: dict | None, rank: int) -> list[str]:
    if not ranked:
        return []
    found = []
    for spot in ranked["spots"]:
        if spot["rank"] != rank:
            continue
        label = spot["kind"]
        if spot.get("branch") is not None:
            label = f"{label} {spot['branch']}"
        found.append(
            f"{spot['side']} {spot['file']}:{spot['line']} {label} - {spot['reason']}"
        )
        if len(found) == 8:
            break
    return found
