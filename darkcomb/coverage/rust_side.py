"""Coverage map for the Rust port named in the tool's settings file.

Stable rustc 1.100 rejects ``-Z coverage-options=branch``, so branch
coverage is collected with nightly. The repo, pin, and scoreboard row
come from ``targets/<tool>.toml``.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from darkcomb.config import (
    float_setting,
    load_target_or_exit,
    require_role,
    text_setting,
)
from darkcomb.coverage.shape import (
    close_to,
    make_spot,
    percent,
    spot_document,
    summary_document,
    write_json,
)

SIDE = "rust"
# Defaults for the gap helper the suite calls without a settings file.
SCOREBOARD_LINES = 80.8
SCOREBOARD_BRANCHES = 68.4


def run(root: Path, target: str) -> int:
    config = load_target_or_exit(root, target)
    require_role(config, "coverage")
    pin = text_setting(config, "port", "commit")
    scoreboard_lines = float_setting(config, "scoreboard", "rust_lines")
    scoreboard_branches = float_setting(config, "scoreboard", "rust_branches")
    preset = os.environ.get("DARKCOMB_LLVM_COV_JSON", "")
    meta: dict[str, Any] = {}
    if preset:
        data = json.loads(Path(preset).read_text(encoding="utf-8"))
        commit = os.environ.get("DARKCOMB_PATCH_RS_COMMIT", pin)
        meta["suite"] = os.environ.get("DARKCOMB_PATCH_RS_SUITE", "")
        meta["repo"] = os.environ.get("DARKCOMB_PATCH_RS", "")
    else:
        repo = _ensure_repo(
            mirror=text_setting(config, "port", "mirror"),
            pin=pin,
            checkout=text_setting(config, "port", "checkout"),
        )
        produced = _produce(
            repo,
            binary_name=text_setting(config, "port", "binary_name"),
            suite_script=str(config["test_suite"]),
            suite_env=text_setting(config, "port", "suite_env"),
            coverage_out=text_setting(config, "port", "coverage_out"),
            workdir=text_setting(config, "port", "workdir"),
        )
        data = json.loads(Path(produced["json"]).read_text(encoding="utf-8"))
        commit = produced["commit"]
        meta = produced
    if not meta.get("rustc"):
        meta["rustc"] = _tool_version(["rustc", "+nightly", "--version"])
    if not meta.get("tool"):
        meta["tool"] = _tool_version(["cargo", "llvm-cov", "--version"])
    spots, counts = parse_llvm_cov(data, repo_root=str(meta.get("repo") or ""))
    reported = _report_totals(data)
    lines_hit = reported[0] if reported else counts["lines_hit"]
    lines_found = reported[1] if reported else counts["lines_found"]
    branches_hit = reported[2] if reported else counts["branches_hit"]
    branches_found = reported[3] if reported else counts["branches_found"]
    gap = _gap(
        lines_hit,
        lines_found,
        branches_hit,
        branches_found,
        commit=commit,
        rustc=str(meta.get("rustc", "")),
        suite=str(meta.get("suite", "")),
        scoreboard_lines=scoreboard_lines,
        scoreboard_branches=scoreboard_branches,
    )
    results = root / "results" / target
    write_json(results / "rust-dark-spots.json", spot_document(target, SIDE, spots))
    extra = {
        text_setting(config, "port", "commit_field"): commit,
        "tool": meta.get("tool") or "cargo-llvm-cov",
        "rustc": meta.get("rustc") or "",
        "suite": text_setting(config, "port", "suite"),
        "gnu_suite_result": meta.get("suite") or "",
        "profile": "dev",
        "runner": "host",
        "source_lines": {
            "hit": counts["lines_hit"],
            "found": counts["lines_found"],
            "percent": percent(counts["lines_hit"], counts["lines_found"]),
        },
    }
    document = summary_document(
        target=target,
        side=SIDE,
        lines_hit=lines_hit,
        lines_found=lines_found,
        branches_hit=branches_hit,
        branches_found=branches_found,
        scoreboard_lines=scoreboard_lines,
        scoreboard_branches=scoreboard_branches,
        dark_spots=len(spots),
        extra=extra,
        gap=gap,
    )
    if document["matches_scoreboard"]:
        document["gap"] = None
    elif not document["gap"]:
        raise SystemExit(
            "coverage does not match the scoreboard and no gap was recorded"
        )
    write_json(results / "rust-coverage-summary.json", document)
    print(
        f"rust coverage: lines {document['lines']['percent']}% "
        f"branches {document['branches']['percent']}% "
        f"dark {document['dark_spots']} commit {commit[:12]}",
        flush=True,
    )
    return 0


def parse_llvm_cov(
    data: dict[str, Any],
    *,
    repo_root: str = "",
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Dark spots and hit/found counts from ``llvm-cov export`` JSON.

    A line is one segment with a count that llvm-cov treats as a region
    entry. A branch record is one decision: the true arm then the false arm.
    Totals must match the document's own summary.
    """
    payload = data["data"][0]
    spots: list[dict[str, Any]] = []
    lines_hit = 0
    lines_found = 0
    branches_hit = 0
    branches_found = 0
    for entry in payload.get("files", []):
        raw_name = str(entry.get("filename") or "")
        if not _keep(raw_name):
            continue
        file_name = _relative(raw_name, repo_root)
        functions = _functions(entry, payload.get("functions") or [], raw_name)
        line_counts = _line_counts(entry.get("segments") or [])
        for number, count in line_counts.items():
            lines_found += 1
            if count > 0:
                lines_hit += 1
            else:
                spots.append(
                    make_spot(
                        file=file_name,
                        line=number,
                        kind="line",
                        function=_function_at(functions, number),
                        branch=None,
                    )
                )
        arms = _branch_arms(entry.get("branches") or [])
        branch_summary = (entry.get("summary") or {}).get("branches") or {}
        if branch_summary and (
            len(arms) != int(branch_summary.get("count") or 0)
            or sum(1 for _line, count in arms if count > 0)
            != int(branch_summary.get("covered") or 0)
        ):
            raise SystemExit(
                f"branch walk does not match llvm-cov summary for {file_name}"
            )
        per_line = 0
        previous = None
        for number, count in arms:
            if number != previous:
                per_line = 0
                previous = number
            branches_found += 1
            if count > 0:
                branches_hit += 1
            else:
                spots.append(
                    make_spot(
                        file=file_name,
                        line=number,
                        kind="branch",
                        function=_function_at(functions, number),
                        branch=per_line,
                    )
                )
            per_line += 1
    counts = {
        "lines_hit": lines_hit,
        "lines_found": lines_found,
        "branches_hit": branches_hit,
        "branches_found": branches_found,
    }
    totals = payload.get("totals") or {}
    total_branches = totals.get("branches") or {}
    # Line totals in llvm-cov count some generic instantiations separately,
    # so they can be higher than the unique source lines listed as spots.
    # Branch totals are one decision per source location and must match.
    if total_branches and (
        counts["branches_found"] != int(total_branches.get("count") or 0)
        or counts["branches_hit"] != int(total_branches.get("covered") or 0)
    ):
        raise SystemExit(
            "branch totals do not match llvm-cov: "
            f"{counts['branches_hit']}/{counts['branches_found']} vs "
            f"{total_branches.get('covered')}/{total_branches.get('count')}"
        )
    return spots, counts


def _tool_version(command: list[str]) -> str:
    try:
        return subprocess.check_output(
            command, text=True, stderr=subprocess.DEVNULL
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def _report_totals(data: dict[str, Any]) -> tuple[int, int, int, int] | None:
    """llvm-cov's own line and branch totals: hit, found, branch hit, branch found."""
    totals = (data.get("data") or [{}])[0].get("totals") or {}
    lines = totals.get("lines") or {}
    branches = totals.get("branches") or {}
    if "count" not in lines or "count" not in branches:
        return None
    return (
        int(lines.get("covered") or 0),
        int(lines["count"]),
        int(branches.get("covered") or 0),
        int(branches["count"]),
    )


def _line_counts(segments: list) -> dict[int, int]:
    """Unique source line -> execution count.

    A counted segment covers its own line and the lines up to the next
    segment. The next segment's line is included when that segment starts
    after column 1, because the earlier region still covers the start of
    the line. Instantiations of the same line keep the higher count.
    """
    counts: dict[int, int] = {}
    for index, segment in enumerate(segments):
        if len(segment) < 5:
            continue
        line = int(segment[0])
        count = int(segment[2])
        has_count = bool(segment[3])
        is_gap = bool(segment[5]) if len(segment) > 5 else False
        if is_gap or not has_count:
            continue
        if index + 1 < len(segments):
            next_line = int(segments[index + 1][0])
            next_col = int(segments[index + 1][1])
        else:
            next_line = line
            next_col = int(segment[1])
        if next_line == line:
            end = line
        elif next_col == 1:
            end = next_line - 1
        else:
            end = next_line
        end = max(end, line)
        for number in range(line, end + 1):
            previous = counts.get(number)
            counts[number] = count if previous is None else max(previous, count)
    return counts


def _branch_arms(branches: list) -> list[tuple[int, int]]:
    """(line, count) for the true arm then the false arm of each decision.

    Generic instantiations repeat a decision. One decision is one source
    location; each arm keeps the higher count.
    """
    best: dict[tuple[int, int, int, int], tuple[int, int]] = {}
    order: list[tuple[int, int, int, int]] = []
    for branch in branches:
        if len(branch) < 9:
            continue
        key = (int(branch[0]), int(branch[1]), int(branch[2]), int(branch[3]))
        true_count = int(branch[4])
        false_count = int(branch[5])
        if key not in best:
            best[key] = (true_count, false_count)
            order.append(key)
            continue
        old_true, old_false = best[key]
        best[key] = (max(old_true, true_count), max(old_false, false_count))
    arms: list[tuple[int, int]] = []
    for key in order:
        true_count, false_count = best[key]
        arms.append((key[0], true_count))
        arms.append((key[0], false_count))
    return arms


def _functions(
    entry: dict, functions: list, raw_name: str
) -> list[tuple[int, int, str]]:
    named = entry.get("functions")
    source = named if isinstance(named, list) and named else functions
    found: list[tuple[int, int, str]] = []
    for function in source:
        filenames = function.get("filenames") or []
        if (
            filenames
            and raw_name not in filenames
            and not any(raw_name.endswith(name) for name in filenames)
        ):
            continue
        label = demangle_rust(str(function.get("name") or ""))
        for region in function.get("regions") or []:
            if len(region) < 4:
                continue
            start = int(region[0])
            end = int(region[2])
            if end < start:
                start, end = end, start
            found.append((start, end, label))
    return found


def _function_at(functions: list[tuple[int, int, str]], line: int) -> str:
    matches = [
        (end - start, start, label)
        for start, end, label in functions
        if start <= line <= end
    ]
    if not matches:
        return ""
    matches.sort()
    return matches[0][2]


def demangle_rust(symbol: str) -> str:
    """Rust v0 mangled paths (``_R...``) become ``a::b``. Other names stay."""
    if not symbol.startswith("_R"):
        return symbol
    try:
        parts, _index = _path(symbol, 2)
    except ValueError:
        return symbol
    if not parts:
        return symbol
    return "::".join(parts)


def _path(symbol: str, index: int) -> tuple[list[str], int]:
    if index >= len(symbol):
        raise ValueError("truncated path")
    tag = symbol[index]
    if tag == "C":
        ident, index = _ident(symbol, index + 1)
        return [ident], index
    if tag == "N":
        # namespace character, then the parent path, then this identifier
        if index + 1 >= len(symbol):
            raise ValueError("truncated namespace")
        parts, index = _path(symbol, index + 2)
        ident, index = _ident(symbol, index)
        parts.append(ident)
        return parts, index
    raise ValueError(f"unsupported path tag {tag}")


def _ident(symbol: str, index: int) -> tuple[str, int]:
    if index < len(symbol) and symbol[index] == "s":
        index += 1
        while index < len(symbol) and symbol[index] != "_":
            index += 1
        if index >= len(symbol) or symbol[index] != "_":
            raise ValueError("bad disambiguator")
        index += 1
    end = index
    while end < len(symbol) and symbol[end].isdigit():
        end += 1
    if end == index:
        raise ValueError("missing identifier length")
    length = int(symbol[index:end])
    index = end
    ident = symbol[index : index + length]
    if len(ident) != length:
        raise ValueError("short identifier")
    return ident, index + length


def _keep(name: str) -> bool:
    text = name.replace("\\", "/")
    rejected = "/rustc/" in text or "/registry/" in text or "/.cargo/" in text
    return text.endswith(".rs") and not rejected


def _relative(name: str, repo_root: str) -> str:
    text = name.replace("\\", "/")
    if repo_root:
        prefix = repo_root.replace("\\", "/").rstrip("/") + "/"
        text = text.removeprefix(prefix)
    marker = "/src/"
    if marker in f"/{text}" and not text.startswith("src/"):
        index = text.rfind(marker)
        if index != -1:
            text = text[index + 1 :]
    return text


def _gap(
    lines_hit: int,
    lines_found: int,
    branches_hit: int,
    branches_found: int,
    *,
    commit: str,
    rustc: str,
    suite: str,
    scoreboard_lines: float = SCOREBOARD_LINES,
    scoreboard_branches: float = SCOREBOARD_BRANCHES,
) -> str:
    lines_pct = percent(lines_hit, lines_found)
    branches_pct = percent(branches_hit, branches_found)
    if close_to(lines_pct, scoreboard_lines) and close_to(
        branches_pct, scoreboard_branches
    ):
        return ""
    line_delta = abs(lines_pct - scoreboard_lines)
    branch_delta = abs(branches_pct - scoreboard_branches)
    compiler = rustc or "nightly rustc"
    suite_text = suite or "the GNU patch test suite"
    short = commit[:7]
    return (
        f"This run measured {lines_pct}% lines ({lines_hit} of {lines_found}) and "
        f"{branches_pct}% branches ({branches_hit} of {branches_found}) with "
        f"cargo llvm-cov on patch-rs {commit} "
        f"({suite_text}; GNU suite only, not cargo test). "
        "These percentages are llvm-cov's own summary. "
        f"patch-rs SCOREBOARD.md quotes {scoreboard_lines}% lines and "
        f"{scoreboard_branches}% branches for "
        f"commit {short}, from that repo's GitHub coverage run on Rust 1.100.0. "
        f"Branch coverage needs nightly rustc (-Z coverage-options=branch); "
        f"stable Rust 1.100 rejects that flag. This run used {compiler}. "
        f"Lines differ by {line_delta:.1f} points and branches by {branch_delta:.1f} points. "
        "The scoreboard figures stay in this summary so the gap stays visible."
    )


def _ensure_repo(*, mirror: str, pin: str, checkout: str) -> Path:
    repo = Path(os.environ.get("DARKCOMB_PATCH_RS", checkout))
    if not (repo / "Cargo.toml").is_file():
        repo.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "clone", mirror, str(repo)], check=True)
    head = subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True
    ).strip()
    if head != pin:
        subprocess.run(
            ["git", "-C", str(repo), "checkout", "--detach", pin], check=True
        )
    return repo


def _produce(
    repo: Path,
    *,
    binary_name: str,
    suite_script: str,
    suite_env: str,
    coverage_out: str,
    workdir: str,
) -> dict[str, Any]:
    env = os.environ.copy()
    cargo_bin = str(Path.home() / ".cargo" / "bin")
    env["PATH"] = cargo_bin + os.pathsep + env.get("PATH", "")
    show = subprocess.run(
        [
            "cargo",
            "+nightly",
            "llvm-cov",
            "show-env",
            "--sh",
            "--branch",
            "--no-cfg-coverage",
            "--no-cfg-coverage-nightly",
        ],
        cwd=repo,
        check=True,
        text=True,
        capture_output=True,
        env=env,
    )
    for line in show.stdout.splitlines():
        stripped = line.strip()
        if not stripped.startswith("export "):
            continue
        key, _, raw_value = stripped[len("export ") :].partition("=")
        env[key] = raw_value.strip().strip("'").strip('"')
    print(f"building instrumented {workdir}", flush=True)
    subprocess.run(["cargo", "+nightly", "build"], cwd=repo, check=True, env=env)
    binary = _binary(repo, env, binary_name)
    print(f"running test suite with {binary}", flush=True)
    suite = subprocess.run(
        [suite_script],
        cwd=repo,
        check=False,
        text=True,
        capture_output=True,
        env={**env, suite_env: str(binary)},
    )
    suite_line = ""
    for line in reversed(suite.stdout.splitlines()):
        if "/" in line and line.split("/", 1)[0].isdigit():
            suite_line = line.strip()
            break
    print(f"gnu suite {suite_line or suite.returncode}", flush=True)
    # A failed test is normal here. No passed test means the suite did not run.
    if not suite_line or suite_line.startswith("0/"):
        raise SystemExit(
            f"the test suite passed nothing (exit {suite.returncode}), "
            f"so nothing is written: {suite.stderr.strip()[-500:]}"
        )
    output = Path(os.environ.get("DARKCOMB_LLVM_COV_OUT", coverage_out))
    output.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "cargo",
            "+nightly",
            "llvm-cov",
            "report",
            "--branch",
            "--json",
            "--output-path",
            str(output),
        ],
        cwd=repo,
        check=True,
        env=env,
    )
    rustc = subprocess.check_output(
        ["rustc", "+nightly", "--version"], text=True, env=env
    ).strip()
    tool = subprocess.check_output(
        ["cargo", "llvm-cov", "--version"], text=True, env=env
    ).strip()
    commit = subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True
    ).strip()
    return {
        "json": str(output),
        "commit": commit,
        "rustc": rustc,
        "tool": tool,
        "suite": suite_line,
        "suite_exit": suite.returncode,
        "repo": str(repo),
    }


def _binary(repo: Path, env: dict[str, str], binary_name: str) -> Path:
    roots = [repo / "target"]
    target_dir = env.get("CARGO_LLVM_COV_TARGET_DIR", "")
    if target_dir:
        roots.insert(0, Path(target_dir))
    for root in roots:
        candidate = root / "debug" / binary_name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise SystemExit(f"instrumented {binary_name} binary not found")
