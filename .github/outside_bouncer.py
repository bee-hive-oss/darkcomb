"""Shared outside protected-path checks for GitHub screen and fj-gh-sync importers (fj-gh-sync #120)."""
from __future__ import annotations

import fnmatch
import hashlib
from typing import TypedDict

NEEDS_MAINTAINER_LABEL = "needs-maintainer"

CONTRIBUTING_PATH = ".github/CONTRIBUTING.md"
CONTRIBUTING_LINK = f"[{CONTRIBUTING_PATH}]({CONTRIBUTING_PATH})"

# Extra lockfiles and guides outside pull requests may never touch; builtin list lives here for GitHub
# Actions (no Honeypot imports). fj-gh-sync merges these with repo outside_protected_paths via callers.
EXTRA_OUTSIDE_PROTECTED: tuple[str, ...] = (
    "AGENTS.md",
    "package.json",
    "pnpm-lock.yaml",
    "package-lock.json",
    "yarn.lock",
    "Cargo.lock",
    "bun.lock",
    "poetry.lock",
)

# Policy copied for the GitHub screen; keep aligned with outside_prs.BUILTIN_OUTSIDE_PROTECTED.
BUILTIN_OUTSIDE_PROTECTED: tuple[str, ...] = (
    ".github/",
    ".forgejo/",
    ".gitea/",
    ".githooks/",
    ".cursor/",
    "ci/",
    "containers/",
    "check.sh",
    "Containerfile",
    "Dockerfile",
    "repo-index.toml",
    ".pre-commit-config.yaml",
    "rust-toolchain",
    "rust-toolchain.toml",
    "clippy.toml",
    ".clippy.toml",
    "rustfmt.toml",
    ".rustfmt.toml",
    "deny.toml",
    "pyproject.toml",
    "ruff.toml",
    ".ruff.toml",
    ".yamllint.yaml",
    ".yamllint",
    "requirements-ci.txt",
    ".python-version",
    ".pwsh-version",
    "scripts/validate-knowledge-base.py",
    "scripts/lint-scanner.ps1",
    ".gitmodules",
)


def builtin_screen_protected(repo_extra: list[str] | None = None) -> list[str]:
    """Built-in plus extra policy and optional repo-index outside_protected_paths for screen.yml."""
    seen: set[str] = set()
    out: list[str] = []
    for p in (*BUILTIN_OUTSIDE_PROTECTED, *EXTRA_OUTSIDE_PROTECTED, *(repo_extra or [])):
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def _is_glob(pattern: str) -> bool:
    return any(ch in pattern for ch in "*?[")


def _dir_prefix(path: str, directory: str) -> bool:
    """True when directory ends with / and path is that dir or under it."""
    base = directory.rstrip("/")
    return path == base or path.startswith(base + "/")


def _protected_paths(protected: list[str]) -> list[str]:
    return [p for p in protected if not _is_glob(p)]


def _matching_protected_for_entry(entry: str, protected: list[str]) -> list[str]:
    concrete = _protected_paths(protected)
    matched: list[str] = []
    if entry in ("*", "**"):
        return list(protected) if protected else []
    if entry.endswith("/**"):
        base = entry[:-3].rstrip("/")
        for p in concrete:
            if p == base or p.startswith(base + "/"):
                matched.append(p)
        return sorted(set(matched))
    if entry.endswith("/"):
        for p in concrete:
            if _dir_prefix(p, entry) or p == entry.rstrip("/"):
                matched.append(p)
        return sorted(set(matched))
    if _is_glob(entry):
        for p in concrete:
            if fnmatch.fnmatch(p, entry):
                matched.append(p)
        return sorted(set(matched))
    for prot in protected:
        if prot.endswith("/"):
            if _dir_prefix(entry, prot):
                matched.append(prot)
        elif entry == prot:
            matched.append(prot)
        elif _is_glob(prot) and fnmatch.fnmatch(entry, prot):
            matched.append(prot)
    return sorted(set(matched))


def entry_hits_protected(entry: str, protected: list[str]) -> bool:
    return bool(_matching_protected_for_entry(entry, protected))


def protected_hits(paths: list[str], protected: list[str]) -> list[str]:
    """Sorted Allowed files entries or changed paths that hit a protected entry."""
    hits = [p for p in paths if entry_hits_protected(p, protected)]
    return sorted(hits)


class RejectionReason(TypedDict):
    rule: str
    detail: str
    fix: str


def rejection_comment(reasons: list[RejectionReason]) -> str:
    lines = [
        "This outside contribution was not imported because it touches protected files:",
        "",
    ]
    for r in reasons:
        lines.append(f"- **{r['rule']}:** {r['detail']} {r['fix']}")
    lines.extend(
        [
            "",
            f"See {CONTRIBUTING_LINK} on the default branch for outside contribution rules.",
            "",
        ]
    )
    return "\n".join(lines)


def reasons_for_allowed_hits(hits: list[str], protected: list[str]) -> list[RejectionReason]:
    out: list[RejectionReason] = []
    for hit in hits:
        prots = _matching_protected_for_entry(hit, protected)
        listed = ", ".join(f"`{p}`" for p in prots) if prots else "a protected path"
        out.append(
            {
                "rule": "Protected files in Allowed files",
                "detail": f"Allowed files entry `{hit}` names or covers protected {listed}.",
                "fix": "Edit Allowed files so it lists only paths outside contributors may change.",
            }
        )
    return out


def reasons_for_changed_hits(hits: list[str], protected: list[str]) -> list[RejectionReason]:
    out: list[RejectionReason] = []
    for path in hits:
        prots = _matching_protected_for_entry(path, protected)
        listed = prots[0] if prots else "a protected path"
        out.append(
            {
                "rule": "Protected file changes",
                "detail": f"Changed path `{path}` hits protected entry `{listed}`.",
                "fix": "Open a pull request that does not modify protected files.",
            }
        )
    return out


def reasons_hash(reasons: list[RejectionReason]) -> str:
    text = "\n".join(f"{r['rule']}|{r['detail']}|{r['fix']}" for r in reasons)
    return hashlib.sha256(text.encode()).hexdigest()[:16]