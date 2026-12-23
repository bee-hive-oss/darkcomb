"""The private corpus repo as darkcomb's memory across runs and tools (darkcomb #125).

- The crash index lives at `targets/<tool>/crashes/index.json` in a checkout of
  the private corpus, not in Levo local state.
- One fingerprint scheme for crashes and divergences of every tool: the #12
  fingerprint (crash location plus failure type), which does not name the tool.
  `shared/fingerprints.json` records which tools and kinds saw each one, so a
  bug in a part two tools share is linked.
- `shared/` holds lessons that carry across tools (common dictionaries, known
  GNU quirks). A tool's settings file in the private repo,
  `targets/<tool>/settings.toml`, pulls them in with `shared = [...]`.
- With `--push`, the changed memory files are committed and pushed to the
  private repo on GitHub with the existing corpus token.

Nothing here writes inside this repo, which is mirrored publicly.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import tomllib
from pathlib import Path
from typing import Any

from darkcomb.crashes.triage import TARGET, refuse_inside_repo
from darkcomb.findings.fingerprint import fingerprint

SHARED_DIR = "shared"
SHARED_INDEX = "shared/fingerprints.json"
SHARED_SCHEMA = "darkcomb.shared-fingerprints.v1"
TOKEN_ENVS = ("DARKCOMB_CORPUS_TOKEN", "GH_TOKEN", "GITHUB_TOKEN")
TOOL_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789._-")


def check_tool(tool: str) -> str:
    if not tool or tool.strip(".") == "" or any(c not in TOOL_CHARS for c in tool):
        raise SystemExit(f"bad tool name: {tool!r}")
    return tool


def tool_dir(corpus: Path, tool: str = TARGET) -> Path:
    return corpus / "targets" / check_tool(tool)


def index_path(corpus: Path, tool: str = TARGET) -> Path:
    """Where the crash index lives in the private corpus checkout."""
    return tool_dir(corpus, tool) / "crashes" / "index.json"


def shared_fingerprint(location: str, failure_type: str) -> str:
    """The one scheme for crashes and divergences of every tool (no tool name in it)."""
    return fingerprint(location, failure_type)


def load_shared(corpus: Path) -> dict[str, Any]:
    path = corpus / SHARED_INDEX
    if not path.is_file():
        return {"schema": SHARED_SCHEMA, "fingerprints": {}}
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("schema") != SHARED_SCHEMA or not isinstance(document.get("fingerprints"), dict):
        raise SystemExit(f"unexpected shared fingerprint file: {path}")
    return document


def _note(shared: dict[str, Any], fp: str, tool: str, kind: str, item: dict[str, Any]) -> None:
    entry = shared["fingerprints"].setdefault(
        fp,
        {
            "location": item.get("location"),
            "failure_type": item.get("failure_type"),
            "tools": [],
            "kinds": [],
        },
    )
    if tool not in entry["tools"]:
        entry["tools"].append(tool)
        entry["tools"].sort()
    if kind not in entry["kinds"]:
        entry["kinds"].append(kind)
        entry["kinds"].sort()


def link_shared(corpus: Path, tool: str, index: dict[str, Any]) -> dict[str, Any]:
    """Fold this tool's crash index and saved divergences into the shared fingerprints."""
    shared = load_shared(corpus)
    findings = index.get("findings", [])
    for item in findings:
        fp = shared_fingerprint(str(item["location"]), str(item["failure_type"]))
        _note(shared, fp, tool, "crash", item)
    div_dir = tool_dir(corpus, tool) / "divergences"
    if div_dir.is_dir():
        for path in sorted(div_dir.glob("*.json")):
            try:
                draft = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(draft, dict):
                continue
            if not isinstance(draft.get("location"), str) or not isinstance(
                draft.get("failure_type"), str
            ):
                continue
            fp = shared_fingerprint(draft["location"], draft["failure_type"])
            _note(shared, fp, tool, "divergence", draft)
    for item in findings:
        fp = shared_fingerprint(str(item["location"]), str(item["failure_type"]))
        item["tools"] = list(shared["fingerprints"][fp]["tools"])
    path = corpus / SHARED_INDEX
    refuse_inside_repo(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    shared["fingerprints"] = dict(sorted(shared["fingerprints"].items()))
    path.write_text(json.dumps(shared, indent=2) + "\n", encoding="utf-8")
    return shared


def shared_lessons(corpus: Path, tool: str = TARGET) -> dict[str, list[Path]]:
    """Files under `shared/` that `targets/<tool>/settings.toml` pulls in.

    The settings file lists them as `shared = ["dict/common.dict", ...]`,
    paths relative to `shared/`. A missing settings file pulls in nothing.
    """
    settings = tool_dir(corpus, tool) / "settings.toml"
    pulled: dict[str, list[Path]] = {"dict": [], "quirks": [], "other": []}
    if not settings.is_file():
        return pulled
    data = tomllib.loads(settings.read_text(encoding="utf-8"))
    names = data.get("shared", [])
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        raise SystemExit(f"bad shared list in {settings}")
    base = (corpus / SHARED_DIR).resolve()
    for name in names:
        path = (base / name).resolve()
        if base not in path.parents:
            raise SystemExit(f"shared path leaves shared/: {name}")
        if not path.is_file():
            raise SystemExit(f"missing shared file: {name}")
        if path.parent.name == "dict" or path.suffix == ".dict":
            pulled["dict"].append(path)
        elif "quirk" in path.name:
            pulled["quirks"].append(path)
        else:
            pulled["other"].append(path)
    return pulled


def _git(repo: Path, *args: str, env: dict[str, str] | None = None, check: bool = True):
    proc = subprocess.run(
        ["git", "-C", str(repo), *args], check=False, capture_output=True, text=True, env=env
    )
    if check and proc.returncode != 0:
        raise SystemExit(f"git {args[0]} failed in the private corpus checkout")
    return proc


def _push_env() -> dict[str, str]:
    env = dict(os.environ)
    token = next((os.environ[name] for name in TOKEN_ENVS if os.environ.get(name)), None)
    if token:
        b64 = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env.update(
            GIT_CONFIG_COUNT="1",
            GIT_CONFIG_KEY_0="http.https://github.com/.extraheader",
            GIT_CONFIG_VALUE_0=f"AUTHORIZATION: basic {b64}",
        )
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def push_memory(corpus: Path, paths: list[Path], message: str) -> bool:
    """Commit `paths` in the private corpus checkout and push them to its GitHub main.

    Uses the token in `$DARKCOMB_CORPUS_TOKEN` (then `$GH_TOKEN`), or the
    checkout's own git credentials when none is set. Never prints the token.
    Returns True when something was committed and pushed.
    """
    corpus = corpus.resolve()
    rels = []
    for path in paths:
        refuse_inside_repo(path)
        if path.exists():
            rels.append(str(path.resolve().relative_to(corpus)))
    if not rels:
        return False
    if _git(corpus, "rev-parse", "--is-inside-work-tree", check=False).returncode != 0:
        raise SystemExit(f"not a git checkout of the private corpus: {corpus}")
    env = _push_env()
    ident = ("-c", "user.name=Bee", "-c", "user.email=bee@users.noreply.github.com")
    _git(corpus, "add", "--", *rels)
    if _git(corpus, "diff", "--cached", "--quiet", "--", *rels, check=False).returncode == 0:
        return False
    _git(corpus, *ident, "commit", "-q", "-m", message, "--", *rels)
    for _attempt in range(1, 6):
        pushed = _git(corpus, "push", "-q", "origin", "HEAD:refs/heads/main", env=env, check=False)
        if pushed.returncode == 0:
            return True
        _git(corpus, "fetch", "-q", "origin", "main", env=env)
        rebase = _git(corpus, *ident, "rebase", "-q", "origin/main", check=False)
        if rebase.returncode != 0:
            _git(corpus, "rebase", "--abort", check=False)
            raise SystemExit("could not rebase the private corpus memory on its main")
    raise SystemExit("could not push the private corpus memory")
