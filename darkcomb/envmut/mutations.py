"""Run specs for locales, odd names, folders, symlinks, a full disk, and terminals.

``plan`` returns plain dicts. It does not create files or start processes.
A later ticket wires the specs into the differential runner.
"""

from __future__ import annotations

from pathlib import PurePath
from typing import Any

# Actions a later runner can apply inside the workdir. Paths are relative.
_LONG = "n" * 200


def plan(base_invoke: list[str], workdir: str) -> list[dict[str, Any]]:
    """Return deterministic run specs. Paths stay inside ``workdir``."""
    invoke = [_inside(str(item), workdir) for item in base_invoke]
    specs = [
        _spec("locale-c", "locale", {"LANG": "C", "LC_ALL": "C"}, [], invoke),
        _spec(
            "locale-utf8",
            "locale",
            {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
            [],
            invoke,
        ),
        _spec(
            "locale-turkish",
            "locale",
            {"LANG": "tr_TR.UTF-8", "LC_ALL": "tr_TR.UTF-8"},
            [],
            invoke,
        ),
        _spec(
            "locale-invalid",
            "locale",
            {"LANG": "not-a-locale", "LC_ALL": "not-a-locale"},
            [],
            invoke,
        ),
        _name_spec("name-space", invoke, "odd name"),
        _name_spec("name-dash", invoke, "-odd"),
        _name_spec("name-long", invoke, _LONG),
        _spec(
            "name-bytes",
            "odd-name",
            {},
            [{"action": "write", "path_bytes": [255, 111, 100, 100], "data": "x"}],
            list(invoke),
        ),
        _spec(
            "readonly-folder",
            "readonly",
            {},
            [
                {"action": "mkdir", "path": "readonly-dir"},
                {"action": "chmod", "path": "readonly-dir", "mode": "0555"},
            ],
            list(invoke),
        ),
        _spec(
            "symlink-file",
            "symlink",
            {},
            [
                {"action": "write", "path": "target-file", "data": "x"},
                {"action": "symlink", "path": "link-file", "target": "target-file"},
            ],
            list(invoke),
        ),
        _spec(
            "symlink-dir",
            "symlink",
            {},
            [
                {"action": "mkdir", "path": "target-dir"},
                {"action": "symlink", "path": "link-dir", "target": "target-dir"},
            ],
            list(invoke),
        ),
        _spec(
            "symlink-loop",
            "symlink",
            {},
            [{"action": "symlink", "path": "link-loop", "target": "link-loop"}],
            list(invoke),
        ),
        _spec(
            "full-disk",
            "full-disk",
            {},
            [{"action": "size-limit", "path": ".", "bytes": 4096}],
            list(invoke),
        ),
        _spec("terminal-1", "terminal", {"COLUMNS": "1", "LINES": "1"}, [], invoke),
        _spec("terminal-80", "terminal", {"COLUMNS": "80", "LINES": "80"}, [], invoke),
        _spec(
            "terminal-9999",
            "terminal",
            {"COLUMNS": "9999", "LINES": "9999"},
            [],
            invoke,
        ),
    ]
    return specs


def _spec(name, category, env, setup, invoke) -> dict[str, Any]:
    return {
        "name": name,
        "category": category,
        "env": dict(env),
        "setup": [dict(step) for step in setup],
        "invoke": list(invoke),
    }


def _name_spec(name: str, invoke: list[str], path: str) -> dict[str, Any]:
    return _spec(
        name,
        "odd-name",
        {},
        [{"action": "write", "path": path, "data": "x"}],
        [*invoke, path],
    )


def _inside(text: str, workdir: str) -> str:
    """Keep a relative path. An absolute path must sit inside ``workdir``."""
    path = PurePath(text)
    if not path.is_absolute():
        return text
    root = PurePath(workdir)
    if path != root and root not in path.parents:
        raise ValueError(f"path is outside the workdir: {text}")
    relative = path.relative_to(root)
    rendered = str(relative)
    return rendered if rendered else "."
