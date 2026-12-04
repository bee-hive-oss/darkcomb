"""Environment plans are data. No process is started."""

import ast
from pathlib import Path

from darkcomb.envmut.mutations import plan

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "darkcomb" / "envmut" / "mutations.py"

EXPECTED = {
    "locale-c",
    "locale-utf8",
    "locale-turkish",
    "locale-invalid",
    "name-space",
    "name-dash",
    "name-long",
    "name-bytes",
    "readonly-folder",
    "symlink-file",
    "symlink-dir",
    "symlink-loop",
    "full-disk",
    "terminal-1",
    "terminal-80",
    "terminal-9999",
}


def _by_name(specs):
    return {spec["name"]: spec for spec in specs}


def test_every_category_is_present_and_plan_is_deterministic():
    first = plan(["{binary}", "-i", "input.diff"], "/tmp/darkcomb-work")
    second = plan(["{binary}", "-i", "input.diff"], "/tmp/darkcomb-work")
    assert first == second
    assert {spec["name"] for spec in first} == EXPECTED
    categories = {spec["category"] for spec in first}
    assert categories == {
        "locale",
        "odd-name",
        "readonly",
        "symlink",
        "full-disk",
        "terminal",
    }
    specs = _by_name(first)
    assert specs["locale-c"]["env"] == {"LANG": "C", "LC_ALL": "C"}
    assert specs["locale-utf8"]["env"]["LANG"] == "C.UTF-8"
    assert specs["locale-turkish"]["env"]["LANG"] == "tr_TR.UTF-8"
    assert specs["locale-invalid"]["env"]["LANG"] == "not-a-locale"
    assert specs["terminal-1"]["env"] == {"COLUMNS": "1", "LINES": "1"}
    assert specs["terminal-80"]["env"] == {"COLUMNS": "80", "LINES": "80"}
    assert specs["terminal-9999"]["env"] == {"COLUMNS": "9999", "LINES": "9999"}
    assert "odd name" in specs["name-space"]["invoke"]
    assert "-odd" in specs["name-dash"]["invoke"]
    assert any(len(step["path"]) >= 200 for step in specs["name-long"]["setup"])
    raw = bytes(specs["name-bytes"]["setup"][0]["path_bytes"])
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    else:
        raise AssertionError("name-bytes path was valid UTF-8")
    assert specs["readonly-folder"]["setup"][-1]["mode"] == "0555"
    assert specs["symlink-file"]["setup"][-1]["target"] == "target-file"
    assert specs["symlink-dir"]["setup"][-1]["target"] == "target-dir"
    assert specs["symlink-loop"]["setup"][0]["target"] == "link-loop"
    assert specs["full-disk"]["setup"][0] == {
        "action": "size-limit",
        "path": ".",
        "bytes": 4096,
    }


def test_specs_keep_paths_inside_the_workdir():
    workdir = "/tmp/darkcomb-work"
    specs = plan(["/tmp/darkcomb-work/input.diff", "relative.diff"], workdir)
    assert specs[0]["invoke"][:2] == ["input.diff", "relative.diff"]
    for spec in specs:
        for text in _strings(spec):
            if text.startswith("/"):
                assert text == workdir or text.startswith(workdir + "/")


def test_an_absolute_path_outside_the_workdir_is_refused():
    try:
        plan(["/etc/passwd"], "/tmp/darkcomb-work")
    except ValueError as exc:
        assert "outside" in str(exc)
    else:
        raise AssertionError("outside path was kept")


def test_plan_does_not_reuse_the_caller_list():
    base = ["{binary}"]
    specs = plan(base, "/tmp/darkcomb-work")
    base.append("changed")
    assert specs[0]["invoke"] == ["{binary}"]


def test_module_imports_nothing_that_runs_processes():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    banned = {"subprocess", "os", "socket", "shutil", "urllib"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name.split(".")[0] for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [(node.module or "").split(".")[0]]
        else:
            continue
        assert banned.isdisjoint(names)


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
