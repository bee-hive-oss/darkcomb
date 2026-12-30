"""Real-run ed check. Stand-in patch programs call ed; real GNU patch is not needed."""

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

from darkcomb.findings.fingerprint import fingerprint

ROOT = Path(__file__).resolve().parents[1]
SEEDS = ROOT / "containers" / "gnu-patch-seeds"


def _exe(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _root(tmp: Path) -> Path:
    seeds = tmp / "containers" / "gnu-patch-seeds" / "orig"
    seeds.mkdir(parents=True)
    (seeds / "verse.txt").write_text("a\nb\nc\n", encoding="utf-8")
    targets = tmp / "targets"
    targets.mkdir()
    (targets / "patch.toml").write_text(
'name = "patch"\ngnu_binary = "/bin/false"\nport_binary = "/bin/false"\ntimeout_seconds = 10\n\n[roles]\ncompare = true\n\n[stage]\noriginals = "containers/gnu-patch-seeds/orig"\n\n[modes]\ncompare_dry_run = ["--dry-run", "-p0"]\ncompare_apply = ["-p0"]\n',
        encoding="utf-8",
    )
    return tmp


def _standin(directory: Path, name: str, script: str, extra: str = "") -> Path:
    body = (
        "input=$(cat)\n"
        'for arg in "$@"; do\n'
        '  if [ "$arg" = "--dry-run" ]; then echo dry-run-seen >&2; exit 3; fi\n'
        "done\n"
        "printf '%b' " + repr(script) + " | ed -s verse.txt >/dev/null\n"
        + extra
        + "exit 0\n"
    )
    return _exe(directory, name, body)


def _corpus(tmp: Path, data: bytes = b"Index: verse.txt\n2d\n") -> Path:
    folder = tmp / "corpus"
    folder.mkdir(exist_ok=True)
    (folder / "case.diff").write_bytes(data)
    return folder


def _run(root: Path, corpus: Path, gnu: Path, port: Path, *extra: str):
    env = dict(os.environ)
    env["DARKCOMB_GNU_BINARY"] = str(gnu)
    env["DARKCOMB_PORT_BINARY"] = str(port)
    env["PYTHONPATH"] = str(ROOT)
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "darkcomb",
            "diff",
            "patch",
            str(corpus),
            "--corpus",
            "--ed-real",
            *extra,
        ],
        cwd=root,
        env=env,
        capture_output=True,
        check=False,
    )


def test_different_ed_scripts_are_a_finding(tmp_path: Path):
    root = _root(tmp_path)
    gnu = _standin(tmp_path, "gnu", "2d\nw\nq\n")
    port = _standin(tmp_path, "port", "2d\n!echo hi\nw\nq\n")
    div = tmp_path / "div"
    proc = _run(root, _corpus(tmp_path), gnu, port, "--divergences", str(div))
    assert proc.returncode == 0, proc.stderr.decode()
    report = json.loads(proc.stdout)
    case = report["cases"][0]
    assert case["class"] == "ed script differs"
    assert "ed script differs" in case["differences"]
    drafts = list(div.glob("*.json"))
    assert len(drafts) == 1
    draft = json.loads(drafts[0].read_text(encoding="utf-8"))
    assert draft["failure_type"] == "ed script differs"
    assert draft["fingerprint"] == fingerprint(draft["location"], draft["failure_type"])
    for key in ("fingerprint", "location", "failure_type", "title", "body"):
        assert key in draft
    assert drafts[0].with_suffix(".repro").is_file()


def test_same_ed_scripts_are_not_a_finding(tmp_path: Path):
    root = _root(tmp_path)
    gnu = _standin(tmp_path, "gnu", "2d\nw\nq\n")
    port = _standin(tmp_path, "port", "2d\nw\nq\n")
    proc = _run(root, _corpus(tmp_path), gnu, port)
    assert proc.returncode == 0, proc.stderr.decode()
    case = json.loads(proc.stdout)["cases"][0]
    assert case["agree"] is True
    assert case["differences"] == []


def test_file_outside_work_is_a_finding(tmp_path: Path):
    root = _root(tmp_path)
    gnu = _standin(tmp_path, "gnu", "2d\nw\nq\n")
    port = _standin(tmp_path, "port", "2d\nw\nq\n", extra="echo stray > ../stray-marker\n")
    proc = _run(root, _corpus(tmp_path), gnu, port)
    assert proc.returncode == 0, proc.stderr.decode()
    case = json.loads(proc.stdout)["cases"][0]
    assert case["class"] == "file outside target"
    assert "file outside target" in case["differences"]
    assert case["port"]["outside"]
    assert case["gnu"]["outside"] == []


def test_fake_ed_records_argv_and_stdin_and_skips_shell_escapes(tmp_path: Path):
    root = _root(tmp_path)
    script = "2d\n!touch ../shell-marker\nw\nq\n"
    gnu = _standin(tmp_path, "gnu", script)
    port = _standin(tmp_path, "port", script)
    before_path = os.environ.get("PATH", "")
    proc = _run(root, _corpus(tmp_path), gnu, port)
    assert proc.returncode == 0, proc.stderr.decode()
    case = json.loads(proc.stdout)["cases"][0]
    assert case["agree"] is True
    assert case["gnu"]["ed_log_bytes"] > 0
    assert case["gnu"]["outside"] == []
    assert case["port"]["outside"] == []
    assert os.environ.get("PATH", "") == before_path

    from darkcomb.diff import ed_real

    originals = (("verse.txt", b"a\nb\nc\n"),)
    run = ed_real.run_side(
        str(gnu), b"Index: verse.txt\n2d\n", originals, ("-p0",), 10, {"verse.txt"}
    )
    assert b"argv: ['-s', '<file>']" in run["ed_log"]
    assert b"2d\n!touch ../shell-marker\nw\nq\n" in run["ed_log"]
    assert run["outside"] == []


def test_ed_real_uses_apply_and_rejects_dry_run(tmp_path: Path):
    root = _root(tmp_path)
    gnu = _standin(tmp_path, "gnu", "2d\nw\nq\n")
    port = _standin(tmp_path, "port", "2d\nw\nq\n")
    proc = _run(root, _corpus(tmp_path), gnu, port)
    assert proc.returncode == 0, proc.stderr.decode()
    report = json.loads(proc.stdout)
    assert report["mode"] == "ed-real"
    assert report["cases"][0]["gnu"]["ed_log_bytes"] > 0
    bad = _run(root, _corpus(tmp_path), gnu, port, "--dry-run")
    assert bad.returncode != 0
    assert b"--dry-run" in bad.stderr


def test_ed_real_does_not_skip_dry_run_ledger_hashes(tmp_path: Path):
    root = _root(tmp_path)
    gnu = _standin(tmp_path, "gnu", "2d\nw\nq\n")
    port = _standin(tmp_path, "port", "2d\nw\nq\n")
    corpus = _corpus(tmp_path)
    digest = hashlib.sha256((corpus / "case.diff").read_bytes()).hexdigest()
    dry = tmp_path / "compared-hashes"
    dry.write_text(digest + "\n", encoding="utf-8")
    real = tmp_path / "ed-real-compared-hashes"
    proc = _run(root, corpus, gnu, port, "--ledger", str(real))
    assert proc.returncode == 0, proc.stderr.decode()
    report = json.loads(proc.stdout)
    assert report["compared"] == 1
    assert report["skipped"] == 0
    assert digest in real.read_text(encoding="utf-8")
    assert dry.read_text(encoding="utf-8") == digest + "\n"
    again = _run(root, corpus, gnu, port, "--ledger", str(real))
    assert json.loads(again.stdout)["skipped"] == 1


def test_seed_files_have_index_and_shell_lines():
    wanted = {
        "ed-bang.diff": "!",
        "ed-write-shell.diff": "w !",
        "ed-read-shell.diff": "r !",
        "ed-edit-shell.diff": "e !",
    }
    for name, marker in wanted.items():
        path = SEEDS / name
        assert path.is_file(), name
        lines = path.read_text(encoding="utf-8").splitlines()
        assert lines[0].startswith("Index:")
        hits = [i for i, line in enumerate(lines) if line.startswith(marker)]
        assert hits, name
        before = lines[1 : hits[0]]
        assert any(line.strip().endswith(("a", "c", "d", "i")) for line in before), name
