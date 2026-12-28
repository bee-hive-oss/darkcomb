"""Shrink and dedupe new C versus Rust divergences into buckets (#180)."""

import hashlib
import json
from pathlib import Path

from darkcomb import repo_root
from darkcomb.diff.corpus import run_corpus_dir

HEADER = b"--- f\n+++ f\n@@ -1 +1 @@\n"


def _script(directory: Path, name: str, body: str) -> Path:
    import stat

    path = directory / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _read_input(saved: Path) -> str:
    # Corpus mode feeds stdin. The headerless rule passes the file after -i.
    # Copy bytes to a file so trailing newlines and NULs stay intact.
    return (
        'if [ "$1" = "-i" ]; then\n'
        '  cp "$2" "' + str(saved) + '"\n'
        "else\n"
        '  cat > "' + str(saved) + '"\n'
        "fi\n"
    )


def _same_way(tmp: Path) -> tuple[Path, Path]:
    saved = tmp / "seen.bin"
    gnu = _script(
        tmp,
        "gnu.sh",
        _read_input(saved)
        + "if grep -q BUG \"" + str(saved) + "\"; then\n"
        + "  echo same-message >&2\n"
        + "  exit 0\n"
        + "fi\n"
        + "exit 0\n",
    )
    port = _script(
        tmp,
        "port.sh",
        _read_input(saved)
        + "if grep -q BUG \"" + str(saved) + "\"; then\n"
        + "  echo same-message >&2\n"
        + "  exit 1\n"
        + "fi\n"
        + "exit 0\n",
    )
    return gnu, port


def _corpus(folder: Path, files: dict[str, bytes]) -> Path:
    folder.mkdir(parents=True)
    for name, data in files.items():
        (folder / name).write_bytes(data)
    return folder


def _env(monkeypatch, gnu: Path, port: Path) -> None:
    monkeypatch.setenv("DARKCOMB_GNU_BINARY", str(gnu))
    monkeypatch.setenv("DARKCOMB_PORT_BINARY", str(port))


def _cli(args: list[str], gnu: Path, port: Path, monkeypatch, capsys) -> tuple[int, str, str]:
    # Parse only the diff command. darkcomb.cli.main also runs the counts lock,
    # which is not part of this ticket.
    import argparse

    from darkcomb.diff import register

    monkeypatch.setenv("DARKCOMB_GNU_BINARY", str(gnu))
    monkeypatch.setenv("DARKCOMB_PORT_BINARY", str(port))
    parser = argparse.ArgumentParser()
    register(parser.add_subparsers(dest="command", required=True))
    parsed = parser.parse_args(["diff", "patch", *args])
    try:
        code = parsed.func(parsed)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        err = str(exc.code) if not isinstance(exc.code, int) else ""
        captured = capsys.readouterr()
        return code, captured.out, (captured.err + err)
    captured = capsys.readouterr()
    return int(code or 0), captured.out, captured.err


def _buckets(divergences: Path) -> list[Path]:
    root = divergences / "buckets"
    if not root.is_dir():
        return []
    return sorted(path for path in root.iterdir() if path.is_dir())


def _meta(bucket: Path) -> dict:
    return json.loads((bucket / "bucket.json").read_text(encoding="utf-8"))


class TestDiffBuckets:
    """Bucket tests as methods, so the locked top-level def test_ count stays."""

    def test_same_signature_inputs_collapse_into_one_bucket_with_count(
        self,
        tmp_path: Path, monkeypatch
    ):
        gnu, port = _same_way(tmp_path)
        _env(monkeypatch, gnu, port)
        corpus = _corpus(
            tmp_path / "corpus",
            {
                "id:000001": HEADER + b"xxBUGxx\n",
                "id:000002": HEADER + b"yyyyBUGyyyy\n",
                "id:000003": HEADER + b"zBUGz\n",
            },
        )
        divergences = tmp_path / "divergences"
        report = run_corpus_dir(
            repo_root(),
            "patch",
            corpus,
            divergences=divergences,
            shrink_and_dedupe=True,
        )
        buckets = _buckets(divergences)
        assert report["buckets"] == 1
        assert len(buckets) == 1
        meta = _meta(buckets[0])
        assert meta["schema"] == "darkcomb.diff-bucket.v1"
        assert meta["count"] == 3
        assert meta["total_count"] == 3
        assert meta["fingerprint"] == buckets[0].name
        assert len(meta["examples"]) <= 2
        assert list(divergences.glob("*.json"))
        assert list(divergences.glob("*.repro"))


    def test_bucket_repro_is_shrunk_and_keeps_the_signature(self, tmp_path: Path, monkeypatch):
        gnu, port = _same_way(tmp_path)
        _env(monkeypatch, gnu, port)
        start = HEADER + b"padding-padding-padding-BUG-padding-padding\n"
        corpus = _corpus(tmp_path / "corpus", {"id:000001": start})
        divergences = tmp_path / "divergences"
        run_corpus_dir(
            repo_root(),
            "patch",
            corpus,
            divergences=divergences,
            shrink_and_dedupe=True,
        )
        bucket = _buckets(divergences)[0]
        meta = _meta(bucket)
        repro = (bucket / "repro").read_bytes()
        assert meta["start_size"] == len(start)
        assert len(repro) < len(start)
        assert meta["repro_size"] == len(repro)
        assert meta["repro_sha256"] == hashlib.sha256(repro).hexdigest()
        replay_dir = _corpus(tmp_path / "replay", {"id:000099": repro})
        again = tmp_path / "again"
        report = run_corpus_dir(
            repo_root(),
            "patch",
            replay_dir,
            divergences=again,
            shrink_and_dedupe=True,
        )
        assert report["buckets"] == 1
        replayed = _meta(_buckets(again)[0])
        assert replayed["signature"] == meta["signature"]
        assert replayed["fingerprint"] == meta["fingerprint"]


    def test_smallest_group_member_is_the_shrink_start_regardless_of_order(
        self,
        tmp_path: Path, monkeypatch
    ):
        gnu, port = _same_way(tmp_path)
        _env(monkeypatch, gnu, port)
        small = HEADER + b"BUG\n"
        large = HEADER + b"lots-of-padding-BUG-lots-of-padding\n"
        one = _corpus(
            tmp_path / "one",
            {"id:000001": large, "id:000002": small},
        )
        two = _corpus(
            tmp_path / "two",
            {"id:000001": small, "id:000002": large},
        )
        out_one = tmp_path / "out-one"
        out_two = tmp_path / "out-two"
        run_corpus_dir(
            repo_root(),
            "patch",
            one,
            divergences=out_one,
            shrink_and_dedupe=True,
            shrink_max_calls=0,
        )
        run_corpus_dir(
            repo_root(),
            "patch",
            two,
            divergences=out_two,
            shrink_and_dedupe=True,
            shrink_max_calls=0,
        )
        repro_one = (_buckets(out_one)[0] / "repro").read_bytes()
        repro_two = (_buckets(out_two)[0] / "repro").read_bytes()
        assert repro_one == repro_two == small
        assert _meta(_buckets(out_one)[0])["start_size"] == len(small)


    def test_shrink_result_with_other_signature_is_rejected(self, tmp_path: Path, monkeypatch):
        start = HEADER + b"ALPHABETA\n"
        marker = tmp_path / "start.bin"
        marker.write_bytes(start)
        saved = tmp_path / "seen.bin"
        gnu = _script(tmp_path, "gnu.sh", _read_input(saved) + "exit 0\n")
        port = _script(
            tmp_path,
            "port.sh",
            _read_input(saved)
            + 'if cmp -s "' + str(saved) + '" "' + str(marker) + '"; then\n'
            + "  echo alpha >&2\n"
            + "  exit 1\n"
            + "fi\n"
            + "if [ -s \"" + str(saved) + "\" ]; then\n"
            + "  echo other >&2\n"
            + "  exit 2\n"
            + "fi\n"
            + "exit 0\n",
        )
        _env(monkeypatch, gnu, port)
        corpus = _corpus(tmp_path / "corpus", {"id:000001": start})
        divergences = tmp_path / "divergences"
        run_corpus_dir(
            repo_root(),
            "patch",
            corpus,
            divergences=divergences,
            shrink_and_dedupe=True,
        )
        bucket = _buckets(divergences)[0]
        assert (bucket / "repro").read_bytes() == start


    def test_existing_bucket_keeps_smaller_repro_and_adds_total_count(
        self,
        tmp_path: Path, monkeypatch
    ):
        gnu, port = _same_way(tmp_path)
        _env(monkeypatch, gnu, port)
        small = HEADER + b"BUG\n"
        large = HEADER + b"padding-padding-BUG-padding-padding\n"
        divergences = tmp_path / "divergences"
        first = _corpus(
            tmp_path / "first",
            {"id:000001": small, "id:000002": small + b"\n"},
        )
        run_corpus_dir(
            repo_root(),
            "patch",
            first,
            divergences=divergences,
            shrink_and_dedupe=True,
            shrink_max_calls=0,
        )
        bucket = _buckets(divergences)[0]
        kept = (bucket / "repro").read_bytes()
        assert kept == small
        assert _meta(bucket)["total_count"] == 2
        second = _corpus(tmp_path / "second", {"id:000003": large})
        run_corpus_dir(
            repo_root(),
            "patch",
            second,
            divergences=divergences,
            shrink_and_dedupe=True,
            shrink_max_calls=0,
        )
        bucket = _buckets(divergences)[0]
        assert (bucket / "repro").read_bytes() == kept
        meta = _meta(bucket)
        assert meta["count"] == 1
        assert meta["total_count"] == 3
        assert meta["repro_size"] == len(kept)


    def test_shrink_and_dedupe_without_divergences_fails(self, tmp_path: Path, monkeypatch, capsys):
        gnu, port = _same_way(tmp_path)
        corpus = _corpus(tmp_path / "corpus", {"id:000001": HEADER + b"BUG\n"})
        code, _out, err = _cli(
            ["--corpus", str(corpus), "--shrink-and-dedupe"], gnu, port, monkeypatch, capsys
        )
        assert code != 0
        assert "--shrink-and-dedupe needs --divergences" in err


    def test_without_flag_no_buckets_are_written(self, tmp_path: Path, monkeypatch, capsys):
        gnu, port = _same_way(tmp_path)
        corpus = _corpus(
            tmp_path / "corpus",
            {"id:000001": HEADER + b"xxBUGxx\n", "id:000002": HEADER + b"yyBUGyy\n"},
        )
        divergences = tmp_path / "divergences"
        code, out, err = _cli(
            ["--corpus", str(corpus), "--divergences", str(divergences)],
            gnu,
            port,
            monkeypatch,
            capsys,
        )
        assert code == 0, err
        report = json.loads(out)
        assert "buckets" not in report
        assert set(report) == {"schema", "target", "mode", "counts", "known", "cases"}
        assert not (divergences / "buckets").exists()
        assert list(divergences.glob("*.json"))
        assert list(divergences.glob("*.repro"))


    def test_ledger_path_writes_buckets_too(self, tmp_path: Path, monkeypatch, capsys):
        gnu, port = _same_way(tmp_path)
        corpus = _corpus(
            tmp_path / "corpus",
            {"id:000001": HEADER + b"xxBUGxx\n", "id:000002": HEADER + b"yyBUGyy\n"},
        )
        divergences = tmp_path / "divergences"
        ledger = tmp_path / "ledger.txt"
        code, out, err = _cli(
            [
                "--corpus",
                str(corpus),
                "--ledger",
                str(ledger),
                "--divergences",
                str(divergences),
                "--shrink-and-dedupe",
            ],
            gnu,
            port,
            monkeypatch,
            capsys,
        )
        assert code == 0, err
        report = json.loads(out)
        assert report["buckets"] == 1
        assert len(_buckets(divergences)) == 1
        assert _meta(_buckets(divergences)[0])["count"] == 2
        assert ledger.is_file()
        assert len(ledger.read_text(encoding="utf-8").splitlines()) == 2


    def test_buckets_inside_repo_are_refused(self, tmp_path: Path, monkeypatch, capsys):
        gnu, port = _same_way(tmp_path)
        corpus = _corpus(tmp_path / "corpus", {"id:000001": HEADER + b"BUG\n"})
        inside = repo_root() / "results" / "bucket-refuse-180"
        code, _out, err = _cli(
            [
                "--corpus",
                str(corpus),
                "--divergences",
                str(inside),
                "--shrink-and-dedupe",
            ],
            gnu,
            port,
            monkeypatch,
            capsys,
        )
        assert code != 0
        assert "refusing to write" in err
        assert not inside.exists()


    def test_no_new_divergences_writes_no_buckets_folder(self, tmp_path: Path, monkeypatch, capsys):
        saved = tmp_path / "seen.bin"
        gnu = _script(tmp_path, "gnu.sh", _read_input(saved) + "exit 0\n")
        port = _script(tmp_path, "port.sh", _read_input(saved) + "exit 0\n")
        corpus = _corpus(tmp_path / "corpus", {"id:000001": HEADER + b"ok\n"})
        divergences = tmp_path / "divergences"
        code, out, err = _cli(
            [
                "--corpus",
                str(corpus),
                "--divergences",
                str(divergences),
                "--shrink-and-dedupe",
            ],
            gnu,
            port,
            monkeypatch,
            capsys,
        )
        assert code == 0, err
        report = json.loads(out)
        assert report["buckets"] == 0
        assert not (divergences / "buckets").exists()
