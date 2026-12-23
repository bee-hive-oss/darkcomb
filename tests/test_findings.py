"""Fingerprints ignore trailing junk. Samples are inline."""

import hashlib
import json
from pathlib import Path

import pytest

from darkcomb import private_corpus, repo_root
from darkcomb.cli import build_parser
from darkcomb.findings.fingerprint import empty_document, fingerprint, observe, record

_SAMPLE = b"abc\n"  # stand-in bytes; the hang input lives in the private corpus (#123)


def _hang() -> bytes:
    """The GNU hang input from the private corpus checkout, else a stand-in sample."""
    path = private_corpus.locate(
        repo_root() / "tests" / "inputs" / "patch" / "issue-19-hang.diff",
        *(private_corpus.INPUTS / "issue-19-hang.diff").parts,
    )
    return _SAMPLE if path is None else path.read_bytes()
LOCATION = "issue-19-hang.diff"


def test_junk_suffixes_fold_into_one_finding():
    document = empty_document("patch")
    for suffix in (b"", b"\xffjunk-1", b"\xffjunk-2"):
        observe(
            document,
            location=LOCATION,
            failure_type="timeout",
            input_bytes=_hang() + suffix,
        )
    assert len(document["findings"]) == 1
    finding = document["findings"][0]
    assert finding["count"] == 3
    assert finding["fingerprint"] == fingerprint(LOCATION, "timeout")
    assert finding["example_sha256"] == hashlib.sha256(_hang()).hexdigest()
    assert fingerprint(LOCATION, "timeout") == hashlib.sha256(
        b"issue-19-hang.diff\ntimeout"
    ).hexdigest()


def test_a_different_failure_type_stays_separate():
    document = empty_document("patch")
    observe(document, location=LOCATION, failure_type="timeout", input_bytes=_hang())
    observe(document, location=LOCATION, failure_type="crash", input_bytes=_hang())
    observe(document, location="somewhere-else", failure_type="timeout", input_bytes=_hang())
    assert [item["count"] for item in document["findings"]] == [1, 1, 1]
    kinds = {(item["location"], item["failure_type"]) for item in document["findings"]}
    assert kinds == {
        (LOCATION, "timeout"),
        (LOCATION, "crash"),
        ("somewhere-else", "timeout"),
    }
    fingerprints = {item["fingerprint"] for item in document["findings"]}
    assert len(fingerprints) == 3


def test_record_writes_json_a_program_can_read(tmp_path: Path):
    events = [
        {"location": LOCATION, "failure_type": "timeout", "input_hex": (_hang() + suffix).hex()}
        for suffix in (b"", b"\xffa", b"\xffb")
    ]
    document = record(tmp_path, "patch", events)
    path = tmp_path / "results" / "patch" / "findings.json"
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert loaded == document
    assert loaded["findings"][0]["count"] == 3


def test_committed_hang_finding_has_count_three():
    # Moved to the private corpus (darkcomb #123).
    path = private_corpus.locate(
        repo_root() / "results" / "patch" / "findings.json",
        *(private_corpus.RESULTS / "findings.json").parts,
    )
    bare_path = private_corpus.locate(
        repo_root() / "tests" / "inputs" / "patch" / "issue-19-hang.diff",
        *(private_corpus.INPUTS / "issue-19-hang.diff").parts,
    )
    if path is None or bare_path is None:
        pytest.skip("findings live in the private corpus checkout, which is not here")
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["schema"] == "darkcomb.findings.v1"
    assert document["target"] == "patch"
    assert len(document["findings"]) == 1
    finding = document["findings"][0]
    bare = bare_path.read_bytes()
    assert finding["location"] == LOCATION
    assert finding["failure_type"] == "timeout"
    assert finding["count"] == 3
    assert finding["fingerprint"] == fingerprint(LOCATION, "timeout")
    assert finding["example_sha256"] == hashlib.sha256(bare).hexdigest()
    assert set(finding) == {
        "fingerprint",
        "location",
        "failure_type",
        "count",
        "example_sha256",
    }


def test_findings_command_is_registered():
    args = build_parser().parse_args(["findings", "patch"])
    assert args.target == "patch"
    assert callable(args.func)
