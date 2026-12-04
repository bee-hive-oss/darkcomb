"""Port ticket draft. Samples are inline. No network and no git."""

import pytest

from darkcomb import repo_root
from darkcomb.draft_port.port_ticket import render

FINDING = {
    "summary": "patch-rs exits 0 when GNU patch exits 2",
    "reproducer": "--- a/file\n+++ b/file\n@@ -1,0 +1,1 @@\n+x\n",
}


def test_a_good_ticket_has_every_section_and_ascii_hyphens():
    text = render(FINDING, ["src/apply.rs", "tests/apply.rs"], [])
    headings = ["## Goal", "## Stack on", "## Needs", "## Scope", "## Proof", "## Done when"]
    positions = [text.index(heading) for heading in headings]
    assert positions == sorted(positions)
    assert "\nNeeds: none\n" in text
    scope = text.split("## Scope", 1)[1].split("## Proof", 1)[0]
    assert "\nAllowed files:\n" in scope
    assert "Allowed files: " not in scope
    assert "- `src/apply.rs`" in scope
    assert "- `tests/apply.rs`" in scope
    assert FINDING["reproducer"] in text.split("## Proof", 1)[1]
    assert "\u2014" not in text and "\u2013" not in text
    named = render(FINDING, ["src/apply.rs"], ["34", "#12"])
    assert "\nNeeds: #34, #12\n" in named


def test_each_bad_path_kind_raises():
    good = ["src/apply.rs"]
    cases = [
        [],
        ["*.rs"],
        ["src/*.rs"],
        ["src/"],
        ["src"],
        ["/src/apply.rs"],
        ["src/../apply.rs"],
    ]
    for paths in cases:
        with pytest.raises(ValueError):
            render(FINDING, paths, [])
    assert "src/apply.rs" in render(FINDING, good, None)


def test_the_module_imports_no_network_mail_or_process():
    source = (repo_root() / "darkcomb" / "draft_port" / "port_ticket.py").read_text(encoding="utf-8")
    for banned in ("subprocess", "socket", "smtplib", "urllib", "http", "requests", "ftplib", "Popen"):
        assert banned not in source
