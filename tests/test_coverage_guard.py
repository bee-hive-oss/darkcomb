"""The coverage command stops before a side module. No network and no git."""

import pytest

from darkcomb.cli import build_parser


def test_coverage_exits_before_any_side_module(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("DARKCOMB_ONE_OFF_PROOF", raising=False)

    class Stub:
        def run(self, root, target):
            raise AssertionError("side module ran")

    monkeypatch.setattr("darkcomb.coverage.cmd.side_module", lambda name: Stub())
    args = build_parser().parse_args(["coverage", "patch", "--side", "c"])
    with pytest.raises(SystemExit) as caught:
        args.func(args)
    message = str(caught.value)
    assert "coverage" in message
    assert "GitHub Actions" in message
