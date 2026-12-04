"""Stop heavy commands unless this is GitHub Actions or a one-off proof."""

from __future__ import annotations

import os
import sys

HEAVY_COMMANDS = ("coverage", "fuzz", "diff-run")


def require_actions(command_name: str) -> None:
    """Return when Actions is running this command. Otherwise refuse it.

    ``DARKCOMB_ONE_OFF_PROOF=1`` is the only other value that lets it run,
    and that prints one warning line. Decision 9.
    """
    if os.environ.get("GITHUB_ACTIONS") == "true":
        return
    if os.environ.get("DARKCOMB_ONE_OFF_PROOF") == "1":
        print(
            f"warning: {command_name} is running as a one-off proof",
            file=sys.stderr,
        )
        return
    raise SystemExit(
        f"{command_name}: heavy work (fuzzing, coverage of a real build, "
        "differential runs on real binaries) runs on GitHub Actions, "
        "never on the maintainer's laptop"
    )
