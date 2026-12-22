# Agent guide for darkcomb

darkcomb is a fuzzer that finds bugs in GNU tools and their Rust ports by
aiming at the code no test ever reaches. The design is in `docs/design.md`.
Python 3.12, standard library first; any added dependency must be pinned.
License: **AGPL-3.0-or-later** (see `LICENSE`). Credited to **Bee, Grok Bot,
and Nori**.

## Rules

- Edit only the files your ticket lists under "Allowed files".
- Before pushing, run `./check.sh` and only push a passing result. It runs
  `ruff check .` and then `python3 -m pytest`. On a machine without ruff or
  pytest, `./check.sh` runs them in rootless podman via `Containerfile`.
- The check runs with no network. Tests must not need the network.
- **NEVER** weaken, delete, skip, or comment out tests in `tests/`.
- **NEVER** edit `check.sh`, `Containerfile`, `AGENTS.md`, `LICENSE`, or
  anything under `tests/` unless your ticket's approved files name it.
- No `sudo`, no root, no force-push, no `--no-verify`, no history rewrites.
- Never push anywhere outside this Forgejo repo. Never print tokens or secrets.
