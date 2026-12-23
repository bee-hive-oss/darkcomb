# darkcomb

Finds bugs nobody has found yet in GNU tools and their Rust ports by aiming at the code no test ever reaches.

![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)

Part of [Bee Hive OSS](https://beehive-oss.pages.dev).

## Why

Test suites and bug reports pile up where something already broke and someone reported it. Code that no test reaches, and that nobody has reported a bug in, gets little attention, and that is where unknown bugs are most likely to hide. darkcomb is named for the dark cells of a honeycomb: the code nobody has checked. Its job is to find those cells and aim at them.

For each target, one GNU tool paired with its Rust port, darkcomb is built to:

1. **Map coverage.** Build the GNU original and the Rust port with coverage, run the GNU test suite, and list every line and branch that never ran.
2. **Cross check bug history.** Check each dark spot against GNU git history, the GNU bug mailing list, Linux distro bug trackers, CVE records, and the GNU Savannah tracker, then rank the spots. Highest rank: untested and never reported.
3. **Aim the fuzzing.** Generate seed inputs aimed at ranked dark spots, and fuzz with AFL++, libFuzzer through a small per tool hook, and cargo-fuzz on the Rust side.
4. **Compare both sides.** Run interesting inputs through real GNU and the Rust port, compare stdout, stderr, exit code, and output files byte for byte, and sort each disagreement into a port bug, a GNU bug, or an intended difference.
5. **Write up findings.** Shrink each case to a small reproducer, recheck it on GNU's latest release, fold duplicates, and write plain reports and draft tickets.

Nothing is filed or sent upstream on its own. darkcomb writes drafts, and a person decides what happens to each one.

The full design is in [docs/design.md](docs/design.md).

## Running it

darkcomb is written in Python 3.12 or newer and uses only the standard library. There is no packaged release; run it from a checkout.

```sh
git clone https://github.com/bee-hive-oss/darkcomb.git
cd darkcomb

# list the commands
python3 -m darkcomb --help

# print one target's settings as JSON
python3 -m darkcomb targets show patch

# write generated patch seed inputs
python3 -m darkcomb generate patch --seed 1 --count 20 --out /tmp/darkcomb-seeds

# lint and test (ruff and pytest; falls back to rootless podman if they are missing)
./check.sh
```

Target settings live in [targets/](targets/): `patch.toml` (GNU patch 2.8.1) and `ed.toml` (GNU ed 1.22.6). Container images and scripts for building and fuzzing GNU patch are in [containers/](containers/), with seed inputs in [containers/gnu-patch-seeds/](containers/gnu-patch-seeds/). Rules for working on the code are in [AGENTS.md](AGENTS.md).

## Where the proof lives

Results for GNU patch are checked in under [results/patch/](results/patch/), including:

- [REPORT.md](results/patch/REPORT.md): the coverage totals for GNU patch and patch-rs, the dark spot counts, and the rank counts.
- [fuzz-blind-spots.md](results/patch/fuzz-blind-spots.md): GNU dark spots the fuzzer has not been shown to reach yet.
- Coverage summaries, dark spot lists, ranked spots, and bug history data as JSON.

## Status

In progress. The coverage maps, bug history cross checks, ranking, seed generator, fuzzing scripts, differential comparison, and reporting pieces are in the tree, and the checked in results cover GNU patch. darkcomb is not a finished pipeline, has no packaged release, and offers no hosted service.

## License

darkcomb is under the GNU Affero General Public License, version 3 or later (see `LICENSE`). A commercial license is available for companies that do not want AGPL terms. The commercial license terms are in [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md).
