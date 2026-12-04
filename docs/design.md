# Darkcomb design

**Status: design, not a finished pipeline. Named and approved by Bryan, Nov 30 2026. All seven first round open questions decided by Bryan, Nov 30 2026 (see the Decisions log). More design pieces added Dec 3 2026 (decisions 8 to 12).** The first coverage maps for patch are on main. No new findings exist yet.

## Why it exists

During World War II, planes came back from missions full of bullet holes, and the first idea was to add armor where the holes were. Abraham Wald pointed out the mistake: the planes hit in other places never came home, so the holes you can see mark the spots a plane can survive. The armor belongs where the returning planes have no holes.

Bug reports and test suites have the same problem. GNU's tests mostly pile up where something already broke and someone reported it. Code that never broke in public gets few or no tests. So the code that is both untested and never reported is where unknown bugs are most likely to hide.

Darkcomb is named for the dark cells of the honeycomb: the code nobody has checked. Its job is to find those cells and aim at them.

## Honest starting point

- No new upstream GNU bug has been found by this team yet. Finding one is the goal.
- patch-rs issues #19 (a hang) and #75 (`--dry-run` with several patches to one file) are real upstream bugs, but both were found and reported by other people on the GNU bug list. We ported the fix or the behavior; we did not discover them.
- Coverage numbers already exist for patch-rs in its `SCOREBOARD.md`: the GNU C original reaches 76.4% of lines and 65.3% of branches under the GNU test suite, and the Rust port reaches 80.8% and 68.4%. Those gaps are the first map of dark cells.

## What it does

A pipeline of five steps, run per target. A target is one GNU tool paired with its Rust port.

### 1. Coverage map

- Build the GNU original with coverage instrumentation (gcc `--coverage`, read with gcov and lcov), run the GNU test suite, and list every line and branch that never ran.
- Do the same for the Rust port with `cargo llvm-cov`.
- Output: a list of dark spots per side (file, line, branch, function).

### 2. Bug history cross check

- For each dark spot in the C code, check whether it ever shows up in the bug history. Sources, decided Nov 30 2026 (decision 4):
  1. **GNU git history (main source).** Every fix names the exact lines it touched, so fixes match back to code.
  2. **GNU bug mailing list.** Catches bugs that were reported but never fixed. Those mark a spot as shaky even with no fix.
  3. **Linux distro bug trackers:** Debian, Ubuntu, Fedora, and Red Hat. Many users report there and never tell GNU, and distros carry some fixes of their own.
  4. **CVE databases:** NVD and OSV, for spots already found to be security bugs.
  5. **GNU Savannah tracker, only when it responds.** It hung when tested, so it is optional and a failure to reach it never blocks a run.
- Rank the spots. Highest: untested AND never reported. Lower: untested but fixed or reported before (someone has looked there). Lowest: code that only runs on other systems or in out of memory paths, which is marked rather than chased.
- Output: a ranked list of dark spots with the reason for each rank.

### 3. Aimed fuzzing

Decided Nov 30 2026 (decisions 2 and 3).

- **Two fuzzers from the start.**
  - **AFL++** runs the GNU binary unchanged, from the outside, feeding it files the way a person runs the command. Works on every GNU tool on day one.
  - **libFuzzer** runs from the inside through a small hook function written per tool, which hands inputs straight to the code and is much faster. The first hook is for patch's parser.
  - The Rust port is fuzzed with `cargo-fuzz` (libFuzzer based).
- **Main run: Darkcomb's own generated seeds.** A grammar based generator per input format builds inputs that are valid enough to get past the front door checks but shaped the way nobody writes them (huge offsets, odd line endings, mixed formats, odd file names, empty hunks), each aimed at a specific ranked dark spot. The patch format is first. This avoids inheriting the bias of everyone else's tests while still reaching deep code.
- **Side run: no seeds.** A small run that starts from nothing, to cover shapes nobody would write. It mostly reaches the early input checks, which is where it is useful.
- **GNU's own tests are a baseline only.** They are used to measure what the existing tests already reach and to compare against, not as the main seeds.
- **Directed steering later.** AFLGo style distance steering (keep inputs that get closer to a target line) is added only after the generated seed runs are working.
- Detect crashes, hangs (a per run timeout), and sanitizer reports (AddressSanitizer and UndefinedBehaviorSanitizer on the C build).

### 4. Differential testing

- Run every interesting input (anything that reached new code, crashed, hung, or tripped a sanitizer) through both real GNU and the Rust port.
- Compare stdout, stderr, exit code, and every output file, byte for byte.
- Classify each disagreement as one of:
  - **Port bug:** the Rust port is wrong.
  - **GNU bug:** GNU is wrong (a crash, a hang, a sanitizer error, or output that contradicts its own docs).
  - **Intended divergence:** a known, approved difference, such as patch-rs #75.
- Classification starts as a suggestion. A person confirms it (decision 12) by reviewing the plain English report and deciding send, edit, or drop. The diffs are attached as evidence; the person does not have to read them.
- **How a person confirms a finding (decision 12).** After every automatic check has passed (the input is shrunk, the shrunk case is re-run on GNU's latest release, duplicates are searched in the bug history, and intended differences are filtered out), Darkcomb writes a plain English report for each finding. The report says what was found, how it was found, when it was found, and what caused it to be found, for both the GNU C tool and the Rust port. The diffs used to isolate the finding are attached as evidence, not as something the person must read. The person reviews that report and decides send, edit, or drop. Nothing is sent or filed unless they say so. If Darkcomb makes an error, the report is never automatically sent anywhere.

### 5. Output

- Plain JSON results for programs, plus a readable report for people.
- A minimized reproducer for each finding (the smallest input that still shows it).
- **Recheck on GNU's latest release (decision 10).** Before any draft is written, each minimized case is re-run on the latest GNU release of that tool. If it no longer fails there, the bug is already fixed upstream and no new upstream report is drafted. Fuzzing GNU's unreleased git head (improvement 1) is a separate check, used to tell "fixed upstream but not shipped" from a still open bug.
- **Duplicates (decision 6).** Each finding gets a fingerprint made from the crash location plus the failure type. A new finding with a matching fingerprint folds into the existing finding instead of becoming a second one. Every finding is also checked against the bug history sources from step 2 and marked known if it was already reported.
- A draft ticket for each new finding in the hive-runner ticket format: Goal, Scope, Proof, Done when, an Allowed files list, and a Needs line. Drafts go to Bryan for review.
- **Ready-to-send upstream report (decision 11).** If the finding is classed as a GNU bug and every automatic check has passed, Darkcomb also drafts a ready-to-send report aimed at `bug-patch@gnu.org` or the Savannah tracker for patch, and at the matching GNU bug list or Savannah tracker for later tools. The port fix ticket and the upstream report are both drafts. A person sends or files them.
- Coverage gaps the fuzzer could not reach get written up as suggested starter cases for the port.
- **Never auto filed, never auto reported upstream.** Darkcomb writes drafts only. Whether anything goes to GNU is Bryan's call (decision 12).

## Design notes

- **Really a porting fuzzer (noted Nov 30 2026).** Comparing every input against both the original and the rewrite means Darkcomb checks whether a rewrite (for example C to Rust) behaves like the original. Every disagreement is either a port bug, which makes the port better, or a bug in the original, which may be one nobody has found before. That is useful beyond Bryan's GNU ports: anyone rewriting old C code in Rust needs the same proof. Darkcomb will be open sourced; the repo goes public when Bryan says.
- **Written in Python first (decision 1).** Darkcomb is mostly glue: it runs coverage tools, reads their reports, starts fuzzers, and compares outputs. The fuzzers do the heavy lifting and are already fast. Once the pipeline proves it finds bugs, it gets ported to Rust, the same path The Hive tools take.
- **Works on any port.** Each target gets a small TOML config: paths to the GNU and Rust binaries, the test suite command, how to invoke the tool on an input, the timeout, the seed generator, and the libFuzzer hook. Adding ed-rs or sed-rs means adding a config (plus a generator and hook), not changing Darkcomb.
- **TOML for people, JSON for programs.** This matches The Hive's rules file decision: files people edit are TOML, and anything one program hands to another is JSON.
- **Sandboxed.** Every run happens in a container with no network and no tokens. Fuzzed inputs can be hostile, and a tool under test can be made to do strange things.
- **Separate from normal CI.** Fuzzing runs for a long time, so it lives in its own repo and never slows down a normal check.
- **Plugin later.** Because its input is TOML and its output is JSON, it can become a plugin for The Hive's plugin hub once that exists.
- **Least data possible.** Keep findings, minimized reproducers, and coverage summaries in the per tool data repo (decision 8), not in Darkcomb itself. Nothing else is kept.

### Where runs happen (decisions 5 and 9)

- **GitHub Actions on the public bee-hive-oss org mirror.** Public repos get free Actions minutes. Bots still push only to Forgejo, and hive-runner mirrors to GitHub, so no bot touches GitHub directly.
- **The maintainer's laptop only checks Darkcomb's own code (decision 9).** It never runs the heavy tool work (fuzzing, coverage of the GNU original or the port, differential runs on real binaries) and never runs untrusted target code. That work happens on GitHub Actions, in sandboxed containers with no network and no tokens. Early tickets may still run a one-off proof by hand until the Actions setup exists. After that, the laptop does not run them.
- **Fully token free.** Runs use no secrets and no tokens, because their outputs (including crash inputs) are public.
- **Jobs stay under GitHub's 6 hour per job cap.**
- **Chunked runs that resume from cache.** The fuzzer's input pile is its memory. Each run saves the pile to the GitHub Actions cache, and the next run picks up where the last one stopped. Chunks can be any size, so many short runs add up to days of fuzzing.
- **At least weekly.** The Actions cache holds about 10 GB per repo and evicts entries unused for 7 days, so runs must happen at least once a week or the pile is lost.
- **Backup copy of the pile kept elsewhere,** so a cache eviction is never a total loss. Where the backup lives is still open.
- **Darkcomb must be public on the mirror** for the free minutes and because outputs are public. The Forgejo repo is private today; see Open questions.

### What is kept (decisions 7 and 8)

- **Forever, in the per tool data repo (decision 8):** the minimized reproducer for every confirmed finding (the proof), and the coverage summaries (small JSON files, so the dark spots can be watched shrinking over time). Darkcomb itself holds the pipeline, not the archive. There is one data repo per target, for example a data repo for patch. No public URL is invented here; the repo is created when that ticket is filed.
- **Until the data repo exists:** `results/` in Darkcomb is a local staging and output area. Tickets #6 through #12 already write `results/patch/...` there. A later ticket moves lasting results into the data repo and leaves `results/` as staging only.
- **Working memory:** the Actions cache holds the fuzzer input pile between runs, with the backup copy as a safety net. Raw crash dumps and logs are not kept once a run is summarized.

### Example target config (draft)

```toml
# targets/patch.toml
name = "patch"
gnu_version = "2.8.1"
gnu_binary = "/opt/gnu/patch-2.8.1/bin/patch"
port_binary = "/opt/ports/patch-rs/target/release/patch"
test_suite = "tests/run_gnu_testsuite.sh"   # baseline only
timeout_seconds = 10

# How to run one input: the input file is fed on stdin, run in a fresh temp dir.
invoke = ["{binary}", "-p0"]
input = "stdin"

[fuzz]
afl = true                          # AFL++ on the unchanged GNU binary
libfuzzer_hook = "hooks/patch_parse.c"   # libFuzzer hook for patch's parser
cargo_fuzz = true                   # Rust port side
generator = "generators/patch.py"   # grammar based seed generator (main run)
no_seed_side_run = true
directed = false                    # AFLGo style steering, later

[run]
chunk_minutes = 60                  # any size, under the 6 hour job cap
```

Field names and paths are a draft and will change once the first slice is built.

## Edge

**Goals, design not built. Added at Bryan's request, Nov 30 2026.** These are the things this setup has that most fuzzing setups do not. They are goals to work toward, not results, and none of them has been shown yet.

1. **Catch silent wrong answers, not just crashes and hangs.** Most fuzzers only notice when a program crashes or hangs. Each Rust port is an independent second implementation of its GNU tool, so differential testing can also flag output that is quietly wrong while nothing looks broken. This is the lead advantage.
2. **Find, fix, log loop.** Each finding becomes a ticket, Grok Build fixes it in the port, and the fix becomes a new starter case. Every bug turns into a test that shrinks the dark spots, so the fuzzer is re-aimed at what is left.
3. **Bots write the seed generators.** The hardest part of grammar based fuzzing is writing a generator for each input format. Bots write and refine those generators per format instead of a person doing it all by hand.
4. **Proof on every finding.** Each finding comes with a minimized reproducer that fails on real GNU and passes on the port, plus a receipt, so any upstream report Bryan chooses to send is credible rather than fuzzer noise. Darkcomb drafts that report (decision 11); a person sends it.
5. **Side by side strategy runs.** Two Darkcomb setups with different seeds or settings run on the same tool, their finds are compared, and the winning strategy becomes the default. This ties to The Hive's cloneable forge idea.
6. **One pipeline across the whole family of ports.** The same pipeline covers every Rust port: bc, cpio, ed, gawk, grep, gzip, m4, make, patch, sed, and tar (checked against the Forgejo repos ending in `-rs` on Nov 30 2026). Lessons from patch carry over to the rest.

## Planned improvements

**Ideas, design not built. Approved as ideas by Bryan, Nov 30 2026.** Items 2 and 6 are top priority.

1. **Fuzz GNU's unreleased git head alongside the release.** Run the same inputs on the latest release and on GNU's current development code. A bug that fails on the release but not on the git head is "fixed upstream but not shipped" (like patch-rs #19); one that fails on both is a candidate brand new bug.
2. **Environment mutation (top priority).** Vary the world around the program, not just the input file: locales, odd file names, read only folders, symlinks, a full disk, and terminal sizes. Many real bugs only show up in those conditions, and most fuzzers never change them.
3. **Sanitizers on every C build.** Build GNU with AddressSanitizer and UndefinedBehaviorSanitizer, so memory bugs and undefined behavior that do not crash still get caught.
4. **Score the seed generators.** Track new coverage and findings per hour for each generator. Bots retire weak generators and refine strong ones, which applies the find, fix, log loop to the fuzzer itself.
5. **Automatic minimization of every finding.** Every failing input is cut down to the smallest input that still fails before anyone sees it, so a report is a few bytes instead of a large file.
6. **A "do not report" gate (top priority).** Before anything is called a GNU bug, confirm it on two or three real distro builds of GNU plus a plain upstream build. If only one build fails, it is probably a distro patch, not a GNU bug, and it is not reported as one.
7. **Public scoreboard per tool.** For each tool: dark spots remaining, bugs found, and fixes shipped, so progress is visible without anyone writing it up.

### Better seed generation

**Ideas, design not built. Approved as ideas by Bryan, Nov 30 2026.** Item 2 is top priority. These sharpen the grammar based seed generator from decision 3.

1. **Learn the format from the code.** Read the GNU parser for the keywords, numbers, and edge checks it looks for, and build seeds that poke each one. The checks in the code show where the boundaries are.
2. **Aim at dark spots (top priority).** For each untested branch, work out what input flips it (for example a hunk count of zero, or a line ending in CR) and generate seeds built for that branch. This can be automated later with concolic or symbolic execution.
3. **Mine real world inputs.** Collect real patch files from public projects, mailing lists, and distro packages, then mutate them. Real files carry quirks no grammar writer would think of.
4. **Mix formats on purpose.** Put unified, context, ed, and normal diffs together in one file, since parsers often break where formats meet.
5. **Feed findings back.** Seeds that hit new code or find bugs become templates for the next batch, so the generator learns what works.
6. **Mine the docs for strange cases.** A bot reads the GNU manual and code comments, lists the strange cases they mention, and turns each one into a seed.

## Roadmap

1. **First slice: coverage map and ranking for patch-rs only.** In Python. Build GNU patch 2.8.1 with coverage, run its suite as the baseline, list the dark spots, cross check them against GNU git history and the bug mailing list first (distro trackers, CVE databases, and Savannah next), and publish the ranked list as JSON plus a short report. Do the Rust side with `cargo llvm-cov`. No fuzzing yet. Done when the ranked list exists and its totals match the coverage numbers on the patch-rs scoreboard.
2. **Differential harness for patch-rs.** Run a given set of inputs through GNU patch and patch-rs and classify disagreements. Check it first against the known cases (#19 and #75) to prove it catches what we already know about. Add fingerprints so repeats fold together.
3. **Seed generator and fuzzing for patch-rs.** The grammar based patch format generator, AFL++ on the C build with sanitizers, the libFuzzer hook for patch's parser, `cargo-fuzz` on the port, and the no-seed side run, all feeding the differential harness. Sanitizers (ASan and UBSan) on every C build (improvement 3). Environment mutation (improvement 2, top priority) added here: locales, odd file names, read only folders, symlinks, full disk, and terminal sizes.
4. **Runs on GitHub Actions.** Make the Darkcomb mirror public on bee-hive-oss (Bryan's call), token free workflows, chunked runs that resume from the Actions cache at least weekly, and the backup copy of the pile.
5. **Reports and draft tickets.** Automatic minimization of every finding (improvement 5), the recheck of each shrunk case on GNU's latest release (decision 10), the readable report, known marking against bug history, a draft port fix ticket, a ready-to-send upstream report for GNU bugs (decision 11), and suggested starter cases. The "do not report" gate (improvement 6, top priority) runs before anything is labeled a GNU bug: confirm on two or three distro builds plus a plain upstream build. Also fuzz GNU's unreleased git head next to the release (improvement 1) to separate "fixed upstream but not shipped" from new bugs.
6. **Second target: ed-rs.** Add its TOML config, seed generator, and libFuzzer hook, and run the whole pipeline. ed-rs is a good second target because its port reaches less of its own code than the C original does (79.7% lines against 84.2%), so there are known gaps on the Rust side too.
7. **Generator scoring and public scoreboard.** Score seed generators by new coverage and findings per hour so bots can retire or refine them (improvement 4), and publish the per tool scoreboard (improvement 7) once the repo is public.
8. **Directed steering.** Add AFLGo style distance steering if the generated seed runs stall short of the ranked spots.
9. **Rust port and plugin.** Port Darkcomb to Rust once the pipeline has proven itself, and package it for The Hive's plugin hub.
10. **Per tool data repo.** Create a separate data repo for patch, move lasting `results/patch/` data there, and leave `results/` in Darkcomb as a staging area only (decision 8). Repeat the pattern for later tools.

## Open questions

- **Going public.** The Forgejo repo `bryan/darkcomb` is private today. Runs need it public on the bee-hive-oss mirror. Bryan decides when it goes public.
- **Backup copy of the pile.** Where the backup of the fuzzer input pile lives.
- **Bug history depth.** How far back to read each source, and how to match a mailing list or distro report to a line of code when it names no fix.
- **Schedule.** The exact cadence and chunk size of runs, within the at least weekly rule.

## Decisions log

All decided by Bryan on Nov 30 2026.

1. **Language:** Python first, ported to Rust later, like The Hive tools.
2. **Fuzzers:** AFL++ and libFuzzer both from the start. AFL++ runs the GNU binary unchanged; libFuzzer hooks are written per tool, starting with patch's parser.
3. **Steering:** the main run uses Darkcomb's own grammar generated seeds aimed at specific dark spots (patch format first), plus a small no-seed side run. GNU's own tests are a baseline only. Directed steering (AFLGo style distance) is added later.
4. **Bug history sources:** GNU git history (main), the GNU bug mailing list, Linux distro bug trackers (Debian, Ubuntu, Fedora, Red Hat), CVE databases (NVD, OSV), and GNU Savannah only when it responds.
5. **Where runs happen:** GitHub Actions on the public bee-hive-oss mirror, token free with no secrets, jobs under the 6 hour cap, chunked runs resuming from the Actions cache at least weekly, with a backup copy of the pile kept elsewhere (location still open).
6. **Duplicates:** fingerprint each finding by crash location plus failure type, fold repeats into the existing finding, and check findings against the bug history sources, marking them known if already reported.
7. **Retention:** confirmed minimized reproducers and coverage summaries are kept forever in the repo; the Actions cache is the working memory. (The "in the repo" part is updated by decision 8.)

Added Dec 3 2026, at Bryan's request.

8. **Data repo per tool:** lasting results (confirmed minimized reproducers and coverage summaries) live in a separate data repo per target, not in Darkcomb. Until that repo exists, `results/` in Darkcomb is a local staging and output area. A later ticket moves lasting results into the data repo.
9. **Maintainer's laptop:** the maintainer's laptop only checks Darkcomb's own code. It never runs the heavy tool work or untrusted target code. That work runs on GitHub Actions in sandboxed containers. Early tickets may still run a one-off proof by hand until the Actions setup exists.
10. **Recheck on GNU's latest release:** before any draft is written, each minimized case is re-run on GNU's latest release. If it no longer fails there, no new upstream report is drafted.
11. **Upstream report draft:** for a GNU bug that has passed every automatic check, Darkcomb drafts a ready-to-send report aimed at `bug-patch@gnu.org` or the Savannah tracker for patch, and at the matching GNU bug list or Savannah tracker for later tools, alongside the port fix ticket. Both are drafts only. A person sends them. Darkcomb never sends anything on its own.
12. **How a person confirms a finding:** decided by Bryan, Dec 3 2026. Every finding gets a plain English report covering what was found, how it was found, when it was found, and what caused it to be found. The diffs are attached as evidence, not as something the person must read. After the automatic checks have passed, the person reviews the report and decides send, edit, or drop. Nothing is sent or filed without that. If Darkcomb makes an error, the report is never automatically sent anywhere.
