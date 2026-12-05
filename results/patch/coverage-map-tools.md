# Reading the coverage map efficiently (research note for #108)

Target: GNU patch 2.8.1 (C side). Written for an agent that has to pick
seeds for the dark spots the fuzzer still misses (#88).

## Short answer

1. **No new tool is needed to read the map.** `darkcomb/fuzzcov/report.py`
   already keys spots the same way the dark-spot map does and already takes a
   list of fuzz hits. It needs two small additions, not a new script:
   a compact grouped output, and a way to load fuzz hits.
2. **`afl-showmap` alone cannot say which lines the fuzzer reached.** The fuzz
   build is an AFL++ build, and its map holds edge ids, not file and line.
   Fuzz hits have to come from replaying the saved corpus through a plain
   `--coverage` build of GNU patch and reading gcov JSON. That is the same
   build, flags, and parser that made `c-dark-spots.json`, so the keys match.
3. **The compact list is one row per function and rank, with line ranges.**
   All 2149 GNU dark spots fit in about 14 KB (140 rows). Rank 1 alone is
   about 2.8 KB (41 rows). The same spots in today's
   `fuzz-blind-spots.json` take 462 KB.
4. **Nothing was added to the repo besides this note.** A prototype needs new
   tests, so it waits for Bee's OK (see "What needs a decision").

## What exists today

| File | Size | What an agent gets |
| --- | --- | --- |
| `results/patch/ranked.json` | 984,587 B | 4121 spots, C and Rust, one object per spot |
| `results/patch/c-dark-spots.json` | 295,643 B | 2149 GNU spots, no rank |
| `results/patch/fuzz-blind-spots.json` | 462,090 B | 2149 GNU spots with rank and reason, repeated per spot |
| `results/patch/fuzz-blind-spots.md` | 2.4 KB | 12 spots and 3 draft tickets, the other 2137 are not shown |

`fuzz-blind-spots.json` says `"fuzz_hits": "not recorded"`, so every one of the
2149 spots counts as blind. The spots are 1179 branches and 970 lines in 126
functions across 7 files. The text view is cheap but shows 12 spots. The json
view shows all of them but repeats `file`, `kind`, `rank`, and `reason` on every
object, which is where the size comes from.

## Can the fuzz run say what it reached?

The fuzz build is `afl-clang-fast` with `CFLAGS="-O1 -g"` plus ASan and UBSan
(`containers/gnu-patch-fuzz.sh`). The dark-spot map comes from a different
build: `--coverage -O0 -g` read with gcov (`containers/gnu-patch-coverage.sh`).

| Option | Gives | Fit for #88 |
| --- | --- | --- |
| `afl-showmap -C -i queue -o /dev/null -- ./target` | A count of edges reached out of the map size, and the edge list ([AFL++ docs](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/fuzzing_in_depth.md), section "Checking the coverage of the fuzzing"; flags in [`afl-showmap.c`](https://github.com/AFLplusplus/AFLplusplus/blob/stable/src/afl-showmap.c)) | Good for "did this seed add anything" and for corpus health. Not a file and line list. The same AFL++ page says to "check out the exact lines of code" with a replay through a source coverage build. |
| `AFL_LLVM_DOCUMENT_IDS=file` | Maps edge ids to functions. | Listed in [`env_variables.md`](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/env_variables.md) under the LTO settings. Function level only, and not checked against our build here. Not enough for lines and branches. |
| Replay the corpus through the `--coverage` build, then `gcov --json-format` | Per line count and per branch count with file, line, function, and branch index ([gcc gcov](https://gcc.gnu.org/onlinedocs/gcc/Invoking-Gcov.html)). | **Best fit.** Same key as `c-dark-spots.json`. |
| [`cov-analysis`](https://github.com/AFLplusplus/cov-analysis) (AFL++ project) | Replays an AFL++ queue through a clang `llvm-cov` build and writes `summary.txt`, `gaps.txt` (uncovered code ranked by uncovered regions), `coverage.json`, and a diff of two runs. | Same idea, and a good model for the diff output. Not adopted: it is a bash and clang tool, its regions do not match our gcov line and branch keys, and it adds a dependency. |
| `llvm-cov export -summary-only` or `-skip-functions` ([llvm-cov](https://llvm.org/docs/CommandGuide/llvm-cov.html)) | JSON with only per file summaries, or without per function data, and `-format=lcov` output. | Useful for the Rust side. For GNU patch it would mean a second coverage tool with different branch numbering. |
| `gcovr --json` / `--txt` ([JSON](https://gcovr.com/en/stable/output/json.html), [text](https://gcovr.com/en/stable/output/txt.html)) | JSON with `line_number`, `function_name`, `count`, and `branches[].branchno`; the text table has a `Missing` column of line ranges such as `7`. | The `Missing` ranges prove that line ranges are a format people already read. Not adopted: it is another pinned dependency for something about 40 lines of Python already do. |
| `lcov` info file ([geninfo man page](https://manpages.debian.org/testing/lcov/geninfo.1.en.html)) | `DA:`, `BRDA:`, `FNDA:` records. | Already produced by the coverage script as a cross check. A flat text format an agent can grep, but it is still per line and per branch records, so it stays large. |
| `cargo llvm-cov --json --summary-only` / `--lcov` ([cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov)), `grcov -t lcov` or `-t covdir` ([grcov](https://github.com/mozilla/grcov)) | Rust side equivalents. | Out of scope here (#88 is GNU only). Same compact shape would apply to `rust-dark-spots.json` later. |

### A real check, not only docs

To see whether the replay route works and what it returns, I built GNU patch
2.8.1 (tarball sha256 `0f7b43c7ea45...`, matching the pin in
`gnu-patch-coverage.sh`) with `CFLAGS="--coverage -O0 -g"` and gcc 14.2.0, then
replayed inputs and parsed the gcov JSON with the repo's own
`darkcomb.coverage.c_side.read_gcov_dir`.

- The build reports 4058 lines and 3363 branches found, **exactly** the totals
  in `c-coverage-summary.json`. So gcov's per line branch indexes line up with
  the dark-spot keys. A report should refuse to run if these two totals ever
  differ.
- The 3 checked-in seeds alone reached **0 of 2149** test-suite dark spots. They
  hit 1364 lines and 743 branches, all already covered by GNU's tests.
- As a stand-in for a real AFL++ queue (none is on this box), 4000 crude random
  mutations of the unified and context seeds, run in about 7 seconds, reached
  **150 of 2149** dark spots (143 in `src/pch.c`, 7 in `src/patch.c`), all
  rank 2. That leaves 1999 blind spots. This is only a demonstration that the
  pipeline returns real hits. The real number comes from replaying the real
  corpus.
- gcov JSON for all 7 source files was 73 KB gzipped. Replay plus gcov is cheap
  enough to run after every fuzz piece.

Facts to design around:

- gcov counters are stored to the `.gcda` files when the program exits
  ([gcc docs](https://gcc.gnu.org/onlinedocs/gcc/Freestanding-Environments.html),
  "Normally, when the application exits, the gcov information is stored").
  An input that crashes or is killed is expected to leave nothing, which I did
  not test. That costs little: crash inputs are saved separately as findings,
  and most queue inputs exit normally.
- Counters add up across runs in the same tree, so one replay of the whole
  corpus gives the union. `gcov-tool merge` combines separate runs.
- Replay must use the plain `--coverage` build, never the ASan AFL binary.

## What an agent needs in the list

The agent has one job: pick a spot and write a seed for it. It needs:

| Field | Why |
| --- | --- |
| `file`, `function` | Where to read the code. |
| `rank` (copied, never recalculated) | Which spots matter first. |
| line ranges for line spots | A person or agent reads `185-186,195` faster than three objects. |
| `line:branch` list for branch spots | The exact condition and arm still unreached. |
| count `n` | How much code the function still hides. |
| a header: GNU version, total dark, fuzz hit count, blind count, corpus size replayed, build totals | So the list can be trusted and compared. |

Not needed in the list: `kind` on every row, `reason` on every row (it is
identical inside a rank), file lists the agent can get from the source, or
hit spots (they are the complement and the header counts them).

Sample rows, real data from the current blind list (no fuzz hits recorded):

```text
r1 src/inp.c scan_input n=29 L:185-186,195,220-222,225,227,230-232,234-235,239 B:181:0 194:0 218:0 225:0|1 230:0|1 231:0|1|2|3 232:0|1|2|3
r1 src/patch.c usage n=11 L:883,887,889,894,896-897,900 B:887:0|1 896:0|1
r1 src/patch.c abort_hunk n=1 L: B:1399:1
r1 src/safe.c safe_open n=2 L: B:586:1 587:1
```

Measured sizes (bytes divided by 4 as a rough token guess, not a real
tokenizer count):

| Form | Bytes | About tokens |
| --- | --- | --- |
| `fuzz-blind-spots.json` today (2149 spots, indented) | 462,090 | 115,000 |
| Same spots as compact JSON, no indent | 320,238 | 80,000 |
| Grouped JSON lines, one object per function and rank (140 rows) | 20,305 | 5,100 |
| Grouped text rows as above (140 rows) | 14,005 | 3,500 |
| Grouped text, rank 1 and 2 only (128 rows) | 12,977 | 3,200 |
| Grouped text, rank 1 only (41 rows) | 2,793 | 700 |
| One function, worst case (`another_hunk`, one JSON row) | 1,084 | 270 |

Usable size: the rank 1 view and any single function fit in one read. The
full grouped list still fits in one read at about 3.5k tokens, against about
115k for the file an agent has to open today. After a real fuzz run the list
only shrinks.

## Recommendation

**Do not add a new tool. Extend `darkcomb/fuzzcov/report.py` in two small
steps and keep its rules (read-only on the maps, ranks copied, nothing filed).**

1. **Load fuzz hits.** Accept a replay dark-spot document in the existing
   `darkcomb.dark-spots.v1` shape, written by the same `c_side` parser from the
   replay gcov JSON. Blind spots are the spots dark in both documents. This
   feeds the existing `unhit_spots(dark, ranked, fuzz_hits)` unchanged
   (`fuzz_hits` is dark-in-tests minus dark-in-replay). Refuse if the replay's
   lines found or branches found differ from `c-coverage-summary.json`.
2. **Emit the grouped view.** Add a grouping step on the list `unhit_spots`
   already returns: one row per file, function, and rank, with line ranges and
   `line:branch` lists, plus the header above. Write it into
   `fuzz-blind-spots.json` as the main body (a version bump to
   `darkcomb.fuzz-blind-spots.v2`), and put the rank 1 rows in
   `fuzz-blind-spots.md` instead of 12 single spots. The draft seed ticket text
   stays as it is: drafts only, never filed.

A replay step has to exist somewhere for step 1 to have data. It is a short
shell step, after each fuzz piece: run every file in the saved corpus through
the `--coverage` build, run `gcov --json-format`, and upload the gcov JSON. It
belongs with the fuzz container scripts and the shared workflow, not in the
report code, and it is outside this ticket's allowed files.

Optional later, not recommended now: a "newly reached since last run" diff
(the AFL++ `cov-analysis diff` idea). It is just the old blind list minus the
new one, so it stays tiny, and it is cheap to add once two reports exist.

### Design calls made and why

| Call | Why |
| --- | --- |
| Replay through gcov, not `afl-showmap`, for the line list | Edge ids are not lines, and the dark-spot keys come from gcov. |
| Keep `report.py` as the home, no new script | It already owns the keys, the rank copy, and the no-file rule. The new code is grouping and one loader. |
| Reuse `darkcomb.dark-spots.v1` for the replay input | No new schema, and the existing parser writes it. |
| Row order is rank, then file, then first line | Copies the existing order. No new rank scheme. |
| Hit spots are not listed | They are the complement. The header counts them. |
| Sanity check on lines and branches found | Catches a different compiler or flags before wrong keys give wrong answers. |
| No prototype shipped | Tests are required for new code and the test count is locked (below). |
| Stay with gcov, skip `gcovr`, `cov-analysis`, and `llvm-cov` for GNU patch | Different branch numbering and an extra dependency. The existing keys already come from gcov. |

## Limits and what is not verified

- The 150 of 2149 figure comes from a crude mutator, not AFL++. The real hit
  count is unknown until the real corpus is replayed.
- `afl-showmap`, `AFL_LLVM_DOCUMENT_IDS`, and `cov-analysis` were read in their
  docs and source, not run here. No AFL++ is installed on this box.
- gcc 14.2.0 here; the repo's container may use another gcc. The matching totals
  suggest the same numbering, and the sanity check in step 1 is the guard.
- Token counts are bytes divided by 4, a rough guess.
- The Rust side was not measured.

## What needs a decision

- **Bee's OK for tests.** Any `report.py` change should come with tests.
  `results/patch/counts-lock.json` currently says `"tests": 142` (the ticket
  text says 137, which is out of date), so adding tests moves the lock.
- **Where the replay step lives.** The container scripts and the shared
  workflow are outside this ticket's files.

## Follow-up tickets (drafted, not filed)

1. Report: load replay hits and emit the grouped list (`darkcomb/fuzzcov/`,
   `results/patch/fuzz-blind-spots.*`, new tests). Needs Bee's OK on the test
   count.
2. Replay step: run the saved corpus through the `--coverage` build and upload
   gcov JSON after each fuzz piece (container script and workflow files,
   likely protected). Stacks after 1.
