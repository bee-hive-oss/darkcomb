# AFL calibration instability on GNU patch (#103)

## Cause

AFL runs `patch -p0` with the diff on stdin, inside `$OUT/work`. That
directory holds the original files, and all instances share it. A real
apply edits those files. The next exec of the same input sees a patched
file ("Reversed (or previously applied) patch detected", a `.rej` file) and
takes a different path. AFL calibrates each new input about 8 times in a
row, so any diff that applies once fails the check. The directory also
filled with junk files named after fuzzed paths.

Not the cause: temp file names, clocks, or uninitialized memory. ASan and
UBSan stay on the main instance.

## Fix

`containers/gnu-patch-fuzz.sh` now runs `patch --dry-run -p0` for the main
instance and every secondary. `--dry-run` leaves the files alone, so one
input gives one path. `-p0`, `-m none`, and the sanitizers are unchanged.

Before the fix, a local check of 153 inputs (3 seeds plus byte-mutated
variants, work dir reset per input, 3 runs each) found 45 unstable with
`patch -p0` and 0 with `patch --dry-run -p0`.

## Measured stability (`fuzzer_stats`)

Local fuzz image, `taskset -c 0-3`, one 2-minute piece from the seeds,
1 main (ASan+UBSan) plus 3 plain secondaries. Dec 5 2026.

| instance | before | after |
| --- | --- | --- |
| main | 72.75% | 99.91% |
| secondary1 | 62.46% | 99.83% |
| secondary2 | 83.14% | 99.83% |
| secondary3 | 60.25% | 99.81% |

Warning lines in the AFL logs (main, s1, s2, s3): before 104, 390, 328,
361. After 61, 357, 256, 293.

The warning count stays high because AFL warns once for every new queue
entry where any single edge varies, and each piece adds hundreds of entries.
Stability is now about 99.8%, so only a few edges vary. The remaining source
is not named. It is likely noise in patch's temp file handling, but that is
not proven.

## Trade-off

`--dry-run` skips the code that writes the patched file, backups, and
rejects, so the fuzzer no longer reaches it. On 153 local inputs, 3 gave a
different exit code than a real apply. The diff harness replays crashes
without `--dry-run`, so it can still confirm crashes found this way.
`containers/gnu-patch-cmin.sh` still runs a real apply. It is out of scope
for #103.

## Cheap speedups (#118)

`containers/gnu-patch-fuzz.sh` now does three things on every shard:

- Every instance loads `containers/gnu-patch.dict` with `-x` (28 patch
  syntax tokens, including `--- `, `+++ `, `@@ -`, `*** `, `diff `,
  `Index: `, and the no-newline marker).
- One CmpLog instance, and no extra job. With two or more cores the first
  secondary is that instance (`-c` plus the CmpLog build). A one-core job
  puts `-c` on main instead. The CmpLog binary is
  `/opt/gnu/patch-2.8.1-cmplog/bin/patch`, built with `AFL_LLVM_CMPLOG=1`
  and without ASan or UBSan.
- `AFL_FAST_CAL=1` is set on a fresh start and on a resume.

`--dry-run -p0` and `-m none` are unchanged. The main instance is still
`-M main` on the ASan+UBSan binary.

## Measured stability after #118

Local fuzz image `localhost/darkcomb-patch-fuzz:89` (AFL++ 4.21c), with a
CmpLog build of the same 2.8.1 pin installed beside it. `nproc` was forced
to 4. One 2-minute piece from `containers/gnu-patch-seeds/`, fresh start,
1 main plus 3 secondaries. Dec 23 2026.

The ASan+UBSan main aborted in both runs with "We need at least one valid
input seed that does not crash!" Every checked-in seed crashes that binary,
so main has no `fuzzer_stats`. That abort is the same with and without the
#118 flags. The plain secondaries finished 120 seconds. The after run's
first secondary is the CmpLog instance: the log says `CmpLog level: 2`,
`Cmplog forkserver successfully started`, and it wrote a queue.

| instance | before execs/s | after execs/s | before paths | after paths | before stability | after stability |
| --- | --- | --- | --- | --- | --- | --- |
| main | aborted | aborted | none | none | none | none |
| secondary1 | 2592.75 | 2997.56 | 1785 | 1992 | 99.83% | 99.84% |
| secondary2 | 2601.08 | 3130.39 | 1614 | 1825 | 99.82% | 99.84% |
| secondary3 | 2497.50 | 3116.18 | 1467 | 1771 | 99.81% | 99.84% |

Paths are `corpus_count`. The after secondary1 is the CmpLog instance and
its queue has 1992 files. Stability stayed at about 99.8% or better. The
after logs show `Loaded 28 extra tokens` from `gnu-patch.dict`.

## Instance strategies (#129)

Every instance is `-S`, including the one named `main`, so resume still
finds `OUT/afl/main`. There is no `-M`. On shard 1 the first four schedules
are explore, fast, coe, and rare. Later instances would be explore or fast.
Shard 2 rotates the first four to fast, coe, rare, and explore. Exactly one
instance gets MOpt (`-L 0`): index `(SHARD - 1) % cores`. Even indexes set
`AFL_DISABLE_TRIM=1`. The job also sets `AFL_CMPLOG_ONLY_NEW=1` and
`AFL_IGNORE_SEED_PROBLEMS=1`. The #118 dictionary, the single CmpLog
instance, `AFL_FAST_CAL=1`, and `--dry-run -p0` stay. Sanitizers stay on
main only.

## Measured stability after #129

Local fuzz image `localhost/darkcomb-patch-fuzz:89`, `nproc` forced to 4,
`FUZZ_SHARD=1`, one 60-second piece from `containers/gnu-patch-seeds/`.
Dec 23 2026. No corpus bytes were written into the repo.

| instance | schedule | trim | MOpt | CmpLog | execs/s | queue files | stability |
| --- | --- | --- | --- | --- | --- | --- | --- |
| main | explore | yes | yes | no | none | 3 | none |
| secondary1 | fast | no | no | yes | 3211.44 | 2317 | 99.82% |
| secondary2 | coe | yes | no | no | 3125.63 | 1632 | 99.81% |
| secondary3 | rare | no | no | no | 3239.57 | 2558 | 99.82% |

Main's log enabled `AFL_IGNORE_SEED_PROBLEMS=1` and still aborted with
"We need at least one valid input seed that does not crash!" The three
checked-in seeds crash the ASan binary, same as #118, so main has no
`fuzzer_stats`. The plain secondaries each ran 60 seconds, wrote a queue,
and stayed at about 99.8% stability or better. Logs showed `Loaded 28 extra
tokens`, and only secondary1 said `CmpLog level: 2`.

## Option sets and originals (#131)

Bee picked option 4 on Dec 23 2026. One instance keeps `--dry-run -p0`.
The others add `-l -F3 -N`, add `-R`, or write with `-o` and `-r` in a
private directory. Staged originals grew, and a dictionary of those file
names and lines was added. The #129 schedules stay.

`targets/patch.toml` `[modes].fuzz` holds the four groups as strings. The
shell splits each string on spaces. Main always uses the first group, and
that group must start with `--dry-run -p0`. Secondaries rotate the other
three. Compare argv is unchanged. A group with `{out}` and `{rej}` gets
`$OUT/work-<name>`, a private copy of the originals, and does not share
`$OUT/work`. `OUT/afl-argv/<name>` records the cwd and the command. Each
crash and hang copy gets that file as a `.argv` sibling.

New originals under `containers/gnu-patch-seeds/orig/`: `letter.txt`,
`margin.txt`, `paragraph.txt`, `roster.txt`, and `schedule.txt`, beside
`note.txt`, `tale.txt`, and `verse.txt`. `containers/gnu-patch-seeds/dict/names.dict`
lists those names and lines. The script appends it to `containers/gnu-patch.dict`.
A top-level `*.dict` is not taken as a seed. The count lock still sees the
six top-level seed diffs, because files under `orig/` and `dict/` are not
top-level files.

The writer preload unlinks the `-o` and `-r` paths in each AFL child. It
also replaces `getrandom` with a fixed sequence that restarts in that child.
GNU patch names its temp files from `getrandom`, and the retry loop's hit
count changed between execs of one input. A 120-second run on Dec 23, before
that sequence, measured the writer at 96.51% (`var_byte_count` 64) while the
two dry-run secondaries were 99.84% and 99.83%.

## Measured stability after #131

Local fuzz image `localhost/darkcomb-patch-fuzz:89`, `nproc` forced to 4,
`FUZZ_SHARD=1`, one 120-second piece, fresh start. Dec 26 2026. No corpus
bytes were written into the repo. `corpus_count` is the AFL stat, not a
count of every file in the queue directory.

| instance | argv | execs/s | corpus_count | stability |
| --- | --- | --- | --- | --- |
| main | `--dry-run -p0` | none | none | none |
| secondary1 | `--dry-run -p0 -l -F3 -N` | 2979.39 | 1853 | 99.84% |
| secondary2 | `--dry-run -p0 -R` | 2897.85 | 1682 | 99.83% |
| secondary3 | `-p0 -o`/`-r` private dir | 2439.00 | 1827 | 100.00% |

Main aborted with the same message as #118 and #129. The three checked-in
seeds crash the ASan binary, so main has no `fuzzer_stats`. The script then
exits 1. The plain secondaries each ran 120 seconds and wrote a queue.
Dry-run stability stayed at 99.83% or better. The writer was 100.00%
(`var_byte_count` 0).

The script printed `afl dictionary tokens: 69`. Each log said `Loaded 69
extra tokens` and then `Loaded a total of 68 extras`. `gamma` is listed
twice, once from `margin.txt` and once from `note.txt`. Only secondary1
said `CmpLog level: 2`. Schedules stayed explore, fast, coe, and rare, and
main still had MOpt. The writer work directory held all eight originals.

secondary3 saved one hang and no crashes. The copy under `OUT/crashes` has
a `.argv` sibling. That sibling says `cwd=/out/work-secondary3` and the
`-o`/`-r` command. No crash input was saved on this run.
