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
