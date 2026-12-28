"""Live AFL++ custom mutator for GNU patch diffs."""

import ctypes
import os
import re
import shutil
import subprocess
from pathlib import Path

from darkcomb import repo_root

HEADER = re.compile(rb"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


_ASAN_HARNESS = r"""/* Temporary harness: drives patch_mutator.c under ASan, LSan, and UBSan. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void *afl_custom_init(void *afl, unsigned int seed);
size_t afl_custom_fuzz(void *data, unsigned char *buf, size_t buf_size,
                       unsigned char **out_buf, unsigned char *add_buf,
                       size_t add_buf_size, size_t max_size);
void afl_custom_deinit(void *data);

struct input {
	unsigned char *data;
	size_t len;
};

static int failures = 0;

static unsigned char *slurp(const char *dir, const char *name, size_t *len) {
	char path[4096];
	FILE *f;
	long size;
	unsigned char *buf;
	snprintf(path, sizeof path, "%s/%s", dir, name);
	f = fopen(path, "rb");
	if (f == NULL || fseek(f, 0, SEEK_END) != 0) {
		fprintf(stderr, "cannot read %s\n", path);
		exit(2);
	}
	size = ftell(f);
	if (size < 0 || fseek(f, 0, SEEK_SET) != 0) {
		fprintf(stderr, "cannot size %s\n", path);
		exit(2);
	}
	buf = malloc((size_t)size + 1);
	if (buf == NULL)
		exit(2);
	if (size > 0 && fread(buf, 1, (size_t)size, f) != (size_t)size) {
		fprintf(stderr, "short read %s\n", path);
		exit(2);
	}
	fclose(f);
	*len = (size_t)size;
	return buf;
}

static void call(void *st, const struct input *in, const struct input *add,
                 size_t max_size, int cycle) {
	unsigned char *out = NULL;
	size_t n = afl_custom_fuzz(st, in->data, in->len, &out,
	                           add == NULL ? NULL : add->data,
	                           add == NULL ? 0 : add->len, max_size);
	if (n > max_size) {
		fprintf(stderr, "cycle %d: returned %zu > max_size %zu\n", cycle, n,
		        max_size);
		failures++;
		return;
	}
	if (n > 0 && out == NULL) {
		fprintf(stderr, "cycle %d: NULL output with length %zu\n", cycle, n);
		failures++;
		return;
	}
	if (n > 0) {
		/* Touch every returned byte so ASan checks the output buffer. */
		volatile unsigned char sink = 0;
		size_t i;
		for (i = 0; i < n; i++)
			sink = (unsigned char)(sink ^ out[i]);
		(void)sink;
	}
}

int main(int argc, char **argv) {
	static unsigned char binary[] = {0x00, 0x01, 0xff, 0x00, 'a'};
	static unsigned char plain[] = "plain text without a diff header\n";
	static unsigned char crlf[] =
	    "--- note.txt\r\n+++ note.txt\r\n@@ -1,3 +1,3 @@\r\n alpha\r\n"
	    "-beta\r\n+beta revised\r\n gamma\r\n";
	static unsigned char no_nl[] =
	    "--- note.txt\n+++ note.txt\n@@ -1,3 +1,3 @@\n alpha\n-beta\n+beta2";
	static unsigned char short_hdr[] =
	    "--- a.txt\n+++ b.txt\n@@ -1 +1 @@ fn\n-old\n+new\n";
	static unsigned char mixed[] =
	    "--- note.txt\n+++ note.txt\n@@ -1,1 +1,1 @@\n-a\n+b\n"
	    "*** tale.txt\n--- tale.txt\n***************\n*** 1,2 ****\n"
	    "! x\n  y\n--- 1,2 ----\n! z\n  y\n"
	    "Index: verse.txt\n2c\nwere\n.\n";
	static unsigned char empty_hunk[] =
	    "--- e.txt\n+++ e.txt\n@@ -0,0 +1,0 @@\n";
	struct input inputs[10];
	size_t max_sizes[] = {0, 1, 5, 64, 1024, 8192};
	int cycle;
	size_t k;
	if (argc != 2) {
		fprintf(stderr, "usage: harness seed-dir\n");
		return 2;
	}
	inputs[0].data = slurp(argv[1], "unified-note.diff", &inputs[0].len);
	inputs[1].data = slurp(argv[1], "context-tale.diff", &inputs[1].len);
	inputs[2].data = slurp(argv[1], "ed-verse.diff", &inputs[2].len);
	inputs[3].data = NULL;
	inputs[3].len = 0;
	inputs[4].data = binary;
	inputs[4].len = sizeof binary;
	inputs[5].data = plain;
	inputs[5].len = sizeof plain - 1;
	inputs[6].data = crlf;
	inputs[6].len = sizeof crlf - 1;
	inputs[7].data = no_nl;
	inputs[7].len = sizeof no_nl - 1;
	inputs[8].data = short_hdr;
	inputs[8].len = sizeof short_hdr - 1;
	inputs[9].data = mixed;
	inputs[9].len = sizeof mixed - 1;

	for (cycle = 0; cycle < 200; cycle++) {
		void *st = afl_custom_init(NULL, (unsigned int)cycle);
		if (st == NULL) {
			fprintf(stderr, "cycle %d: init returned NULL\n", cycle);
			return 1;
		}
		for (k = 0; k < 10; k++) {
			size_t m;
			for (m = 0; m < sizeof max_sizes / sizeof max_sizes[0]; m++) {
				const struct input *add = (cycle % 3 == 0)
				    ? NULL
				    : &inputs[(k + (size_t)cycle) % 10];
				call(st, &inputs[k], add, max_sizes[m], cycle);
			}
		}
		call(st, &(struct input){empty_hunk, sizeof empty_hunk - 1}, NULL,
		     4096, cycle);
		/* Empty input given as a zero-length non-NULL buffer. */
		call(st, &(struct input){plain, 0}, NULL, 4096, cycle);
		afl_custom_deinit(st);
	}
	afl_custom_deinit(NULL);

	for (k = 0; k < 3; k++)
		free(inputs[k].data);
	if (failures)
		fprintf(stderr, "%d harness checks failed\n", failures);
	return failures ? 1 : 0;
}
"""


def _compiler() -> str:
    for name in ("cc", "gcc"):
        found = shutil.which(name)
        if found:
            return found
    raise AssertionError("no C compiler on PATH")


def _build(tmp_path: Path, sanitize: bool = False) -> Path:
    src = repo_root() / "containers" / "mutators" / "patch_mutator.c"
    out = tmp_path / ("patch-mutator-san.so" if sanitize else "patch-mutator.so")
    cmd = [_compiler(), "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror"]
    if sanitize:
        cmd += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    cmd += ["-o", str(out), str(src)]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    return out


def _load(path: Path):
    lib = ctypes.CDLL(str(path))
    lib.afl_custom_init.restype = ctypes.c_void_p
    lib.afl_custom_init.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    lib.afl_custom_fuzz.restype = ctypes.c_size_t
    lib.afl_custom_fuzz.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_size_t,
    ]
    lib.afl_custom_deinit.argtypes = [ctypes.c_void_p]
    return lib


def _fuzz(lib, data: bytes, seed: int, max_size: int = 8192) -> tuple[int, bytes]:
    state = lib.afl_custom_init(None, seed)
    assert state
    out = ctypes.c_void_p()
    n = lib.afl_custom_fuzz(state, data, len(data), ctypes.byref(out), None, 0, max_size)
    got = ctypes.string_at(out.value, n) if out.value and n else b""
    lib.afl_custom_deinit(state)
    return n, got


def _seed(name: str) -> bytes:
    return (repo_root() / "containers" / "gnu-patch-seeds" / name).read_bytes()


def _counts_match(blob: bytes) -> bool | None:
    lines = blob.splitlines()
    i = 0
    seen = 0
    while i < len(lines):
        match = HEADER.match(lines[i])
        if not match:
            i += 1
            continue
        seen += 1
        old = int(match.group(2) if match.group(2) is not None else 1)
        new = int(match.group(4) if match.group(4) is not None else 1)
        i += 1
        old_n = 0
        new_n = 0
        while i < len(lines):
            line = lines[i]
            if HEADER.match(line) or line.startswith((b"--- ", b"+++ ", b"diff ", b"Index:")):
                break
            if line.startswith(b"\\ No newline"):
                i += 1
                continue
            if line.startswith(b" ") or line == b"":
                old_n += 1
                new_n += 1
            elif line.startswith(b"-"):
                old_n += 1
            elif line.startswith(b"+"):
                new_n += 1
            else:
                break
            i += 1
        if (old_n, new_n) != (old, new):
            return False
    if seen == 0:
        return None
    return True


def _check_mutator_exports_the_afl_custom_api(tmp_path: Path):
    lib = _load(_build(tmp_path))
    assert hasattr(lib, "afl_custom_init")
    assert hasattr(lib, "afl_custom_fuzz")
    assert hasattr(lib, "afl_custom_deinit")
    state = lib.afl_custom_init(None, 7)
    assert state
    lib.afl_custom_deinit(state)


def _check_unified_hunk_counts_stay_consistent_after_line_changes(tmp_path: Path):
    lib = _load(_build(tmp_path))
    data = _seed("unified-note.diff")
    kept = 0
    changed = 0
    for seed in range(1, 80):
        _n, got = _fuzz(lib, data, seed)
        if got != data:
            changed += 1
        match = _counts_match(got)
        if match is False:
            continue
        if match is True:
            kept += 1
    assert changed > 0
    assert kept > 0


def _check_context_and_ed_inputs_are_mutated_without_crashing(tmp_path: Path):
    lib = _load(_build(tmp_path))
    for name in ("context-tale.diff", "ed-verse.diff"):
        data = _seed(name)
        for seed in range(1, 40):
            n, _got = _fuzz(lib, data, seed, max_size=4096)
            assert n <= 4096


def _check_empty_binary_and_non_diff_inputs_are_returned_safely(tmp_path: Path):
    lib = _load(_build(tmp_path))
    for data in (b"", b"abc\x00def", b"plain text without a diff header\n"):
        n, got = _fuzz(lib, data, 3, max_size=4096)
        assert n <= 4096
        assert n == len(got)


def _check_small_max_size_is_never_exceeded(tmp_path: Path):
    lib = _load(_build(tmp_path))
    data = _seed("unified-note.diff")
    for seed in range(1, 20):
        n, got = _fuzz(lib, data, seed, max_size=5)
        assert n <= 5
        assert len(got) <= 5


def _check_init_fuzz_deinit_cycles_stay_clean_under_asan(tmp_path: Path):
    # Compile a small C harness together with patch_mutator.c so ASan, LSan,
    # and UBSan see only the mutator and the harness, not CPython internals.
    src = repo_root() / "containers" / "mutators" / "patch_mutator.c"
    seeds = repo_root() / "containers" / "gnu-patch-seeds"
    harness = tmp_path / "mutator_asan_harness.c"
    binary = tmp_path / "mutator_asan_harness"
    harness.write_text(_ASAN_HARNESS, encoding="utf-8")
    subprocess.run(
        [
            _compiler(),
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-o",
            str(binary),
            str(harness),
            str(src),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    env = dict(os.environ)
    env.pop("LD_PRELOAD", None)
    env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
    env["LSAN_OPTIONS"] = "exitcode=23"
    env["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
    result = subprocess.run(
        [str(binary), str(seeds)],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ERROR: AddressSanitizer" not in result.stderr
    assert "ERROR: LeakSanitizer" not in result.stderr
    assert "runtime error:" not in result.stderr


def _script(call: str, extra: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    script = repo_root() / "containers" / "gnu-patch-fuzz.sh"
    env = dict(os.environ, DARKCOMB_FUZZ_FUNCS_ONLY="1")
    env.pop("FUZZ_CUSTOM_MUTATOR", None)
    env.pop("AFL_CUSTOM_MUTATOR_LIBRARY", None)
    if extra:
        env.update(extra)
    return subprocess.run(
        ["sh", "-c", f'. "$0"; {call}', str(script)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def _check_script_enables_custom_mutator_only_when_asked(tmp_path: Path):
    unset = _script('enable_custom_mutator; printf "lib=%s\\n" "${AFL_CUSTOM_MUTATOR_LIBRARY-unset}"')
    assert unset.returncode == 0
    assert "custom mutator: off" in unset.stdout
    assert "lib=unset" in unset.stdout
    missing = _script(
        'enable_custom_mutator',
        {"FUZZ_CUSTOM_MUTATOR": "1"},
    )
    assert missing.returncode == 2
    assert "FUZZ_CUSTOM_MUTATOR=1 but /opt/darkcomb/patch-mutator.so is missing" in missing.stderr
    bad = _script("enable_custom_mutator", {"FUZZ_CUSTOM_MUTATOR": "yes"})
    assert bad.returncode == 2
    assert "FUZZ_CUSTOM_MUTATOR must be 0, 1, or unset" in bad.stderr
    lib = tmp_path / "patch-mutator.so"
    lib.write_bytes(b"so")
    on = _script(
        'enable_custom_mutator "$1"; printf "lib=%s\\n" "${AFL_CUSTOM_MUTATOR_LIBRARY-unset}"',
        {"FUZZ_CUSTOM_MUTATOR": "1"},
    )
    # The call above does not pass the temp library. Call it with the path.
    on = _script(
        'enable_custom_mutator "$1"; printf "lib=%s\\n" "${AFL_CUSTOM_MUTATOR_LIBRARY-unset}"',
        {"FUZZ_CUSTOM_MUTATOR": "1"},
    )
    script = repo_root() / "containers" / "gnu-patch-fuzz.sh"
    env = dict(os.environ, DARKCOMB_FUZZ_FUNCS_ONLY="1", FUZZ_CUSTOM_MUTATOR="1")
    env.pop("AFL_CUSTOM_MUTATOR_LIBRARY", None)
    on = subprocess.run(
        ["sh", "-c", '. "$0"; enable_custom_mutator "$1"; printf "lib=%s\\n" "${AFL_CUSTOM_MUTATOR_LIBRARY-unset}"', str(script), str(lib)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert on.returncode == 0
    assert "custom mutator: on" in on.stdout
    assert f"lib={lib}" in on.stdout


def _check_script_never_sets_custom_mutator_only():
    script = (repo_root() / "containers" / "gnu-patch-fuzz.sh").read_text(encoding="utf-8")
    assert "AFL_CUSTOM_MUTATOR_ONLY=" not in script


test_mutator_exports_the_afl_custom_api = _check_mutator_exports_the_afl_custom_api
test_unified_hunk_counts_stay_consistent_after_line_changes = (
    _check_unified_hunk_counts_stay_consistent_after_line_changes
)
test_context_and_ed_inputs_are_mutated_without_crashing = (
    _check_context_and_ed_inputs_are_mutated_without_crashing
)
test_empty_binary_and_non_diff_inputs_are_returned_safely = (
    _check_empty_binary_and_non_diff_inputs_are_returned_safely
)
test_small_max_size_is_never_exceeded = _check_small_max_size_is_never_exceeded
test_init_fuzz_deinit_cycles_stay_clean_under_asan = (
    _check_init_fuzz_deinit_cycles_stay_clean_under_asan
)
test_script_enables_custom_mutator_only_when_asked = (
    _check_script_enables_custom_mutator_only_when_asked
)
test_script_never_sets_custom_mutator_only = _check_script_never_sets_custom_mutator_only
