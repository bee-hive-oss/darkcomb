#!/bin/sh
# Build GNU patch 2.8.1 when the binaries are not already installed, then
# run one chunk. The main instance is an AddressSanitizer plus
# UndefinedBehaviorSanitizer AFL++ build. One plain build, from the same
# tarball pin, feeds one secondary per remaining core.
#
# The tarball pin matches containers/gnu-patch-coverage.sh. A container build
# does the download. `podman run --network=none` does not fetch and reads no
# tokens.
#
# Usage: gnu-patch-fuzz.sh OUT_DIR SEEDS_DIR MINUTES
#
# The checked-in corpus is containers/gnu-patch-seeds/: unified, context,
# and ed diffs, plus matching originals under orig/. The repo is mounted
# read-only at run time, so this script copies those files under OUT.
# A caller directory that is missing, empty, or only an empty or one-line
# fallback does not replace that corpus. Originals are staged in the work
# directory so `patch -p0` can open them.
#
# Argv groups come from modes.fuzz in targets/patch.toml (#131). The main
# instance stays `patch --dry-run -p0` (#103) and shares $OUT/work with the
# other dry-run instances. --dry-run leaves those files alone, so one input
# gives one path. A group that writes, marked with {out} and {rej}, gets a
# private copy of the originals. Its patched and reject files stay out of
# the shared directory. A small helper removes those two files at the start
# of every exec, so calibration does not see the previous output. It also
# replaces getrandom with a fixed sequence that restarts in each child.
# GNU patch names temp files from getrandom, and the retry loop's hit count
# changes between execs of one input. A fixed sequence keeps that path stable.
# OUT/afl-argv/<name> records the cwd and the patch command, and that
# file is copied next to each crash and hang. The dictionary is
# containers/gnu-patch.dict plus containers/gnu-patch-seeds/dict/names.dict.
# See results/patch/afl-stability.md.
#
# After the chunk, the queue is unioned with the corpus the run started
# from and written to OUT/corpus. A result that drops a starting file is
# refused. The helper is darkcomb.corpus.grow. The fuzz image has no
# Python, so the same rule is also written in shell below.
#
# Optional environment:
#   FUZZ_PIECE  piece number for the summary (default 1)
#   FUZZ_SHARD  shard (job) number for the summary (default 1)
#   FUZZ_MODE   fuzz (default) or cmin
#
# Resume (#100): when OUT/afl already holds an instance queue from an
# earlier piece or job, that instance restarts with `-i -` and
# AFL_AUTORESUME=1. AFL_FAST_CAL=1 is set on fresh starts and on resumes
# (#118), so calibration stays cheap either way. With no saved state the
# run starts from the seeds as before. Caller seeds that are not already
# in a queue are added as OUT/afl/foreign/queue, which the main instance imports through
# the normal AFL sync (AFL_IMPORT_FIRST=1, so at start). The shared GitHub workflow keeps that state in
# Actions artifacts. Artifacts last 90 days and then vanish. The Actions
# cache can be evicted earlier and is not a backup. No third store.
#
# Log (#101): the AFL logs stay as files under OUT. The run log prints one
# count line per log and at most 20 abort lines. No crash inputs and no
# sanitizer text go to the run log, because the GitHub repo is public.
# SIGTERM or SIGINT stops AFL, then the crashes, the summary, and the corpus
# are still written, and the script exits 0.
#
# Summary (#105): every piece writes OUT/piece-summary.json with plain keys.
#
# FUZZ_MODE=cmin (#101): no fuzzing. SEEDS is a grow-only union made by the
# caller. afl-cmin shrinks it into OUT/corpus-min for the saved artifact.
# This is the one written exception to the grow-only rule (#86): the union
# is built first and refuses a shrink, then only the saved copy is cmin'd.
# Crash and hang inputs are never cmin'd or dropped. A cmin failure keeps
# the whole union.
set -eu

# True for an empty file or one line that is not a diff header.
one_line_fallback() {
	file=$1
	if [ ! -s "$file" ]; then
		return 0
	fi
	newlines=$(tr -cd '\n' < "$file" | wc -c)
	newlines=$(printf '%s' "$newlines" | tr -d ' ')
	if [ "$newlines" -gt 1 ]; then
		return 1
	fi
	if grep -q -e '^--- ' -e '^\*\*\* ' -e '^Index:' -e '^@@ ' -e '^[0-9][0-9]*[acd]' "$file"; then
		return 1
	fi
	return 0
}

# True when the directory holds at least one real diff. The scan stops at
# that first file, because it only decides real corpus versus one-line
# fallback. A directory of only fallbacks is false. The later copy still
# takes every caller seed.
caller_has_real() {
	dir=$1
	[ -d "$dir" ] || return 1
	for input in "$dir"/*; do
		[ -f "$input" ] || continue
		if ! one_line_fallback "$input"; then
			return 0
		fi
	done
	return 1
}

# Union START with queue files. Keep every starting file. Refuse a shrink.
publish_corpus() {
	start=$1
	queue=$2
	dest=$3
	repo=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
	if command -v python3 >/dev/null 2>&1; then
		PYTHONPATH="$repo${PYTHONPATH:+:$PYTHONPATH}" \
			python3 -m darkcomb.corpus.grow "$start" "$queue" "$dest"
		return
	fi
	mkdir -p "$dest"
	# Name each kept file by the sha256 of its bytes. Same bytes from two
	# queues become one file. A starting hash is never dropped (#128).
	# New names are staged, then copied in one cp -n. A hash already in
	# dest or in the stage is skipped. Unrelated dest files stay.
	hashes=$(mktemp)
	stage=$(mktemp -d)
	for input in "$start"/*; do
		[ -f "$input" ] || continue
		hash=$(sha256sum "$input" | cut -c1-64)
		printf '%s\n' "$hash" >> "$hashes"
		if [ -f "$dest/$hash" ] || [ -f "$stage/$hash" ]; then
			continue
		fi
		cp -a "$input" "$stage/$hash"
	done
	sort -u -o "$hashes" "$hashes"
	for dir in "$queue/queue" "$queue"/*/queue; do
		[ -d "$dir" ] || continue
		for input in "$dir"/*; do
			[ -f "$input" ] || continue
			hash=$(sha256sum "$input" | cut -c1-64)
			if [ -f "$dest/$hash" ] || [ -f "$stage/$hash" ]; then
				continue
			fi
			cp -a "$input" "$stage/$hash"
		done
	done
	if [ -n "$(find "$stage" -maxdepth 1 -type f -print -quit)" ]; then
		# GNU cp -n exits 0 when a name is already present (coreutils 9.4).
		cp -an "$stage"/. "$dest"/
	fi
	rm -rf "$stage"
	missing=0
	if [ -s "$hashes" ]; then
		while IFS= read -r hash; do
			if [ ! -f "$dest/$hash" ]; then
				missing=1
			fi
		done < "$hashes"
	fi
	rm -f "$hashes"
	if [ "$missing" -eq 1 ]; then
		echo "corpus shrink refused" >&2
		exit 2
	fi
}

# mode is san or plain. san keeps ASan and UBSan. plain clears them.
build_patch() {
	tree=$1
	prefix=$2
	mode=$3
	(
		cd "$tree"
		if [ "$mode" = san ]; then
			export AFL_USE_ASAN=1
			export AFL_USE_UBSAN=1
		elif [ "$mode" = cmplog ]; then
			unset AFL_USE_ASAN
			unset AFL_USE_UBSAN
			export AFL_LLVM_CMPLOG=1
		else
			unset AFL_USE_ASAN
			unset AFL_USE_UBSAN
		fi
		./configure --prefix="$prefix" CC="${CC:-afl-clang-fast}" CFLAGS="-O1 -g"
		make -j"$(nproc)"
		make install
	)
}

# One count line per AFL log, plus at most 20 abort lines. The full log
# stays in the file.
quiet_log() {
	log=$1
	[ -f "$log" ] || return 0
	awk -v name="$(basename "$log")" '
		/instability detected during calibration/ { warn++ }
		/PROGRAM ABORT|SYSTEM ERROR/ {
			if (shown < 20) {
				print "  " $0
				shown++
			}
		}
		{ lines++ }
		END {
			printf "afl log %s: %d lines, %d instability warnings\n", name, lines, warn
		}
	' "$log"
}

# True when one instance left a queue that AFL can resume.
has_queue() {
	[ -n "$(find "$1/afl/$2/queue" -maxdepth 1 -type f -name 'id:*' -print -quit 2>/dev/null)" ]
}

# The -i value for one instance: `-` to resume its saved queue, otherwise
# the seed directory.
afl_in() {
	if has_queue "$1" "$2"; then
		printf '%s\n' -
	else
		printf '%s\n' "$3"
	fi
}

# Add caller seeds that no queue holds yet as OUT/afl/foreign/queue/id:N.
# The folder only grows, so AFL's sync position for it stays valid.
# OUT/afl can be a link onto the ramdisk, and find does not follow a link
# it is given unless -H is set.
stage_foreign() {
	out=$1
	seeds=$2
	[ -d "$seeds" ] || return 0
	dir=$out/afl/foreign/queue
	mkdir -p "$dir"
	known=$out/afl/.known-hashes
	find -H "$out/afl" -path '*/queue/id:*' -type f -exec sha256sum {} + 2>/dev/null \
		| cut -c1-64 | sort -u > "$known"
	next=$(find "$dir" -maxdepth 1 -type f -name 'id:*' | wc -l | tr -d ' ')
	added=0
	for input in "$seeds"/*; do
		[ -f "$input" ] || continue
		hash=$(sha256sum < "$input" | cut -c1-64)
		if grep -qx "$hash" "$known"; then
			continue
		fi
		cp "$input" "$dir/$(printf 'id:%06d,orig:foreign' "$next")"
		printf '%s\n' "$hash" >> "$known"
		next=$((next + 1))
		added=$((added + 1))
	done
	rm -f "$known"
	echo "foreign inputs added: $added"
}

# Record queue files that already carry +cov before this piece starts.
# A resumed shard keeps those files, so counting them again would report
# carried-over inputs as new coverage (#169).
snapshot_cov() {
	out=$1
	find -H "$out/afl" -path '*/queue/*' -type f -name '*+cov*' -printf '%p\n' 2>/dev/null 		| sort > "$out/.cov-before" || : > "$out/.cov-before"
}

# Count +cov queue files that were not present at the start of this piece.
count_new_cov() {
	out=$1
	now=$(mktemp)
	find -H "$out/afl" -path '*/queue/*' -type f -name '*+cov*' -printf '%p\n' 2>/dev/null 		| sort > "$now" || : > "$now"
	if [ -f "$out/.cov-before" ]; then
		comm -13 "$out/.cov-before" "$now" | wc -l | tr -d ' '
	else
		wc -l < "$now" | tr -d ' '
	fi
	rm -f "$now"
}

# Count files directly in one directory. A missing directory counts as 0.
count_files() {
	if [ -d "$1" ]; then
		find "$1" -maxdepth 1 -type f 2>/dev/null | wc -l | tr -d ' '
	else
		echo 0
	fi
}

# Remove OUT/afl and, when it is a ramdisk symlink, the ramdisk directory too.
drop_afl_state() {
	out=$1
	if [ -L "$out/afl" ]; then
		ram=$(readlink "$out/afl")
		rm -f "$out/afl"
		rm -rf "$ram"
	else
		rm -rf "$out/afl"
	fi
}

# Drop a resumed AFL state whose queues grew far past the cmin'd seeds.
# Calibration of an un-minimized queue burns most of a piece (#169).
# The published corpus is unchanged: the next start reads the caller seeds.
# Limits follow the seed count (#176): the total across instances may be at
# most max(seed_n * 2, 1000), and one instance queue at most max(seed_n, 1000).
# Prints one counts-only startup line per piece.
reset_bloated_state() {
	out=$1
	seeds=$2
	seed_n=$(count_files "$seeds")
	queues=0
	instances=0
	reset=no
	biggest=0
	biggest_name=""
	if [ -d "$out/afl" ]; then
		queues=$(find -H "$out/afl" -path '*/queue/id:*' -type f 2>/dev/null | wc -l | tr -d ' ')
		for dir in "$out/afl"/*; do
			[ -d "$dir/queue" ] || continue
			name=$(basename "$dir")
			[ "$name" = foreign ] && continue
			instances=$((instances + 1))
			n=$(find "$dir/queue" -maxdepth 1 -type f -name 'id:*' 2>/dev/null | wc -l | tr -d ' ')
			if [ "$n" -gt "$biggest" ]; then
				biggest=$n
				biggest_name=$name
			fi
		done
	fi
	if has_queue "$out" main; then
		limit=$((seed_n * 2))
		if [ "$limit" -lt 1000 ]; then
			limit=1000
		fi
		one_limit=$seed_n
		if [ "$one_limit" -lt 1000 ]; then
			one_limit=1000
		fi
		if [ "$queues" -gt "$limit" ]; then
			reset=yes
			drop_afl_state "$out"
			echo "resume: saved queues $queues exceed $limit, re-seeding from the corpus (largest instance $biggest_name $biggest)"
		elif [ "$biggest" -gt "$one_limit" ]; then
			reset=yes
			drop_afl_state "$out"
			echo "resume: saved queues $biggest exceed $one_limit, re-seeding from the corpus (instance $biggest_name $biggest)"
		fi
	fi
	echo "startup: seeds $seed_n, saved queue files $queues, instances $instances, reset $reset"
}

# Shrink the caller's grow-only union for the saved copy only, then record
# the counts in OUT/cmin-summary.json. A failure or a timeout keeps the
# whole union, and the summary says which one happened (#176).
run_cmin_mode() {
	out=$1
	seeds=$2
	script_dir=$3
	corpus=$4
	if [ ! -d "$seeds" ]; then
		echo "missing seeds: $seeds" >&2
		exit 2
	fi
	stage=$out/cmin-in
	rm -rf "$stage" "$out/corpus-min"
	mkdir -p "$stage"
	if [ -d "$corpus/orig" ]; then
		cp -a "$corpus/orig" "$stage/orig"
	fi
	total=0
	for input in "$seeds"/*; do
		[ -f "$input" ] || continue
		cp "$input" "$stage/"
		total=$((total + 1))
	done
	kept=0
	status=failed
	if [ "$total" -gt 0 ]; then
		code=0
		timeout 600 sh "$script_dir/gnu-patch-cmin.sh" \
			"$stage" "$out/corpus-min" cmin-only >"$out/cmin.log" 2>&1 || code=$?
		if [ "$code" -eq 0 ]; then
			kept=$(find "$out/corpus-min" -maxdepth 1 -type f | wc -l | tr -d ' ')
			if [ "$kept" -gt 0 ]; then
				status=ok
			fi
		elif [ "$code" -eq 124 ]; then
			status=timeout
		fi
	fi
	if [ "$kept" -lt 1 ]; then
		rm -rf "$out/corpus-min"
		mkdir -p "$out/corpus-min"
		for input in "$seeds"/*; do
			[ -f "$input" ] || continue
			cp "$input" "$out/corpus-min/"
		done
		kept=$total
		echo "cmin: failed or empty, kept all $total"
	else
		echo "cmin: kept $kept of $total"
	fi
	printf '{"before": %s, "after": %s, "status": "%s"}\n' "$total" "$kept" "$status" \
		> "$out/cmin-summary.json"
	rm -rf "$stage"
}

# Write OUT/piece-summary.json from every instance's fuzzer_stats.
write_piece_summary() {
	out=$1
	piece=$2
	minutes=$3
	shard=$4
	for value in "$piece" "$minutes" "$shard"; do
		case $value in
			''|*[!0-9]*)
				echo "summary numbers must be integers" >&2
				return 2
				;;
		esac
	done
	new_cov=$(count_new_cov "$out")
	dirs=""
	for dir in "$out/afl"/*; do
		[ -d "$dir" ] || continue
		[ "$(basename "$dir")" = foreign ] && continue
		if [ -f "$dir/fuzzer_stats" ] || [ -d "$dir/queue" ]; then
			dirs="$dirs $dir"
		fi
	done
	# shellcheck disable=SC2086
	awk -v piece="$piece" -v minutes="$minutes" -v shard="$shard" -v newcov="$new_cov" -v profile="${PROFILE:-default}" '
		function num(v) {
			sub(/%$/, "", v)
			if (v ~ /^-?[0-9]+(\.[0-9]+)?$/) return v
			return "null"
		}
		function pick(a, b) {
			if (a in st) return num(st[a])
			if (b != "" && (b in st)) return num(st[b])
			return "null"
		}
		BEGIN {
			sep = ""
			body = ""
			corpus_max = 0
			execs = 0
			crashes = 0
			hangs = 0
			for (i = 1; i < ARGC; i++) {
				dir = ARGV[i]
				n = split(dir, parts, "/")
				name = parts[n]
				delete st
				file = dir "/fuzzer_stats"
				while ((getline line < file) > 0) {
					k = line
					sub(/[ \t]*:.*$/, "", k)
					v = line
					sub(/^[^:]*:[ \t]*/, "", v)
					st[k] = v
				}
				close(file)
				cc = pick("corpus_count", "paths_total")
				ed = pick("execs_done", "")
				sc = pick("saved_crashes", "unique_crashes")
				sh = pick("saved_hangs", "unique_hangs")
				if (cc != "null" && cc + 0 > corpus_max) corpus_max = cc + 0
				if (ed != "null") execs += ed
				if (sc != "null") crashes += sc
				if (sh != "null") hangs += sh
				body = body sep sprintf("{\"name\": \"%s\", \"corpus_count\": %s, \"execs_done\": %s, \"execs_per_sec\": %s, \"stability\": %s, \"bitmap_cvg\": %s, \"saved_crashes\": %s, \"saved_hangs\": %s, \"edges_found\": %s, \"total_edges\": %s, \"run_time\": %s}", name, cc, ed, pick("execs_per_sec", ""), pick("stability", "stability_factor"), pick("bitmap_cvg", ""), sc, sh, pick("edges_found", ""), pick("total_edges", ""), pick("run_time", ""))
				sep = ", "
			}
			printf "{\"schema\": \"darkcomb.fuzz-piece.v1\", \"piece\": %d, \"shard\": %d, \"minutes\": %d, \"profile\": \"%s\", \"new_coverage_inputs\": %d, \"instances\": [%s], \"totals\": {\"corpus_count\": %d, \"execs_done\": %.0f, \"saved_crashes\": %d, \"saved_hangs\": %d}}\n", piece, shard, minutes, profile, newcov, body, corpus_max, execs, crashes, hangs
		}
	' $dirs > "$out/piece-summary.json.tmp"
	mv "$out/piece-summary.json.tmp" "$out/piece-summary.json"
}

# Power schedule for one instance. Index 0 is main. The first four rotate
# explore, fast, coe, and rare by shard, so two shards differ. Later
# instances are explore or fast, which stay the majority.
schedule_for() {
	index=$1
	slot=$(( (SHARD - 1) % 4 ))
	if [ "$index" -lt 4 ]; then
		pick=$(( (index + slot) % 4 ))
		case $pick in
			0) printf '%s' explore ;;
			1) printf '%s' fast ;;
			2) printf '%s' coe ;;
			3) printf '%s' rare ;;
		esac
		return
	fi
	if [ $((index % 2)) -eq 0 ]; then
		printf '%s' explore
	else
		printf '%s' fast
	fi
}


# Print one modes.fuzz group per line. Each array string is one argv group.
fuzz_groups() {
	toml=$1
	awk '
		function emit(line,    rest, tok) {
			rest = line
			while (match(rest, /"[^"]*"/)) {
				tok = substr(rest, RSTART + 1, RLENGTH - 2)
				if (tok != "") print tok
				rest = substr(rest, RSTART + RLENGTH)
			}
		}
		/^\[/ {
			if ($0 ~ /^\[modes\]/) inmodes = 1
			else { inmodes = 0; infuzz = 0 }
			next
		}
		inmodes && /^[[:space:]]*fuzz[[:space:]]*=/ { infuzz = 1 }
		inmodes && infuzz {
			emit($0)
			if ($0 ~ /\]/) infuzz = 0
		}
	' "$toml"
}

# Build a helper that deletes the writer output files in each AFL child.
# Constructors run once, before AFL's forkserver loop, so they cannot do
# this. pthread_atfork runs in the child, before patch looks at the files.
# getrandom is replaced for the same reason: temp-name retries must not
# change the edge count of one input. The sequence restarts in each child.
write_clean_preload() {
	dest=$1
	src=$OUT/clean-preload.c
	cat > "$src" <<'EOF'
#define _GNU_SOURCE
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static uint64_t seq;

static void reset_seq(void) {
	seq = 0x123456789abcdef0ULL;
}

/* Interpose libc getrandom. A fixed sequence keeps temp names and the
   gnulib retry loop on one path for a given input. */
ssize_t getrandom(void *buf, size_t buflen, unsigned int flags) {
	unsigned char *p = buf;
	size_t i;
	(void)flags;
	for (i = 0; i < buflen; i++) {
		seq = seq * 6364136223846793005ULL + 1ULL;
		p[i] = (unsigned char)(seq >> 33);
	}
	return (ssize_t)buflen;
}

static void clean_child(void) {
	const char *out = getenv("DARKCOMB_PATCH_OUT");
	const char *rej = getenv("DARKCOMB_PATCH_REJ");
	reset_seq();
	if (out != NULL && out[0] != '\0')
		unlink(out);
	if (rej != NULL && rej[0] != '\0')
		unlink(rej);
}

__attribute__((constructor)) static void install_clean(void) {
	reset_seq();
	pthread_atfork(NULL, NULL, clean_child);
}
EOF
	gcc -shared -fPIC -o "$dest" "$src" -pthread
}

# Pick the argv group for this instance and prepare its directory.
# Index 0 is main and always uses the first group. Later instances rotate
# the rest. A group with {out} or {rej} gets a private copy of the originals.
# Sets inst_work, inst_bin, and inst_args. Writes OUT/afl-argv/<name>.
setup_instance() {
	index=$1
	name=$2
	binary=$3
	if [ "$index" -eq 0 ] || [ "$ngroups" -lt 2 ]; then
		group=$(sed -n '1p' "$OUT/fuzz-groups")
	else
		span=$((ngroups - 1))
		slot=$(( (index - 1) % span ))
		line=$((slot + 2))
		group=$(sed -n "${line}p" "$OUT/fuzz-groups")
	fi
	inst_work=$WORK
	inst_bin=$binary
	inst_preload=""
	inst_out=""
	inst_rej=""
	case $group in
		*'{out}'*|*' {rej}'*)
			inst_work=$OUT/work-$name
			rm -rf "$inst_work"
			mkdir -p "$inst_work"
			cp -a "$CORPUS/orig/." "$inst_work/"
			out_file=$inst_work/patched
			rej_file=$inst_work/rejects
			group=$(printf '%s\n' "$group" | sed \
				-e "s|{out}|$out_file|g" \
				-e "s|{rej}|$rej_file|g")
			inst_preload=$OUT/clean-preload.so
			inst_out=$out_file
			inst_rej=$rej_file
			;;
	esac
	inst_args=$group
	mkdir -p "$OUT/afl-argv"
	{
		printf 'cwd=%s\n' "$inst_work"
		printf 'argv=%s %s\n' "$binary" "$group"
	} > "$OUT/afl-argv/$name"
	echo "argv $name: $binary $group"
}

# Copy crash and hang inputs into OUT/crashes. A sibling .argv file is the
# cwd and the patch command (#131). The input bytes are unchanged.
copy_crashes() {
	out=$1
	for dir in "$out/afl"/*/crashes "$out/afl"/*/hangs "$out/afl"/crashes "$out/afl"/hangs; do
		[ -d "$dir" ] || continue
		label=$(basename "$(dirname "$dir")")-$(basename "$dir")
		instance=$(basename "$(dirname "$dir")")
		argv_file=$out/afl-argv/$instance
		for input in "$dir"/id:*; do
			[ -f "$input" ] || continue
			hash=$(sha256sum "$input" | cut -c1-64)
			cp "$input" "$out/crashes/${label}-${hash}"
			if [ -f "$argv_file" ]; then
				cp "$argv_file" "$out/crashes/${label}-${hash}.argv"
			fi
		done
	done
}

# Keep one copy of each hang's bytes, and at most HANG_CAP distinct hangs.
# The workflow saves whatever is left under afl/*/hangs, so duplicates and
# unbounded hangs would grow the private corpus (#170). Crashes stay.
HANG_CAP=16
cap_hangs() {
	out=$1
	seen=$(mktemp)
	kept=0
	: > "$seen"
	for dir in "$out/afl"/*/hangs "$out/afl"/hangs; do
		[ -d "$dir" ] || continue
		for input in "$dir"/id:*; do
			[ -f "$input" ] || continue
			hash=$(sha256sum "$input" | cut -c1-64)
			if grep -qx "$hash" "$seen"; then
				rm -f "$input"
				continue
			fi
			if [ "$kept" -ge "$HANG_CAP" ]; then
				rm -f "$input"
				continue
			fi
			printf '%s\n' "$hash" >> "$seen"
			kept=$((kept + 1))
		done
	done
	rm -f "$seen"
	echo "hangs kept: $kept (cap $HANG_CAP)"
}

# Start one afl-fuzz. Background the call so the caller can reuse its
# variables. kind is main or secondary. trim is 1 or 0. The remaining
# arguments are the target binary and its argv.
launch_afl() {
	kind=$1
	work=$2
	name=$3
	extra=$4
	trim=$5
	preload=$6
	outpath=$7
	rejpath=$8
	shift 8
	bin=$1
	shift
	cd "$work" || exit 2
	if [ "$kind" = main ]; then
		main_env=""
		if [ "${PROFILE:-default}" = plain ]; then
			main_env="-u AFL_USE_ASAN -u AFL_USE_UBSAN"
		fi
		# shellcheck disable=SC2086
		exec env $main_env AFL_DISABLE_TRIM=1 \
			afl-fuzz -i "$(afl_in "$OUT" main "$INPUTS")" -o "$OUT/afl" -S main \
			$extra -x "$DICT" -V "$LIMIT" -m none \
			-- "$bin" "$@"
	fi
	sec_env=""
	if [ "$trim" = 1 ]; then
		sec_env="AFL_DISABLE_TRIM=1"
	fi
	pre_env=""
	if [ -n "$preload" ]; then
		pre_env="AFL_PRELOAD=$preload DARKCOMB_PATCH_OUT=$outpath DARKCOMB_PATCH_REJ=$rejpath"
	fi
	san_env="-u AFL_USE_ASAN -u AFL_USE_UBSAN"
	if [ "${PROFILE:-default}" = asan ]; then
		san_env=""
	fi
	# shellcheck disable=SC2086
	exec env $san_env $sec_env $pre_env \
		afl-fuzz -i "$(afl_in "$OUT" "$name" "$INPUTS")" -o "$OUT/afl" \
		-S "$name" $extra -x "$DICT" -V "$LIMIT" -m none \
		-- "$bin" "$@"
}


# Binary paths used by profile helpers. The run below sets the same paths.
BINARY=${BINARY:-/opt/gnu/patch-2.8.1/bin/patch}
PLAIN_BINARY=${PLAIN_BINARY:-/opt/gnu/patch-2.8.1-plain/bin/patch}

# FUZZ_PROFILE (#177): asan, cmplog, or plain. Unset or empty is default,
# which keeps today's layout. Any other value is rejected by the caller.
fuzz_profile() {
	case ${FUZZ_PROFILE:-} in
		'') printf '%s\n' default ;;
		asan|cmplog|plain) printf '%s\n' "${FUZZ_PROFILE}" ;;
		*)
			echo "FUZZ_PROFILE must be asan, cmplog, plain, or unset" >&2
			return 2
			;;
	esac
}

# Binary for one instance. Index 0 is main.
profile_binary() {
	index=$1
	profile=$2
	case $profile in
		asan) printf '%s\n' "${BINARY}" ;;
		plain) printf '%s\n' "${PLAIN_BINARY}" ;;
		*)
			if [ "$index" -eq 0 ]; then
				printf '%s\n' "${BINARY}"
			else
				printf '%s\n' "${PLAIN_BINARY}"
			fi
			;;
	esac
}

# Print yes when this instance gets -c. With no secondary, -c goes on main.
# The cmplog profile gives -c to every secondary. Other profiles keep -c
# on secondary1 only.
profile_wants_cmplog() {
	index=$1
	profile=$2
	secondaries=$3
	if [ "$secondaries" -lt 1 ]; then
		if [ "$index" -eq 0 ]; then
			printf '%s\n' yes
		else
			printf '%s\n' no
		fi
		return
	fi
	if [ "$profile" = cmplog ]; then
		if [ "$index" -ge 1 ]; then
			printf '%s\n' yes
		else
			printf '%s\n' no
		fi
		return
	fi
	if [ "$index" -eq 1 ]; then
		printf '%s\n' yes
	else
		printf '%s\n' no
	fi
}

# True when the ramdisk root is a writable directory with at least 1 GiB free.
shm_available() {
	root=$1
	[ -d "$root" ] && [ -w "$root" ] || return 1
	free_kb=$(df -Pk "$root" 2>/dev/null | awk 'NR == 2 { print $4 }')
	case $free_kb in
		''|*[!0-9]*) return 1 ;;
	esac
	[ "$free_kb" -ge 1048576 ]
}

# Put OUT/afl on the ramdisk when FUZZ_RAMDISK=1 and the ramdisk is usable.
# A restored OUT/afl is moved onto the ramdisk. A ramdisk left by an earlier
# piece of this job is reused when OUT/afl has nothing to restore.
prepare_ramdisk() {
	out=$1
	shard=$2
	shm=${3:-/dev/shm}
	if [ "${FUZZ_RAMDISK:-}" != 1 ]; then
		return 0
	fi
	if ! shm_available "$shm"; then
		echo "ramdisk: unavailable, using OUT"
		if [ -L "$out/afl" ]; then
			finish_ramdisk "$out"
		fi
		return 0
	fi
	ram=$shm/darkcomb-afl-$shard
	if [ -L "$out/afl" ]; then
		return 0
	fi
	if [ -d "$out/afl" ] && [ -n "$(find "$out/afl" -mindepth 1 -print -quit 2>/dev/null)" ]; then
		rm -rf "$ram"
		mv "$out/afl" "$ram"
	else
		rm -rf "$out/afl"
		mkdir -p "$ram"
	fi
	ln -s "$ram" "$out/afl"
}

# Copy ramdisk files back so OUT/afl is a normal directory again. The
# ramdisk copy stays, so the next piece of this job can reuse it.
finish_ramdisk() {
	out=$1
	if [ -L "$out/afl" ]; then
		ram=$(readlink "$out/afl")
		rm -f "$out/afl"
		mkdir -p "$out/afl"
		if [ -d "$ram" ]; then
			cp -a "$ram/." "$out/afl/"
		fi
	fi
}

# Optional live custom mutator (#179). Unset, empty, or 0 leaves AFL++ alone.
# 1 exports AFL_CUSTOM_MUTATOR_LIBRARY when the library is installed.
enable_custom_mutator() {
	lib=${1:-/opt/darkcomb/patch-mutator.so}
	case ${FUZZ_CUSTOM_MUTATOR:-} in
		''|0)
			echo "custom mutator: off"
			;;
		1)
			if [ ! -f "$lib" ]; then
				echo "FUZZ_CUSTOM_MUTATOR=1 but /opt/darkcomb/patch-mutator.so is missing" >&2
				return 2
			fi
			unset AFL_CUSTOM_MUTATOR_ONLY
			export AFL_CUSTOM_MUTATOR_LIBRARY="$lib"
			echo "custom mutator: on"
			;;
		*)
			echo "FUZZ_CUSTOM_MUTATOR must be 0, 1, or unset" >&2
			return 2
			;;
	esac
}

# Tests source this file for the helpers above and stop here.
if [ -n "${DARKCOMB_FUZZ_FUNCS_ONLY:-}" ]; then
	return 0 2>/dev/null || exit 0
fi

OUT=${1:?output directory}
SEEDS=${2:?seeds directory}
MINUTES=${3:?chunk minutes}

VERSION=2.8.1
SHA256=0f7b43c7ea450c5d3e9eaf8301177628bc0171d580b2bd6a72822409767144ff
URL="https://ftpmirror.gnu.org/gnu/patch/patch-${VERSION}.tar.gz"
PREFIX="/opt/gnu/patch-${VERSION}"
PLAIN_PREFIX="/opt/gnu/patch-${VERSION}-plain"
CMPLOG_PREFIX="/opt/gnu/patch-${VERSION}-cmplog"
BINARY="${PREFIX}/bin/patch"
PLAIN_BINARY="${PLAIN_PREFIX}/bin/patch"
CMPLOG_BINARY="${CMPLOG_PREFIX}/bin/patch"

case $MINUTES in
	''|*[!0-9]*)
		echo "minutes must be a positive integer" >&2
		exit 2
		;;
esac
if [ "$MINUTES" -lt 1 ]; then
	echo "minutes must be at least 1" >&2
	exit 2
fi

if [ ! -x "$BINARY" ] || [ ! -x "$PLAIN_BINARY" ] || [ ! -x "$CMPLOG_BINARY" ]; then
	TREE=${DARKCOMB_PATCH_TREE:-/tmp/darkcomb-patch-${VERSION}}
	parent=$(dirname "$TREE")
	mkdir -p "$parent"
	if [ -n "${DARKCOMB_PATCH_TARBALL:-}" ]; then
		tarball=$DARKCOMB_PATCH_TARBALL
		owned_tarball=0
	else
		tarball=$(mktemp)
		owned_tarball=1
		curl -fsSL -o "$tarball" "$URL" \
			|| curl -fsSL -o "$tarball" "https://ftp.gnu.org/gnu/patch/patch-${VERSION}.tar.gz"
	fi
	echo "${SHA256}  ${tarball}" | sha256sum -c
	rm -rf "$TREE"
	mkdir -p "$parent"
	tar -xzf "$tarball" -C "$parent"
	if [ "$owned_tarball" -eq 1 ]; then
		rm -f "$tarball"
	fi
	extracted="$parent/patch-${VERSION}"
	if [ "$extracted" != "$TREE" ]; then
		rm -rf "$TREE"
		mv "$extracted" "$TREE"
	fi
	if [ ! -x "$BINARY" ]; then
		rm -rf "${TREE}-san"
		cp -a "$TREE" "${TREE}-san"
		build_patch "${TREE}-san" "$PREFIX" san
	fi
	if [ ! -x "$PLAIN_BINARY" ]; then
		rm -rf "${TREE}-plain"
		cp -a "$TREE" "${TREE}-plain"
		build_patch "${TREE}-plain" "$PLAIN_PREFIX" plain
	fi
	if [ ! -x "$CMPLOG_BINARY" ]; then
		rm -rf "${TREE}-cmplog"
		cp -a "$TREE" "${TREE}-cmplog"
		build_patch "${TREE}-cmplog" "$CMPLOG_PREFIX" cmplog
	fi
fi

PIECE=${FUZZ_PIECE:-1}
SHARD=${FUZZ_SHARD:-1}
MODE=${FUZZ_MODE:-fuzz}
PROFILE=$(fuzz_profile) || exit 2
for value in "$PIECE" "$SHARD"; do
	case $value in
		''|*[!0-9]*)
			echo "FUZZ_PIECE and FUZZ_SHARD must be integers" >&2
			exit 2
			;;
	esac
done

mkdir -p "$OUT"
OUT=$(CDPATH= cd -- "$OUT" && pwd)
if [ -d "$SEEDS" ]; then
	SEEDS=$(CDPATH= cd -- "$SEEDS" && pwd)
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
CORPUS=$SCRIPT_DIR/gnu-patch-seeds

case $MODE in
	fuzz) ;;
	cmin)
		# Shrink the caller's grow-only union for the saved copy only.
		# run_cmin_mode calls gnu-patch-cmin.sh cmin-only. A failure or timeout
		# keeps the whole union and logs kept all.
		run_cmin_mode "$OUT" "$SEEDS" "$SCRIPT_DIR" "$CORPUS"
		exit 0
		;;
	*)
		echo "FUZZ_MODE must be fuzz or cmin" >&2
		exit 2
		;;
esac
WORK=$OUT/work
INPUTS=$OUT/afl-seeds
rm -rf "$WORK" "$INPUTS"
mkdir -p "$WORK" "$INPUTS"
if [ ! -d "$CORPUS/orig" ]; then
	echo "missing seed originals: $CORPUS/orig" >&2
	exit 2
fi
cp -a "$CORPUS/orig/." "$WORK/"
found=0
for input in "$CORPUS"/*; do
	[ -f "$input" ] || continue
	case $input in
		*.dict) continue ;;
	esac
	cp -a "$input" "$INPUTS/"
	found=$((found + 1))
done
if [ "$found" -lt 1 ]; then
	echo "missing seed diffs: $CORPUS" >&2
	exit 2
fi
# Keep a real caller corpus. Skip a directory of only one-line fallbacks.
# caller_has_real stops at the first real diff. The copy below still
# takes every caller seed.
if [ -d "$SEEDS" ] && [ "$SEEDS" != "$INPUTS" ] && [ "$SEEDS" != "$CORPUS" ]; then
	if caller_has_real "$SEEDS"; then
		for input in "$SEEDS"/*; do
			[ -f "$input" ] || continue
			base=$(basename "$input")
			if [ -e "$INPUTS/$base" ]; then
				base=caller-$base
			fi
			cp -a "$input" "$INPUTS/$base"
		done
	fi
fi

export AFL_SKIP_CPUFREQ=1
# GitHub runners often cannot bind a core. Keep affinity off so that miss
# does not abort the run. Instances still start.
export AFL_NO_AFFINITY=1
# A core_pattern pipe aborts AFL before the first exec. GitHub runners use
# that pattern. Keep the run going.
export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
# Fresh starts and resumes both calibrate quickly (#118).
export AFL_FAST_CAL=1
# CmpLog only on new inputs, and a crashing seed must not abort the run.
export AFL_CMPLOG_ONLY_NEW=1
export AFL_IGNORE_SEED_PROBLEMS=1
export AFL_USE_ASAN=1
export AFL_USE_UBSAN=1
export ASAN_OPTIONS="${ASAN_OPTIONS:-abort_on_error=1:symbolize=0}"
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}"
LIMIT=$((MINUTES * 60))
cores=$(nproc)
if [ "$cores" -lt 1 ]; then
	cores=1
fi
secondaries=$((cores - 1))
# Resume from a saved main queue. Without one, start clean from the seeds.
# A bloated saved queue is dropped first so this piece starts from the seeds.
prepare_ramdisk "$OUT" "$SHARD" "${FUZZ_SHM:-/dev/shm}"
reset_bloated_state "$OUT" "$INPUTS"
if has_queue "$OUT" main; then
	export AFL_AUTORESUME=1
	export AFL_FAST_CAL=1
	# Sync first, so the main instance imports foreign/queue at start
	# instead of after AFL's sync interval (longer than one piece).
	export AFL_IMPORT_FIRST=1
	echo "resume: saved AFL state found"
	stage_foreign "$OUT" "$SEEDS"
else
	if [ -L "$OUT/afl" ]; then
		drop_afl_state "$OUT"
	else
		rm -rf "$OUT/afl"
	fi
	# Dropping the state also drops the ramdisk link, so make a fresh one.
	prepare_ramdisk "$OUT" "$SHARD" "${FUZZ_SHM:-/dev/shm}"
	echo "resume: no saved AFL state, starting from seeds"
fi
snapshot_cov "$OUT"
cd "$WORK"
# Every instance is -S, including the one named main, so resume still finds
# OUT/afl/main. Do not use -M: it forces the old seed walk and rejects every
# schedule except fast and explore. One -S secondary per remaining core uses
# the plain binary. nproc 1 starts only main. The first secondary is the
# CmpLog instance (-c). A one-core job puts -c on main instead, so the job
# count does not grow. Exactly one instance gets MOpt (-L 0). Even indexes
# set AFL_DISABLE_TRIM=1. Every instance loads the syntax dictionary plus
# the names dictionary (-x) and passes -m none (#118, #129). The main argv
# stays --dry-run -p0. Other instances rotate the remaining modes.fuzz
# groups (#131).
SYNTAX_DICT=$SCRIPT_DIR/gnu-patch.dict
NAMES_DICT=$CORPUS/dict/names.dict
if [ ! -f "$SYNTAX_DICT" ]; then
	echo "missing AFL dictionary: $SYNTAX_DICT" >&2
	exit 2
fi
if [ ! -f "$NAMES_DICT" ]; then
	echo "missing name dictionary: $NAMES_DICT" >&2
	exit 2
fi
DICT=$OUT/afl.dict
cp "$SYNTAX_DICT" "$DICT"
printf '\n' >> "$DICT"
cat "$NAMES_DICT" >> "$DICT"
tokens=$(awk 'NF && $0 !~ /^#/ { n++ } END { print n + 0 }' "$DICT")
echo "afl dictionary tokens: $tokens"
SETTINGS=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)/targets/patch.toml
if [ ! -f "$SETTINGS" ]; then
	echo "missing fuzz argv settings: $SETTINGS" >&2
	exit 2
fi
fuzz_groups "$SETTINGS" > "$OUT/fuzz-groups"
ngroups=$(wc -l < "$OUT/fuzz-groups" | tr -d ' ')
if [ "$ngroups" -lt 1 ]; then
	echo "modes.fuzz is empty: $SETTINGS" >&2
	exit 2
fi
baseline=$(sed -n '1p' "$OUT/fuzz-groups")
case $baseline in
	--dry-run\ -p0|--dry-run\ -p0\ *) ;;
	*)
		echo "modes.fuzz baseline must start with --dry-run -p0" >&2
		exit 2
		;;
esac
echo "fuzz argv groups: $ngroups"
if grep -q '{out}' "$OUT/fuzz-groups" || grep -q '{rej}' "$OUT/fuzz-groups"; then
	write_clean_preload "$OUT/clean-preload.so"
fi
if [ ! -x "$CMPLOG_BINARY" ]; then
	echo "missing CmpLog binary: $CMPLOG_BINARY" >&2
	exit 2
fi
echo "afl main plus $secondaries secondaries"
enable_custom_mutator || exit 2
main_pid=""
sec_pids=""
stopping=0
stop_afl() {
	stopping=1
	for pid in $main_pid $sec_pids; do
		kill -TERM "$pid" 2>/dev/null || true
	done
}
trap stop_afl INT TERM
set +e
# Index 0 is main. (SHARD-1) % cores picks the single MOpt instance.
mopt=$(( (SHARD - 1) % cores ))
main_extra="-p $(schedule_for 0)"
if [ "$mopt" -eq 0 ]; then
	main_extra="$main_extra -L 0"
fi
if [ "$(profile_wants_cmplog 0 "$PROFILE" "$secondaries")" = yes ]; then
	main_extra="$main_extra -c $CMPLOG_BINARY"
fi
# shellcheck disable=SC2086
setup_instance 0 main "$(profile_binary 0 "$PROFILE")"
launch_afl main "$inst_work" main "$main_extra" 1 "" "" "" "$inst_bin" $inst_args \
	>"$OUT/afl-fuzz.log" 2>&1 &
main_pid=$!
# Give the main instance a moment to create the shared sync dir. A missing
# directory does not abort the run; the secondaries still start.
if [ "$secondaries" -gt 0 ]; then
	waited=0
	while [ "$waited" -lt 10 ] && [ ! -d "$OUT/afl/main" ] && [ "$stopping" -eq 0 ]; do
		sleep 1
		waited=$((waited + 1))
	done
fi
i=1
while [ "$i" -le "$secondaries" ] && [ "$stopping" -eq 0 ]; do
	extra="-p $(schedule_for "$i")"
	if [ "$i" -eq "$mopt" ]; then
		extra="$extra -L 0"
	fi
	if [ "$(profile_wants_cmplog "$i" "$PROFILE" "$secondaries")" = yes ]; then
		extra="$extra -c $CMPLOG_BINARY"
	fi
	trim=0
	if [ $((i % 2)) -eq 0 ]; then
		trim=1
	fi
	# shellcheck disable=SC2086
	setup_instance "$i" "secondary$i" "$(profile_binary "$i" "$PROFILE")"
	launch_afl secondary "$inst_work" "secondary$i" "$extra" "$trim" \
		"$inst_preload" "$inst_out" "$inst_rej" "$inst_bin" $inst_args \
		>"$OUT/afl-fuzz-secondary$i.log" 2>&1 &
	sec_pids="$sec_pids $!"
	i=$((i + 1))
done
# A trapped signal interrupts wait. Wait again until each instance is gone.
status=0
for pid in $main_pid $sec_pids; do
	while :; do
		wait "$pid"
		code=$?
		if kill -0 "$pid" 2>/dev/null; then
			continue
		fi
		break
	done
	if [ "$status" -eq 0 ] && [ "$code" -ne 127 ]; then
		status=$code
	fi
done
set -e
trap - INT TERM
for log in "$OUT/afl-fuzz.log" "$OUT"/afl-fuzz-secondary*.log; do
	quiet_log "$log"
done
echo "afl-fuzz exit $status"

finish_ramdisk "$OUT"
mkdir -p "$OUT/crashes"
# Prefix with the instance and the kind so a hang and a crash that share
# an AFL id both survive. The differential harness reads this flat folder.
# The .argv sibling is the cwd and the patch command (#131).
cap_hangs "$OUT"
copy_crashes "$OUT"
write_piece_summary "$OUT" "$PIECE" "$MINUTES" "$SHARD"
echo "piece summary $OUT/piece-summary.json"
cat "$OUT/piece-summary.json"
publish_corpus "$INPUTS" "$OUT/afl" "$OUT/corpus"
if [ "$stopping" -eq 1 ]; then
	echo "stopped early; crashes, summary, and corpus written"
	exit 0
fi
exit "$status"
