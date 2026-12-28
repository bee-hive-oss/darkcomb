/* Live AFL++ custom mutator for unified, context, and ed diffs.
 * Built as a shared library. No AFL++ headers are required.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct mut_state {
	uint32_t rng;
	unsigned char *out;
	size_t cap;
};

struct line {
	size_t start;
	size_t len;
	size_t full;
};

static uint32_t next_rand(struct mut_state *st) {
	uint32_t x = st->rng;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	st->rng = x ? x : 0x9e3779b9u;
	return st->rng;
}

static size_t rand_below(struct mut_state *st, size_t n) {
	if (n == 0)
		return 0;
	return (size_t)(next_rand(st) % (uint32_t)n);
}

static int ensure_cap(struct mut_state *st, size_t need) {
	unsigned char *grown;
	size_t cap;
	if (need <= st->cap)
		return 1;
	cap = st->cap ? st->cap : 64;
	while (cap < need) {
		if (cap > (SIZE_MAX / 2)) {
			cap = need;
			break;
		}
		cap *= 2;
	}
	grown = realloc(st->out, cap);
	if (grown == NULL)
		return 0;
	st->out = grown;
	st->cap = cap;
	return 1;
}

static int has_nul(const unsigned char *buf, size_t n) {
	size_t i;
	for (i = 0; i < n; i++) {
		if (buf[i] == 0)
			return 1;
	}
	return 0;
}

static int starts_with(const unsigned char *line, size_t len, const char *prefix) {
	size_t n = strlen(prefix);
	if (len < n)
		return 0;
	return memcmp(line, prefix, n) == 0;
}

static int is_ed_command(const unsigned char *line, size_t len) {
	size_t i = 0;
	int digits = 0;
	while (i < len && line[i] >= '0' && line[i] <= '9') {
		digits = 1;
		i++;
	}
	if (!digits)
		return 0;
	if (i < len && line[i] == ',') {
		i++;
		if (i >= len || line[i] < '0' || line[i] > '9')
			return 0;
		while (i < len && line[i] >= '0' && line[i] <= '9')
			i++;
	}
	if (i >= len)
		return 0;
	if (line[i] != 'a' && line[i] != 'c' && line[i] != 'd' && line[i] != 'i')
		return 0;
	i++;
	return i == len;
}

static int looks_like_diff(const unsigned char *buf, size_t n) {
	size_t i = 0;
	while (i < n) {
		size_t start = i;
		size_t len;
		while (i < n && buf[i] != '\n')
			i++;
		len = i - start;
		if (len > 0 && buf[start + len - 1] == '\r')
			len--;
		if (starts_with(buf + start, len, "--- ") ||
		    starts_with(buf + start, len, "+++ ") ||
		    starts_with(buf + start, len, "@@ ") ||
		    starts_with(buf + start, len, "*** ") ||
		    starts_with(buf + start, len, "Index:") ||
		    starts_with(buf + start, len, "diff ") ||
		    is_ed_command(buf + start, len))
			return 1;
		if (i < n && buf[i] == '\n')
			i++;
	}
	return 0;
}

static size_t split_lines(const unsigned char *buf, size_t n, struct line *lines, size_t max_lines) {
	size_t i = 0;
	size_t count = 0;
	while (i < n && count < max_lines) {
		size_t start = i;
		while (i < n && buf[i] != '\n')
			i++;
		lines[count].start = start;
		lines[count].full = (i < n) ? (i - start + 1) : (i - start);
		lines[count].len = i - start;
		if (lines[count].len > 0 && buf[start + lines[count].len - 1] == '\r')
			lines[count].len--;
		count++;
		if (i < n && buf[i] == '\n')
			i++;
	}
	return count;
}

static int parse_num(const unsigned char *s, size_t len, size_t *pos, unsigned long *value) {
	unsigned long v = 0;
	int digits = 0;
	while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') {
		if (v > 100000000UL)
			return 0;
		v = v * 10 + (unsigned long)(s[*pos] - '0');
		digits = 1;
		(*pos)++;
	}
	if (!digits)
		return 0;
	*value = v;
	return 1;
}

static int parse_unified_header(const unsigned char *line, size_t len, size_t *after) {
	size_t pos = 0;
	unsigned long value = 0;
	if (!starts_with(line, len, "@@ "))
		return 0;
	pos = 3;
	if (pos >= len || line[pos] != '-')
		return 0;
	pos++;
	if (!parse_num(line, len, &pos, &value))
		return 0;
	if (pos < len && line[pos] == ',') {
		pos++;
		if (!parse_num(line, len, &pos, &value))
			return 0;
	}
	if (pos >= len || line[pos] != ' ')
		return 0;
	pos++;
	if (pos >= len || line[pos] != '+')
		return 0;
	pos++;
	if (!parse_num(line, len, &pos, &value))
		return 0;
	if (pos < len && line[pos] == ',') {
		pos++;
		if (!parse_num(line, len, &pos, &value))
			return 0;
	}
	if (pos + 3 > len || line[pos] != ' ' || line[pos + 1] != '@' || line[pos + 2] != '@')
		return 0;
	*after = pos + 3;
	return 1;
}

static int append_bytes(unsigned char *dst, size_t *used, size_t cap, const unsigned char *src, size_t n) {
	if (*used > cap || n > cap - *used)
		return 0;
	if (n > 0)
		memcpy(dst + *used, src, n);
	*used += n;
	return 1;
}

static int append_ulong(unsigned char *dst, size_t *used, size_t cap, unsigned long value) {
	char tmp[32];
	int n = 0;
	int i;
	if (value == 0) {
		tmp[n++] = '0';
	} else {
		char rev[32];
		int r = 0;
		while (value > 0 && r < 32) {
			rev[r++] = (char)('0' + (value % 10));
			value /= 10;
		}
		for (i = r - 1; i >= 0; i--)
			tmp[n++] = rev[i];
	}
	return append_bytes(dst, used, cap, (const unsigned char *)tmp, (size_t)n);
}

static int uses_crlf(const unsigned char *buf, size_t n) {
	size_t i;
	for (i = 1; i < n; i++) {
		if (buf[i] == '\n' && buf[i - 1] == '\r')
			return 1;
	}
	return 0;
}

static int is_boundary(const unsigned char *line, size_t len) {
	size_t after = 0;
	if (parse_unified_header(line, len, &after))
		return 1;
	return starts_with(line, len, "--- ") ||
	       starts_with(line, len, "+++ ") ||
	       starts_with(line, len, "diff ") ||
	       starts_with(line, len, "Index:") ||
	       starts_with(line, len, "***************");
}

static char unified_kind(const unsigned char *line, size_t len) {
	if (starts_with(line, len, "\\ No newline"))
		return '\\';
	if (len == 0)
		return ' ';
	if (line[0] == ' ' || line[0] == '-' || line[0] == '+')
		return (char)line[0];
	return 0;
}

void *afl_custom_init(void *afl, unsigned int seed) {
	struct mut_state *st;
	(void)afl;
	st = calloc(1, sizeof(*st));
	if (st == NULL)
		return NULL;
	st->rng = seed ? seed : 0x12345678u;
	st->out = malloc(64);
	if (st->out == NULL) {
		free(st);
		return NULL;
	}
	st->cap = 64;
	return st;
}

void afl_custom_deinit(void *data) {
	struct mut_state *st = data;
	if (st == NULL)
		return;
	free(st->out);
	free(st);
}

static size_t unchanged(struct mut_state *st, const unsigned char *buf, size_t buf_size, unsigned char **out_buf, size_t max_size) {
	size_t n = buf_size;
	if (n > max_size)
		n = max_size;
	*out_buf = st->out;
	if (n == 0)
		return 0;
	if (!ensure_cap(st, n))
		return 0;
	memcpy(st->out, buf, n);
	*out_buf = st->out;
	return n;
}

static int copy_line(unsigned char *dst, size_t *used, size_t cap, const unsigned char *buf, const struct line *ln) {
	return append_bytes(dst, used, cap, buf + ln->start, ln->full);
}

static int emit_new_line(unsigned char *dst, size_t *used, size_t cap, unsigned char prefix, const unsigned char *text, size_t text_len, int crlf) {
	if (!append_bytes(dst, used, cap, &prefix, 1))
		return 0;
	if (!append_bytes(dst, used, cap, text, text_len))
		return 0;
	if (crlf && !append_bytes(dst, used, cap, (const unsigned char *)"\r", 1))
		return 0;
	return append_bytes(dst, used, cap, (const unsigned char *)"\n", 1);
}

static int rewrite_headers(struct mut_state *st, unsigned char *buf, size_t n, unsigned char *dst, size_t *used, size_t cap, int wrong) {
	struct line *lines;
	size_t count;
	size_t i;
	size_t max_lines = n + 1;
	int changed_wrong = 0;
	if (max_lines > 200000)
		max_lines = 200000;
	lines = calloc(max_lines, sizeof(*lines));
	if (lines == NULL)
		return 0;
	count = split_lines(buf, n, lines, max_lines);
	for (i = 0; i < count; i++) {
		size_t after = 0;
		const unsigned char *line = buf + lines[i].start;
		if (!parse_unified_header(line, lines[i].len, &after)) {
			if (!copy_line(dst, used, cap, buf, &lines[i])) {
				free(lines);
				return 0;
			}
			continue;
		}
		{
			size_t pos = 4;
			unsigned long old_start = 0;
			unsigned long new_start = 0;
			unsigned long old_n = 0;
			unsigned long new_n = 0;
			size_t j;
			int ended = lines[i].full > lines[i].len || (lines[i].full > 0 && buf[lines[i].start + lines[i].full - 1] == '\n');
			int crlf = lines[i].full >= 2 && buf[lines[i].start + lines[i].full - 1] == '\n' && buf[lines[i].start + lines[i].full - 2] == '\r';
			if (!parse_num(line, lines[i].len, &pos, &old_start)) {
				free(lines);
				return 0;
			}
			if (pos < lines[i].len && line[pos] == ',') {
				unsigned long skip = 0;
				pos++;
				if (!parse_num(line, lines[i].len, &pos, &skip)) {
					free(lines);
					return 0;
				}
			}
			pos += 2;
			if (!parse_num(line, lines[i].len, &pos, &new_start)) {
				free(lines);
				return 0;
			}
			for (j = i + 1; j < count; j++) {
				const unsigned char *body = buf + lines[j].start;
				char kind;
				if (is_boundary(body, lines[j].len))
					break;
				kind = unified_kind(body, lines[j].len);
				if (kind == 0)
					break;
				if (kind == ' ') {
					old_n++;
					new_n++;
				} else if (kind == '-') {
					old_n++;
				} else if (kind == '+') {
					new_n++;
				}
			}
			if (wrong && !changed_wrong) {
				unsigned int how = next_rand(st) % 3;
				if (how == 0)
					old_n += 1;
				else if (how == 1)
					old_n = 0;
				else
					old_n = 999999;
				changed_wrong = 1;
			}
			if (!append_bytes(dst, used, cap, (const unsigned char *)"@@ -", 4) ||
			    !append_ulong(dst, used, cap, old_start) ||
			    !append_bytes(dst, used, cap, (const unsigned char *)",", 1) ||
			    !append_ulong(dst, used, cap, old_n) ||
			    !append_bytes(dst, used, cap, (const unsigned char *)" +", 2) ||
			    !append_ulong(dst, used, cap, new_start) ||
			    !append_bytes(dst, used, cap, (const unsigned char *)",", 1) ||
			    !append_ulong(dst, used, cap, new_n) ||
			    !append_bytes(dst, used, cap, (const unsigned char *)" @@", 3)) {
				free(lines);
				return 0;
			}
			if (after < lines[i].len && !append_bytes(dst, used, cap, line + after, lines[i].len - after)) {
				free(lines);
				return 0;
			}
			if (ended) {
				if (crlf && !append_bytes(dst, used, cap, (const unsigned char *)"\r", 1)) {
					free(lines);
					return 0;
				}
				if (!append_bytes(dst, used, cap, (const unsigned char *)"\n", 1)) {
					free(lines);
					return 0;
				}
			}
		}
	}
	free(lines);
	return 1;
}

static int mutate_unified(struct mut_state *st, const unsigned char *buf, size_t buf_size, unsigned char *tmp, size_t *used, size_t cap, unsigned char *add_buf, size_t add_buf_size) {
	struct line *lines;
	size_t count;
	size_t i;
	size_t hunks[64];
	size_t hunk_n = 0;
	size_t max_lines = buf_size + 1;
	size_t target;
	size_t body_end;
	size_t body_n;
	size_t pick;
	unsigned int choice;
	int crlf = uses_crlf(buf, buf_size);
	int changed = 0;
	if (max_lines > 200000)
		max_lines = 200000;
	lines = calloc(max_lines, sizeof(*lines));
	if (lines == NULL)
		return 0;
	count = split_lines(buf, buf_size, lines, max_lines);
	for (i = 0; i < count && hunk_n < 64; i++) {
		size_t after = 0;
		if (parse_unified_header(buf + lines[i].start, lines[i].len, &after))
			hunks[hunk_n++] = i;
	}
	if (hunk_n == 0) {
		free(lines);
		return -1;
	}
	target = hunks[rand_below(st, hunk_n)];
	body_end = target + 1;
	while (body_end < count) {
		const unsigned char *body = buf + lines[body_end].start;
		char kind;
		if (is_boundary(body, lines[body_end].len))
			break;
		kind = unified_kind(body, lines[body_end].len);
		if (kind == 0)
			break;
		body_end++;
	}
	body_n = body_end - (target + 1);
	pick = body_n ? target + 1 + rand_below(st, body_n) : target;
	choice = next_rand(st) % 6;
	if (choice == 4 && (add_buf == NULL || add_buf_size == 0))
		choice = 2;
	for (i = 0; i < count; i++) {
		if (choice == 1 && body_n > 0 && i == pick) {
			changed = 1;
			continue;
		}
		if (!copy_line(tmp, used, cap, buf, &lines[i])) {
			free(lines);
			return 0;
		}
		if (body_n > 0 && i == pick && (choice == 0 || choice == 2)) {
			const unsigned char *src = buf + lines[i].start;
			size_t src_len = lines[i].len;
			size_t off = 0;
			if (src_len > 0 && (src[0] == ' ' || src[0] == '-' || src[0] == '+'))
				off = 1;
			if (choice == 0) {
				unsigned char prefix = (unsigned char)" -+"[next_rand(st) % 3];
				if (!emit_new_line(tmp, used, cap, prefix, src + off, src_len - off, crlf)) {
					free(lines);
					return 0;
				}
			} else if (!copy_line(tmp, used, cap, buf, &lines[i])) {
				free(lines);
				return 0;
			}
			changed = 1;
		}
		if (choice == 3 && body_n > 0 && i == pick && lines[i].len > 0) {
			size_t at = *used - lines[i].full;
			unsigned char cur = tmp[at];
			if (cur == ' ' || cur == '-' || cur == '+') {
				tmp[at] = (unsigned char)(cur == ' ' ? '-' : (cur == '-' ? '+' : ' '));
				changed = 1;
			}
		}
	}
	if (choice == 4 && add_buf != NULL && add_buf_size > 0) {
		if (!append_bytes(tmp, used, cap, add_buf, add_buf_size)) {
			free(lines);
			return 0;
		}
		if (add_buf[add_buf_size - 1] != '\n') {
			if (crlf && !append_bytes(tmp, used, cap, (const unsigned char *)"\r", 1)) {
				free(lines);
				return 0;
			}
			if (!append_bytes(tmp, used, cap, (const unsigned char *)"\n", 1)) {
				free(lines);
				return 0;
			}
		}
		changed = 1;
	}
	if (choice == 5) {
		size_t p;
		for (p = 0; p + 4 <= *used; p++) {
			if ((p == 0 || tmp[p - 1] == '\n') &&
			    (memcmp(tmp + p, "--- ", 4) == 0 || memcmp(tmp + p, "+++ ", 4) == 0)) {
				size_t name = p + 4;
				size_t end = name;
				const unsigned char *fixed = (const unsigned char *)"mutated.txt";
				size_t fixed_n = 11;
				size_t old_n;
				while (end < *used && tmp[end] != '\n' && tmp[end] != '\r' && tmp[end] != '\t')
					end++;
				old_n = end - name;
				if (old_n == 0 || old_n >= 200)
					break;
				if (fixed_n > old_n) {
					size_t grow = fixed_n - old_n;
					if (*used + grow > cap)
						break;
					memmove(tmp + name + fixed_n, tmp + end, *used - end);
					*used += grow;
				} else if (fixed_n < old_n) {
					memmove(tmp + name + fixed_n, tmp + end, *used - end);
					*used -= old_n - fixed_n;
				}
				memcpy(tmp + name, fixed, fixed_n);
				changed = 1;
				break;
			}
		}
	}
	free(lines);
	return changed ? 1 : 0;
}

static int mutate_context_or_ed(struct mut_state *st, const unsigned char *buf, size_t buf_size, unsigned char *tmp, size_t *used, size_t cap) {
	struct line *lines;
	size_t count;
	size_t i;
	size_t max_lines = buf_size + 1;
	size_t candidates[128];
	size_t cand_n = 0;
	int crlf = uses_crlf(buf, buf_size);
	unsigned int choice;
	if (max_lines > 200000)
		max_lines = 200000;
	lines = calloc(max_lines, sizeof(*lines));
	if (lines == NULL)
		return 0;
	count = split_lines(buf, buf_size, lines, max_lines);
	for (i = 0; i < count && cand_n < 128; i++) {
		const unsigned char *line = buf + lines[i].start;
		size_t len = lines[i].len;
		if (len == 0)
			continue;
		if (starts_with(line, len, "*** ") || starts_with(line, len, "--- ") ||
		    starts_with(line, len, "***************") || is_ed_command(line, len) ||
		    starts_with(line, len, "Index:"))
			continue;
		if (len == 1 && line[0] == '.')
			continue;
		candidates[cand_n++] = i;
	}
	if (cand_n == 0) {
		free(lines);
		return 0;
	}
	choice = next_rand(st) % 3;
	{
		size_t pick = candidates[rand_below(st, cand_n)];
		for (i = 0; i < count; i++) {
			if (choice == 1 && i == pick) {
				continue;
			}
			if (!copy_line(tmp, used, cap, buf, &lines[i])) {
				free(lines);
				return 0;
			}
			if (choice != 1 && i == pick) {
				if (!copy_line(tmp, used, cap, buf, &lines[i])) {
					free(lines);
					return 0;
				}
				(void)crlf;
			}
		}
	}
	free(lines);
	return 1;
}

size_t afl_custom_fuzz(void *data, unsigned char *buf, size_t buf_size, unsigned char **out_buf, unsigned char *add_buf, size_t add_buf_size, size_t max_size) {
	struct mut_state *st = data;
	unsigned char *tmp = NULL;
	unsigned char *fixed = NULL;
	size_t used = 0;
	size_t fixed_used = 0;
	size_t cap;
	int kind;
	int wrong;

	if (st == NULL || out_buf == NULL)
		return 0;
	if (buf == NULL || buf_size == 0 || max_size == 0 || has_nul(buf, buf_size) || !looks_like_diff(buf, buf_size))
		return unchanged(st, buf == NULL ? (const unsigned char *)"" : buf, buf == NULL ? 0 : buf_size, out_buf, max_size);
	if (buf_size > max_size)
		return unchanged(st, buf, buf_size, out_buf, max_size);
	if (max_size > (SIZE_MAX - 512) || buf_size > (SIZE_MAX - add_buf_size - 512))
		return unchanged(st, buf, buf_size, out_buf, max_size);

	cap = buf_size + add_buf_size + 512;
	if (cap < max_size + 512)
		cap = max_size + 512;
	tmp = malloc(cap);
	fixed = malloc(cap + 512);
	if (tmp == NULL || fixed == NULL) {
		free(tmp);
		free(fixed);
		return unchanged(st, buf, buf_size, out_buf, max_size);
	}
	kind = mutate_unified(st, buf, buf_size, tmp, &used, cap, add_buf, add_buf_size);
	if (kind < 0) {
		used = 0;
		kind = mutate_context_or_ed(st, buf, buf_size, tmp, &used, cap);
	}
	if (kind <= 0) {
		free(tmp);
		free(fixed);
		return unchanged(st, buf, buf_size, out_buf, max_size);
	}
	wrong = (next_rand(st) % 8) == 0;
	if (!rewrite_headers(st, tmp, used, fixed, &fixed_used, cap + 512, wrong)) {
		free(tmp);
		free(fixed);
		return unchanged(st, buf, buf_size, out_buf, max_size);
	}
	if (fixed_used > max_size) {
		free(tmp);
		free(fixed);
		return unchanged(st, buf, buf_size, out_buf, max_size);
	}
	if (!ensure_cap(st, fixed_used == 0 ? 1 : fixed_used)) {
		free(tmp);
		free(fixed);
		return unchanged(st, buf, buf_size, out_buf, max_size);
	}
	if (fixed_used > 0)
		memcpy(st->out, fixed, fixed_used);
	free(tmp);
	free(fixed);
	*out_buf = st->out;
	return fixed_used;
}
