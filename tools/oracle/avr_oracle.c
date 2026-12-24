/*
 * avr_oracle: single-step AVR oracle on simavr 1.6 for holodec's differential
 * tests (oracle plan, section 2, decisions 2-5).
 *
 * Protocol: JSON lines on stdin, one flat request object per line. Responses are
 * buffered in memory and written only when {"op":"flush"} arrives, followed by
 * {"op":"flushed","n":K}. The client writes a whole batch before it reads, so
 * neither side can block on a full pipe.
 *
 *   {"op":"init","mcu":"atmega328p"}
 *     -> {"ok":true,"mcu":..,"flashend":..,"ramend":..,"ioend":..,"ramstart":..,
 *         "pc_bytes":..,"rampz_addr":..,"eind_addr":..,"hooked_io":[..]}
 *   {"op":"step","id":N,"pc":..,"regs":"<64 hex>","sreg":..,"sp":..,"rampz":..,
 *    "eind":..,"flash":[{"addr":..,"hex":".."}],"data":[{"addr":..,"hex":".."}]}
 *     -> {"id":N,"pc":..,"regs":..,"sreg":..,"sp":..,"rampz":..,"eind":..,
 *         "data":[..],"other_writes":[{"addr":..,"val":..}],"state":"..",
 *         "cycles":..,"log":[..]}
 *   {"op":"flush"}, {"op":"quit"}
 *
 * rampz and eind are required on devices that have them. Pointer and stack
 * accesses to hooked I/O addresses are refused, like those outside memory.
 *
 * Every bad request gets {"id":N,"error":".."} (no "id" if none was read; init
 * errors carry "ok":false), never a crash. Numbers are decimal, `pc` is a byte
 * address, hex is lower case.
 *
 * stdout belongs to the protocol. simavr's default logger and a few printf()s
 * write to stdout, so the protocol gets a dup of fd 1 and fd 1 becomes stderr.
 * Our logger replaces simavr's: its messages go to stderr and, during a step,
 * into the response's `log`.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sim_avr.h>
#include <sim_core.h>
#include <avr_flash.h>

#define MAX_WINDOWS     64
#define MAX_LOG_ENTRIES 32
#define MAX_LOG_TEXT    1024

// --- growable byte buffer ------------------------------------------------------

typedef struct {
	char * p;
	size_t len, cap;
} buf_t;

static void buf_reserve(buf_t * b, size_t extra)
{
	if (b->len + extra <= b->cap)
		return;
	size_t cap = b->cap ? b->cap : 4096;
	while (cap < b->len + extra)
		cap *= 2;
	char * p = realloc(b->p, cap);
	if (!p) {
		fprintf(stderr, "avr_oracle: out of memory\n");
		exit(1);
	}
	b->p = p;
	b->cap = cap;
}

static void buf_add(buf_t * b, const char * s, size_t n)
{
	buf_reserve(b, n);
	memcpy(b->p + b->len, s, n);
	b->len += n;
}

static void buf_str(buf_t * b, const char * s) { buf_add(b, s, strlen(s)); }
static void buf_ch(buf_t * b, char c) { buf_add(b, &c, 1); }

static void buf_int(buf_t * b, long long v)
{
	char t[32];
	int n = snprintf(t, sizeof t, "%lld", v);
	buf_add(b, t, (size_t)n);
}

static void buf_hex(buf_t * b, const uint8_t * bytes, size_t n)
{
	static const char digits[] = "0123456789abcdef";
	buf_reserve(b, 2 * n);
	for (size_t i = 0; i < n; i++) {
		b->p[b->len++] = digits[bytes[i] >> 4];
		b->p[b->len++] = digits[bytes[i] & 0xF];
	}
}

static void buf_json_string(buf_t * b, const char * s, size_t n)
{
	static const char digits[] = "0123456789abcdef";
	buf_ch(b, '"');
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == '"' || c == '\\') {
			buf_ch(b, '\\');
			buf_ch(b, (char)c);
		} else if (c < 0x20 || c == 0x7F) {
			char t[6] = {'\\', 'u', '0', '0', digits[c >> 4], digits[c & 0xF]};
			buf_add(b, t, 6);
		} else
			buf_ch(b, (char)c);
	}
	buf_ch(b, '"');
}

// --- global state --------------------------------------------------------------

static avr_t * avr;          // current device, NULL before the first good init
static int proto_fd = -1;    // the real stdout
static buf_t out;            // responses since the last flush
static long long n_out;      // their count
static uint8_t * snapshot;   // data[] before the step, for other_writes
static unsigned long long stale_cycles; // test knob, see main()
static int stdout_noise;                // test knob, see main()

// The current step's log: comma-separated JSON strings, ready to paste.
static int in_step;
static buf_t log_json;
static int log_count, log_dropped;

// Keeps the first MAX_LOG_ENTRIES messages; a later one adds a single marker.
static void log_add(const char * s, size_t n)
{
	if (log_dropped)
		return;
	if (log_count == MAX_LOG_ENTRIES) {
		log_dropped = 1;
		s = "(further log entries dropped)";
		n = strlen(s);
	}
	if (n > MAX_LOG_TEXT)
		n = MAX_LOG_TEXT;
	if (log_count++)
		buf_ch(&log_json, ',');
	buf_json_string(&log_json, s, n);
}

// Drops ANSI colour sequences (simavr wraps errors in them) and trailing
// whitespace, in place. Returns the new length.
static size_t clean_text(char * s, size_t n)
{
	size_t w = 0;
	for (size_t i = 0; i < n; i++) {
		if (s[i] == '\033' && i + 1 < n && s[i + 1] == '[') {
			i += 2;
			while (i < n && !(s[i] >= '@' && s[i] <= '~'))
				i++;
			continue;
		}
		s[w++] = s[i];
	}
	while (w > 0 && (s[w - 1] == '\n' || s[w - 1] == '\r' || s[w - 1] == ' ' || s[w - 1] == '\t'))
		w--;
	return w;
}

// Replaces simavr's std_logger: everything goes to stderr, and during a step also
// into the response's log. Outside a step, trace and debug chatter (init, reset)
// is dropped.
static void oracle_logger(avr_t * a, const int level, const char * format, va_list ap)
{
	(void)a;
	if (!in_step && level > LOG_WARNING)
		return;
	char text[MAX_LOG_TEXT + 1];
	int n = vsnprintf(text, sizeof text, format, ap);
	if (n < 0)
		return;
	size_t len = (size_t)n < sizeof text ? (size_t)n : sizeof text - 1;
	len = clean_text(text, len);
	fprintf(stderr, "simavr: %.*s\n", (int)len, text);
	if (in_step)
		log_add(text, len);
}

static void write_all(int fd, const char * p, size_t n)
{
	while (n > 0) {
		ssize_t w = write(fd, p, n);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			fprintf(stderr, "avr_oracle: writing responses failed: %s\n", strerror(errno));
			exit(1);
		}
		p += w;
		n -= (size_t)w;
	}
}

static void send_buffered(void)
{
	write_all(proto_fd, out.p, out.len);
	out.len = 0;
	n_out = 0;
	fflush(stdout); // library printf()s, now on stderr
	fflush(stderr);
}

// --- JSON subset parser --------------------------------------------------------
//
// Requests are flat objects. Values: integers, strings, booleans, null, arrays of
// {"addr":int,"hex":string} objects; anything else is skipped generically, so a
// request kind added later (call) only needs its keys handled here.

typedef struct {
	long long addr;
	size_t off, len; // bytes in req.bytes
} window_t;

typedef struct {
	char op[16];
	int has_id;
	long long id;
	char mcu[64];
	int has_mcu;
	long long pc, sreg, sp, rampz, eind;
	unsigned has; // HAS_* bits
	uint8_t regs[32];
	window_t flash[MAX_WINDOWS], data[MAX_WINDOWS];
	int n_flash, n_data;
	buf_t bytes; // window contents
	buf_t str;   // scratch for string values
} request_t;

enum { HAS_PC = 1, HAS_SREG = 2, HAS_SP = 4, HAS_RAMPZ = 8, HAS_EIND = 16, HAS_REGS = 32 };

typedef struct {
	const char * p, * start, * end;
	char err[160];
} parser_t;

static int fail(parser_t * ps, const char * what)
{
	if (!ps->err[0])
		snprintf(ps->err, sizeof ps->err, "bad json at column %d: %s", (int)(ps->p - ps->start) + 1, what);
	return 0;
}

static void skip_ws(parser_t * ps)
{
	while (ps->p < ps->end && (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\r' || *ps->p == '\n'))
		ps->p++;
}

static int eat(parser_t * ps, char c)
{
	skip_ws(ps);
	if (ps->p < ps->end && *ps->p == c) {
		ps->p++;
		return 1;
	}
	return 0;
}

static int hex_digit(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static void utf8_add(buf_t * b, unsigned u)
{
	if (u < 0x80)
		buf_ch(b, (char)u);
	else if (u < 0x800) {
		buf_ch(b, (char)(0xC0 | (u >> 6)));
		buf_ch(b, (char)(0x80 | (u & 0x3F)));
	} else {
		buf_ch(b, (char)(0xE0 | (u >> 12)));
		buf_ch(b, (char)(0x80 | ((u >> 6) & 0x3F)));
		buf_ch(b, (char)(0x80 | (u & 0x3F)));
	}
}

// Decodes a string into `b` (replacing its contents), NUL-terminated.
static int parse_string(parser_t * ps, buf_t * b)
{
	b->len = 0;
	if (!eat(ps, '"'))
		return fail(ps, "expected a string");
	for (;;) {
		if (ps->p >= ps->end)
			return fail(ps, "unterminated string");
		char c = *ps->p++;
		if (c == '"')
			break;
		if ((unsigned char)c < 0x20)
			return fail(ps, "control character in string");
		if (c != '\\') {
			buf_ch(b, c);
			continue;
		}
		if (ps->p >= ps->end)
			return fail(ps, "unterminated string");
		c = *ps->p++;
		switch (c) {
			case '"': case '\\': case '/': buf_ch(b, c); break;
			case 'b': buf_ch(b, '\b'); break;
			case 'f': buf_ch(b, '\f'); break;
			case 'n': buf_ch(b, '\n'); break;
			case 'r': buf_ch(b, '\r'); break;
			case 't': buf_ch(b, '\t'); break;
			case 'u': {
				if (ps->end - ps->p < 4)
					return fail(ps, "short \\u escape");
				unsigned u = 0;
				for (int i = 0; i < 4; i++) {
					int d = hex_digit(*ps->p++);
					if (d < 0)
						return fail(ps, "bad \\u escape");
					u = u << 4 | (unsigned)d;
				}
				// No request needs a NUL, and it would cut the C string short.
				if (u == 0)
					return fail(ps, "NUL (\\u0000) in string");
				utf8_add(b, u);
			}	break;
			default:
				return fail(ps, "bad escape");
		}
	}
	buf_ch(b, 0);
	b->len--;
	return 1;
}

static int parse_int(parser_t * ps, long long * v)
{
	skip_ws(ps);
	const char * s = ps->p;
	int neg = 0;
	if (ps->p < ps->end && *ps->p == '-') {
		neg = 1;
		ps->p++;
	}
	if (ps->p >= ps->end || *ps->p < '0' || *ps->p > '9')
		return fail(ps, "expected an integer");
	long long x = 0;
	while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') {
		if (x > (1LL << 40)) // far beyond any address; keeps x from overflowing
			return fail(ps, "integer out of range");
		x = x * 10 + (*ps->p++ - '0');
	}
	if (ps->p < ps->end && (*ps->p == '.' || *ps->p == 'e' || *ps->p == 'E')) {
		ps->p = s;
		return fail(ps, "expected an integer, not a fraction");
	}
	*v = neg ? -x : x;
	return 1;
}

static int match_word(parser_t * ps, const char * w)
{
	size_t n = strlen(w);
	if ((size_t)(ps->end - ps->p) >= n && !memcmp(ps->p, w, n)) {
		ps->p += n;
		return 1;
	}
	return 0;
}

static int digits(parser_t * ps)
{
	const char * s = ps->p;
	while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9')
		ps->p++;
	return ps->p > s;
}

// Any JSON number: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
static int skip_number(parser_t * ps)
{
	if (ps->p < ps->end && *ps->p == '-')
		ps->p++;
	if (ps->p < ps->end && *ps->p == '0')
		ps->p++;
	else if (!digits(ps))
		return fail(ps, "bad number");
	if (ps->p < ps->end && *ps->p == '.') {
		ps->p++;
		if (!digits(ps))
			return fail(ps, "bad number");
	}
	if (ps->p < ps->end && (*ps->p == 'e' || *ps->p == 'E')) {
		ps->p++;
		if (ps->p < ps->end && (*ps->p == '+' || *ps->p == '-'))
			ps->p++;
		if (!digits(ps))
			return fail(ps, "bad number");
	}
	return 1;
}

static int skip_value(parser_t * ps, int depth)
{
	if (depth > 16)
		return fail(ps, "nested too deeply");
	skip_ws(ps);
	if (ps->p >= ps->end)
		return fail(ps, "expected a value");
	char c = *ps->p;
	if (c == '"') {
		buf_t tmp = {0};
		int ok = parse_string(ps, &tmp);
		free(tmp.p);
		return ok;
	}
	if (c == '-' || (c >= '0' && c <= '9'))
		return skip_number(ps);
	if (match_word(ps, "true") || match_word(ps, "false") || match_word(ps, "null"))
		return 1;
	if (c == '[' || c == '{') {
		char close = c == '[' ? ']' : '}';
		ps->p++;
		if (eat(ps, close))
			return 1;
		do {
			if (c == '{') {
				buf_t tmp = {0};
				int ok = parse_string(ps, &tmp);
				free(tmp.p);
				if (!ok || !eat(ps, ':'))
					return fail(ps, "expected a key");
			}
			if (!skip_value(ps, depth + 1))
				return 0;
		} while (eat(ps, ','));
		if (!eat(ps, close))
			return fail(ps, c == '[' ? "expected ',' or ']'" : "expected ',' or '}'");
		return 1;
	}
	return fail(ps, "unexpected character");
}

// [{"addr":int,"hex":string}, ...]
static int parse_windows(parser_t * ps, request_t * r, window_t * ws, int * count)
{
	*count = 0;
	if (!eat(ps, '['))
		return fail(ps, "expected an array of windows");
	if (eat(ps, ']'))
		return 1;
	buf_t key = {0};
	int ok = 0;
	do {
		if (*count >= MAX_WINDOWS) {
			fail(ps, "too many windows");
			goto done;
		}
		window_t * w = &ws[*count];
		int has_addr = 0, has_hex = 0;
		if (!eat(ps, '{')) {
			fail(ps, "expected a window object");
			goto done;
		}
		if (!eat(ps, '}')) {
			do {
				if (!parse_string(ps, &key) || !eat(ps, ':')) {
					fail(ps, "expected a key");
					goto done;
				}
				if (!strcmp(key.p, "addr")) {
					if (!parse_int(ps, &w->addr))
						goto done;
					has_addr = 1;
				} else if (!strcmp(key.p, "hex")) {
					if (!parse_string(ps, &r->str))
						goto done;
					if (r->str.len % 2) {
						fail(ps, "odd number of hex digits");
						goto done;
					}
					w->off = r->bytes.len;
					w->len = r->str.len / 2;
					buf_reserve(&r->bytes, w->len);
					for (size_t i = 0; i < w->len; i++) {
						int hi = hex_digit(r->str.p[2 * i]), lo = hex_digit(r->str.p[2 * i + 1]);
						if (hi < 0 || lo < 0) {
							fail(ps, "bad hex digit");
							goto done;
						}
						r->bytes.p[r->bytes.len++] = (char)(hi << 4 | lo);
					}
					has_hex = 1;
				} else if (!skip_value(ps, 1))
					goto done;
			} while (eat(ps, ','));
			if (!eat(ps, '}')) {
				fail(ps, "expected ',' or '}'");
				goto done;
			}
		}
		if (!has_addr || !has_hex) {
			fail(ps, "a window needs addr and hex");
			goto done;
		}
		(*count)++;
	} while (eat(ps, ','));
	if (!eat(ps, ']')) {
		fail(ps, "expected ',' or ']'");
		goto done;
	}
	ok = 1;
done:
	free(key.p);
	return ok;
}

static int parse_request(parser_t * ps, request_t * r)
{
	r->op[0] = 0;
	r->has_id = r->has_mcu = 0;
	r->has = 0;
	r->n_flash = r->n_data = 0;
	r->bytes.len = 0;

	buf_t key = {0};
	int ok = 0;
	if (!eat(ps, '{')) {
		fail(ps, "expected an object");
		goto done;
	}
	if (!eat(ps, '}')) {
		do {
			if (!parse_string(ps, &key) || !eat(ps, ':')) {
				fail(ps, "expected a key");
				goto done;
			}
			const char * k = key.p;
			long long v;
			if (!strcmp(k, "op") || !strcmp(k, "mcu")) {
				if (!parse_string(ps, &r->str))
					goto done;
				int is_op = k[0] == 'o';
				size_t cap = is_op ? sizeof r->op : sizeof r->mcu;
				if (r->str.len >= cap) {
					fail(ps, is_op ? "op too long" : "mcu name too long");
					goto done;
				}
				memcpy(is_op ? r->op : r->mcu, r->str.p, r->str.len + 1);
				if (!is_op)
					r->has_mcu = 1;
			} else if (!strcmp(k, "id")) {
				if (!parse_int(ps, &r->id))
					goto done;
				r->has_id = 1;
			} else if (!strcmp(k, "regs")) {
				if (!parse_string(ps, &r->str))
					goto done;
				if (r->str.len != 64) {
					fail(ps, "regs must be 64 hex digits");
					goto done;
				}
				for (int i = 0; i < 32; i++) {
					int hi = hex_digit(r->str.p[2 * i]), lo = hex_digit(r->str.p[2 * i + 1]);
					if (hi < 0 || lo < 0) {
						fail(ps, "bad hex digit in regs");
						goto done;
					}
					r->regs[i] = (uint8_t)(hi << 4 | lo);
				}
				r->has |= HAS_REGS;
			} else if (!strcmp(k, "flash")) {
				if (!parse_windows(ps, r, r->flash, &r->n_flash))
					goto done;
			} else if (!strcmp(k, "data")) {
				if (!parse_windows(ps, r, r->data, &r->n_data))
					goto done;
			} else {
				static const struct { const char * name; unsigned bit; size_t off; } ints[] = {
					{"pc", HAS_PC, offsetof(request_t, pc)},
					{"sreg", HAS_SREG, offsetof(request_t, sreg)},
					{"sp", HAS_SP, offsetof(request_t, sp)},
					{"rampz", HAS_RAMPZ, offsetof(request_t, rampz)},
					{"eind", HAS_EIND, offsetof(request_t, eind)},
				};
				size_t i;
				for (i = 0; i < sizeof ints / sizeof ints[0]; i++)
					if (!strcmp(k, ints[i].name))
						break;
				if (i < sizeof ints / sizeof ints[0]) {
					if (!parse_int(ps, &v))
						goto done;
					*(long long *)((char *)r + ints[i].off) = v;
					r->has |= ints[i].bit;
				} else if (!skip_value(ps, 1))
					goto done;
			}
		} while (eat(ps, ','));
		if (!eat(ps, '}')) {
			fail(ps, "expected ',' or '}'");
			goto done;
		}
	}
	skip_ws(ps);
	if (ps->p != ps->end) {
		fail(ps, "trailing characters after the object");
		goto done;
	}
	ok = 1;
done:
	free(key.p);
	return ok;
}

// --- responses -----------------------------------------------------------------

static void respond_error(const request_t * r, int is_init, const char * fmt, ...)
{
	char msg[256];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(msg, sizeof msg, fmt, ap);
	va_end(ap);
	buf_ch(&out, '{');
	if (r->has_id) {
		buf_str(&out, "\"id\":");
		buf_int(&out, r->id);
		buf_ch(&out, ',');
	}
	if (is_init)
		buf_str(&out, "\"ok\":false,");
	buf_str(&out, "\"error\":");
	buf_json_string(&out, msg, strlen(msg));
	buf_str(&out, "}\n");
	n_out++;
}

static const char * state_name(int s)
{
	switch (s) {
		case cpu_Limbo: return "limbo";
		case cpu_Stopped: return "stopped";
		case cpu_Running: return "running";
		case cpu_Sleeping: return "sleeping";
		case cpu_Step: return "step";
		case cpu_StepDone: return "step_done";
		case cpu_Done: return "done";
		case cpu_Crashed: return "crashed";
	}
	return "unknown";
}

// An I/O address counts as hooked if simavr calls back on a read or a write
// (shared I/O is a write callback too, the muxer) or raises an IRQ for it.
static int is_hooked(const avr_t * a, int io)
{
	return a->io[io].r.c || a->io[io].w.c || a->io[io].irq;
}

// --- init ----------------------------------------------------------------------

static void do_init(request_t * r)
{
	if (!r->has_mcu) {
		respond_error(r, 1, "init needs mcu");
		return;
	}
	avr_t * a = avr_make_mcu_by_name(r->mcu);
	if (!a) {
		respond_error(r, 1, "unknown mcu %s", r->mcu);
		return;
	}
	avr_init(a);
	if (a->ioend < 0x5F || a->ramend <= a->ioend || a->flashend < 2 ||
			(a->address_size != 2 && a->address_size != 3)) {
		respond_error(r, 1, "mcu %s has unsupported bounds", r->mcu);
		avr_terminate(a);
		free(a);
		return;
	}
	// The new device replaces the old one only once it is ready, so a failed init
	// leaves the previous device in place. Each device made leaks about 6 KB inside
	// libsimavr (avr_terminate does not free its IRQ allocations); that is known.
	if (avr) {
		avr_terminate(avr);
		free(avr);
	}
	avr = a;
	free(snapshot);
	snapshot = malloc((size_t)avr->ramend + 1);
	if (!snapshot)
		exit(1);
	if (stale_cycles)
		avr->run_cycle_count = stale_cycles;

	buf_str(&out, "{\"ok\":true,\"mcu\":");
	buf_json_string(&out, r->mcu, strlen(r->mcu));
	buf_str(&out, ",\"flashend\":");
	buf_int(&out, avr->flashend);
	buf_str(&out, ",\"ramend\":");
	buf_int(&out, avr->ramend);
	buf_str(&out, ",\"ioend\":");
	buf_int(&out, avr->ioend);
	buf_str(&out, ",\"ramstart\":");
	buf_int(&out, avr->ioend + 1);
	buf_str(&out, ",\"pc_bytes\":");
	buf_int(&out, avr->address_size);
	buf_str(&out, ",\"rampz_addr\":");
	buf_int(&out, avr->rampz);
	buf_str(&out, ",\"eind_addr\":");
	buf_int(&out, avr->eind);
	buf_str(&out, ",\"hooked_io\":[");
	int first = 1;
	for (int io = 0; io < MAX_IOs; io++) {
		if (!is_hooked(avr, io))
			continue;
		if (!first)
			buf_ch(&out, ',');
		first = 0;
		buf_int(&out, AVR_IO_TO_DATA(io));
	}
	buf_str(&out, "]}\n");
	n_out++;
}

// --- step ----------------------------------------------------------------------

static uint16_t rd16(const avr_t * a, int lo)
{
	return (uint16_t)(a->data[lo] | a->data[lo + 1] << 8);
}

static uint16_t flash16(const avr_t * a, uint32_t addr)
{
	return (uint16_t)(a->flash[addr] | a->flash[addr + 1] << 8);
}

static const avr_flash_t * flash_module(const avr_t * a)
{
	for (avr_io_t * p = a->io_port; p; p = p->next)
		if (p->kind && !strcmp(p->kind, "flash"))
			return (const avr_flash_t *)p;
	return NULL;
}

// simavr checks neither LPM/ELPM addresses against the flash size nor, after it
// has logged a bad data address, the access itself, so such a step would read or
// write outside its buffers. This finds those cases before the step from the
// opcode and the state; it returns an error message or NULL.
static const char * risky_access(const avr_t * a, char * msg, size_t cap)
{
	uint32_t pc = a->pc;
	uint16_t op = flash16(a, pc);
	uint16_t sp = rd16(a, R_SPL);
	int as = a->address_size;
	long data_lo = 0, data_n = 0; // data range touched, 16-bit wrapped per byte
	int computed = 1;             // the address comes from a pointer or SP

	if (op == 0x95C8 || (op & 0xFE0E) == 0x9004 || op == 0x95D8 || (op & 0xFE0E) == 0x9006) {
		int ext = op == 0x95D8 || (op & 0xFE0E) == 0x9006;
		uint32_t z = rd16(a, R_ZL);
		if (ext) // without RAMPZ simavr uses data[0], i.e. r0
			z |= (uint32_t)a->data[a->rampz] << 16;
		if (z > a->flashend) {
			snprintf(msg, cap, "%s address 0x%x outside flash", ext ? "elpm" : "lpm", z);
			return msg;
		}
		return NULL;
	}
	if ((op & 0xFC00) == 0x9000) {
		int lo = op & 0xF, store = op & 0x200;
		int ptr = -1;
		switch (lo) {
			case 0x0: // lds/sts k
				data_lo = flash16(a, pc + 2);
				data_n = 1;
				computed = 0;
				break;
			case 0x1: case 0x2: ptr = R_ZL; break;
			case 0x9: case 0xA: ptr = R_YL; break;
			case 0xC: case 0xD: case 0xE: ptr = R_XL; break;
			case 0xF: // push/pop
				data_lo = store ? sp : (uint16_t)(sp + 1);
				data_n = 1;
				break;
		}
		if (ptr >= 0) {
			uint16_t p = rd16(a, ptr);
			data_lo = (lo & 3) == 2 ? (uint16_t)(p - 1) : p;
			data_n = 1;
		}
	} else if ((op & 0xD000) == 0x8000) { // ldd/std Y+q, Z+q
		int q = ((op >> 8) & 0x20) | ((op >> 7) & 0x18) | (op & 7);
		data_lo = (uint16_t)(rd16(a, op & 8 ? R_YL : R_ZL) + q);
		data_n = 1;
	} else if ((op & 0xFE0E) == 0x940E || (op & 0xF000) == 0xD000 || op == 0x9509 || op == 0x9519) {
		data_lo = (uint16_t)(sp - as + 1); // call, rcall, icall, eicall
		data_n = as;
	} else if (op == 0x9508 || op == 0x9518) { // ret, reti
		data_lo = (uint16_t)(sp + 1);
		data_n = as;
	} else if (op == 0x95E8) { // spm
		const avr_flash_t * f = flash_module(a);
		if (f && avr_regbit_get((avr_t *)a, f->selfprgen)) {
			snprintf(msg, cap, "spm with SPMEN set is not supported");
			return msg;
		}
	}
	for (long i = 0; i < data_n; i++) {
		uint16_t addr = (uint16_t)(data_lo + i);
		if (addr > a->ramend) {
			snprintf(msg, cap, "data address 0x%x outside ram (ramend 0x%x)", addr, a->ramend);
			return msg;
		}
		// A pointer or stack access to a hooked I/O address would run peripheral
		// callbacks and change module state outside data[] (UART FIFOs, timers,
		// the watchdog), which later steps would inherit. Registers and unhooked
		// I/O stay allowed. Constant-address I/O instructions (in, out, sbi, cbi,
		// lds, sts) show their address in the opcode; the client excludes the
		// hooked ones itself (plan decision 10).
		if (computed && addr >= 0x20 && AVR_DATA_TO_IO(addr) < MAX_IOs && is_hooked(a, AVR_DATA_TO_IO(addr))) {
			snprintf(msg, cap, "pointer or stack access to hooked i/o 0x%x", addr);
			return msg;
		}
	}
	return NULL;
}

static int in_windows(const request_t * r, long addr)
{
	for (int i = 0; i < r->n_data; i++)
		if (addr >= r->data[i].addr && addr < r->data[i].addr + (long)r->data[i].len)
			return 1;
	return 0;
}

static void do_step(request_t * r)
{
	if (!r->has_id) {
		respond_error(r, 0, "step needs id");
		return;
	}
	if (!avr) {
		respond_error(r, 0, "no device: send init first");
		return;
	}
	const unsigned need = HAS_PC | HAS_SREG | HAS_SP | HAS_REGS;
	if ((r->has & need) != need) {
		respond_error(r, 0, "step needs pc, regs, sreg and sp");
		return;
	}
	// Required where the device has them, so no value lingers from an earlier step.
	if ((avr->rampz && !(r->has & HAS_RAMPZ)) || (avr->eind && !(r->has & HAS_EIND))) {
		respond_error(r, 0, "step needs rampz and eind on this device");
		return;
	}
	// pc + 3 is the last byte a two-word instruction (or a skip's look-ahead) reads;
	// simavr's flash buffer is flashend + 4 bytes and it stops at pc >= flashend.
	if (r->pc < 0 || r->pc & 1 || r->pc >= (long long)avr->flashend) {
		respond_error(r, 0, "pc %lld outside flash or odd", r->pc);
		return;
	}
	if (r->sreg < 0 || r->sreg > 0xFF || r->sp < 0 || r->sp > 0xFFFF ||
			(r->has & HAS_RAMPZ && (r->rampz < 0 || r->rampz > 0xFF)) ||
			(r->has & HAS_EIND && (r->eind < 0 || r->eind > 0xFF))) {
		respond_error(r, 0, "sreg, sp, rampz or eind out of range");
		return;
	}
	for (int i = 0; i < r->n_flash; i++) {
		const window_t * w = &r->flash[i];
		if (w->addr < 0 || w->addr + (long long)w->len > (long long)avr->flashend + 1) {
			respond_error(r, 0, "flash window at %lld (%zu bytes) outside flash", w->addr, w->len);
			return;
		}
	}
	for (int i = 0; i < r->n_data; i++) {
		const window_t * w = &r->data[i];
		if (w->addr < 0 || w->addr + (long long)w->len > (long long)avr->ramend + 1) {
			respond_error(r, 0, "data window at %lld (%zu bytes) outside data", w->addr, w->len);
			return;
		}
	}

	// 1. Registers, SP, SREG (both the split copy the core uses and data[0x5F]),
	//    RAMPZ/EIND. interrupt_state is cleared, since sreg[] is written directly.
	memcpy(avr->data, r->regs, 32);
	avr->data[R_SPL] = (uint8_t)r->sp;
	avr->data[R_SPH] = (uint8_t)(r->sp >> 8);
	for (int i = 0; i < 8; i++)
		avr->sreg[i] = (r->sreg >> i) & 1;
	avr->data[R_SREG] = (uint8_t)r->sreg;
	avr->interrupt_state = 0;
	if (avr->rampz)
		avr->data[avr->rampz] = (uint8_t)r->rampz;
	if (avr->eind)
		avr->data[avr->eind] = (uint8_t)r->eind;

	// 2. Windows, written straight into memory: no I/O callbacks, so no peripheral
	//    side effects. A window that covers a register wins over the fields above;
	//    one that covers SREG is split into sreg[] again.
	for (int i = 0; i < r->n_flash; i++)
		memcpy(avr->flash + r->flash[i].addr, r->bytes.p + r->flash[i].off, r->flash[i].len);
	for (int i = 0; i < r->n_data; i++)
		memcpy(avr->data + r->data[i].addr, r->bytes.p + r->data[i].off, r->data[i].len);
	if (in_windows(r, R_SREG))
		for (int i = 0; i < 8; i++)
			avr->sreg[i] = (avr->data[R_SREG] >> i) & 1;

	// 3. Run state. run_cycle_count = 0 keeps avr_run_one from running further
	//    instructions in its run_one_again loop.
	avr->state = cpu_Running;
	avr->run_cycle_count = 0;
	avr->pc = (avr_flashaddr_t)r->pc;

	char msg[160];
	const char * risk = risky_access(avr, msg, sizeof msg);
	if (risk) {
		respond_error(r, 0, "%s", risk);
		return;
	}

	// 4. Snapshot, 5. one instruction.
	memcpy(snapshot, avr->data, (size_t)avr->ramend + 1);
	avr_cycle_count_t cycle0 = avr->cycle;
	log_json.len = 0;
	log_count = log_dropped = 0;
	in_step = 1;
	if (stdout_noise)
		printf("avr_oracle: test noise on stdout\n");
	avr->pc = avr_run_one(avr);
	in_step = 0;
	if (stale_cycles)
		avr->run_cycle_count = stale_cycles;

	// 6. Dump. data[0x5F] is stale until rebuilt from sreg[].
	uint8_t sreg;
	READ_SREG_INTO(avr, sreg);
	avr->data[R_SREG] = sreg;

	buf_str(&out, "{\"id\":");
	buf_int(&out, r->id);
	buf_str(&out, ",\"pc\":");
	buf_int(&out, avr->pc);
	buf_str(&out, ",\"regs\":\"");
	buf_hex(&out, avr->data, 32);
	buf_str(&out, "\",\"sreg\":");
	buf_int(&out, sreg);
	buf_str(&out, ",\"sp\":");
	buf_int(&out, rd16(avr, R_SPL));
	buf_str(&out, ",\"rampz\":");
	buf_int(&out, avr->rampz ? avr->data[avr->rampz] : 0);
	buf_str(&out, ",\"eind\":");
	buf_int(&out, avr->eind ? avr->data[avr->eind] : 0);
	buf_str(&out, ",\"data\":[");
	for (int i = 0; i < r->n_data; i++) {
		if (i)
			buf_ch(&out, ',');
		buf_str(&out, "{\"addr\":");
		buf_int(&out, r->data[i].addr);
		buf_str(&out, ",\"hex\":\"");
		buf_hex(&out, avr->data + r->data[i].addr, r->data[i].len);
		buf_str(&out, "\"}");
	}
	// Changes outside the windows, from the first I/O address on. SP, SREG, RAMPZ
	// and EIND are reported as fields; the registers are in regs.
	buf_str(&out, "],\"other_writes\":[");
	int first = 1;
	for (long addr = 0x20; addr <= avr->ramend; addr++) {
		if (avr->data[addr] == snapshot[addr])
			continue;
		if (addr == R_SPL || addr == R_SPH || addr == R_SREG)
			continue;
		if ((avr->rampz && addr == avr->rampz) || (avr->eind && addr == avr->eind))
			continue;
		if (in_windows(r, addr))
			continue;
		if (!first)
			buf_ch(&out, ',');
		first = 0;
		buf_str(&out, "{\"addr\":");
		buf_int(&out, addr);
		buf_str(&out, ",\"val\":");
		buf_int(&out, avr->data[addr]);
		buf_ch(&out, '}');
	}
	buf_str(&out, "],\"state\":\"");
	buf_str(&out, state_name(avr->state));
	buf_str(&out, "\",\"cycles\":");
	buf_int(&out, (long long)(avr->cycle - cycle0));
	buf_str(&out, ",\"log\":[");
	buf_add(&out, log_json.p ? log_json.p : "", log_json.len);
	buf_str(&out, "]}\n");
	n_out++;
}

// --- main loop -----------------------------------------------------------------

int main(void)
{
	signal(SIGPIPE, SIG_IGN);

	// The protocol keeps the real stdout; library printf()s go to stderr.
	proto_fd = dup(1);
	if (proto_fd < 0 || dup2(2, 1) < 0) {
		fprintf(stderr, "avr_oracle: cannot redirect stdout: %s\n", strerror(errno));
		return 1;
	}
	avr_global_logger_set(oracle_logger);

	// Test knob for selftest.sh: leave this many cycles in run_cycle_count after
	// init and every step, as a simavr run would, so the per-step reset is
	// exercised.
	const char * stale = getenv("AVR_ORACLE_STALE_RUN_CYCLES");
	if (stale)
		stale_cycles = strtoull(stale, NULL, 10);
	// Test knob for selftest.sh: printf() to stdout during every step, as a
	// library message would, so the stdout protection is exercised.
	stdout_noise = getenv("AVR_ORACLE_STDOUT_NOISE") != NULL;

	request_t req;
	memset(&req, 0, sizeof req);
	char * line = NULL;
	size_t line_cap = 0;
	ssize_t n;
	while ((n = getline(&line, &line_cap, stdin)) >= 0) {
		parser_t ps = {.p = line, .start = line, .end = line + n};
		skip_ws(&ps);
		if (ps.p == ps.end)
			continue; // blank line
		if (!parse_request(&ps, &req)) {
			respond_error(&req, 0, "%s", ps.err);
			continue;
		}
		if (!strcmp(req.op, "step"))
			do_step(&req);
		else if (!strcmp(req.op, "init"))
			do_init(&req);
		else if (!strcmp(req.op, "flush")) {
			char marker[64];
			snprintf(marker, sizeof marker, "{\"op\":\"flushed\",\"n\":%lld}\n", n_out);
			buf_str(&out, marker);
			send_buffered();
		} else if (!strcmp(req.op, "quit"))
			break;
		else if (!req.op[0])
			respond_error(&req, 0, "request without op");
		else
			respond_error(&req, 0, "unknown op %s", req.op);
	}
	// Responses not yet flushed (quit or end of input) are still written, without
	// a marker, for manual use.
	send_buffered();
	free(line);
	free(req.bytes.p);
	free(req.str.p);
	free(out.p);
	free(log_json.p);
	free(snapshot);
	if (avr) {
		avr_terminate(avr);
		free(avr);
	}
	return 0;
}
