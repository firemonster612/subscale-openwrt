/* User metrics printing, atomic file publication and internal metrics. */
/* After cmd/tailscale/cli, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/atomic_file.h"
#include "base/flag_integer.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/random.h"
#include "base/utf8.h"
#include "cli/cli.h"
#include "cli/cli_commands.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_out.h"
#include "cli/cli_scratch.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int cli_metrics_print(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    struct lc_response r;
    if (lc_get("/localapi/v0/usermetrics", &r))
        return 1;
    cli_out(r.body, r.len);
    return 0;
}
int cli_metrics(int argc, char **argv)
{
    if (argc)
        return cli_fail("tailscale metrics: unknown subcommand: %s", argv[0]);
    return cli_metrics_print(argc, argv);
}
int cli_metrics_write(int argc, char **argv)
{
    if (argc != 1)
        return cli_fail("usage: tailscale metrics write <path>");
    struct lc_response r;
    if (lc_get("/localapi/v0/usermetrics", &r))
        return 1;
    struct stat st;
    if (!stat(argv[0], &st) && !S_ISREG(st.st_mode))
        return cli_fail("%s already exists and is not a regular file", argv[0]);
    char temporary[4096], suffix[17];
    uint8_t bytes[8];
    random_bytes(bytes, sizeof bytes);
    hex_encode(suffix, bytes, sizeof bytes);
    if (fmt(temporary, sizeof temporary, "%s.tmp%s", argv[0], suffix) >= sizeof temporary)
        return cli_fail("path too long");
    struct atomic_file file;
    int fd = atomic_file_begin(&file, AT_FDCWD, argv[0], temporary, 0644, ATOMIC_FILE_EXCLUSIVE);
    if (fd < 0)
        return cli_fail("open %s: %s", temporary, go_errno_text(errno));
    if (write_all(fd, r.body, r.len) || fchmod(fd, 0644))
        atomic_file_abort(&file);
    else if (!atomic_file_commit(&file))
        return 0;
    return cli_fail("write %s: %s", argv[0], go_errno_text(errno));
}
enum {
    METRICS_WATCH_SLOTS = CLI_SCRATCH_MAX >= 512 * 1024 ? 4096 : 1024,
    METRICS_WATCH_NAMES = CLI_SCRATCH_MAX >= 512 * 1024 ? 256 * 1024 : 32 * 1024,
    METRICS_LINE_MAX = 64 * 1024
};
struct metric_value {
    int64_t value;
    const char *name;
};
struct metric_sample {
    int64_t delta, value;
    const char *name;
};
struct metrics_watch {
    struct metric_value last[METRICS_WATCH_SLOTS + 1];
    struct metric_sample samples[METRICS_WATCH_SLOTS];
    char names[METRICS_WATCH_NAMES];
    int warned;
};
_Static_assert(sizeof(struct metrics_watch) <= CLI_SCRATCH_MAX, "metrics watch scratch");

static struct metric_value *metric_slot(struct metrics_watch *watch, const char *name)
{
    size_t hash = 0;
    for (const char *p = name; *p; p++)
        hash = hash * 31 + (unsigned char)*p;
    for (size_t i = 0; i < METRICS_WATCH_SLOTS; i++) {
        struct metric_value *slot = &watch->last[(hash + i) % METRICS_WATCH_SLOTS];
        if (!slot->name || !strcmp(slot->name, name))
            return slot;
    }
    return &watch->last[METRICS_WATCH_SLOTS]; /* Empty sentinel for a miss in a full table. */
}

static int64_t metric_number(const char *text)
{
    int64_t value;
    const char *error = flag_integer_atoi(text, &value);
    if (!error)
        return value;
    if (strcmp(error, "value out of range") != 0)
        return 0;
    return *text == '-' ? INT64_MIN : INT64_MAX;
}

/* Unicode White_Space, as used by Go's strings.Fields. */
static int metric_space(uint32_t rune)
{
    static const uint16_t other[] = {0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000};
    if (rune >= 0x2000 && rune <= 0x200a)
        return 1;
    for (size_t i = 0; i < sizeof other / sizeof other[0]; i++)
        if (rune == other[i])
            return 1;
    return 0;
}

static void metric_normalize_space(char *p, const char *end)
{
    for (; p < end; p++) {
        if ((unsigned char)*p < 0x80)
            continue;
        uint32_t rune;
        unsigned width = utf8_decode((const uint8_t *)p, (size_t)(end - p), &rune);
        if (width > 1) {
            if (metric_space(rune))
                memset(p, ' ', width);
            p += width - 1;
        }
    }
}

static void metric_print_change(const struct metric_sample *change, size_t width)
{
    const char *name = change->name;
    size_t runes = 0;
    const unsigned char *p = (const unsigned char *)name;
    for (; *p; p++)
        runes += (*p & 0xc0) != 0x80;
    char delta[24];
    fmt(delta, sizeof delta, "%s%lld", change->delta >= 0 ? "+" : "", (long long)change->delta);
    cli_out(name, (size_t)((const char *)p - name));
    for (; runes < width; runes++)
        cli_out(LIT(" "));
    fd_printf_stdout(" %5s => %lld\n", delta, (long long)change->value);
}

static void metrics_scrape(struct metrics_watch *watch, struct lc_response *r)
{
    static const char space[] = " \t\r\v\f";
    size_t count = 0, width = 0, names_left = sizeof watch->names;
    char *next = r->body;
    char *body_end = r->body + r->len;
    metric_normalize_space(next, body_end);
    while (next < body_end) {
        size_t remaining = (size_t)(body_end - next);
        char *end = memchr(next, '\n', remaining);
        char *line = next;
        size_t len = end ? (size_t)(end - line) : remaining;
        if (len >= METRICS_LINE_MAX)
            break;
        next += len + (end != NULL);
        line[len] = 0;
        char *cursor;
        const char *name = strtok_r(line, space, &cursor);
        if (!name || *name == '#')
            continue;
        const char *number = strtok_r(NULL, space, &cursor);
        if (!number || strtok_r(NULL, space, &cursor))
            continue;
        size_t size = strlen(name);
        if (count == METRICS_WATCH_SLOTS || size >= names_left) {
            if (!watch->warned) {
                (void)write_all(2, LIT("metrics watch: extra series skipped\n"));
                watch->warned = 1;
            }
            break;
        }
        int64_t value = metric_number(number);
        struct metric_value *prev = metric_slot(watch, name);
        int64_t delta = prev->name ? (int64_t)((uint64_t)value - (uint64_t)prev->value) : 0;
        watch->samples[count++] = (struct metric_sample){delta, value, name};
        names_left -= size + 1;
        if (delta && size > width)
            width = size;
    }
    memset(watch->last, 0, sizeof watch->last);
    char *name_storage = watch->names;
    for (size_t i = 0; i < count; i++) {
        const struct metric_sample *sample = &watch->samples[i];
        if (sample->delta)
            metric_print_change(sample, width);
        struct metric_value *slot = metric_slot(watch, sample->name);
        *slot = (struct metric_value){sample->value, name_storage};
        size_t size = strlen(sample->name) + 1;
        memcpy(name_storage, sample->name, size);
        name_storage += size;
    }
    if (width)
        cli_out(LIT("\n"));
}

int cli_debug_metrics(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    struct lc_response r;
    if (lc_get("/localapi/v0/metrics", &r))
        return 1;
    if (!cli_flag_bool("watch", 0)) {
        cli_out(r.body, r.len);
        return 0;
    }
    struct metrics_watch *watch = cli_scratch_take();
    memset(watch->last, 0, sizeof watch->last);
    watch->warned = 0;
    do {
        metrics_scrape(watch, &r);
        sleep(1);
    } while (!lc_get("/localapi/v0/metrics", &r));
    cli_scratch_give();
    return 1;
}
