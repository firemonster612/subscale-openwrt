#define _GNU_SOURCE
/* Taildrop's IPN bus watcher and terminal display, after cmd/tailscale/cli/file.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "cli/cli_file_progress.h"
#include "base/fmt.h"
#include "base/utf8.h"
#include "cli/cli.h"
#include "cli/cli_file.h"
#include "cli/cli_file_status.h"
#include "cli/cli_frame.h"
#include "cli/cli_http.h"
#include "cli/cli_json.h"
#include "cli/cli_poll.h"
#include "cli/cli_watch.h"
#include "ipn/ipn_notify.h"
#include "proto/http1.h"
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#define CLEAR_LINE "\r\x1b[K"
#define SECOND INT64_C(1000000000)

struct cli_file_progress {
    const struct cli_file_target *target;
    const char *name;
    int64_t size, sent, previous;
    int64_t interval, repaint, warn, last, full_since;
    double fast, slow;
    int watch;
    struct http1 parser;
    size_t used;
    char line[CLI_WATCH_LINE_MAX];
};

static void format_iec(char *out, size_t cap, double value, const char *unit)
{
    const char *prefixes[] = {"", "Ki", "Mi", "Gi", "Ti"};
    unsigned i = 0;
    while (value >= 1024 && i < sizeof prefixes / sizeof *prefixes - 1) {
        value /= 1024;
        i++;
    }
    uint64_t hundredths = (uint64_t)nearbyint(value * 100);
    fmt(out, cap, "%llu.%02u%s%s", (unsigned long long)(hundredths / 100),
        (unsigned)(hundredths % 100), prefixes[i], unit);
}

static void paint_count(struct cli_file_progress *p, double rate)
{
    enum {
        NAME_WIDTH = 36
    };
    char name[NAME_WIDTH + 4], bytes[32], speed[32];
    size_t n = strlen(p->name);
    if (n > NAME_WIDTH) {
        size_t end = 0;
        uint32_t rune;
        while (end < NAME_WIDTH - 1) {
            unsigned width = utf8_decode((const uint8_t *)p->name + end, n - end, &rune);
            if (!width || end + width > NAME_WIDTH - 1)
                break;
            end += width;
        }
        memcpy(name, p->name, end);
        fmt_copy(name + end, sizeof name - end, "…");
    } else
        fmt_copy(name, sizeof name, p->name);
    format_iec(bytes, sizeof bytes, (double)p->sent, "B");
    format_iec(speed, sizeof speed, rate, "B/s");
    fd_printf(STDERR_FILENO, CLEAR_LINE "%-36s    %10s    %12s", name, bytes, speed);
}

static void paint(struct cli_file_progress *p, int64_t now)
{
    double elapsed = (double)(now - p->last) / SECOND;
    double delta = p->sent > p->previous ? (double)(p->sent - p->previous) : 0;
    p->fast = p->fast * exp2(-elapsed / 5) + delta;
    p->slow = p->slow * exp2(-elapsed / 10) + delta;
    p->previous = p->sent;
    p->last = now;
    const double log2 = 0.6931471805599453;
    paint_count(p, p->fast * log2 / 5);
    if (p->size < 0)
        return;

    int64_t sent = p->sent < p->size ? p->sent : p->size;
    char ratio[24], eta[24];
    double rate = p->slow * log2 / 10;
    if (!p->size)
        fmt_copy(ratio, sizeof ratio, "NaN%");
    else {
        unsigned percent = (unsigned)nearbyint((double)sent * 10000 / (double)p->size);
        fmt(ratio, sizeof ratio, "%u.%02u%%", percent / 100, percent % 100);
    }
    if (rate > 0) {
        double remaining = (double)(p->size - sent) / rate;
        unsigned secs = (unsigned)fmin(remaining, 99 * 3600 + 59 + 60 + 59);
        fmt(eta, sizeof eta, "ETA %02u:%02u:%02u", secs / 3600, secs / 60 % 60, secs % 60);
    } else
        fmt_copy(eta, sizeof eta, "ETA -");
    fd_printf(STDERR_FILENO, "    %7s    %s", ratio, eta);
}

static void observe(struct cli_file_progress *p)
{
    const struct cli_json_view line = {p->line, p->used};
    struct cli_json_view files = cli_json_get(line, "OutgoingFiles"), file;
    size_t cursor = 0;
    while ((file = cli_json_item(files, &cursor)).json) {
        char name[256], peer[64];
        if (cli_json_true(cli_json_get(file, "Finished")))
            continue;
        cli_json_text(file, "PeerID", peer, sizeof peer);
        cli_json_text(file, "Name", name, sizeof name);
        uint64_t sent = cli_json_u64(file, "Sent");
        if (sent > (uint64_t)p->sent && sent <= INT64_MAX && !strcmp(peer, p->target->id) &&
            !strcmp(name, p->name)) {
            p->sent = (int64_t)sent;
            p->warn = 0;
        }
    }
}

static int watch_body(void *ctx, const uint8_t *data, size_t n)
{
    struct cli_file_progress *p = ctx;
    if (p->parser.status != 200)
        return -1;
    for (size_t i = 0; i < n; i++) {
        if (data[i] == '\n') {
            observe(p);
            p->used = 0;
        } else if (p->used < sizeof p->line) {
            p->line[p->used++] = (char)data[i];
        } else
            return -1;
    }
    return 0;
}

static void read_watch(struct cli_file_progress *p)
{
    uint8_t data[4096];
    ssize_t n = read(p->watch, data, sizeof data);
    size_t used;
    if (n > 0 && http1_feed(&p->parser, data, (size_t)n, &used) == HTTP1_MORE)
        return;
    close(p->watch);
    p->watch = -1;
}

static void timed_output(struct cli_file_progress *p, int64_t now)
{
    if (p->warn && now >= p->warn) {
        fd_printf(STDERR_FILENO, CLEAR_LINE "# warning: %s is %s; trying anyway\n", p->target->name,
                  p->target->offline ? "reportedly offline" : "not replying");
        p->warn = 0;
    }
    if (!p->repaint || now < p->repaint)
        return;
    paint(p, now);
    p->repaint = lc_deadline(p->interval);
    if (p->size < 0 || p->sent < p->size || p->fast * 0.6931471805599453 / 5 >= 1) {
        p->full_since = 0;
        return;
    }
    if (!p->full_since)
        p->full_since = now;
    else if (now - p->full_since >= 2 * SECOND) {
        fd_printf(STDERR_FILENO, "\n");
        p->repaint = 0;
    }
}

int cli_file_poll(struct cli_file_progress *p, struct pollfd *io, unsigned count, int64_t deadline)
{
    for (;;) {
        struct pollfd wait[3]; /* at most a source, the upload and the bus */
        for (unsigned i = 0; i < count; i++)
            wait[i] = io[i];
        wait[count] = (struct pollfd){p ? p->watch : -1, POLLIN, 0};
        int ms = lc_wait_ms(deadline, -1);
        if (p)
            ms = lc_wait_ms(p->warn, lc_wait_ms(p->repaint, ms));
        int ready = poll(wait, count + 1, ms);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready < 0)
            return -1;
        if (p) {
            if (wait[count].revents)
                read_watch(p);
            timed_output(p, lc_now());
        }
        int have_io = 0;
        for (unsigned i = 0; i < count; i++) {
            io[i].revents = wait[i].revents;
            have_io |= io[i].revents;
        }
        if (have_io || lc_expired(deadline))
            return 0;
    }
}

int cli_file_push(const struct cli_file_target *target, const char *name, const char *path,
                  const struct cli_file_source *source, bool first)
{
    int64_t interval = cli_flag_int("update-interval", 250000000);
    if (!isatty(STDERR_FILENO))
        interval = 0;
    int64_t count = 0;
    if (!first && interval <= 0)
        return cli_file_put(path, source, NULL, &count);
    struct cli_file_progress p = {
        .target = target, .name = name, .size = source->size, .interval = interval, .watch = -1};
    char watch[80];
    fmt(watch, sizeof watch, "/localapi/v0/watch-ipn-bus?mask=%u",
        (unsigned)(IPN_NOTIFY_INITIAL_FILES | IPN_NOTIFY_PEERS));
    const struct lc_request q = {.method = "GET", .path = watch, .deadline = lc_deadline(SECOND)};
    if (lc_open(&q, &p.watch) != CLI_LC_OK)
        p.watch = -1;
    cli_clear_error(); /* progress is best-effort */
    http1_init(&p.parser, NULL, watch_body, &p);
    if (first)
        p.warn = lc_deadline(3 * SECOND);
    if (interval > 0) {
        p.last = lc_now();
        paint(&p, p.last);
        p.repaint = lc_deadline(interval);
    }
    int rc = cli_file_put(path, source, &p, &count);
    if (p.repaint) {
        if (!rc)
            p.sent = source->size < 0 ? count : source->size;
        paint(&p, lc_now());
        fd_printf(STDERR_FILENO, "\n");
    }
    if (p.watch >= 0)
        close(p.watch);
    return rc;
}
