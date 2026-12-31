/* Stream a bounded debug-log request, then replay validated lines at the reference's pace.
 * After ipn/localapi/debug.go, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/ascii.h"
#include "base/fmt.h"
#include "base/fs.h"
#include "base/log.h"
#include "base/loop.h"
#include "localapi/localapi_handlers.h"
#include "localapi/localapi_internal.h"
#include "logtail/logtail.h"
#include "proto/json.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    DEBUG_LOG_BODY_MAX = 256 * 1024,
    DEBUG_LOG_BURST = 60,
    DEBUG_LOG_REFILL_MS = 20
};

enum debug_log_field {
    DEBUG_LOG_UNKNOWN,
    DEBUG_LOG_PREFIX,
    DEBUG_LOG_LINES,
};

struct debug_log_job {
    struct localapi_req *request;
    struct loop_timer timer;
    struct json_parser parser;
    char *text;
    uint64_t refill_at, tokens;
    size_t received, prefix_len;
    off_t cursor, end;
    int fd;
    unsigned status;
    enum debug_log_field field;
};
LOCALAPI_STATE(debug_log_job_of, struct debug_log_job);

static int seek_to(int fd, off_t offset)
{
    return lseek(fd, offset, FS_SEEK_SET) < 0;
}

static int write_token(struct debug_log_job *job, enum json_tok t, const char *s, size_t n)
{
    if (job->parser.depth == 1 && job->field == DEBUG_LOG_PREFIX) {
        if (t == JSON_NULL)
            return 0;
        if (t != JSON_STR)
            return -1;
        job->prefix_len = n;
        return seek_to(job->fd, 0) || write_all(job->fd, s, n) || seek_to(job->fd, job->end) ? -1
                                                                                             : 0;
    }
    if (t == JSON_ARR || (t == JSON_NULL && job->parser.depth == 1)) {
        job->end = LOGTAIL_DEBUG_TEXT_MAX;
        return seek_to(job->fd, job->end);
    }
    if (t != JSON_STR && t != JSON_NULL)
        return -1;
    uint16_t len = (uint16_t)n;
    job->end += (off_t)(sizeof len + n);
    return write_all(job->fd, &len, sizeof len) || write_all(job->fd, s, n) ? -1 : 0;
}

static int token(void *ctx, enum json_tok t, const char *s, size_t n, int truncated)
{
    struct debug_log_job *job = ctx;
    unsigned depth = job->parser.depth;
    if (!depth)
        return t != JSON_NULL && t != JSON_OBJ_END;
    if (depth == 1 && t == JSON_KEY) {
        job->field = DEBUG_LOG_UNKNOWN;
        if (!truncated && n <= 6) {
            char key[7];
            for (size_t i = 0; i < n; i++)
                key[i] = ascii_to_lower(s[i]);
            if (n == 6 && !memcmp(key, "prefix", n))
                job->field = DEBUG_LOG_PREFIX;
            else if (n == 5 && !memcmp(key, "lines", n))
                job->field = DEBUG_LOG_LINES;
        }
        return 0;
    }
    if (t == JSON_ARR_END || t == JSON_OBJ_END || job->field == DEBUG_LOG_UNKNOWN)
        return 0;
    if (job->field == DEBUG_LOG_PREFIX)
        return depth == 1 ? write_token(job, t, s, n) : -1;
    if (depth == 1)
        return t == JSON_NULL ? write_token(job, t, s, n) : -1;
    return depth == 2 ? write_token(job, t, s, n) : -1;
}

static void cancel_log(void *ctx)
{
    struct debug_log_job *job = debug_log_job_of(ctx);
    loop_timer_stop(&job->timer);
    close(job->fd);
    munmap(job->text, LOGTAIL_DEBUG_TEXT_MAX + 1);
    logtail_flush();
}

static void finish(struct debug_log_job *job, unsigned status, const char *error)
{
    struct localapi_req *r = job->request;
    cancel_log(r);
    localapi_defer(r, NULL);
    if (error)
        localapi_reply_error(r, status, error);
    else
        localapi_reply_bytes(r, status, NULL, "", 0);
}

static int take_token(struct debug_log_job *job)
{
    uint64_t accrued = (loop_now() - job->refill_at) / DEBUG_LOG_REFILL_MS;
    job->refill_at += accrued * DEBUG_LOG_REFILL_MS;
    job->tokens += accrued;
    if (job->tokens > DEBUG_LOG_BURST)
        job->tokens = DEBUG_LOG_BURST;
    if (!job->tokens)
        return 0;
    job->tokens--;
    return 1;
}

static int read_at(int fd, void *p, size_t n, off_t offset)
{
    uint8_t *out = p;
    while (n) {
        ssize_t count = pread(fd, out, n, offset);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return -1;
        out += count;
        offset += count;
        n -= (size_t)count;
    }
    return 0;
}

static int emit_line(struct debug_log_job *job)
{
    char *out = job->text;
    static const char fallback[] = "debug-log";
    size_t at = job->prefix_len;
    uint16_t n;
    if (read_at(job->fd, &n, sizeof n, job->cursor))
        return -1;
    job->cursor += sizeof n;
    if (at) {
        if (read_at(job->fd, out, at, 0))
            return -1;
    } else {
        at = sizeof fallback - 1;
        memcpy(out, fallback, at);
    }
    size_t sep = LOGTAIL_DEBUG_TEXT_MAX - at;
    if (sep > 2)
        sep = 2;
    memcpy(out + at, ": ", sep);
    at += sep;
    size_t take = LOGTAIL_DEBUG_TEXT_MAX - at;
    if (take > n)
        take = n;
    if (read_at(job->fd, out + at, take, job->cursor))
        return -1;
    job->cursor += n;
    out[at + take] = '\n';
    write_all(2, out, at + take + 1);
    log_printf_relay(out, at + take + 1);
    return 0;
}

static void emit_logs(struct loop_timer *timer)
{
    struct debug_log_job *job = container_of(timer, struct debug_log_job, timer);
    while (job->cursor < job->end) {
        if (!take_token(job)) {
            loop_timer_set(timer, 2 * (uint64_t)DEBUG_LOG_REFILL_MS);
            return;
        }
        if (emit_line(job)) {
            finish(job, 500, "reading debug-log lines");
            return;
        }
    }
    finish(job, 204, NULL);
}

static void receive_body(struct localapi_req *r, const uint8_t *p, size_t n)
{
    struct debug_log_job *job = debug_log_job_of(r);
    if (p) {
        if (!job->status) {
            if (n > DEBUG_LOG_BODY_MAX - job->received)
                job->status = 413;
            else if (json_feed(&job->parser, p, n) < 0)
                job->status = 400;
            else
                job->received += n;
        }
        localapi_receive_resume(r);
        return;
    }
    if (job->status == 413)
        finish(job, 413, "request body too large");
    else if (job->status || json_feed(&job->parser, NULL, 0) != JSON_DONE)
        finish(job, 400, "invalid JSON body");
    else {
        localapi_defer(r, cancel_log);
        job->refill_at = loop_now();
        job->tokens = DEBUG_LOG_BURST;
        emit_logs(&job->timer);
    }
}

void localapi_serve_debug_log(struct localapi_req *r)
{
    int fd = memfd_create("subscale-debug-log", MFD_CLOEXEC);
    char *text = mmap(NULL, LOGTAIL_DEBUG_TEXT_MAX + 1, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (fd < 0 || text == MAP_FAILED || seek_to(fd, LOGTAIL_DEBUG_TEXT_MAX)) {
        if (fd >= 0)
            close(fd);
        if (text != MAP_FAILED)
            munmap(text, LOGTAIL_DEBUG_TEXT_MAX + 1);
        localapi_reply_error(r, 500, "opening debug-log request");
        return;
    }
    struct debug_log_job *job = debug_log_job_of(r);
    *job = (struct debug_log_job){.request = r,
                                  .timer.cb = emit_logs,
                                  .text = text,
                                  .fd = fd,
                                  .cursor = LOGTAIL_DEBUG_TEXT_MAX,
                                  .end = LOGTAIL_DEBUG_TEXT_MAX};
    json_init(&job->parser, text, LOGTAIL_DEBUG_TEXT_MAX, token, job);
    localapi_receive(r, receive_body, cancel_log);
    localapi_receive_resume(r);
}
