/* Serve the shared doctor run as HTML over PeerAPI.
 * After feature/doctor/doctor.go, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#define _DEFAULT_SOURCE
#include "base/fmt.h"
#include "base/html.h"
#include "base/lit.h"
#include "base/log.h"
#include "base/loop.h"
#include "doctor/doctor.h"
#include "peerapi/peerapi_internal.h"
#include <stddef.h>
#include <string.h>
#include <sys/mman.h>

enum {
    DOCTOR_HTTP_BUFFER = 2048, /* Go net/http's bufferBeforeChunkingSize */
    DOCTOR_ESCAPED_LINE = 6 * (LOG_LINE_MAX - 1) + 1,
    DOCTOR_RETRY_MS = 20
};

/* Keep the initial HTTP buffer and at most one step's escaped lines. */
static struct peerapi_doctor_job {
    struct peerapi_conn *owner;
    size_t used, sent;
    int finished;
    char output[DOCTOR_HTTP_BUFFER + DOCTOR_STEP_LINES * DOCTOR_ESCAPED_LINE + sizeof "</pre>\n"];
} *peerapi_doctor_job;

void peerapi_doctor_close(struct peerapi_conn *c)
{
    struct peerapi_doctor_job *job = peerapi_doctor_job;
    if (!job || job->owner != c)
        return;
    if (!job->finished)
        doctor_stop();
    munmap(job, sizeof *job);
    peerapi_doctor_job = NULL;
}

static void append_line(void *ctx, const char *line)
{
    (void)ctx;
    struct peerapi_doctor_job *job = peerapi_doctor_job;
    char *out = job->output + job->used;
    for (; *line; line++) {
        const char *entity = html_entity(*line);
        if (entity)
            out = stpcpy(out, entity);
        else
            *out++ = *line;
    }
    *out++ = '\n';
    job->used = (size_t)(out - job->output);
}

static void advance(struct peerapi_doctor_job *job)
{
    if (doctor_step(peerapi_current_map()) == DOCTOR_DONE) {
        job->finished = 1;
        memcpy(job->output + job->used, LIT("</pre>\n"));
        job->used += sizeof "</pre>\n" - 1;
    }
}

static size_t reply_next(struct peerapi_conn *c)
{
    struct peerapi_doctor_job *job = peerapi_doctor_job;
    if (c->head)
        return 0;
    if (job->sent == job->used) {
        if (job->finished) {
            c->reply_next = NULL;
            if (!c->parser.minor)
                return 0;
            memcpy(c->buf, LIT("0\r\n\r\n"));
            return sizeof "0\r\n\r\n" - 1;
        }
        job->sent = job->used = 0;
        advance(job);
        return PEERAPI_REPLY_PAUSE;
    }
    size_t len = job->used - job->sent, prefix = 0;
    if (len > DOCTOR_HTTP_BUFFER - sizeof "800\r\n\r\n")
        len = DOCTOR_HTTP_BUFFER - sizeof "800\r\n\r\n";
    if (c->parser.minor)
        prefix = fmt((char *)c->buf, sizeof c->buf, "%zx\r\n", len);
    memcpy(c->buf + prefix, job->output + job->sent, len);
    job->sent += len;
    if (prefix)
        memcpy(c->buf + prefix + len, LIT("\r\n"));
    return prefix + len + (prefix ? 2 : 0);
}

static enum doctor_start_result start(struct peerapi_conn *c)
{
    if (peerapi_doctor_job)
        return DOCTOR_BUSY;
    enum doctor_start_result result = doctor_start(append_line, NULL);
    if (result != DOCTOR_STARTED)
        return result;
    struct peerapi_doctor_job *job =
        mmap(NULL, sizeof *job, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (job == MAP_FAILED) {
        doctor_stop();
        return DOCTOR_FAILED;
    }
    job->owner = c;
    memcpy(job->output, LIT("<h1>Doctor Output</h1>\n<pre>\n"));
    job->used = sizeof "<h1>Doctor Output</h1>\n<pre>\n" - 1;
    peerapi_doctor_job = job;
    return DOCTOR_STARTED;
}

static void tick(struct loop_timer *timer)
{
    struct peerapi_conn *c = container_of(timer, struct peerapi_conn, timer);
    if (!peerapi_doctor_job || peerapi_doctor_job->owner != c) {
        switch (start(c)) {
        case DOCTOR_BUSY:
            loop_timer_set(timer, DOCTOR_RETRY_MS);
            return;
        case DOCTOR_FAILED:
            peerapi_error(c, 500, "cannot run doctor");
            return;
        case DOCTOR_STARTED:
            break;
        }
    }
    struct peerapi_doctor_job *job = peerapi_doctor_job;
    advance(job);
    if (job->used > DOCTOR_HTTP_BUFFER) {
        c->reply_next = reply_next;
        peerapi_reply(c, 200, "text/html; charset=utf-8", "", 0);
    } else if (job->finished)
        peerapi_reply(c, 200, "text/html; charset=utf-8", job->output, job->used);
    else
        loop_timer_set(timer, 1);
}

void peerapi_doctor(struct peerapi_conn *c)
{
    if (!peerapi_debug_allowed(c)) {
        peerapi_error(c, 403, "denied; no debug access");
        return;
    }
    c->timer.cb = tick;
    loop_timer_set(&c->timer, 0);
}
