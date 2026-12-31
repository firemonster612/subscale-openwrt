/* Answer control's PingRequests as controlclient.Direct.answerPing: a HEAD to the
 * URL, a c2n request served by the daemon's handler table, or pings whose results
 * go back as tailcfg.PingResponse JSON.
 * Ported from Tailscale control/controlclient/direct.go and feature/c2n.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "control/control.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    /* Pinger PingRequests answered at once; one more is dropped with a log line. */
    PING_JOBS = 2,
    /* doPingerPing's timeout. An expired engine ping ends without a result, so the
     * job is reclaimed by then. */
    PING_TIMEOUT_MS = 10000
};
/* One pinger PingRequest: each result goes to the URL it came with. */
struct ping_job {
    char url[CONTROL_PING_URL_MAX];
    uint64_t started;
    uint8_t log, noise;
    uint8_t running[ENGINE_PING_UNKNOWN]; /* engine_ping contexts, by type */
};
static struct {
    struct ping_job jobs[PING_JOBS];
    uint8_t c2n_busy;
} ipn_ping_state;

static void posted(void *ctx, unsigned status, const char *body, size_t len)
{
    (void)body;
    (void)len;
    if (UTS_HAS_C2N && ctx == &ipn_ping_state.c2n_busy) {
        const struct ipn_cb *cb = ipn_callbacks();
        if (cb && cb->c2n_release)
            cb->c2n_release();
        ipn_ping_state.c2n_busy = 0;
        control_ping_resume();
    }
    if (!status)
        log_printf("ping reply to control failed");
}
static void post_noise(const char *url, const char *method, const char *body, size_t len)
{
    const struct control_rpc rpc = {
        .method = method, .path = url, .body = body, .len = len, .style = CONTROL_REQUEST_RAW};
    if (control_noise_request(&rpc, posted, NULL))
        log_printf("ping reply to %s: control request unavailable", url);
}

static void key_str(struct json_w *w, const char *key, const char *s)
{
    if (*s)
        json_key_str(w, key, s);
}
/* tailcfg.PingResponse from ipnstate.PingResult.ToPingResponse. */
static void ping_done(void *ctx, const struct engine_ping_result *r)
{
    uint8_t *running = ctx;
    size_t at = (size_t)(running - (uint8_t *)ipn_ping_state.jobs);
    const struct ping_job *job = &ipn_ping_state.jobs[at / sizeof *job];
    enum engine_ping_type type = (enum engine_ping_type)(running - job->running);
    *running = 0;
    char body[IPN_PING_REPLY_MAX];
    struct json_w w;
    json_w_init(&w, body, sizeof body);
    json_obj(&w);
    json_key_str(&w, "Type", engine_ping_type_name(type));
    key_str(&w, "IP", r->ip);
    key_str(&w, "NodeIP", r->node_ip);
    key_str(&w, "NodeName", r->node_name);
    key_str(&w, "Err", r->err);
    if (r->latency_us)
        json_key_seconds(&w, "LatencySeconds", r->latency_us);
    key_str(&w, "Endpoint", r->endpoint);
    if (r->derp_region)
        json_key_u64(&w, "DERPRegionID", r->derp_region);
    key_str(&w, "DERPRegionCode", r->derp_code);
    if (r->peerapi_port)
        json_key_u64(&w, "PeerAPIPort", r->peerapi_port);
    if (r->local)
        json_key_bool(&w, "IsLocalIP", 1);
    json_obj_end(&w);
    if (job->log)
        log_printf("ping to %s: %s", r->ip, *r->err ? r->err : "ok");
    size_t len = w.overflow ? 0 : w.len;
    if (job->noise)
        post_noise(job->url, "POST", body, len);
    else
        ipn_ping_http(job->url, body, len);
}
/* A job with pings still running, short of the timeout. */
static int job_busy(const struct ping_job *job)
{
    if (loop_now() - job->started >= PING_TIMEOUT_MS)
        return 0;
    for (size_t i = 0; i < ENGINE_PING_UNKNOWN; i++)
        if (job->running[i])
            return 1;
    return 0;
}
static struct ping_job *claim_job(const struct control_ping *pr)
{
    for (size_t j = 0; j < PING_JOBS; j++) {
        struct ping_job *job = &ipn_ping_state.jobs[j];
        if (job_busy(job))
            continue;
        for (size_t i = 0; i < ENGINE_PING_UNKNOWN; i++)
            if (job->running[i]) {
                engine_ping_cancel(&job->running[i]);
                job->running[i] = 0;
            }
        fmt_copy(job->url, sizeof job->url, pr->url);
        job->log = (uint8_t)pr->log;
        job->noise = (uint8_t)pr->noise;
        job->started = loop_now();
        return job;
    }
    return NULL;
}
static void pinger_ping(const struct control_ping *pr)
{
    if (!pr->ip->family) {
        log_printf("invalid ping request: missing url, ip or pinger");
        return;
    }
    struct ping_job *job = claim_job(pr);
    if (!job) {
        log_printf("ping request dropped: %d pinger requests still running", PING_JOBS);
        return;
    }
    for (const char *t = pr->types; *t;) {
        size_t n = strcspn(t, ",");
        enum engine_ping_type type = engine_ping_type_parse(t, n);
        if (type == ENGINE_PING_UNKNOWN)
            log_printf("unsupported ping request type: %.*s", (int)n, t);
        else if (!job->running[type]) {
            job->running[type] = 1;
            engine_ping(ipn_netmap(), pr->ip, type, 0, ping_done, &job->running[type]);
        }
        t += n + !!t[n];
    }
}
static void post_c2n(const char *url, struct ipn_c2n_reply res)
{
    const struct ipn_cb *cb = ipn_callbacks();
    if (res.body) {
        const struct control_rpc rpc = {.method = "POST",
                                        .path = url,
                                        .body = res.body,
                                        .len = res.len,
                                        .style = CONTROL_REQUEST_RAW,
                                        .read = res.read};
        if (!control_noise_post(&rpc, posted, &ipn_ping_state.c2n_busy))
            return;
        log_printf("answerC2NPing: control request unavailable");
    } else
        log_printf("answerC2NPing: ReadRequest: invalid c2n request");
    if (cb->c2n_release)
        cb->c2n_release();
    ipn_ping_state.c2n_busy = 0;
    control_ping_resume();
}

/* The reply buffer is single: while it is pending or sending, pr is offered again. */
static int c2n(const struct control_ping *pr)
{
    const struct ipn_cb *cb = ipn_callbacks();
    if (!cb->c2n)
        return 0;
    if (ipn_ping_state.c2n_busy)
        return 1;
    static const char missing_payload[] = "HTTP/1.1 413 Request Entity Too Large\r\n"
                                          "Connection: close\r\n"
                                          "Content-Type: text/plain; charset=utf-8\r\n\r\n"
                                          "c2n request payload too large or missing\n";
    struct ipn_c2n_reply res = {.body = missing_payload, .len = sizeof missing_payload - 1};
    if (pr->payload_len)
        res = cb->c2n(pr->payload, pr->payload_len, pr->url);
    else
        log_printf("c2n request payload too large or missing");
    if (!res.pending) {
        ipn_ping_state.c2n_busy = 1;
        post_c2n(pr->url, res);
    }
    return 0;
}
int ipn_ping(void *ctx, const struct control_ping *pr)
{
    (void)ctx;
    if (!strcmp(pr->types, "c2n"))
        return UTS_HAS_C2N ? c2n(pr) : 0;
    if (*pr->types)
        pinger_ping(pr);
    else if (pr->noise)
        post_noise(pr->url, "HEAD", NULL, 0);
    else
        ipn_ping_http(pr->url, NULL, 0);
    return 0;
}
