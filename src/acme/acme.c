/* Coordinate one ACME job (renewal check or issuance), cached reads and bounded caller lifetimes. */
/* Renewal follows Tailscale v1.104.7 feature/acme/cert.go; Copyright (c) Tailscale Inc &
 * contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "acme/acme.h"
#include "acme/acme_alpn.h"
#include "acme/acme_crypto.h"
#include "acme/acme_domain.h"
#include "acme/acme_http.h"
#include "acme/acme_order.h"
#include "acme/acme_pair.h"
#include "acme/acme_renew.h"
#include "acme/acme_store.h"
#include "base/flag_env.h"
#include "base/loop.h"
#include "control/control.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "proto/json_value.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum {
    ACME_WAITERS = 24,
    ACME_ORDER_TIMEOUT_MS = 30000
};
struct acme_waiter {
    acme_cb *cb;
    void *ctx;
    const struct netmap *map;
    uint64_t sequence;
    enum acme_funnel funnel;
    char domain[ACME_DOMAIN_MAX];
};
struct acme_job {
    struct acme_order order;
    struct acme_pair pair;
    struct acme_action action;
    struct loop_timer timer, deadline;
    struct acme_waiter waiters[ACME_WAITERS];
    const struct netmap *map;
    uint64_t sequence;
    uint8_t active, background, byo, delivering, issuing, dns_pending;
};
static struct acme_job acme_job;
static struct acme_pair acme_cached;
static void work(struct loop_timer *timer);
static void start_queued(struct loop_timer *timer);

static const struct acme_waiter *oldest(void)
{
    const struct acme_waiter *first = NULL;
    for (unsigned i = 0; i < ACME_WAITERS; i++) {
        const struct acme_waiter *w = &acme_job.waiters[i];
        if (w->cb && (!first || w->sequence < first->sequence))
            first = w;
    }
    return first;
}

int acme_busy(void)
{
    return acme_job.active || acme_job.delivering || oldest();
}
size_t acme_job_size(void)
{
    return sizeof(struct acme_job);
}
static void count_issue_result(int failed)
{
    if (!acme_job.issuing)
        return;
    acme_job.issuing = 0;
    if (acme_job.order.alpn) {
        metric_change(ACME_ALPN_FAILURE, failed != 0);
        metric_change(ACME_ALPN_SUCCESS, failed == 0);
    } else {
        metric_change(ACME_DNS_FAILURE, failed != 0);
        metric_change(ACME_DNS_SUCCESS, failed == 0);
    }
}
static void release(void)
{
    count_issue_result(1);
    metric_change(SET_DNS_ERROR, acme_job.dns_pending);
    acme_job.dns_pending = 0;
    acme_http_cancel();
    control_noise_cancel(&acme_job);
    loop_timer_stop(&acme_job.timer);
    loop_timer_stop(&acme_job.deadline);
    acme_alpn_clear();
    acme_order_release_keys(&acme_job.order);
    OPENSSL_cleanse(acme_job.pair.key, sizeof acme_job.pair.key);
    acme_job.active = 0;
    health_clear(HEALTH_TLS_CERT);
}
void acme_shutdown(void)
{
    release();
    memset(acme_job.waiters, 0, sizeof acme_job.waiters);
}
static void wake_queue(void)
{
    if (!acme_job.active && !acme_job.delivering && oldest()) {
        acme_job.timer.cb = start_queued;
        loop_timer_set(&acme_job.timer, 0);
    }
}
static void end_job(void)
{
    release();
    wake_queue();
}
static int waiting(const char *domain)
{
    for (unsigned i = 0; i < ACME_WAITERS; i++)
        if (acme_job.waiters[i].cb && !strcmp(acme_job.waiters[i].domain, domain))
            return 1;
    return 0;
}
void acme_cancel(void *ctx)
{
    for (unsigned i = 0; i < ACME_WAITERS; i++)
        if (acme_job.waiters[i].ctx == ctx)
            acme_job.waiters[i].cb = NULL;
    if (!acme_job.delivering && acme_job.active && !acme_job.background &&
        !waiting(acme_job.order.domain))
        end_job();
}
static void deliver(const char *domain, const char *error)
{
    struct acme_result result = {error ? NULL : &acme_job.pair, error};
    uint64_t last = acme_job.sequence;
    acme_job.delivering = 1;
    for (unsigned i = 0; i < ACME_WAITERS; i++) {
        struct acme_waiter *w = &acme_job.waiters[i];
        if (!w->cb || w->sequence > last || strcmp(w->domain, domain) != 0)
            continue;
        acme_cb *cb = w->cb;
        w->cb = NULL;
        cb(w->ctx, &result);
    }
    acme_job.delivering = 0;
    end_job();
}
static void expired(struct loop_timer *timer)
{
    (void)timer;
    count_issue_result(1);
    deliver(acme_job.order.domain, "context deadline exceeded");
}
static int force_renewal(void)
{
    return flag_env_bool("TS_DEBUG_ACME_FORCE_RENEWAL");
}
static void finish(const char *error);
static void next(void);
/* A due or awaited check continues to issuance; otherwise the job ends with nothing to say. */
static void check(void)
{
    const struct acme_order *o = &acme_job.order;
    int64_t at = acme_renew_decide(o->domain, &o->previous, o->ari ? o->window : NULL);
    if (time(NULL) <= at && !waiting(o->domain)) {
        end_job();
        return;
    }
    if (force_renewal())
        acme_order_drop_replaces(&acme_job.order);
    acme_order_resume(&acme_job.order);
    next();
}
static void next(void)
{
    if (!acme_job.issuing && acme_job.order.phase == ACME_PHASE_ORDER) {
        acme_job.issuing = 1;
        metric_change(ACME_ALPN_START, acme_job.order.alpn != 0);
        metric_change(ACME_DNS_START, acme_job.order.alpn == 0);
    }
    const char *error = acme_order_take_action(&acme_job.order, &acme_job.action);
    if (error)
        finish(error);
    else if (acme_job.action.kind == ACME_CHECK)
        check();
    else
        loop_timer_set(&acme_job.timer, acme_job.action.delay_ms);
}
/* A failed tls-alpn-01 attempt retries as dns-01 unless the name is bring-your-own. */
static void finish(const char *error)
{
    count_issue_result(error != NULL);
    if (error && !acme_job.byo && !acme_order_dns_fallback(&acme_job.order)) {
        acme_alpn_clear();
        next();
        return;
    }
    deliver(acme_job.order.domain, error);
}
static void downloaded(const struct acme_response *r)
{
    if (r->len > sizeof acme_job.pair.cert) {
        finish("certificate chain exceeds limit");
        return;
    }
    memcpy(acme_job.pair.cert, r->body, r->len);
    acme_job.pair.cert_len = r->len;
    if (!acme_pair_load_validity(acme_job.order.domain, &acme_job.pair, time(NULL))) {
        finish("invalid ACME certificate chain");
        return;
    }
    const char *error = acme_store_write(acme_job.order.domain, &acme_job.pair);
    if (!error)
        acme_renew_forget(acme_job.order.domain);
    finish(error);
}
static void response(void *ctx, const struct acme_response *r)
{
    (void)ctx;
    const char *error = acme_order_advance(&acme_job.order, r);
    if (error)
        finish(error);
    else if (acme_job.order.phase == ACME_PHASE_COMPLETE)
        downloaded(r);
    else
        next();
}
static const struct acme_response acme_local_ok = {.status = 200, .body = "{}", .len = 2};
static void set_dns_failed(const char *error)
{
    char text[ACME_SET_DNS_FAILED_MAX];
    acme_set_dns_failed(text, acme_job.action.record, acme_job.action.value, error);
    finish(text);
}
static void dns_response(void *ctx, unsigned status, const char *body, size_t len)
{
    acme_job.dns_pending = 0;
    if (status != 200) {
        char error[ACME_SET_DNS_ERROR_MAX];
        acme_set_dns_error(error, status, body, len);
        metric_inc(SET_DNS_ERROR);
        set_dns_failed(error);
        return;
    }
    /* SetDNSResponse decodes from one JSON object, or null. */
    if (!body || !json_value_object_or_null(body, len)) {
        metric_inc(SET_DNS_ERROR);
        set_dns_failed("set-dns-response: invalid JSON");
        return;
    }
    response(ctx, &acme_local_ok);
}
static void work(struct loop_timer *timer)
{
    (void)timer;
    const char *error;
    if (acme_job.action.kind == ACME_DNS) {
        error = acme_set_dns(acme_job.map, acme_job.action.record, acme_job.action.value,
                             dns_response, &acme_job);
        if (error)
            set_dns_failed(error);
        else
            acme_job.dns_pending = 1;
        return;
    }
    if (acme_job.action.kind == ACME_ALPN) {
        error = acme_alpn_publish(acme_job.action.domain, acme_job.order.alpn_digest);
        if (!error) {
            response(&acme_job, &acme_local_ok);
            return;
        }
    } else
        error = acme_http_start(&acme_job.action, response, &acme_job) ? "ACME HTTP request failed"
                                                                       : NULL;
    if (error)
        finish(error);
}
/* A job's goal: a renewal check (ARI first) that may go on to issue, or issuance itself. */
enum acme_job_kind {
    ACME_JOB_ISSUE,
    ACME_JOB_CHECK
};
/* previous is the valid cached certificate, NULL when there is none. */
static const char *begin(const struct netmap *map, const char *domain, enum acme_funnel funnel,
                         const struct acme_previous *previous, enum acme_job_kind kind)
{
    EVP_PKEY *account = NULL, *key = NULL;
    const char *error = acme_store_account(&account);
    if (!error) {
        key = acme_key_new();
        if (!key)
            error = "generating certificate private key";
    }
    acme_job.byo = funnel == ACME_FUNNEL_BYO;
    const struct acme_order_start start = {
        .directory = acme_directory(),
        .domain = domain,
        .account = account,
        .key = key,
        .previous = previous && (kind == ACME_JOB_CHECK || !force_renewal()) ? previous : NULL,
        .check_only = kind == ACME_JOB_CHECK,
        .alpn = funnel != ACME_FUNNEL_NONE && (acme_job.byo || previous)};
    if (!error && acme_order_init(&acme_job.order, &start))
        error = "ACME directory or domain exceeds limit";
    if (error) {
        EVP_PKEY_free(account);
        EVP_PKEY_free(key);
        return error;
    }
    acme_job.pair.key_len = acme_key_pem(key, acme_job.pair.key);
    if (!acme_job.pair.key_len)
        return "encoding certificate private key";
    acme_job.map = map;
    acme_job.active = 1;
    acme_job.timer.cb = work;
    acme_job.deadline.cb = expired;
    loop_timer_set(&acme_job.deadline, ACME_ORDER_TIMEOUT_MS);
    next();
    return NULL;
}
static void fail_now(acme_cb *cb, void *ctx, const char *error)
{
    const struct acme_result result = {NULL, error};
    cb(ctx, &result);
}
/* Return a valid cached certificate; start a background check or renewal when one is due. */
static void cached(const struct acme_request *req, const char *domain, acme_cb *cb, void *ctx)
{
    enum acme_due due = acme_renew_due(domain, time(NULL));
    struct acme_previous previous;
    int start = due != ACME_DUE_NOT_YET && !acme_busy() && !acme_previous(&acme_cached, &previous);
    const struct acme_result result = {&acme_cached, NULL};
    cb(ctx, &result);
    if (!start || acme_busy())
        return;
    acme_job.background = 1;
    enum acme_funnel funnel = acme_domain_funnel(req->map, req->serve, domain);
    const char *error = begin(req->map, domain, funnel, &previous,
                              due == ACME_DUE_UNKNOWN ? ACME_JOB_CHECK : ACME_JOB_ISSUE);
    if (error)
        end_job();
}
static void start_queued(struct loop_timer *timer)
{
    (void)timer;
    const struct acme_waiter *first = oldest();
    if (!first)
        return;
    const struct acme_waiter w = *first;
    const char *error = NULL;
    int hit = acme_store_read(w.domain, &acme_cached, &error) == ACME_CACHE_HIT;
    struct acme_previous previous;
    acme_job.background = 0;
    if (!error)
        error = begin(w.map, w.domain, w.funnel,
                      !hit || acme_previous(&acme_cached, &previous) ? NULL : &previous,
                      ACME_JOB_ISSUE);
    if (error)
        deliver(w.domain, error);
}
void acme_get(const struct acme_request *req, acme_cb *cb, void *ctx)
{
    char domain[ACME_DOMAIN_MAX], error_text[512];
    const char *error = acme_domain(req->map, req->serve, req->domain, domain, error_text);
    int hit = !error && acme_store_read(domain, &acme_cached, &error) == ACME_CACHE_HIT;
    if (error) {
        fail_now(cb, ctx, error);
        return;
    }
    if (hit && !req->validity_ns) {
        cached(req, domain, cb, ctx);
        return;
    }
    if (hit && !acme_pair_renew(&acme_cached, time(NULL), req->validity_ns)) {
        const struct acme_result result = {&acme_cached, NULL};
        cb(ctx, &result);
        return;
    }
    unsigned i = 0;
    while (i < ACME_WAITERS && acme_job.waiters[i].cb)
        i++;
    if (i == ACME_WAITERS) {
        fail_now(cb, ctx, "too many certificate requests");
        return;
    }
    struct acme_waiter *w = &acme_job.waiters[i];
    w->cb = cb;
    w->ctx = ctx;
    w->map = req->map;
    w->sequence = ++acme_job.sequence;
    w->funnel = acme_domain_funnel(req->map, req->serve, domain);
    memcpy(w->domain, domain, strlen(domain) + 1);
    /* cert.go: the warning shows while a request waits for the ACME flow with no usable
     * cached certificate; a renewal behind a working one stays quiet. */
    if (!hit)
        health_set(HEALTH_TLS_CERT, domain);
    wake_queue();
}
