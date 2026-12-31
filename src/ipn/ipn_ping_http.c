/* Post PingRequest replies over the public HTTP client, as Tailscale v1.104.7's
 * answerHeadPing and postPingResult do.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/lit.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/resolve.h"
#include "base/url.h"
#include "control/control.h"
#include "httpc/httpc.h"
#include "ipn/ipn_internal.h"
#include "proto/http1.h"
#include "proto/tls.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    PING_HTTP_RESOLVE_QUOTA = RESOLVE_QUERIES - 1, /* leave a slot for control */
    PING_HTTP_TIMEOUT_MS = 15000,
    PING_HTTP_TLS_MS = 10000,
    PING_HTTP_MAX_REQUESTS = 10
};
enum ping_http_method {
    PING_HTTP_FREE,
    PING_HTTP_HEAD,
    PING_HTTP_POST,
    PING_HTTP_GET,
};
struct ping_http {
    struct httpc exchange;
    uint64_t deadline;
    enum ping_http_method method;
    size_t len;
    uint8_t requests, current;
    struct http1_header headers[2];
    char urls[2][CONTROL_PING_URL_MAX];
    char location[HTTP1_LINE_MAX];
    char host[256], authority[sizeof "[::]:65535" + 256];
    uint8_t body[IPN_PING_REPLY_MAX], tlsbuf[TLS_BUFFER_SIZE], txbuf[HTTPC_TX_SIZE];
};
static struct ping_http ipn_ping_http_jobs[PING_HTTP_RESOLVE_QUOTA];

static int start(struct ping_http *job);

static int header(void *ctx, const char *name, const char *value)
{
    struct ping_http *job = ctx;
    if (!*job->location && !strcmp(name, "location"))
        fmt_copy(job->location, sizeof job->location, value);
    return 0;
}
static void done(void *ctx, unsigned status, const char *error)
{
    struct ping_http *job = ctx;
    int get = status == 301 || status == 302 || status == 303;
    if (*job->location && (get || status == 307 || status == 308)) {
        char *next = job->urls[!job->current];
        if (job->requests < PING_HTTP_MAX_REQUESTS &&
            !url_resolve(next, sizeof job->urls[0], job->urls[job->current], job->location)) {
            job->current = !job->current;
            if (get && job->method == PING_HTTP_POST) {
                job->method = PING_HTTP_GET;
                job->len = 0;
            }
            if (!start(job))
                return;
        }
        error = "redirect failed";
    }
    if (error)
        log_printf("ping HTTP reply to %s: %s", job->urls[job->current], error);
    job->method = PING_HTTP_FREE;
}
static int target(struct ping_http *job, struct url_http *u)
{
    char *url = job->urls[job->current];
    url[strcspn(url, "#")] = 0;
    for (const unsigned char *p = (const unsigned char *)url; *p; p++)
        if (*p <= 32 || *p == 127 || *p == '\\')
            return -1;
    if (url_http_split(u, url) || u->host_len >= sizeof job->host ||
        u->authority_len >= sizeof job->authority || memchr(u->authority, '@', u->authority_len))
        return -1;
    memcpy(job->host, u->host, u->host_len);
    job->host[u->host_len] = 0;
    memcpy(job->authority, u->authority, u->authority_len);
    job->authority[u->authority_len] = 0;
    return 0;
}
static int start(struct ping_http *job)
{
    uint64_t now = loop_now();
    struct url_http u;
    if (now >= job->deadline || target(job, &u))
        return -1;
    size_t count = 1;
    job->headers[0] = (struct http1_header){"User-Agent", "Go-http-client/1.1"};
    const char *referer = job->urls[!job->current];
    if (job->requests && (u.https || strncmp(referer, LIT("https://")) != 0))
        job->headers[count++] = (struct http1_header){"Referer", referer};
    const char *method = "HEAD";
    if (job->method != PING_HTTP_HEAD)
        method = job->method == PING_HTTP_POST ? "POST" : "GET";
    const struct httpc_request req = {
        .head = {method, u.rest, job->authority, job->headers, count,
                 job->method == PING_HTTP_POST ? (int64_t)job->len : HTTP1_NO_LENGTH},
        .host = job->host,
        .body = job->body,
        .port = u.port,
        .https = u.https,
        .use_proxy = 1,
        .headers_only = 1,
        .timeouts = {.handshake_ms = PING_HTTP_TLS_MS,
                     .total_ms = (uint32_t)(job->deadline - now)}};
    const struct httpc_handler handler = {.header = header, .done = done, .ctx = job};
    job->location[0] = 0;
    job->requests++;
    return httpc_start(&job->exchange, &req, &handler, job->tlsbuf, job->txbuf, sizeof job->txbuf);
}
void ipn_ping_http(const char *url, const char *body, size_t len)
{
    for (unsigned i = 0; i < PING_HTTP_RESOLVE_QUOTA; i++) {
        struct ping_http *job = &ipn_ping_http_jobs[i];
        if (job->method)
            continue;
        if (len > sizeof job->body ||
            fmt_copy(job->urls[0], sizeof job->urls[0], url) >= sizeof job->urls[0])
            break;
        if (len)
            memcpy(job->body, body, len);
        job->len = len;
        job->method = body ? PING_HTTP_POST : PING_HTTP_HEAD;
        job->deadline = loop_now() + PING_HTTP_TIMEOUT_MS;
        job->requests = 0;
        job->current = 0;
        if (!start(job))
            return;
        job->method = PING_HTTP_FREE;
        break;
    }
    log_printf("ping HTTP reply to %s: request unavailable", url);
}
