/* HTTP/2 multiplexing and HTTP/1.1 fallback for DNS-over-HTTPS POST requests. */
/* Behavior ported from Tailscale net/dns/resolver and net/dns/publicdns.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _DEFAULT_SOURCE
#include "base/fmt.h"
#include "dns/dns.h"
#include "dns/dns_doh_internal.h"
#include "dns/dns_fwd.h"
#include "proto/h2.h"
#include "proto/http1.h"
#include "proto/tls.h"
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

static const char doh_type[] = "application/dns-message";
static struct dns_doh_query *stream(struct dns_doh_conn *c, uint32_t sid)
{
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++)
        if (c->queries[i].sid == sid)
            return &c->queries[i];
    return NULL;
}
static void headers(void *ctx, uint32_t sid, int status, const struct h2_field *field)
{
    struct dns_doh_query *q = stream(ctx, sid);
    if (!q || status < 200)
        return;
    if (status != 200) {
        q->bad = DNS_DOH_ERROR_STATUS;
        return;
    }
    if (field->name_len == 12 && !memcmp(field->name, "content-type", field->name_len)) {
        q->content_type = field->value_len == sizeof doh_type - 1 &&
            !memcmp(field->value, doh_type, field->value_len);
        if (!q->content_type)
            q->bad = DNS_DOH_ERROR_CONTENT_TYPE;
    }
}
/* A shared eight-answer budget, allocated only on overflow of the small buffer. */
static unsigned dns_doh_large_count;
void dns_doh_free_answer(struct dns_doh_query *q)
{
    if (q->large) {
        munmap(q->large, DNS_MAX_ANSWER);
        dns_doh_large_count--;
    }
    q->large = NULL;
}
static void append(struct dns_doh_query *q, const uint8_t *p, size_t n)
{
    if (!q || !q->done || q->bad)
        return;
    if (n > DNS_MAX_ANSWER - q->used) {
        q->bad = DNS_DOH_ERROR_BODY;
        return;
    }
    if (!q->large && q->used + n > DNS_FWD_PACKET) {
        if (dns_doh_large_count == DNS_FWD_QUERIES) {
            q->bad = DNS_DOH_ERROR_BODY;
            return;
        }
        /* Only oversized answers fault in extra pages, released at completion. */
        q->large =
            mmap(NULL, DNS_MAX_ANSWER, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (q->large == MAP_FAILED) {
            q->large = NULL;
            q->bad = DNS_DOH_ERROR_BODY;
            return;
        }
        dns_doh_large_count++;
        memcpy(q->large, q->answer, q->used);
    }
    memcpy((q->large ? q->large : q->answer) + q->used, p, n);
    q->used += n;
}
static void data(void *ctx, uint32_t sid, const uint8_t *p, size_t n)
{
    struct dns_doh_conn *c = ctx;
    append(stream(c, sid), p, n);
    h2_consumed(&c->http.h2, sid, n);
}
/* Count one more replay of q after err: 1 when err allows it, else 0. */
static int replay(struct dns_doh_query *q, int err)
{
    if (err == H2_END_REFUSED && !q->retries.refused) {
        q->retries.refused = 1;
        return 1;
    }
    if (err == H2_END_GOAWAY && q->retries.goaway < DNS_DOH_GOAWAY_RETRIES) {
        q->retries.goaway++;
        return 1;
    }
    return 0;
}
static void end(void *ctx, uint32_t sid, int err)
{
    struct dns_doh_conn *c = ctx;
    struct dns_doh_query *q = stream(c, sid);
    if (!q)
        return;
    /* H2 reports REFUSED only before response headers. Replay once, with
     * the same queue used for unprocessed streams on a draining connection. */
    if (replay(q, err)) {
        q->sid = q->used = q->bad = q->content_type = 0;
        q->slot = DNS_DOH_SLOT_QUEUED;
        return;
    }
    if (err && !q->bad)
        q->bad = q->content_type ? DNS_DOH_ERROR_BODY : DNS_DOH_ERROR_TRANSPORT;
    q->slot = DNS_DOH_SLOT_DONE;
}
static int header1(void *ctx, const char *name, const char *val)
{
    struct dns_doh_conn *c = ctx;
    if (!strcmp(name, "content-type")) {
        c->active1->content_type = !strcmp(val, doh_type);
        if (!c->active1->content_type) {
            c->active1->bad = DNS_DOH_ERROR_CONTENT_TYPE;
            return -1;
        }
        return 0;
    }
    if (!strcmp(name, "connection") && !strcmp(val, "close"))
        c->close = 1;
    return 0;
}
static int body1(void *ctx, const uint8_t *p, size_t n)
{
    struct dns_doh_conn *c = ctx;
    append(c->active1, p, n);
    return 0;
}
int dns_doh_http_feed(void *ctx, const uint8_t *p, size_t n)
{
    struct dns_doh_conn *c = ctx;
    if (c->protocol == DNS_DOH_UNSET && dns_doh_http_ready(c))
        return -1;
    if (c->protocol == DNS_DOH_H2) {
        int rc = h2_feed(&c->http.h2, p, n);
        /* Cancel outside callbacks; HPACK must finish updating its table. */
        for (unsigned i = 0; i < DNS_FWD_QUERIES; i++) {
            struct dns_doh_query *q = &c->queries[i];
            if (q->done && q->bad && h2_cancel(&c->http.h2, q->sid))
                return -1;
        }
        return rc;
    }
    if (!c->active1)
        return -1;
    size_t used;
    int rc = http1_feed(&c->http.http1, p, n, &used);
    if (rc == HTTP1_ERROR || used != n ||
        (c->http.http1.status >= 200 && c->http.http1.status != 200)) {
        struct dns_doh_query *q = c->active1;
        if (c->http.http1.status >= 200 && c->http.http1.status != 200)
            q->bad = DNS_DOH_ERROR_STATUS;
        else if (!q->bad)
            q->bad = q->content_type ? DNS_DOH_ERROR_BODY : DNS_DOH_ERROR_TRANSPORT;
        c->close = 1;
        q->slot = DNS_DOH_SLOT_DONE;
        return 0;
    }
    if (rc == HTTP1_DONE) {
        c->active1->slot = DNS_DOH_SLOT_DONE;
        c->active1 = NULL;
    }
    return 0;
}
int dns_doh_http_ready(struct dns_doh_conn *c)
{
    if (c->protocol != DNS_DOH_UNSET)
        return 0;
    if (tls_alpn_is(&c->tls, "h2")) {
        c->protocol = DNS_DOH_H2;
        const struct h2_cb cb = {dns_doh_write, headers, data, end};
        return h2_init(&c->http.h2, &cb, c, c->h2buf, sizeof c->h2buf);
    }
    if (!tls_alpn_is(&c->tls, "") && !tls_alpn_is(&c->tls, "http/1.1"))
        return -1;
    c->protocol = DNS_DOH_HTTP1;
    return 0;
}
int dns_doh_http_send(struct dns_doh_conn *c)
{
    if (c->close)
        return 0;
    static const struct http1_header headers1[] = {
        {"Content-Type", doh_type}, {"Accept", doh_type}, {"User-Agent", "tailscaled/1.104.7"}};
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++) {
        struct dns_doh_query *q = &c->queries[i];
        if (q->slot != DNS_DOH_SLOT_QUEUED)
            continue;
        if (c->protocol == DNS_DOH_H2) {
            char length[24];
            fmt(length, sizeof length, "%u", (unsigned)q->len);
            const char *const h[] = {
                ":scheme", "https",      "content-type",       doh_type,         "accept",
                doh_type,  "user-agent", "tailscaled/1.104.7", "content-length", length,
                NULL};
            const struct h2_request r = {
                "POST", c->target.url + c->target.path, c->target.authority, h, q->wire, q->len};
            int sid = h2_request(&c->http.h2, &r);
            if (sid < 0)
                return !h2_accepts_streams(&c->http.h2) ? -1 : 0;
            q->sid = (uint32_t)sid;
            q->slot = DNS_DOH_SLOT_SENT;
        } else {
            if (c->active1)
                return 0;
            c->active1 = q;
            q->slot = DNS_DOH_SLOT_SENT;
            http1_init(&c->http.http1, header1, body1, c);
            const struct http1_request r = {
                "POST",   c->target.url + c->target.path,     c->target.authority,
                headers1, sizeof headers1 / sizeof *headers1, (int64_t)q->len};
            if (http1_request(&r, q->wire, dns_doh_write, c))
                return -1;
        }
    }
    return 0;
}
