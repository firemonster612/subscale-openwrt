/* Own at most four lazily mapped DoH connections and defer their replies. */
/* Behavior ported from Tailscale net/dns/resolver and net/dns/publicdns.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _DEFAULT_SOURCE
#include "dns/dns_doh.h"
#include "base/dnsmsg.h"
#include "base/feature.h"
#include "base/lifecycle.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "dns/dns.h"
#include "dns/dns_doh_internal.h"
#include "dns/dns_fwd.h"
#include "metrics/metrics.h"
#include "proto/h2.h"
#include "proto/tls.h"
#include <errno.h>
#include <openssl/prov_ssl.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>

/* Connection timing in loop milliseconds. */
enum {
    DNS_DOH_IDLE_MS = 10000,      /* forwarder.go dohIdleConnTimeout */
    DNS_DOH_BUSY_WAKE_MS = 10000, /* first wake after (re)connecting while queries are live */
    DNS_DOH_BUSY_POLL_MS = 1000,  /* later wakes while queries are live */
    DNS_DOH_DIAL_STAGGER_MS = 300 /* dnscache fallbackDelay between bootstrap IPs */
};
/* The connection pool: one mapping per upstream in use, at most DNS_DOH_CONNECTIONS. An evicted
 * connection that is delivering leaves the pool but stays mapped until its delivery returns;
 * one connection delivers at a time, so at most one lives outside the pool. */
enum {
    DNS_DOH_CONNECTIONS = 4
};
static struct dns_doh_conn *dns_doh_pool[DNS_DOH_CONNECTIONS];
/* A connection's lifetime around the completion callbacks, whose legal steps are
 * lifetime_successors; lifetime_enter alone writes it. LIVE: no callback is on the stack, so a
 * release unmaps the connection at once. DELIVERING: progress runs the callbacks, which may
 * submit, cancel or evict, so a release only drops the callbacks and makes it CLOSING.
 * CLOSING: released while delivering; progress unmaps it once the callbacks return. A release
 * may come again in CLOSING, as an eviction after a cancel of every context. */
enum dns_doh_lifetime {
    DNS_DOH_LIVE,
    DNS_DOH_DELIVERING,
    DNS_DOH_CLOSING
};
static const uint16_t lifetime_successors[] = {
    [DNS_DOH_LIVE] = TO(DNS_DOH_DELIVERING),
    [DNS_DOH_DELIVERING] = TO(DNS_DOH_LIVE) | TO(DNS_DOH_CLOSING),
    [DNS_DOH_CLOSING] = TO(DNS_DOH_CLOSING),
};
static void lifetime_enter(struct dns_doh_conn *c, enum dns_doh_lifetime next)
{
    lifecycle_check(lifetime_successors, c->lifetime, next);
    c->lifetime = (uint8_t)next;
}
static void tick(struct loop_timer *t);
static void ready(struct conn *stream, unsigned events);
static int admit(const struct dns_doh_target *target, const struct dns_doh_request *request,
                 struct dns_doh_retries retries);

static void close_dial(struct dns_doh_dial *d)
{
    conn_close(&d->stream);
    d->active = 0;
}
static void destroy(struct dns_doh_conn *c)
{
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++)
        dns_doh_free_answer(&c->queries[i]);
    loop_timer_stop(&c->timer);
    c->io = NULL;
    for (unsigned i = 0; i < DNS_DOH_IPS; i++)
        close_dial(&c->dial[i]);
    if (c->tls.buffer)
        tls_destroy(&c->tls);
    for (unsigned i = 0; i < DNS_DOH_CONNECTIONS; i++)
        if (dns_doh_pool[i] == c)
            dns_doh_pool[i] = NULL;
    munmap(c, sizeof *c + c->target.count * sizeof *c->target.ips);
}
static void release(struct dns_doh_conn *c)
{
    if (c->lifetime == DNS_DOH_LIVE) {
        destroy(c);
        return;
    }
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++)
        c->queries[i].done = NULL;
    c->failed = 1;
    lifetime_enter(c, DNS_DOH_CLOSING);
}
/* Free a pool slot; a delivering connection leaves the pool now. */
static void evict(unsigned slot)
{
    struct dns_doh_conn *c = dns_doh_pool[slot];
    dns_doh_pool[slot] = NULL;
    release(c);
}
static void reconnect(struct dns_doh_conn *c)
{
    c->io = NULL;
    for (unsigned i = 0; i < DNS_DOH_IPS; i++)
        close_dial(&c->dial[i]);
    tls_destroy(&c->tls);
    c->tls = (struct tls_conn){0};
    c->active1 = NULL;
    c->next_ip = c->close = 0;
    c->protocol = DNS_DOH_UNSET;
    c->txlen = c->txoff = 0;
    c->started = loop_now();
}
void dns_doh_close_all(void)
{
    for (unsigned i = 0; i < DNS_DOH_CONNECTIONS; i++)
        if (dns_doh_pool[i])
            release(dns_doh_pool[i]);
}
void dns_doh_cancel(void *ctx)
{
    for (unsigned i = 0; i < DNS_DOH_CONNECTIONS; i++) {
        struct dns_doh_conn *c = dns_doh_pool[i];
        if (!c)
            continue;
        for (unsigned j = 0; j < DNS_FWD_QUERIES; j++) {
            struct dns_doh_query *q = &c->queries[j];
            if (q->done && q->ctx == ctx) {
                dns_doh_free_answer(q);
                q->done = NULL;
                q->wire = NULL;
                if (q->slot >= DNS_DOH_SLOT_SENT && c->protocol == DNS_DOH_H2) {
                    if (h2_cancel(&c->http.h2, q->sid))
                        c->failed = 1;
                    q->sid = 0;
                } else if (q->slot >= DNS_DOH_SLOT_SENT && c->protocol == DNS_DOH_HTTP1) {
                    /* HTTP/1 has one request on the wire. Cancel its socket;
                     * queued requests retain their slots and dial afresh. */
                    reconnect(c);
                }
                q->slot = DNS_DOH_SLOT_FREE;
            }
        }
        loop_timer_set(&c->timer, 0);
    }
}
static int flush(struct dns_doh_conn *c)
{
    while (c->txoff < c->txlen) {
        ssize_t n = conn_write(c->io, c->tx + c->txoff, c->txlen - c->txoff);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            break;
        if (n <= 0)
            return -1;
        c->txoff += (size_t)n;
    }
    if (c->txoff == c->txlen)
        c->txoff = c->txlen = 0;
    return 0;
}
static int socket_write(void *ctx, const uint8_t *p, size_t n)
{
    struct dns_doh_conn *c = ctx;
    if (c->txoff) {
        memmove(c->tx, c->tx + c->txoff, c->txlen - c->txoff);
        c->txlen -= c->txoff;
        c->txoff = 0;
    }
    if (n > sizeof c->tx - c->txlen)
        return -1;
    memcpy(c->tx + c->txlen, p, n);
    c->txlen += n;
    return flush(c);
}
int dns_doh_write(void *ctx, const uint8_t *p, size_t n)
{
    struct dns_doh_conn *c = ctx;
    return c->target.plain ? socket_write(c, p, n) : tls_write(&c->tls, p, n);
}
static void count_error(const struct dns_doh_query *q, int answered)
{
    unsigned error = q->bad;
    if (!error && !answered)
        error = q->content_type ? DNS_DOH_ERROR_BODY : DNS_DOH_ERROR_TRANSPORT;
    else if (!error && !q->content_type)
        error = DNS_DOH_ERROR_CONTENT_TYPE;
    switch (error) {
    case DNS_DOH_ERROR_TRANSPORT:
        metric_inc(DNS_DOH_TRANSPORT);
        break;
    case DNS_DOH_ERROR_STATUS:
        metric_inc(DNS_DOH_STATUS);
        break;
    case DNS_DOH_ERROR_CONTENT_TYPE:
        metric_inc(DNS_DOH_CONTENT_TYPE);
        break;
    case DNS_DOH_ERROR_BODY:
        metric_inc(DNS_DOH_BODY);
        break;
    default:
        break;
    }
}
/* Never deliver replies inside TLS/H2 callbacks: completion cancels other races. */
static void deliver(struct dns_doh_conn *c)
{
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++) {
        struct dns_doh_query *q = &c->queries[i];
        int answered = q->slot == DNS_DOH_SLOT_DONE;
        if (!answered && !c->failed)
            continue;
        dns_reply_cb done = q->done;
        void *ctx = q->ctx;
        size_t n = !answered || q->bad || !q->content_type ? 0 : q->used;
        q->done = NULL;
        q->wire = NULL;
        q->sid = 0;
        q->slot = DNS_DOH_SLOT_FREE;
        if (done) {
            if (UTS_HAS_CLIENTMETRICS && !n)
                count_error(q, answered);
            c->idle = loop_now();
            done(ctx, q->large ? q->large : q->answer, n);
            dns_doh_free_answer(q);
        }
    }
}
static void dial_ready(struct conn *stream, unsigned events)
{
    struct dns_doh_dial *d = container_of(stream, struct dns_doh_dial, stream);
    struct dns_doh_conn *c = d->conn;
    if (events == CONN_HUP) {
        close_dial(d);
        loop_timer_set(&c->timer, 0);
        return;
    }
    c->io = stream;
    stream->ready = ready;
    for (unsigned i = 0; i < DNS_DOH_IPS; i++)
        if (&c->dial[i] != d)
            close_dial(&c->dial[i]);
    if (c->target.plain) {
        c->protocol = DNS_DOH_HTTP1;
        loop_timer_set(&c->timer, 0);
        return;
    }
    static const uint8_t alpn[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    struct tls_options options = tls_https_options(c->target.host, alpn, sizeof alpn);
    options.minimum_version = TLS1_3_VERSION;
    const struct tls_callbacks cb = {socket_write, dns_doh_http_feed};
    if (tls_init(&c->tls, &options, &cb, c, c->tlsbuf, sizeof c->tlsbuf))
        c->failed = 1;
    loop_timer_set(&c->timer, 0);
}
static void dial_next(struct dns_doh_conn *c)
{
    unsigned i = c->next_ip++;
    struct dns_doh_dial *d = &c->dial[i % DNS_DOH_IPS];
    close_dial(d);
    d->conn = c;
    d->stream.ready = dial_ready;
    d->active = !conn_dial(&d->stream, &c->target.ips[i]);
}
/* After an HTTP/2 GOAWAY, close c and move its unsent queries to another connection. */
static void requeue_after_goaway(struct dns_doh_conn *c)
{
    c->close = 1;
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++) {
        struct dns_doh_query *q = &c->queries[i];
        if (q->slot != DNS_DOH_SLOT_QUEUED)
            continue;
        const struct dns_doh_request request = {q->wire, q->len, q->answer, q->done, q->ctx};
        if (!admit(&c->target, &request, q->retries)) {
            q->done = NULL;
            q->slot = DNS_DOH_SLOT_FREE;
        }
    }
}
/* Dial the next bootstrap address when it is due or no dial is pending, and lower *next
 * to the time the address after it is due. Returns -1 when every address has been dialed and
 * none is pending. */
static int dial_when_due(struct dns_doh_conn *c, uint64_t now, uint64_t *next)
{
    int pending = 0;
    for (unsigned i = 0; i < DNS_DOH_IPS; i++)
        pending |= c->dial[i].active;
    if (c->next_ip >= c->target.count)
        return pending ? 0 : -1;
    uint64_t at = c->started + (uint64_t)c->next_ip * DNS_DOH_DIAL_STAGGER_MS;
    /* Reuse four dial slots while walking the complete bootstrap list. */
    if (!pending || now >= at) {
        dial_next(c);
        if (c->next_ip >= c->target.count)
            return 0;
        at += DNS_DOH_DIAL_STAGGER_MS;
    }
    if (at < *next)
        *next = at;
    return 0;
}
static void advance(struct dns_doh_conn *c)
{
    if (c->protocol == DNS_DOH_H2 && h2_goaway_received(&c->http.h2))
        requeue_after_goaway(c);
    deliver(c);
    unsigned active = 0, inflight = 0;
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++) {
        active += c->queries[i].done != NULL;
        inflight += c->queries[i].slot == DNS_DOH_SLOT_SENT;
    }
    uint64_t now = loop_now();
    if (active)
        c->idle = now;
    if (c->failed || (!active && (c->close || now - c->idle >= DNS_DOH_IDLE_MS))) {
        c->failed = 1;
        deliver(c);
        release(c);
        return;
    }
    if (c->close && !inflight)
        reconnect(c);
    if ((c->protocol == DNS_DOH_HTTP1 || c->tls.state == TLS_READY) &&
        (dns_doh_http_ready(c) || dns_doh_http_send(c))) {
        c->failed = 1;
        loop_timer_set(&c->timer, 0);
        return;
    }
    uint64_t next = active ? c->started + DNS_DOH_BUSY_WAKE_MS : c->idle + DNS_DOH_IDLE_MS;
    if (!c->io && dial_when_due(c, now, &next)) {
        c->failed = 1;
        loop_timer_set(&c->timer, 0);
        return;
    }
    /* Query deadlines are owned by the forwarder. Wake periodically while busy
     * so cancellation also retires a stalled connection with no live requests. */
    if (next <= now)
        next = now + DNS_DOH_BUSY_POLL_MS;
    loop_timer_set(&c->timer, next - now);
}
static void progress(struct dns_doh_conn *c)
{
    lifetime_enter(c, DNS_DOH_DELIVERING);
    advance(c);
    if (c->lifetime == DNS_DOH_CLOSING) {
        destroy(c);
        return;
    }
    lifetime_enter(c, DNS_DOH_LIVE);
}
static void tick(struct loop_timer *t)
{
    struct dns_doh_conn *c = container_of(t, struct dns_doh_conn, timer);
    progress(c);
}
static void ready(struct conn *stream, unsigned events)
{
    struct dns_doh_dial *d = container_of(stream, struct dns_doh_dial, stream);
    struct dns_doh_conn *c = d->conn;
    if ((events & CONN_OUT) && flush(c))
        c->failed = 1;
    uint8_t in[2048];
    for (unsigned batch = 0; !c->failed && batch < 16; batch++) {
        ssize_t n = conn_read(stream, in, sizeof in);
        if (n < 0 && (errno == EAGAIN || errno == EINTR))
            break;
        int plain = c->target.plain;
        if (n < 0 ||
            (n > 0 &&
             (plain ? dns_doh_http_feed(c, in, (size_t)n) : tls_feed(&c->tls, in, (size_t)n))))
            c->failed = 1;
        if (!c->failed && (!n || c->tls.state == TLS_CLOSED)) {
            /* Close-delimited HTTP/1 bodies complete only at a clean EOF. */
            if (c->protocol != DNS_DOH_HTTP1 ||
                (c->active1 &&
                 ((!plain && c->tls.state != TLS_CLOSED) || dns_doh_http_feed(c, NULL, 0))))
                c->failed = 1;
            c->close = 1;
        }
        if (n <= 0)
            break;
        if (batch == 15)
            conn_wake(stream);
    }
    progress(c);
}
/* The pooled connection to target that can take another query, or NULL. */
static struct dns_doh_conn *pool_find(const struct dns_doh_target *target)
{
    struct dns_doh_conn *found = NULL;
    for (unsigned i = 0; i < DNS_DOH_CONNECTIONS; i++) {
        struct dns_doh_conn *c = dns_doh_pool[i];
        if (c && !c->failed && !c->close && dns_doh_target_same(target, &c->target))
            found = c;
    }
    return found;
}
static int has_queries(const struct dns_doh_conn *c)
{
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++)
        if (c->queries[i].done)
            return 1;
    return 0;
}
/* A new connection to target in a free pool slot, evicting the longest idle connection
 * without queries when no slot is free. NULL when every connection is busy or mapping fails. */
static struct dns_doh_conn *pool_open(const struct dns_doh_target *target)
{
    unsigned available = DNS_DOH_CONNECTIONS, oldest = DNS_DOH_CONNECTIONS;
    for (unsigned i = 0; i < DNS_DOH_CONNECTIONS; i++) {
        struct dns_doh_conn *c = dns_doh_pool[i];
        if (!c)
            available = i;
        else if (!has_queries(c) &&
                 (oldest == DNS_DOH_CONNECTIONS || c->idle < dns_doh_pool[oldest]->idle))
            oldest = i;
    }
    if (available == DNS_DOH_CONNECTIONS && oldest != DNS_DOH_CONNECTIONS) {
        evict(oldest);
        available = oldest;
    }
    if (available == DNS_DOH_CONNECTIONS)
        return NULL;
    /* A fixed four-connection budget. Anonymous pages stay untouched until
     * used; munmap releases TLS/frame pages when the connection retires. */
    struct dns_doh_conn *c = mmap(NULL, sizeof *c + target->count * sizeof *target->ips,
                                  PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (c == MAP_FAILED)
        return NULL;
    dns_doh_pool[available] = c;
    c->target = *target;
    c->target.ips = (void *)(c + 1);
    memcpy(c->target.ips, target->ips, target->count * sizeof *target->ips);
    c->started = c->idle = loop_now();
    c->timer.cb = tick;
    return c;
}
/* Put request in a free query slot of c: 0, or -1 when every slot is taken. */
static int queue_request(struct dns_doh_conn *c, const struct dns_doh_request *request,
                         struct dns_doh_retries retries)
{
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++) {
        struct dns_doh_query *q = &c->queries[i];
        if (q->slot != DNS_DOH_SLOT_FREE)
            continue;
        q->wire = request->query;
        q->len = request->len;
        q->answer = request->answer;
        q->done = request->done;
        q->ctx = request->ctx;
        q->used = q->bad = q->content_type = 0;
        q->slot = DNS_DOH_SLOT_QUEUED;
        q->retries = retries;
        c->idle = loop_now();
        loop_timer_set(&c->timer, 0);
        return 0;
    }
    return -1;
}
static int admit(const struct dns_doh_target *target, const struct dns_doh_request *request,
                 struct dns_doh_retries retries)
{
    struct dns_doh_conn *c = pool_find(target);
    if (!c)
        c = pool_open(target);
    return c ? queue_request(c, request, retries) : -1;
}
int dns_doh_start(const struct dns_config *config, const struct dns_resolver *resolver,
                  const struct dns_doh_request *request)
{
    struct dns_doh_target target;
    if (!request->done || !request->answer || request->len < DNSMSG_HEADER ||
        request->len > DNS_FWD_PACKET)
        return -1;
    if (dns_doh_target(&target, config, resolver)) {
        metric_inc(DNS_FWD_TYPE);
        return -1;
    }
    metric_inc(DNS_FWD_DOH);
    int rc = admit(&target, request, (struct dns_doh_retries){0});
    dns_doh_target_free(&target);
    if (rc)
        metric_inc(DNS_DOH_TRANSPORT);
    return rc;
}
