/* Race bounded UDP/TCP upstream queries, after net/dns/resolver/forwarder.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _DEFAULT_SOURCE
#include "dns/dns_fwd.h"
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "base/feature.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/lit.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "base/resolv_conf.h"
#include "conn/conn.h"
#include "conn25/conn25.h"
#include "dns/dns.h"
#include "dns/dns_doh.h"
#include "dns/dns_fwd_internal.h"
#include "dns/dns_internal.h"
#include "dns/dns_query_internal.h"
#include "metrics/metrics.h"
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

static struct forward_query queries[DNS_FWD_QUERIES];

static void release(struct forward_query *q)
{
    loop_timer_stop(&q->timer);
    for (unsigned i = 0; i < q->count; i++) {
        dns_doh_cancel(&q->servers[i]);
        conn_close(&q->servers[i].udp);
        conn_close(&q->servers[i].tcp);
        if (q->servers[i].large)
            munmap(q->servers[i].large, q->servers[i].need - 2);
        q->servers[i].large = NULL;
    }
    dns_fwd_health_release(q);
    q->completion.done = NULL;
}
void dns_fwd_config_changing(void)
{
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++)
        dns_fwd_health_snapshot(&queries[i]);
}
void dns_fwd_cancel(void *ctx)
{
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++)
        if (queries[i].completion.done && queries[i].completion.ctx == ctx)
            release(&queries[i]);
}
void dns_fwd_cancel_all(void)
{
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++)
        if (queries[i].completion.done)
            release(&queries[i]);
    dns_doh_close_all();
    dns_fwd_health_clear();
}
static void finish(struct forward_query *q, uint8_t *p, size_t n)
{
    dns_reply_cb done = q->completion.done;
    void *ctx = q->completion.ctx;
    if (n && !q->tcp && n > q->limit)
        p[2] |= DNSMSG_FLAG_TC >> 8;
    /* The winning mapping stays borrowed through the callback. Detach it before
     * release: the callback may immediately reuse this transaction slot. */
    uint8_t *large = NULL;
    size_t mapped = 0;
    for (unsigned i = 0; i < q->count; i++)
        if (q->servers[i].large && p == q->servers[i].large) {
            large = q->servers[i].large;
            mapped = q->servers[i].need - 2;
            q->servers[i].large = NULL;
        }
    release(q);
    done(ctx, p, n);
    if (large)
        munmap(large, mapped);
}
void dns_fwd_success(struct forward_query *q, uint8_t *p, size_t n)
{
    dns_fwd_health_clear();
    finish(q, p, n);
}
void dns_fwd_failed(struct forward_query *q)
{
    for (unsigned i = 0; i < q->count; i++) {
        const struct upstream *s = &q->servers[i];
        if (s->state != DNS_FWD_DOH_DONE &&
            (!s->tcp_done || (s->state != DNS_FWD_UDP_DONE && s->state != DNS_FWD_UDP_TRUNCATED)))
            return;
    }
    if (q->saved_kind == DNS_FWD_SAVED_ERROR &&
        (!q->non_refused || (q->saved[3] & DNSMSG_FLAG_RCODE) == DNSMSG_RCODE_SERVER_FAILURE)) {
        finish(q, q->saved, q->saved_len);
        return;
    }
    int n = dns_fallback_reply(q->query + 2, q->len, q->saved, sizeof q->saved);
    put_be16(q->saved, q->original);
    finish(q, q->saved, n > 0 ? (size_t)n : 0);
}
static void doh_done(void *ctx, const uint8_t *p, size_t n)
{
    struct upstream *s = ctx;
    s->state = DNS_FWD_DOH_DONE;
    if (n >= DNSMSG_HEADER && n <= DNS_MAX_ANSWER) {
        metric_inc(DNS_FWD_SUCCESS);
        metric_change(DNS_FWD_TRUNCATED, (be16(p + 2) & DNSMSG_FLAG_TC) != 0);
        dns_fwd_success(s->query, (uint8_t *)p, n);
        return;
    }
    s->query->non_refused = 1;
    dns_fwd_failed(s->query);
}
enum dns_fwd_result dns_fwd_response(struct upstream *s, uint8_t *p, size_t n,
                                     enum dns_fwd_transport transport)
{
    struct forward_query *q = s->query;
    if (be16(p) != q->id) {
        if (transport == DNS_FWD_UDP)
            metric_inc(DNS_FWD_UDP_TXID);
        else
            metric_inc(DNS_FWD_TCP_TXID);
        return DNS_FWD_INVALID;
    }
    if (!(be16(p + 2) & DNSMSG_FLAG_QR))
        return DNS_FWD_INVALID;
    if (transport == DNS_FWD_UDP && n > DNS_UDP_REPLY_MAX) {
        if (q->tcp) {
            /* A failed TCP retry exposes the exact UDP prefix, as in Go's sendUDP. */
            n = DNS_UDP_REPLY_MAX;
            p[2] |= DNSMSG_FLAG_TC >> 8;
        } else
            n = dns_fwd_truncate_udp(p, DNS_UDP_REPLY_MAX);
    }
    /* Only the UDP/TCP upstream paths translate IDs; DoH preserves them. */
    put_be16(p, q->original);
    unsigned code = p[3] & DNSMSG_FLAG_RCODE;
    if (code == DNSMSG_RCODE_SERVER_FAILURE || code == DNSMSG_RCODE_REFUSED) {
        int refused = code == DNSMSG_RCODE_REFUSED;
        if (transport == DNS_FWD_UDP) {
            metric_change(DNS_FWD_UDP_REFUSED, refused);
            metric_change(DNS_FWD_UDP_SERVER, !refused);
        } else {
            metric_change(DNS_FWD_TCP_REFUSED, refused);
            metric_change(DNS_FWD_TCP_SERVER, !refused);
        }
        /* An error reply only TCP can carry past the buffer is dropped: real
         * servers send a header and question, and dns_fwd_failed() synthesizes SERVFAIL. */
        if (q->completion.report_error && !q->error_server) {
            if (!s->first_error)
                s->first_error = (uint8_t)code;
            else {
                s->second_error = (uint8_t)code;
                q->error_server = (uint8_t)(s - q->servers + 1);
            }
        }
        if (q->saved_kind == DNS_FWD_SAVED_NONE && n <= sizeof q->saved) {
            memcpy(q->saved, p, n);
            q->saved_len = n;
            q->saved_kind = DNS_FWD_SAVED_ERROR;
        }
        if (code != DNSMSG_RCODE_REFUSED)
            q->non_refused = 1;
        return DNS_FWD_SOFT_ERROR;
    }
    if (transport == DNS_FWD_UDP) {
        metric_inc(DNS_FWD_UDP_SUCCESS);
        metric_change(DNS_FWD_TRUNCATED, (be16(p + 2) & DNSMSG_FLAG_TC) != 0);
    } else
        metric_inc(DNS_FWD_TCP_SUCCESS);
    /* UDP clients receive TC as-is and retry over TCP themselves, like Go. */
    if (transport == DNS_FWD_UDP && q->tcp && (be16(p + 2) & DNSMSG_FLAG_TC)) {
        s->state = DNS_FWD_UDP_TRUNCATED;
        if (q->saved_kind != DNS_FWD_SAVED_TRUNCATED) {
            memcpy(q->saved, p, n);
            q->saved_len = n;
            q->saved_kind = DNS_FWD_SAVED_TRUNCATED;
        }
        return DNS_FWD_SOFT_ERROR;
    }
    metric_inc(DNS_FWD_SUCCESS);
    dns_fwd_success(q, p, n);
    return DNS_FWD_COMPLETE;
}
static const char *rcode_error(unsigned code)
{
    return code == DNSMSG_RCODE_REFUSED ? "response code indicates refusal"
                                        : "response code indicates server issue";
}

static void finish_timeout(struct forward_query *q)
{
    dns_fwd_health_timeout(q);
    if (!q->error_server) {
        finish(q, NULL, 0);
        return;
    }
    const struct upstream *s = &q->servers[q->error_server - 1];
    char addr[sizeof s->diagnostic_addr * 4], error[sizeof addr + 128];
    flag_quote(addr, sizeof addr, s->diagnostic_addr);
    fmt(error, sizeof error, "resolving using %s: %s\n%s", addr, rcode_error(s->first_error),
        rcode_error(s->second_error));
    struct dns_fwd_completion completion = q->completion;
    release(q);
    completion.report_error(completion.ctx, error);
}

static void tick(struct loop_timer *t)
{
    struct forward_query *q = container_of(t, struct forward_query, timer);
    uint64_t now = loop_now(), next = q->deadline;
    if (now >= q->deadline) {
        metric_inc(DNS_FWD_CONTEXT);
        if (q->non_refused || q->saved_kind == DNS_FWD_SAVED_ERROR)
            metric_inc(DNS_FWD_CONTEXT_ERROR);
        finish_timeout(q);
        return;
    }
    for (unsigned i = 0; i < q->count; i++) {
        struct upstream *s = &q->servers[i];
        if (s->state == DNS_FWD_DOH_ACTIVE || s->state == DNS_FWD_DOH_DONE)
            continue;
        if (s->state == DNS_FWD_UDP_WAITING && now >= s->start)
            dns_fwd_udp_start(s);
        if (s->state == DNS_FWD_UDP_WAITING) {
            if (s->start < next)
                next = s->start;
            continue;
        }
        uint64_t tcp_at = s->start;
        if (s->state == DNS_FWD_UDP_ACTIVE && (!q->tcp || conn_intercepted(&s->udp)))
            tcp_at += DNS_FWD_TCP_FALLBACK_MS;
        if (!s->tcp_done && !conn_active(&s->tcp) && now >= tcp_at)
            dns_fwd_tcp_start(s);
        if (!s->tcp_done && !conn_active(&s->tcp) && tcp_at < next)
            next = tcp_at;
        if (conn_active(&s->tcp)) {
            if (now >= s->tcp_deadline) {
                conn_close(&s->tcp);
                s->tcp_done = q->non_refused = 1;
                if (s->state == DNS_FWD_UDP_TRUNCATED) {
                    dns_fwd_success(q, q->saved, q->saved_len);
                    return;
                }
            } else if (s->tcp_deadline < next)
                next = s->tcp_deadline;
        }
    }
    dns_fwd_failed(q);
    if (q->completion.done)
        loop_timer_set(t, next > now ? next - now : 0);
}
static void clamp_edns(struct forward_query *q)
{
    size_t opt = dns_edns_opt(q->query + 2, q->len);
    if (opt) {
        uint8_t *size = q->query + 2 + opt + DNS_EDNS_UDP_SIZE_OFFSET;
        q->limit = be16(size);
        if (q->limit > DNS_UDP_REPLY_MAX) {
            q->limit = DNS_UDP_REPLY_MAX;
            put_be16(size, q->limit);
        }
    }
}

static void add_upstream(struct forward_query *q, const struct dns_config *c,
                         const struct dns_resolver *r, uint64_t now)
{
    if (!r->addr.off) {
        metric_inc(DNS_FWD_TYPE);
        q->non_refused = 1;
        return;
    }
    const char *text = dns_str(c, r->addr);
    struct netaddr ip = {0};
    int doh = !strncmp(text, LIT("https://")) || !strncmp(text, LIT("http://")) ||
        (UTS_HAS_CONN25 && !strncmp(text, LIT(CONN25_DNS_SCHEME)));
    uint32_t scope = 0;
    if (!doh && !dns_resolver_ip(text, &ip) && resolv_conf_parse_server(text, &ip, &scope)) {
        metric_inc(DNS_FWD_TYPE);
        q->non_refused = 1;
        return;
    }
    struct upstream *s = &q->servers[q->count++];
    s->query = q;
    s->addr = ip;
    s->scope = scope;
    s->udp.dns = s->tcp.dns = 1;
    s->tcp_done = s->first_error = 0;
    if (q->completion.report_error && !doh)
        fmt_copy(s->diagnostic_addr, sizeof s->diagnostic_addr, text);
    s->state = doh ? DNS_FWD_DOH_ACTIVE : DNS_FWD_UDP_WAITING;
    s->start = now + r->delay_ms;
    if (doh) {
        memcpy(s->buf, q->query + 2, q->len);
        put_be16(s->buf, q->original);
        const struct dns_doh_request request = {s->buf, q->len, s->buf, doh_done, s};
        if (dns_doh_start(c, r, &request)) {
            s->state = DNS_FWD_DOH_DONE;
            q->non_refused = 1;
        }
    }
}

int dns_fwd_start(const struct dns_config *c, const struct dns_forward *route, const uint8_t *query,
                  size_t n, enum dns_fwd_transport client, struct dns_fwd_completion completion)
{
    if (n < DNSMSG_HEADER || n > DNS_FWD_PACKET)
        return -1;
    struct forward_query *q = NULL;
    for (unsigned i = 0; i < DNS_FWD_QUERIES; i++)
        if (!queries[i].completion.done) {
            q = &queries[i];
            break;
        }
    if (!q) {
        metric_inc(DNS_LOCAL_QUEUE);
        return -1;
    }
    metric_inc(DNS_FWD);
    if (!route->resolvers.off)
        metric_inc(DNS_FWD_NO_UPSTREAM);
    q->completion = completion;
    q->len = n;
    q->tcp = client == DNS_FWD_TCP;
    q->count = q->non_refused = q->saved_kind = q->error_server = 0;
    q->original = be16(query);
    q->limit = 512;
    memcpy(q->query + 2, query, n);
    put_be16(q->query, (uint16_t)n);
    /* Dedicated source ports plus rewritten random IDs isolate all active jobs. */
    random_bytes(&q->id, sizeof q->id);
    put_be16(q->query + 2, q->id);
    clamp_edns(q);
    uint64_t now = loop_now();
    q->deadline = now + DNS_FWD_DEADLINE_MS;
    q->timer.cb = tick;
    dns_fwd_health_start(q, c, route);
    for (const struct dns_resolver *r = dns_at(c, route->resolvers);
         r && q->count < DNS_FWD_UPSTREAMS; r = dns_at(c, r->next))
        add_upstream(q, c, r, now);
    loop_timer_set(&q->timer, 0);
    return 0;
}
