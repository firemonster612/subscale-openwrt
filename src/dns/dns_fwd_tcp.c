/* TCP upstream connection, framing and bounded reply storage.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */

#define _DEFAULT_SOURCE
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "dns/dns.h"
#include "dns/dns_fwd.h"
#include "dns/dns_fwd_internal.h"
#include "metrics/metrics.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/types.h>

static int tcp_receive(struct upstream *s)
{
    while (s->received < s->need) {
        uint8_t *buf = s->large ? s->large + s->received - 2 : s->buf + s->received;
        size_t left = s->need - s->received;
        ssize_t n = conn_read(&s->tcp, buf, left);
        if (n < 0 && (errno == EAGAIN || errno == EINTR))
            return 0;
        if (n <= 0)
            return -1;
        s->received += (size_t)n;
        if (s->received == 2 && s->need == 2) {
            size_t len = be16(s->buf);
            if (len < DNSMSG_HEADER || len > DNS_MAX_ANSWER)
                return -1;
            s->need = len + 2;
            if (len > DNS_FWD_PACKET) {
                /* At most QUERIES * UPSTREAMS mappings, each <= DNS_MAX_ANSWER bytes.
                 * Small answers reuse buf; large pages live only in flight. */
                s->large =
                    mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (s->large == MAP_FAILED) {
                    s->large = NULL;
                    return -1;
                }
            }
        }
    }
    return 1;
}
/* Returns 1 after sending the entire frame, 0 when blocked, or -1 on error. */
static int tcp_send(struct upstream *s)
{
    struct forward_query *q = s->query;
    while (s->sent < q->len + 2) {
        const uint8_t *data = q->query + s->sent;
        size_t left = q->len + 2 - s->sent;
        ssize_t n = conn_write(&s->tcp, data, left);
        if (n < 0 && (errno == EAGAIN || errno == EINTR))
            return 0;
        if (n <= 0)
            return -1;
        s->sent += (size_t)n;
    }
    return 1;
}

static enum dns_fwd_result tcp_progress(struct upstream *s, unsigned events)
{
    if ((events & CONN_OUT) && s->sent < s->query->len + 2) {
        int sent = tcp_send(s);
        if (sent < 0)
            metric_inc(DNS_FWD_TCP_WRITE);
        else if (sent > 0)
            metric_inc(DNS_FWD_TCP_WROTE);
        if (sent <= 0)
            return sent < 0 ? DNS_FWD_INVALID : DNS_FWD_PENDING;
    }
    if (!(events & (CONN_IN | CONN_HUP)))
        return DNS_FWD_PENDING;
    int received = tcp_receive(s);
    if (received < 0)
        metric_inc(DNS_FWD_TCP_READ);
    if (received <= 0)
        return received < 0 ? DNS_FWD_INVALID : DNS_FWD_PENDING;
    return dns_fwd_response(s, s->large ? s->large : s->buf + 2, s->need - 2, DNS_FWD_TCP);
}

static void finish_progress(struct upstream *s, enum dns_fwd_result result)
{
    if (result == DNS_FWD_COMPLETE || result == DNS_FWD_PENDING)
        return;
    struct forward_query *q = s->query;
    if (result == DNS_FWD_INVALID)
        q->non_refused = 1;
    conn_close(&s->tcp);
    s->tcp_done = 1;
    if (s->state == DNS_FWD_UDP_TRUNCATED)
        dns_fwd_success(q, q->saved, q->saved_len);
    else
        dns_fwd_failed(q);
}
static void tcp_ready(struct conn *c, unsigned events)
{
    struct upstream *s = container_of(c, struct upstream, tcp);
    finish_progress(s, tcp_progress(s, events));
}

static int tcp_dial(struct upstream *s)
{
    if (s->scope)
        return conn_dial_scoped(&s->tcp, &s->addr, s->scope);
    if (!conn_dial(&s->tcp, &s->addr))
        return 0;
    if (errno != ENOSPC || !conn_intercepted(&s->udp))
        return -1;
    /* A pending lwIP UDP leg can give its slot to TCP when the pool is full. */
    conn_close(&s->udp);
    s->state = DNS_FWD_UDP_DONE;
    return conn_dial(&s->tcp, &s->addr);
}
void dns_fwd_tcp_start(struct upstream *s)
{
    metric_inc(DNS_FWD_TCP);
    s->tcp.ready = tcp_ready;
    if (tcp_dial(s)) {
        s->tcp_done = s->query->non_refused = 1;
        return;
    }
    s->sent = s->received = 0;
    s->need = 2;
    s->tcp_deadline = loop_now() + DNS_FWD_TCP_TIMEOUT_MS;
}
