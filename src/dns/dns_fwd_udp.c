/* UDP upstream sends, reply validation and truncation.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */

#define _DEFAULT_SOURCE
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "dns/dns_fwd.h"
#include "dns/dns_fwd_internal.h"
#include "metrics/metrics.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

static uint8_t receive_buf[DNS_UDP_REPLY_MAX];

/* Find the end of an encoded name without chasing compression pointers. */
static size_t name_end(const uint8_t *p, size_t n, size_t pos)
{
    while (pos < n) {
        unsigned len = p[pos++];
        if (!len)
            return pos;
        if (len >= 192)
            return pos < n ? pos + 1 : n;
        if (len > 63 || len > n - pos)
            break;
        pos += len;
    }
    return n;
}
/* The kernel dropped the tail. Retain only complete questions and records. */
size_t dns_fwd_truncate_udp(uint8_t *p, size_t n)
{
    size_t pos = DNSMSG_HEADER;
    for (unsigned section = 4; section <= 10; section += 2) {
        unsigned count = be16(p + section), kept = 0;
        size_t fixed = section == 4 ? 4 : 10;
        for (; kept < count; kept++) {
            size_t head = name_end(p, n, pos);
            if (n - head < fixed)
                break;
            size_t end = head + fixed;
            if (section != 4)
                end += be16(p + end - 2);
            if (end > n)
                break;
            pos = end;
        }
        if (kept < count)
            n = pos;
        put_be16(p + section, (uint16_t)kept);
    }
    p[2] |= DNSMSG_FLAG_TC >> 8;
    return pos;
}
static void udp_failed(struct upstream *s)
{
    struct forward_query *q = s->query;
    /* One upstream's soft error must not defeat another upstream's answer. */
    conn_close(&s->udp);
    if (s->state != DNS_FWD_UDP_TRUNCATED)
        s->state = DNS_FWD_UDP_DONE;
    if (!s->tcp_done && !conn_active(&s->tcp))
        dns_fwd_tcp_start(s);
    if (s->tcp_done && s->state == DNS_FWD_UDP_TRUNCATED) {
        dns_fwd_success(q, q->saved, q->saved_len);
        return;
    }
    dns_fwd_failed(q);
}
enum {
    UDP_READ_BATCH = 16
};
static void udp_ready(struct conn *c, unsigned events)
{
    if (!(events & (CONN_IN | CONN_HUP | CONN_WAKE)))
        return;
    struct upstream *s = container_of(c, struct upstream, udp);
    for (unsigned batch = 0; batch < UDP_READ_BATCH; batch++) {
        ssize_t n = conn_read_datagram(c, receive_buf, sizeof receive_buf);
        if (n < 0 && errno == EAGAIN)
            return;
        if (n < 0) {
            metric_inc(DNS_FWD_UDP_READ);
            udp_failed(s);
            return;
        }
        if (n < DNSMSG_HEADER)
            continue;
        enum dns_fwd_result result = dns_fwd_response(s, receive_buf, (size_t)n, DNS_FWD_UDP);
        if (result == DNS_FWD_COMPLETE)
            return;
        if (result == DNS_FWD_SOFT_ERROR) {
            udp_failed(s);
            return;
        }
    }
    conn_wake(c);
}
void dns_fwd_udp_start(struct upstream *s)
{
    metric_inc(DNS_FWD_UDP);
    struct forward_query *q = s->query;
    struct conn *c = &s->udp;
    s->state = DNS_FWD_UDP_ACTIVE;
    c->ready = udp_ready;
    int dial =
        s->scope ? conn_dial_udp_kernel(c, &s->addr, s->scope, 0) : conn_dial_udp(c, &s->addr);
    if (dial || conn_write(c, q->query + 2, q->len) != (ssize_t)q->len) {
        metric_inc(DNS_FWD_UDP_WRITE);
        conn_close(c);
        s->state = DNS_FWD_UDP_DONE;
        q->non_refused = 1;
    } else
        metric_inc(DNS_FWD_UDP_WROTE);
}
