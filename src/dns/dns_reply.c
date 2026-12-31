/* Serialize MagicDNS replies, including the DNS wire writer.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */

#include "base/dnsmsg.h"
#include "base/netaddr.h"
#include "dns/dns.h"
#include "dns/dns_query_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct writer {
    uint8_t *buf;
    size_t len, cap;
    int error;
};
static void bytes(struct writer *w, const void *p, size_t n)
{
    if (n > w->cap - w->len) {
        w->error = DNS_OVERFLOW;
        return;
    }
    memcpy(w->buf + w->len, p, n);
    w->len += n;
}
static void word(struct writer *w, unsigned n)
{
    uint8_t b[2] = {(uint8_t)(n >> 8), (uint8_t)n};
    bytes(w, b, 2);
}
static void number(struct writer *w, uint32_t n)
{
    word(w, n >> 16);
    word(w, n & 65535);
}
static void name(struct writer *w, const char *s)
{
    while (*s && strcmp(s, ".") != 0) {
        const char *dot = strchr(s, '.');
        if (!dot || dot - s > 63) {
            w->error = DNS_INVALID;
            return;
        }
        uint8_t n = (uint8_t)(dot - s);
        bytes(w, &n, 1);
        bytes(w, s, n);
        s = dot + 1;
    }
    const uint8_t zero = 0;
    bytes(w, &zero, 1);
}
static void rr(struct writer *w, const char *q, unsigned type, unsigned ttl, unsigned len)
{
    name(w, q);
    word(w, type);
    word(w, DNSMSG_CLASS_INET);
    number(w, ttl);
    word(w, len);
}
static size_t wirelen(const char *s)
{
    return !strcmp(s, ".") ? 1 : strlen(s) + 1;
}
int dns_reply_write(uint32_t now, const struct dns_reply *r, uint8_t *out, size_t cap)
{
    unsigned flags = r->flags | DNSMSG_FLAG_QR;
    if (r->local || r->code == DNSMSG_RCODE_SERVER_FAILURE)
        flags |= DNSMSG_FLAG_AA;
    if (r->local && (flags & DNSMSG_FLAG_RD))
        flags |= DNSMSG_FLAG_RA;
    int echo = r->type || !r->code || !r->local;
    struct writer w = {out, 0, cap, 0};
    word(&w, r->id);
    word(&w, flags | r->code);
    word(&w, echo ? 1 : 0);
    word(&w, r->answers);
    word(&w, r->soa ? 1 : 0);
    word(&w, 0);
    if (echo) {
        name(&w, r->original);
        word(&w, r->type);
        word(&w, r->class);
    }
    if (r->answers && r->target) {
        rr(&w, r->original, DNSMSG_TYPE_PTR, 5, (unsigned)wirelen(r->target));
        name(&w, r->target);
    } else if (r->answers) {
        unsigned len = netaddr_ip_len(r->ip.family);
        rr(&w, r->original, len == 4 ? DNSMSG_TYPE_A : DNSMSG_TYPE_AAAA, 5, len);
        bytes(&w, r->ip.ip, len);
    }
    if (r->soa) {
        rr(&w, r->soa, DNSMSG_TYPE_SOA, 10, (unsigned)(wirelen(r->soa) * 2 + 20));
        name(&w, r->soa);
        name(&w, r->soa);
        number(&w, now);
        for (unsigned i = 0; i < 4; i++)
            number(&w, 10);
    }
    if (w.error)
        return w.error;
    if (r->local && w.len > r->max)
        out[2] |= DNSMSG_FLAG_TC >> 8;
    return (int)w.len;
}
