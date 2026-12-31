/* Sans-IO local DNS replies and longest-suffix forwarding decisions.
 * Answer rules ported from Tailscale net/dns/resolver.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "dns/dns.h"
#include "base/ascii.h"
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "dns/dns_internal.h"
#include "dns/dns_query_internal.h"
#include <stdint.h>
#include <string.h>

enum {
    DNS_BAD_QUESTION = -1,
    DNS_BAD_FQDN = -2,
};

/* The question name with its trailing dot ("." for the root), refusing control
 * characters and spaces; *end is the offset of QTYPE, which must fit with QCLASS. */
static int question(const uint8_t *q, size_t n, char out[256], size_t *end)
{
    *end = DNSMSG_HEADER;
    if (dnsmsg_name(q, n, end, out))
        return DNS_BAD_QUESTION;
    size_t len = 0;
    for (; out[len]; len++)
        if (!dns_name_char((unsigned char)out[len]))
            return DNS_BAD_FQDN;
    out[len] = '.';
    out[len + 1] = 0;
    return n - *end >= 4 ? (int)len + 1 : DNS_BAD_QUESTION;
}
/* Picks the most specific route's resolvers for a query we do not answer: 1 with *fwd
 * set, or 0 when the reply stays local (Bonjour NXDOMAIN, or SERVFAIL when no route has
 * resolvers). */
static int route(const struct dns_config *c, const char *canon, struct dns_reply *r,
                 struct dns_forward *fwd)
{
    r->local = 0;
    if (dns_name_bonjour(canon)) {
        dns_reply_count(r, DNS_FWD);
        dns_reply_count(r, DNS_FWD_BONJOUR);
        r->code = DNSMSG_RCODE_NAME_ERROR;
        r->flags = (r->flags & ~DNSMSG_FLAG_RA) | (r->flags & DNSMSG_FLAG_RD ? DNSMSG_FLAG_RA : 0);
        return 0;
    }
    struct dns_forward selected = dns_route_resolvers(c, canon);
    if (!fwd || !selected.resolvers.off) {
        dns_reply_count(r, DNS_FWD);
        dns_reply_count(r, DNS_FWD_NO_UPSTREAM);
        r->code = DNSMSG_RCODE_SERVER_FAILURE;
        return 0;
    }
    *fwd = selected;
    return 1;
}
size_t dns_edns_opt(const uint8_t *q, size_t n)
{
    enum {
        OPT_SIZE = 11
    };
    if (n < DNSMSG_HEADER + OPT_SIZE || !be16(q + 10))
        return 0;
    size_t offset = n - OPT_SIZE;
    const uint8_t *opt = q + offset;
    if (!opt[0] && be16(opt + 1) == DNSMSG_TYPE_OPT && !opt[6] && !be16(opt + 9))
        return offset;
    return 0;
}
static int reply_query(const struct dns_config *c, const uint8_t *q, size_t n, uint8_t *out,
                       size_t cap, struct dns_forward *fwd)
{
    if (!c->mem || !out || !q)
        return DNS_INVALID;
    if (fwd)
        memset(fwd, 0, sizeof *fwd);
    char original[256] = "", canon[256];
    size_t end;
    unsigned echoed = ~(unsigned)(DNSMSG_FLAG_QR | DNSMSG_FLAG_Z | DNSMSG_FLAG_RCODE);
    struct dns_reply r = {.local = 1, .synthetic = !fwd, .original = original};
    int name_len = DNS_BAD_QUESTION;
    if (n >= DNSMSG_HEADER) {
        r.id = be16(q);
        uint16_t flags = be16(q + 2);
        r.flags = flags & echoed;
        if (!(flags & DNSMSG_FLAG_QR) && be16(q + 4))
            name_len = question(q, n, original, &end);
    }
    if (name_len < 0) {
        if (name_len == DNS_BAD_FQDN)
            dns_reply_count(&r, DNS_RESPOND_FQDN);
        else if (n >= DNSMSG_HEADER && !be16(q + 4))
            dns_reply_count(&r, DNS_RESPOND_NO_QUESTION);
        else
            dns_reply_count(&r, DNS_RESPOND_PARSE);
        r.code = DNSMSG_RCODE_FORMAT_ERROR;
    } else {
        r.type = be16(q + end);
        r.class = be16(q + end + 2);
        memcpy(canon, original, (size_t)name_len + 1);
        ascii_lower_in_place(canon);
        int answered = r.type == DNSMSG_TYPE_PTR ? dns_answer_ptr(c, canon, &r)
                                                 : dns_answer_name(c, canon, &r);
        if (answered) {
            if (r.type == DNSMSG_TYPE_PTR)
                dns_reply_count(&r, DNS_REVERSE_ANSWER);
            else
                dns_reply_count(&r, DNS_NAME_ANSWER);
        }
        if (!answered && route(c, canon, &r, fwd))
            return DNS_FORWARD;
    }
    /* Forwarded queries check EDNS in clamp_edns; only replies need the limit here. */
    size_t opt = dns_edns_opt(q, n);
    r.max = opt ? be16(q + opt + DNS_EDNS_UDP_SIZE_OFFSET) : 512;
    return dns_reply_write(c->now, &r, out, cap);
}

int dns_query(const struct dns_config *c, const uint8_t *q, size_t n, uint8_t *out, size_t cap,
              struct dns_forward *fwd)
{
    return fwd ? reply_query(c, q, n, out, cap, fwd) : DNS_INVALID;
}

int dns_fallback_reply(const uint8_t *q, size_t n, uint8_t *out, size_t cap)
{
    uint32_t mem;
    struct dns_config c;
    (void)dns_config_init(&c, &mem, sizeof mem);
    return reply_query(&c, q, n, out, cap, NULL);
}
