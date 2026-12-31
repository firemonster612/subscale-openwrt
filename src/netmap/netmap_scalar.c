/* Decode one MapResponse scalar into its staged field: numbers, booleans, strings,
 * keys, RFC3339 times, IPs, prefixes, endpoints and packet filter addresses.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/gotime.h"
#include "base/hex.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/parse.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include "proto/json.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static int address(uint8_t ip[16], uint8_t *family, const char *s)
{
    struct netaddr a;
    if (netaddr_parse(&a, s))
        return -1;
    memcpy(ip, a.ip, 16);
    *family = a.family;
    return 0;
}
static int ip_value(struct netmap *m, void *v, enum nm_type type, const char *s, size_t n)
{
    char text[256];
    if (n >= sizeof text || memchr(s, 0, n))
        return -1;
    memcpy(text, s, n);
    text[n] = 0;
    if (type == NETMAP_T_PREFIX || type == NETMAP_T_IP) {
        struct netprefix *p = &((struct nm_prefix *)v)->prefix;
        char *slash = strchr(text, '/');
        if ((type == NETMAP_T_PREFIX) != !!slash)
            return -1;
        if (slash)
            *slash++ = 0;
        if (address(p->ip, &p->family, text))
            return -1;
        uint64_t max = netaddr_bit_len(p->family), bits = max;
        if ((slash && parse_u64(slash, strlen(slash), 10, &bits)) || bits > max)
            return -1;
        p->bits = (uint8_t)bits;
        return 0;
    }
    struct nm_endpoint *ep = v;
    char *host = text, *port;
    if (text[0] == '[') {
        host++;
        char *end = strchr(host, ']');
        if (!end || end[1] != ':')
            return -1;
        *end = 0;
        port = end + 2;
    } else {
        port = strrchr(host, ':');
        if (!port)
            return -1;
        *port++ = 0;
        if (strchr(host, ':'))
            return -1;
    }
    uint64_t p;
    if (parse_u64(port, strlen(port), 10, &p) || p > 65535)
        return -1;
    char *zone = strchr(host, '%');
    if (zone) {
        *zone++ = 0;
        if (!zone[0])
            return -1;
        ep->zone = netmap_copy_string(m, zone, strlen(zone));
    }
    if (address(ep->ip, &ep->family, host) || (ep->family == AF_INET && (zone || text[0] == '[')))
        return -1;
    ep->port = (uint16_t)p;
    return 0;
}

/* parseIPSet's accepted spellings, stored as one inclusive range. Invalid
 * sets contribute no match, just as MatchesFromFilterRules' partial result. */
static int filter_ip(struct netmap *m, struct nm_filter_addr *a, const char *s, size_t n)
{
    char text[256];
    a->family = NETMAP_FILTER_NONE;
    a->cap = 0;
    if (memchr(s, 0, n))
        return 0;
    if (n >= 4 && !memcmp(s, LIT("cap:"))) {
        if (n > 4)
            a->cap = netmap_copy_string(m, s + 4, n - 4).off;
        return m->error ? -1 : 0;
    }
    if (n >= sizeof text)
        return 0;
    memcpy(text, s, n);
    text[n] = 0;
    if (!strcmp(text, "*")) {
        a->family = NETMAP_FILTER_ANY;
        return 0;
    }
    char *slash = strchr(text, '/'), *end = strchr(text, '-');
    struct netaddr first, last;
    if (slash) {
        *slash++ = 0;
        uint64_t bits;
        if (netaddr_parse(&first, text) || parse_u64(slash, strlen(slash), 10, &bits) ||
            bits > netaddr_bit_len(first.family))
            return 0;
        last = first;
        unsigned len = netaddr_ip_len(first.family);
        for (unsigned i = 0; i < len; i++) {
            unsigned keep = bits >= 8 ? 8 : (unsigned)bits;
            uint8_t mask = (uint8_t)(255u << (8 - keep));
            if (first.ip[i] & ~mask)
                return 0;
            last.ip[i] |= (uint8_t)~mask;
            bits -= keep;
        }
    } else if (end) {
        *end++ = 0;
        if (netaddr_parse(&first, text) || netaddr_parse(&last, end) ||
            first.family != last.family || memcmp(first.ip, last.ip, 16) > 0)
            return 0;
    } else {
        if (netaddr_parse(&first, text))
            return 0;
        last = first;
    }
    a->family = first.family;
    memcpy(a->first_ip, first.ip, 16);
    memcpy(a->last_ip, last.ip, 16);
    return 0;
}

/* One JSON token, as json_parser hands it to netmap_parse_token. */
int netmap_scalar(struct netmap *m, nm_off object, const struct nm_field *f, const struct nm_tok *k)
{
    enum json_tok t = k->t;
    const char *s = k->s;
    size_t n = k->n;
    void *p = netmap_stage(m, object);
    void *v = (uint8_t *)p + f->offset;
    if (t == JSON_NULL || (f->type == NETMAP_T_BLOB && k->truncated))
        return 0;
    if (k->truncated) {
        m->error = NETMAP_OVERFLOW;
        return -1;
    }
    if (f->bit)
        ((struct nm_node *)p)->present |= f->bit;
    switch (f->type) {
    case NETMAP_T_FILTERIP:
        return t == JSON_STR ? filter_ip(m, p, s, n) : -1;
    case NETMAP_T_U16: {
        uint64_t port;
        if (t != JSON_NUM || parse_u64(s, n, 10, &port) || port > 65535)
            return -1;
        *(uint16_t *)v = (uint16_t)port;
        return 0;
    }
    case NETMAP_T_BADBITS: {
        int64_t bits;
        if (t != JSON_NUM || json_parse_i64(s, n, &bits))
            return -1;
        *(uint8_t *)v = 1;
        return 0;
    }
    case NETMAP_T_I64:
        return t == JSON_NUM ? json_parse_i64(s, n, v) : -1;
    case NETMAP_T_BOOL:
    case NETMAP_T_OPTBOOL:
        if (t != JSON_TRUE && t != JSON_FALSE)
            return -1;
        *(uint8_t *)v = (t == JSON_TRUE) + (f->type == NETMAP_T_OPTBOOL);
        return 0;
    case NETMAP_T_BLOB:
        if (UTS_HAS_C2N && UTS_HAS_DEBUG) {
            if (t != JSON_STR)
                return -1;
            *(struct nm_str *)v = netmap_take_blob(m, s, n);
            return m->error ? -1 : 0;
        }
        /* fall through */
    case NETMAP_T_STRING:
    case NETMAP_T_DECIMAL:
        if (t != (f->type == NETMAP_T_DECIMAL ? JSON_NUM : JSON_STR))
            return -1;
        *(struct nm_str *)v = netmap_copy_string(m, s, n);
        return m->error ? -1 : 0;
    case NETMAP_T_NODEKEY:
    case NETMAP_T_DISCOKEY: {
        const char *prefix = f->type == NETMAP_T_NODEKEY ? "nodekey:" : "discokey:";
        size_t z = strlen(prefix);
        if (t != JSON_STR || n != z + 64 || memcmp(s, prefix, z) != 0)
            return -1;
        return hex_decode(v, s + z, 64);
    }
    case NETMAP_T_TIME:
        return t == JSON_STR ? gotime_parse(v, s, n) : -1;
    case NETMAP_T_PREFIX:
    case NETMAP_T_ENDPOINT:
    case NETMAP_T_IP:
        return t == JSON_STR ? ip_value(m, v, f->type, s, n) : -1;
    default:
        return -1;
    }
}
