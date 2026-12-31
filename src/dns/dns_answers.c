/* Local host, zone and PTR answers for MagicDNS.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */

#include "base/ascii.h"
#include "base/dnsmsg.h"
#include "base/netaddr.h"
#include "dns/dns.h"
#include "dns/dns_internal.h"
#include "dns/dns_query_internal.h"
#include "metrics/metrics.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static const char symbolic[] = "magicdns.localhost-tailscale-daemon.";
static const uint8_t service4[4] = TAILCFG_SERVICE_IP4;
static const uint8_t service6[16] = TAILCFG_SERVICE_IP6;
static const uint8_t mapped6[13] = {0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0xab,
                                    0x12, 0x48, 0x43, 0xcd, 0x96, 0x62};
static const char *zone(const struct dns_config *c, const char *q)
{
    const char *best = NULL;
    /* The reference sorts local domains lexically, rather than by specificity. */
    for (const struct dns_route *r = dns_at(c, c->routes); r; r = dns_at(c, r->next)) {
        const char *s = dns_str(c, r->name);
        if (!r->resolvers.off && dns_name_within(s, q) && (!best || strcmp(s, best) < 0))
            best = s;
    }
    return best;
}
static const char *ptr(const struct dns_config *c, const struct netaddr *ip)
{
    if ((ip->family == AF_INET && !memcmp(ip->ip, service4, 4)) ||
        (ip->family == AF_INET6 && !memcmp(ip->ip, service6, 16)))
        return symbolic;
    for (unsigned extra = 1;; extra--) {
        for (const struct dns_host *h = dns_at(c, c->hosts); h; h = dns_at(c, h->next)) {
            if (h->extra != extra)
                continue;
            for (const struct dns_address *a = dns_at(c, h->addresses); a; a = dns_at(c, a->next))
                if (a->ptr && a->family == ip->family &&
                    !memcmp(a->ip, ip->ip, netaddr_ip_len(ip->family)))
                    return dns_str(c, h->name);
        }
        if (!extra)
            break;
    }
    return NULL;
}
/* Extra records override exact queries, but never the node subdomain index. */
static const struct dns_host *lookup_extra(const struct dns_config *c, const char *q)
{
    for (const struct dns_host *h = dns_at(c, c->hosts); h; h = dns_at(c, h->next))
        if (h->extra && !strcmp(dns_str(c, h->name), q))
            return h;
    return NULL;
}
static const struct dns_host *lookup(const struct dns_config *c, const char *q)
{
    if (!c->magic && strchr(q, '.') == q + strlen(q) - 1)
        return NULL;
    for (const struct dns_host *h = dns_at(c, c->hosts); h; h = dns_at(c, h->next)) {
        const char *s = dns_str(c, h->name);
        if (h->extra || !strcmp(s, "."))
            continue;
        size_t i = 0;
        while (s[i] && q[i]) {
            if (ascii_to_lower(s[i]) != q[i])
                break;
            i++;
        }
        if (!s[i] && !q[i])
            return h;
        if (!c->suffix.off || !s[i] || !i || s[i - 1] != '.' || q[i])
            continue;
        const char *suffix = dns_str(c, c->suffix);
        while (s[i] && *suffix) {
            if (ascii_to_lower(s[i++]) != *suffix)
                break;
            suffix++;
        }
        if (!s[i] && !*suffix)
            return h;
    }
    return NULL;
}
/* PTR for a tailnet address: 1 when answered here (a name, or NXDOMAIN inside a local
 * zone), 0 to forward. */
int dns_answer_ptr(const struct dns_config *c, const char *canon, struct dns_reply *r)
{
    if (dns_name_bonjour(canon)) {
        dns_reply_count(r, DNS_REVERSE_BONJOUR);
        return 0;
    }
    if (!dns_name_reverse(canon, &r->ip)) {
        dns_reply_count(r, DNS_REVERSE_OTHER);
        return 0;
    }
    if (r->ip.family == AF_INET6 && !memcmp(r->ip.ip, mapped6, sizeof mapped6)) {
        struct netaddr v4 = {.family = AF_INET,
                             .ip = {100, r->ip.ip[13], r->ip.ip[14], r->ip.ip[15]}};
        r->target = ptr(c, &v4);
    }
    if (!r->target)
        r->target = ptr(c, &r->ip);
    if (r->target) {
        r->answers = 1;
        return 1;
    }
    r->soa = zone(c, canon);
    if (!r->soa) {
        dns_reply_count(r, DNS_REVERSE_OTHER);
        return 0;
    }
    r->code = DNSMSG_RCODE_NAME_ERROR;
    return 1;
}
/* The host with addresses that answers canon: an extra record, a node, or the nearest
 * parent node that serves its subdomains. */
static const struct dns_host *find_host(const struct dns_config *c, const char *canon)
{
    const struct dns_host *h = lookup_extra(c, canon);
    if (!h)
        h = lookup(c, canon);
    if (h)
        return h->addresses.off ? h : NULL;
    for (const char *parent = strchr(canon, '.'); parent && parent[1];
         parent = strchr(parent + 1, '.')) {
        const struct dns_host *p = lookup(c, parent + 1);
        if (p && p->subdomain)
            return p->addresses.off ? p : NULL;
    }
    return NULL;
}

static void count_address_answer(unsigned type, int found)
{
    if (type == DNSMSG_TYPE_A) {
        metric_change(DNS_RESOLVE_OK_A, found);
        metric_change(DNS_RESOLVE_NO_A, !found);
    } else if (type == DNSMSG_TYPE_AAAA) {
        metric_change(DNS_RESOLVE_OK_AAAA, found);
        metric_change(DNS_RESOLVE_NO_AAAA, !found);
    } else if (type == DNSMSG_TYPE_ALL) {
        metric_change(DNS_RESOLVE_OK_ALL, found);
        metric_change(DNS_RESOLVE_NO_ALL, !found);
    }
}
/* Any other query type: 1 when answered here, 0 to forward. */
int dns_answer_name(const struct dns_config *c, const char *canon, struct dns_reply *r)
{
    dns_reply_count(r, DNS_RESOLVE);
    unsigned type = r->type;
    int address = type == DNSMSG_TYPE_A || type == DNSMSG_TYPE_AAAA || type == DNSMSG_TYPE_ALL;
    if (dns_name_within("onion.", canon) && strcmp(canon, "onion.") != 0) {
        dns_reply_count(r, DNS_RESOLVE_ONION);
        r->code = DNSMSG_RCODE_NAME_ERROR;
        r->soa = zone(c, canon);
        return 1;
    }
    if (!strcmp(canon, symbolic) && (type == DNSMSG_TYPE_A || type == DNSMSG_TYPE_AAAA)) {
        int v4 = type == DNSMSG_TYPE_A;
        r->ip.family = v4 ? AF_INET : AF_INET6;
        memcpy(r->ip.ip, v4 ? service4 : service6, netaddr_ip_len(r->ip.family));
    } else if (!dns_name_via(canon, type, &r->ip)) {
        const struct dns_host *h = find_host(c, canon);
        if (!h) {
            r->soa = zone(c, canon);
            if (!r->soa) {
                dns_reply_count(r, DNS_RESOLVE_REFUSED);
                return 0;
            }
            dns_reply_count(r, DNS_RESOLVE_MISSING);
            r->code = DNSMSG_RCODE_NAME_ERROR;
            return 1;
        }
        if (type == DNSMSG_TYPE_NS || type == DNSMSG_TYPE_SOA || type == DNSMSG_TYPE_AXFR ||
            type == DNSMSG_TYPE_HINFO) {
            dns_reply_count(r, DNS_RESOLVE_NOT_IMPL);
            r->code = DNSMSG_RCODE_NOT_IMPLEMENTED;
        } else if (!address)
            dns_reply_count(r, DNS_RESOLVE_NO_RECORD);
        for (const struct dns_address *a = dns_at(c, h->addresses); address && a;
             a = dns_at(c, a->next)) {
            if (!a->answer || (type == DNSMSG_TYPE_A && a->family != AF_INET) ||
                (type == DNSMSG_TYPE_AAAA && a->family != AF_INET6))
                continue;
            r->ip = dns_address_ip(a);
            break;
        }
        if (!r->synthetic)
            count_address_answer(type, r->ip.family != 0);
    }
    if (r->ip.family)
        r->answers = 1;
    else if (!r->code && address)
        r->soa = zone(c, canon);
    return 1;
}
