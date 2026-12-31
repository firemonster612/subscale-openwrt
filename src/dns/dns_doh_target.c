/* Validate DoH URLs and select the reference's non-recursive bootstrap IPs. */
/* Behavior ported from Tailscale net/dns/resolver and net/dns/publicdns.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _DEFAULT_SOURCE
#include "base/feature.h"
#include "base/lit.h"
#include "base/netaddr.h"
#include "base/url.h"
#include "conn25/conn25.h"
#include "dns/dns.h"
#include "dns/dns_doh_internal.h"
#include "dns/dns_internal.h"
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

static int parse_url(struct dns_doh_target *t, const char *url)
{
    size_t len = strlen(url);
    struct url_http u;
    if (len >= sizeof t->url || url_http_split(&u, url) || u.authority_len >= sizeof t->authority ||
        memchr(u.authority, '@', u.authority_len) || u.host_len >= sizeof t->host)
        return -1;
    for (const char *p = u.authority; *p; p++)
        if ((unsigned char)*p <= 32 || (unsigned char)*p >= 127 || *p == '#')
            return -1;
    memcpy(t->authority, u.authority, u.authority_len);
    t->authority[u.authority_len] = 0;
    memcpy(t->host, u.host, u.host_len);
    t->host[u.host_len] = 0;
    t->port = u.port;
    t->plain = !u.https;
    memcpy(t->url, url, len + 1);
    t->path = (uint16_t)(u.rest - url);
    /* HTTP request-target always has a path, even for an empty URL path. */
    if (!*u.rest || *u.rest == '?') {
        if (len + 1 >= sizeof t->url)
            return -1;
        memmove(t->url + t->path + 1, t->url + t->path, len - t->path + 1);
        t->url[t->path] = '/';
    }
    return 0;
}
int dns_doh_target(struct dns_doh_target *t, const struct dns_config *c,
                   const struct dns_resolver *r)
{
    memset(t, 0, sizeof *t);
    const char *url = dns_str(c, r->addr);
    char peer_url[CONN25_DNS_URL_MAX];
    if (UTS_HAS_CONN25 && !strncmp(url, LIT(CONN25_DNS_SCHEME))) {
        if (conn25_dns_url(url + sizeof CONN25_DNS_SCHEME - 1, peer_url))
            return -1;
        url = peer_url;
    }
    if (!r->addr.off || parse_url(t, url))
        return -1;
    t->ips = t->small_ips;
    if (t->plain) {
        /* Plain HTTP is exclusively the authenticated overlay PeerAPI path, which a
         * build without the PeerAPI client (ts_omit_peerapiclient) cannot use. */
        if (!UTS_HAS_PEERAPICLIENT || netaddr_parse(&t->ips[0], t->host) ||
            !netaddr_is_tailscale(&t->ips[0]))
            return -1;
        t->count = 1;
    } else
        t->count = dns_doh_ips(url, t->ips, DNS_DOH_IPS);
    if (!t->count) {
        for (const struct dns_address *a = dns_at(c, r->bootstrap); a; a = dns_at(c, a->next))
            t->count++;
        if (t->count > DNS_DOH_IPS) {
            t->ips = mmap(NULL, t->count * sizeof *t->ips, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (t->ips == MAP_FAILED)
                return -1;
        }
        t->count = 0;
        for (const struct dns_address *a = dns_at(c, r->bootstrap); a; a = dns_at(c, a->next))
            t->ips[t->count++] = dns_address_ip(a);
    }
    if (!t->count && !netaddr_parse(&t->ips[0], t->host))
        t->count = 1;
    for (unsigned i = 0; i < t->count; i++)
        t->ips[i].port = t->port;
    return t->count ? 0 : -1;
}
void dns_doh_target_free(struct dns_doh_target *t)
{
    if (t->ips != t->small_ips)
        munmap(t->ips, t->count * sizeof *t->ips);
}
int dns_doh_target_same(const struct dns_doh_target *a, const struct dns_doh_target *b)
{
    if (strcmp(a->url, b->url) != 0 || a->count != b->count)
        return 0;
    for (unsigned i = 0; i < a->count; i++)
        if (!netaddr_equal(&a->ips[i], &b->ips[i]))
            return 0;
    return 1;
}
