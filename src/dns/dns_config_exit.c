/* Choose override resolvers exclusively, otherwise exit-node PeerAPI DNS.
 * After ipn/ipnlocal/dnsconfig.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/netaddr.h"
#include "dns/dns.h"
#include "dns/dns_internal.h"
#include "netmap/netmap.h"
#include "netmap/netmap_metadata.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <stdint.h>
#include <string.h>

static void exit_resolvers(struct dns_config *c, struct dns_resolver_ref *list)
{
    struct dns_resolver *r;
    while ((r = dns_edit(c, *list)))
        if (r->use_with_exit)
            list = &r->next;
        else
            *list = r->next;
}
static void keep_exit_resolvers(struct dns_config *c)
{
    exit_resolvers(c, &c->defaults);
    struct dns_route_ref *link = &c->routes;
    struct dns_route *r;
    while ((r = dns_edit(c, *link))) {
        if (r->resolvers.off) {
            exit_resolvers(c, &r->resolvers);
            if (!r->resolvers.off) {
                *link = r->next;
                continue;
            }
        }
        link = &r->next;
    }
}

static int can_proxy_dns(const struct netmap *m, const struct nm_node *peer)
{
    if (peer->cap >= 26)
        return 1;
    size_t len;
    const char *host = netmap_metadata(m, peer, NM_META_HOSTINFO, &len);
    const char *services = host ? json_value_member(host, len, "Services", &len) : NULL;
    size_t cursor = 0, item_len;
    const char *item;
    while (services && (item = json_value_item(services, len, &cursor, &item_len))) {
        static const char dns_proto[] = "peerapi-dns-proxy";
        char proto[sizeof dns_proto];
        size_t n;
        const char *value = json_value_member(item, item_len, "Proto", &n);
        if (!value || json_value_string(value, n, proto, sizeof proto) ||
            strcmp(proto, dns_proto) != 0)
            continue;
        value = json_value_member(item, item_len, "Port", &n);
        uint64_t port;
        if (value && !json_parse_u64(value, n, &port) && port && port <= UINT16_MAX)
            return 1;
    }
    return 0;
}

const struct nm_node *dns_exit_peer(const struct netmap *m, const char *id)
{
    const struct nm_node *peer = netmap_first(m, netmap_state(m)->peers);
    while (peer && strcmp(netmap_string(m, peer->stable_id), id) != 0)
        peer = netmap_next(m, peer);
    return peer;
}

int dns_exit_doh_url(const struct netmap *m, const struct nm_node *peer,
                     char url[DNS_EXIT_DOH_URL_MAX])
{
    struct netaddr addr;
    if (!netmap_peerapi(m, peer, &addr))
        return 0;
    char host[NETADDR_PORT_TEXT_MAX];
    netaddr_format_port(&addr, host, sizeof host);
    fmt(url, DNS_EXIT_DOH_URL_MAX, "http://%s/dns-query", host);
    return 1;
}

int dns_config_exit(struct dns_config *c, const struct netmap *m, const char *id)
{
    if (!*id)
        return 0;
    const struct nm_node *exit = dns_exit_peer(m, id);
    if (exit && can_proxy_dns(m, exit)) {
        keep_exit_resolvers(c);
        if (c->defaults.off)
            return 0;
        char url[DNS_EXIT_DOH_URL_MAX];
        if (!dns_exit_doh_url(m, exit, url)) {
            c->exit_dns_unavailable = 1;
            return 0;
        }
        return dns_config_set_resolver(c, url);
    }
    if (c->defaults.off)
        return 0;
    if (exit && exit->wireguard_only && exit->exit_dns.first.off)
        return dns_config_set_defaults(c, m, exit->exit_dns);
    const struct nm_dns *dns = netmap_at(m, netmap_state(m)->dns);
    return dns ? dns_config_set_defaults(c, m, dns->fallback) : 0;
}
