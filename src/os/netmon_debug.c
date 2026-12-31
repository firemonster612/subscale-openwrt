/* Render Linux interfaces as the v1.104.7 PeerAPI debug page.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _DEFAULT_SOURCE
#include "base/html.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "os/netmon.h"
#include "os/netmon_internal.h"
#include <net/if.h> // IWYU pragma: keep -- IFF_* interface flags.
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static void flags(struct html_buf *w, uint32_t bits)
{
    static const struct {
        unsigned value;
        const char *name;
    } table[] = {{IFF_UP, "up"},
                 {IFF_BROADCAST, "broadcast"},
                 {IFF_LOOPBACK, "loopback"},
                 {IFF_POINTOPOINT, "pointtopoint"},
                 {IFF_MULTICAST, "multicast"},
                 {IFF_RUNNING, "running"}};
    const char *sep = "";
    for (size_t i = 0; i < sizeof table / sizeof *table; i++)
        if (bits & table[i].value) {
            html_format(w, "%s%s", sep, table[i].name);
            sep = "|";
        }
    if (!*sep)
        html_format(w, "0");
}

static int prefix_order(const struct netprefix *a, const struct netprefix *b)
{
    if (a->family != b->family)
        return a->family == AF_INET ? -1 : 1;
    return memcmp(a->ip, b->ip, netaddr_ip_len(a->family));
}

static void addresses(struct html_buf *w, const struct netmon_state *s, uint32_t index)
{
    const struct netprefix *sorted[NETMON_MAX_ADDRESSES];
    size_t count = 0;
    for (size_t i = 0; i < s->address_count; i++) {
        const struct netlink_address *a = &s->addresses[i];
        if (a->index != index)
            continue;
        size_t at = count++;
        while (at && prefix_order(sorted[at - 1], &a->prefix) > 0) {
            sorted[at] = sorted[at - 1];
            at--;
        }
        sorted[at] = &a->prefix;
    }
    for (size_t i = 0; i < count; i++) {
        char text[NETADDR_PREFIX_TEXT_MAX];
        prefix_format(sorted[i], text, sizeof text);
        html_format(w, "%s%s", i ? " " : "", text);
    }
}

static int has_cgnat(const struct netmon_state *s)
{
    static const struct netprefix cgnat = NETADDR_CGNAT_RANGE;
    const struct netaddr start = prefix_addr(&cgnat);
    for (size_t i = 0; i < s->address_count; i++) {
        const struct netlink_address *a = &s->addresses[i];
        const struct netaddr ip = prefix_addr(&a->prefix);
        if (!prefix_contains(&cgnat, &ip) && !prefix_contains(&a->prefix, &start))
            continue;
        const struct netmon_link *link = netmon_snapshot_link(s, a->index);
        if (link && (link->flags & IFF_UP) && !netmon_own_tunnel(link->name))
            return 1;
    }
    return 0;
}

void netmon_debug_interfaces(struct html_buf *w)
{
    const struct netmon_state *s = netmon_fresh_state();
    if (!s)
        s = netmon_current_state();
    html_format(w, "<h1>Interfaces</h1>\n");
    const struct netmon_link *route = s ? netmon_snapshot_link(s, s->default_index) : NULL;
    if (route) {
        html_format(w, "<h3>Default route is \"");
        html_buf_escape(w, route->name, strlen(route->name));
        html_format(w, "\"(%u)</h3>\n", s->main_default ? 0 : route->index);
    } else
        html_format(w, "<h3>Could not get the default route: no default route found</h3>\n");
    if (!s) {
        html_format(w, "Could not get interfaces: no interface state\n");
        return;
    }
    if (has_cgnat(s))
        html_format(w, "<p>There is another interface using the CGNAT range.</p>\n");
    html_format(w,
                "<table style='border-collapse: collapse' border=1 cellspacing=0 cellpadding=2>\n"
                "<tr><th>Index</th> <th>Name</th> <th>MTU</th> <th>Flags</th> <th>Addrs</th> "
                "<th>Extra</th> </tr>\n");
    for (size_t i = 0; i < s->link_count; i++) {
        const struct netmon_link *link = &s->links[i];
        html_format(w, "<tr><td>%u</td> <td>", link->index);
        html_buf_escape(w, link->name, strlen(link->name));
        html_format(w, "</td> <td>%u</td> <td>", link->mtu);
        flags(w, link->flags);
        html_format(w, "</td> <td>[");
        addresses(w, s, link->index);
        html_format(w, "]</td> </tr>\n");
    }
    html_format(w, "</table>\n");
}
