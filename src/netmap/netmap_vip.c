/* Decode the single service-host capability mapping the stock client accepts.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "netmap/netmap_vip.h"
#include "base/netaddr.h"
#include "netmap/netmap.h"
#include "proto/json_value.h"
#include <stddef.h>

void netmap_vip_foreach(const struct netmap *map, netmap_vip_visit *visit, void *ctx)
{
    if (!map)
        return;
    size_t n, pos = 0, len, ignored;
    const char *cap = netmap_node_cap(map, netmap_self(map), "service-host", &n);
    if (!cap || *cap != '[')
        return;
    const char *mapping = json_value_item(cap, n, &pos, &len);
    if (!mapping || *mapping != '{' || json_value_item(cap, n, &pos, &ignored))
        return;
    size_t member = 0;
    char name[256];
    const char *ips;
    while ((ips = json_value_next(mapping, len, &member, name, sizeof name, &n))) {
        if (*ips != '[')
            continue;
        size_t item = 0, alen;
        const char *value;
        while ((value = json_value_item(ips, n, &item, &alen))) {
            char text[NETADDR_TEXT_MAX];
            struct netaddr ip;
            if (!json_value_string(value, alen, text, sizeof text) && !netaddr_parse(&ip, text))
                visit(ctx, name, &ip);
        }
    }
}
