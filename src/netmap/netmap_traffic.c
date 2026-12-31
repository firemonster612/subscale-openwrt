/* Score peers by Hostinfo.Location.Priority and seed the tie-break hash with the client ID.
 * After Tailscale net/traffic. Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "netmap/netmap_traffic.h"
#include "base/bytes.h"
#include "netmap/exit_node.h"
#include "netmap/netmap_internal.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <stddef.h>
#include <stdint.h>

int64_t netmap_traffic_priority(const struct netmap *m, const struct nm_node *n)
{
    size_t len;
    const char *loc = exit_node_location(m, n, &len);
    int64_t priority = 0;
    const char *value = loc ? json_value_member(loc, len, "Priority", &len) : NULL;
    if (value)
        (void)json_parse_i64(value, len, &priority);
    return priority;
}

uint64_t netmap_traffic_rank(int64_t self, int64_t node)
{
    uint8_t bytes[16];
    put_be64(bytes, (uint64_t)self);
    put_be64(bytes + 8, (uint64_t)node);
    uint64_t hash = netmap_fnv1a(NETMAP_FNV_OFFSET, bytes, sizeof bytes);
    hash ^= hash >> 30;
    hash *= UINT64_C(0xbf58476d1ce4e5b9);
    hash ^= hash >> 27;
    hash *= UINT64_C(0x94d049bb133111eb);
    return hash ^ (hash >> 31);
}
