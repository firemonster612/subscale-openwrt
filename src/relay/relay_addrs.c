/* The relay server's candidate addresses (addrDiscoveryLoop): the static endpoints from
 * prefs first, then local addresses on the bound ports and the mappings that STUN through
 * the DERP map's servers observed from the server's own sockets. Cloud metadata lookups
 * are left out. Ported from Tailscale net/udprelay/server.go and net/netcheck.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/bytes.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "base/random.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "proto/stun.h"
#include "relay/relay_internal.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

enum {
    STUN_WAIT_MS = 3000, /* a round's STUN window; netcheck's report allows 5 s */
    STUN_REGIONS = 64,   /* regions probed per family, one bit each in asked */
    SEEN_MAX = 8,        /* distinct mappings kept per family */
    /* server.go's next round: tstime.RandomDurationBetween(20s, 26s), in [min, max). */
    ROUND_MIN_MS = 20000,
    ROUND_MAX_MS = 26000
};
struct seen {
    struct netaddr addr;
    uint16_t count;
};
static struct {
    struct loop_timer round, done;
    const struct netmap *nm;
    struct netaddr statics[RELAY_ADDRS], dynamic[RELAY_ADDRS];
    size_t nstatics, ndynamic;
    struct seen seen[2][SEEN_MAX]; /* IPv4, IPv6; the first answer stands for GlobalV4/V6 */
    uint8_t nseen[2], txid[8], running;
    uint64_t asked[2]; /* unanswered requests of this round, by region index */
} ra;

static void add(struct netaddr *list, size_t *n, const struct netaddr *a)
{
    for (size_t i = 0; i < *n; i++)
        if (netaddr_equal(&list[i], a))
            return;
    if (*n < RELAY_ADDRS)
        list[(*n)++] = *a;
}
/* getAllAddrPortsCopyLocked: statics, then dynamic. */
static void publish(void)
{
    struct netaddr all[RELAY_ADDRS];
    size_t n = ra.nstatics;
    memcpy(all, ra.statics, n * sizeof *all);
    for (size_t i = 0; i < ra.ndynamic && n < RELAY_ADDRS; i++)
        all[n++] = ra.dynamic[i];
    relay_session_set_addrs(all, n);
}
void relay_addrs_config(const struct netmap *map, const struct ipn_prefs *prefs)
{
    size_t cursor = 0;
    char text[64];
    ra.nm = map;
    ra.nstatics = 0;
    while (prefs && ra.nstatics < RELAY_ADDRS &&
           ipn_prefs_next_string(prefs, IPF_RELAY_SERVER_STATIC_ENDPOINTS, &cursor, text,
                                 sizeof text) >= 0)
        if (!netaddr_parse_port(&ra.statics[ra.nstatics], text))
            ra.nstatics++;
    if (ra.running)
        publish();
}
/* getAddrPorts' result: local addresses, STUN's best mapping per family and any other
 * mapping seen twice, and the bound IPv4 port on the best mapping when mappings vary. */
static void finish(void)
{
    struct netaddr local[NETLINK_LOCAL_MAX];
    size_t nl;
    ra.asked[0] = ra.asked[1] = 0;
    if (netlink_local_addresses(local, NETLINK_LOCAL_MAX, &nl))
        return;
    ra.ndynamic = 0;
    for (size_t i = 0; i < nl; i++) {
        local[i].port = relay_bound_port(local[i].family);
        if (local[i].port)
            add(ra.dynamic, &ra.ndynamic, &local[i]);
    }
    for (int f = 0; f < 2; f++)
        for (size_t i = 0; i < ra.nseen[f]; i++)
            if (!i || ra.seen[f][i].count > 1)
                add(ra.dynamic, &ra.ndynamic, &ra.seen[f][i].addr);
    if (ra.nseen[0] > 1) {
        struct netaddr fixed = ra.seen[0][0].addr;
        fixed.port = relay_bound_port(AF_INET);
        add(ra.dynamic, &ra.ndynamic, &fixed);
    }
    publish();
}
static void done_fired(struct loop_timer *t)
{
    (void)t;
    finish();
}
/* One request per region and family, from the matching socket, with this round's
 * transaction prefix, the region index and the family in the ID. */
static void send_stun(void)
{
    unsigned index = 0;
    for (const struct nm_region *g = netmap_regions(ra.nm); g && index < STUN_REGIONS;
         g = netmap_next(ra.nm, g), index++)
        for (int f = 0; f < 2 && !g->no_measure; f++) {
            struct netaddr to;
            uint8_t txid[12] = {0}, request[40];
            int family = f ? AF_INET6 : AF_INET;
            if (!relay_bound_port(family) || netmap_stun_target(ra.nm, g, family, &to))
                continue;
            memcpy(txid, ra.txid, sizeof ra.txid);
            put_be16(txid + 8, (uint16_t)index);
            txid[10] = (uint8_t)f;
            if (stun_request(request, sizeof request, txid) > 0 &&
                !relay_send(&to, request, sizeof request))
                ra.asked[f] |= UINT64_C(1) << index;
        }
}
static void round_fired(struct loop_timer *t)
{
    uint32_t jitter;
    random_bytes(&jitter, sizeof jitter);
    loop_timer_set(t, ROUND_MIN_MS + jitter % (ROUND_MAX_MS - ROUND_MIN_MS));
    random_bytes(ra.txid, sizeof ra.txid);
    ra.nseen[0] = ra.nseen[1] = 0;
    send_stun();
    if (ra.asked[0] | ra.asked[1])
        loop_timer_set(&ra.done, STUN_WAIT_MS);
    else
        finish();
}
void relay_addrs_stun(const struct stun_packet *stun)
{
    struct netaddr mapped;
    uint8_t txid[12];
    if (stun_response(&mapped, txid, stun, NULL) || memcmp(txid, ra.txid, sizeof ra.txid) != 0 ||
        txid[10] > 1 || be16(txid + 8) >= STUN_REGIONS)
        return;
    int f = txid[10];
    uint64_t bit = UINT64_C(1) << be16(txid + 8);
    if (!(ra.asked[f] & bit))
        return;
    ra.asked[f] &= ~bit;
    size_t i = 0;
    while (i < ra.nseen[f] && !netaddr_equal(&ra.seen[f][i].addr, &mapped))
        i++;
    if (i < ra.nseen[f])
        ra.seen[f][i].count++;
    else if (i < SEEN_MAX)
        ra.seen[f][ra.nseen[f]++] = (struct seen){mapped, 1};
    if (!(ra.asked[0] | ra.asked[1])) {
        loop_timer_stop(&ra.done);
        finish();
    }
}
void relay_addrs_start(void)
{
    ra.round.cb = round_fired;
    ra.done.cb = done_fired;
    ra.running = 1;
    publish();
    loop_timer_set(&ra.round, 0);
}
void relay_addrs_stop(void)
{
    loop_timer_stop(&ra.round);
    loop_timer_stop(&ra.done);
    ra.asked[0] = ra.asked[1] = 0;
    ra.nseen[0] = ra.nseen[1] = 0;
    ra.ndynamic = 0;
    ra.running = 0;
}
