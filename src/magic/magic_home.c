/* The home DERP region a netcheck round prefers: Tailscale net/netcheck's
 * addReportHistoryAndSetPreferredDERP without the report history.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/loop.h"
#include "magic/magic_derp_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include "magic/magicsock.h"
#include "magic/netcheck.h"
#include "netmap/netmap.h"
#include "proto/json_value.h"
#include <stddef.h>
#include <stdint.h>

enum {
    PREFERRED_DERP_ABSOLUTE_DIFF_US = 10000,
    PREFERRED_DERP_FRAME_TIME_MS = 8000,          /* PreferredDERPFrameTime */
    PREFERRED_DERP_KEEP_ALIVE_TIMEOUT_MS = 120000 /* PreferredDERPKeepAliveTimeout */
};

/* Region latency is the faster family, as Report.RegionLatency. */
uint32_t magic_netcheck_latency(const struct netcheck_result *r, int64_t region, int family)
{
    uint32_t best = 0;
    for (size_t i = 0; i < r->nprobes; i++) {
        const struct netcheck_probe *p = r->probes + i;
        if (p->region == region && (!family || p->to.family == family) && p->latency_us &&
            (!best || p->latency_us < best))
            best = p->latency_us;
    }
    return best;
}
/* HomeParams.RegionScore for the region in millionths, 0 for none. */
static uint64_t region_score(uint16_t region)
{
    const struct nm_derp *d = magic_derp_map();
    size_t n = 0, len;
    const char *scores = d && d->home_params.len
        ? json_value_member(netmap_string(magic_netmap(), d->home_params), d->home_params.len,
                            "RegionScore", &n)
        : NULL;
    char key[8];
    fmt(key, sizeof key, "%u", region);
    const char *v = scores ? json_value_member(scores, n, key, &len) : NULL;
    uint64_t score;
    return v && !json_value_micros(v, len, &score) ? score : 0;
}
/* The region's latency scaled by a positive score, as the home choice compares it. */
static uint64_t scored_latency(uint64_t lat, uint16_t region)
{
    uint64_t score = region_score(region);
    if (!lat || !score)
        return lat;
    lat = lat * score / 1000000;
    return lat ? lat : 1;
}

uint16_t magic_check_preferred(const struct netcheck_result *r, uint16_t previous)
{
    uint16_t best = 0;
    uint64_t best_lat = 0;
    for (size_t i = 0; i < r->nprobes; i++) {
        const struct netcheck_probe *p = &r->probes[i];
        if (!p->latency_us)
            continue;
        uint64_t lat = scored_latency(magic_region_latency(p->region), p->region);
        if (!best || lat < best_lat) {
            best = p->region;
            best_lat = lat;
        }
    }
    uint64_t old = previous ? scored_latency(magic_netcheck_latency(r, previous, 0), previous) : 0;
    if (old && (old < best_lat + PREFERRED_DERP_ABSOLUTE_DIFF_US || best_lat > old / 3 * 2))
        return previous;
    return best;
}

uint16_t magic_preferred_region(const struct netcheck_result *r, uint16_t *preferred,
                                uint64_t started)
{
    uint16_t best = 0;
    uint64_t best_lat = 0;
    for (size_t i = 0; i < r->nprobes; i++) {
        uint16_t region = r->probes[i].region;
        uint64_t lat = scored_latency(magic_netcheck_latency(r, region, 0), region);
        if (lat && (!best || lat < best_lat)) {
            best = r->probes[i].region;
            best_lat = lat;
        }
    }
    uint64_t old =
        *preferred ? scored_latency(magic_netcheck_latency(r, *preferred, 0), *preferred) : 0;
    uint64_t heard = magic_derp_activity(*preferred, MAGIC_DERP_HEARD), now = loop_now();
    int alive = old || (heard && (heard > started || now - heard < PREFERRED_DERP_FRAME_TIME_MS));
    if (best && alive && best != *preferred &&
        (old < best_lat + PREFERRED_DERP_ABSOLUTE_DIFF_US || best_lat > old / 3 * 2))
        best = *preferred;
    if (!best && heard && now - heard < PREFERRED_DERP_KEEP_ALIVE_TIMEOUT_MS)
        best = *preferred;
    *preferred = best;
    return best;
}
