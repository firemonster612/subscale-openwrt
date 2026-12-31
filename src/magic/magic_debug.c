/* Debug operations on magicsock's sockets, discovery keys and DERP selection.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "magic/magic_debug.h"
#include "base/log.h"
#include "base/netlink.h"
#include "magic/magic_derp_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include "netmap/netmap.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static uint16_t forced_home;
static uint8_t homeless;
static uint8_t debug_logging;

void magic_debug_set_logging(int enabled)
{
    debug_logging = enabled != 0;
}

int magic_debug_logging(void)
{
    return debug_logging;
}

int magic_debug_homeless(void)
{
    return homeless;
}

uint16_t magic_debug_home(uint16_t region)
{
    if (homeless)
        return 0;
    return forced_home && magic_region_latency(forced_home) ? forced_home : region;
}

static const char *pick_new_derp(void)
{
    const struct netmap *m = magic_netmap();
    if (!m || !netmap_state(m)->derp.off)
        return "no derpmap";
    if (!magic_report_has_netinfo())
        return "no netinfo";
    for (const struct nm_region *r = netmap_regions(m); r; r = netmap_next(m, r)) {
        if (r->region_id == magic_preferred_derp())
            continue;
        magic_derp_set_home(netmap_u16(r->region_id));
        return NULL;
    }
    return "too few regions";
}

const char *magic_debug_action(const char *action, int64_t value)
{
    if (!strcmp(action, "rebind")) {
        struct netlink_change change = {.any_up = magic_network_up(), .rebind = 1};
        magic_network_change(&change);
    } else if (!strcmp(action, "restun"))
        magic_restun("explicit-debug");
    else if (!strcmp(action, "rotate-disco-key")) {
        magic_disco_new_key();
        magic_restun("disco-key-rotation");
    } else if (!strcmp(action, "derp-set-homeless")) {
        homeless = 1;
        magic_derp_close_all();
        magic_derp_forget_home();
    } else if (!strcmp(action, "derp-unset-homeless")) {
        homeless = 0;
        magic_restun("set-homeless-disabled");
    } else if (!strcmp(action, "break-derp-conns")) {
        magic_derp_close_all();
        magic_derp_set_home(magic_preferred_derp());
    } else if (!strcmp(action, "pick-new-derp"))
        return pick_new_derp();
    else if (!strcmp(action, "force-prefer-derp")) {
        log_printf("magicsock: [debug] force preferred DERP set to: %lld", (long long)value);
        forced_home = value > 0 && value <= UINT16_MAX ? (uint16_t)value : 0;
    } else
        return "unknown debug operation";
    return NULL;
}
