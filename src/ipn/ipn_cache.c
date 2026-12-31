/* Apply the network map cache policy at the IPN backend's map and home relay events.
 * Ported from Tailscale ipn/ipnlocal/diskcache.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/flag_env.h"
#include "base/log.h"
#include "control/control.h"
#include "ipn/ipn.h"
#include "ipn/ipn_cache_store.h"
#include "ipn/ipn_internal.h"
#include "magic/magicsock.h"
#include "netmap/netmap.h"
#include "netmap/netmap_watch.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

static uint16_t ipn_cache_home;

static void discard(const char *profile);

static int enabled(void)
{
    return flag_env_bool_default_true("TS_USE_CACHED_NETMAP");
}

void ipn_cache_update(const struct netmap *m, int coalesced)
{
    const char *profile = ipn_current_profile_id();
    if (!*profile || netmap_is_cached(m))
        return;
    const struct nm_node *self = netmap_self(m);
    int full = coalesced || (netmap_watch_events(m) & NETMAP_WATCH_FULL) ||
        netmap_node_has_cap(m, self, "disable-delta-updates");
    if (!enabled() || !netmap_node_has_cap(m, self, "cache-network-maps")) {
        if (full)
            discard(profile);
        return;
    }
    if (!self->user)
        return;
    int dir = ipn_cache_open(profile, full);
    if (dir >= 0) {
        int rc =
            full ? ipn_cache_write(dir, m, magic_preferred_derp()) : ipn_cache_write_delta(dir, m);
        close(dir);
        if (rc)
            log_printf("ipn: updating network map cache failed");
    }
}

void ipn_cache_update_home(void)
{
    uint16_t home = magic_preferred_derp();
    if (home == ipn_cache_home)
        return;
    ipn_cache_home = home;
    const struct netmap *m = ipn_netmap();
    if (!m || netmap_is_cached(m) || !netmap_self(m)->user || !netmap_region(m, home))
        return;
    int dir = ipn_cache_open(ipn_current_profile_id(), 1);
    if (dir >= 0) {
        int rc = ipn_cache_write_self(dir, m, home);
        close(dir);
        if (rc)
            log_printf("ipn: updating cached home relay failed");
    }
}

void ipn_cache_start(void)
{
    ipn_cache_home = magic_preferred_derp();
    if (!enabled() || !ipn_control_running() || ipn_current_prefs()->logged_out ||
        !ipn_have_node_key())
        return;
    int dir = ipn_cache_open(ipn_current_profile_id(), 0);
    if (dir < 0)
        return;
    const struct netmap *m = control_load_cached_map(ipn_cache_read, &dir);
    close(dir);
    if (!m)
        return;
    if (!netmap_node_has_cap(m, netmap_self(m), "cache-network-maps"))
        discard(ipn_current_profile_id());
    ipn_adopt_netmap(m);
    ipn_tka_netmap(m);
    if (ipn_exit_resolve(&ipn_b.prefs))
        ipn_hostinfo_changed();
    (void)ipn_announce_netmap(m);
}

static void discard(const char *profile)
{
    int dir = ipn_cache_open(profile, 0);
    if (dir >= 0) {
        int rc = ipn_cache_prune(dir, NULL);
        close(dir);
        if (rc)
            log_printf("ipn: clearing network map cache failed");
    } else if (errno != ENOENT)
        log_printf("ipn: opening network map cache failed");
}

void ipn_cache_delete(const char *profile)
{
    discard(profile);
    if (ipn_cache_remove_dir(profile) && errno != ENOENT)
        log_printf("ipn: removing network map cache directory failed");
}

void ipn_cache_clear(void)
{
    size_t cursor = 0;
    char id[IPN_PROFILE_KEY_MAX];
    while (ipn_profile_id_next(&cursor, id))
        discard(id);
}
