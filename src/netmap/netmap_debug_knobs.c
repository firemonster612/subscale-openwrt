/* Expose the pinned control knobs from the current self-node capabilities.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "netmap/netmap.h"
#include "netmap/netmap_debug.h"
#include "proto/json_write.h"
#include "tailcfg/tailcfg.h"
#include <stddef.h>

void netmap_debug_knobs(struct json_w *w, const struct netmap *m)
{
    static const struct {
        const char *name, *cap;
    } knobs[] = {
        {"AppCStoreRoutes", "store-appc-routes"},
        {"CacheNetworkMaps", "cache-network-maps"},
        {"DisableCaptivePortalDetection", "disable-captive-portal-detection"},
        {"DisableDNSForwarderTCPRetries", "dns-forwarder-disable-tcp-retries"},
        {"DisableDeltaUpdates", "disable-delta-updates"},
        {"DisableHostsFileUpdates", "disable-hosts-file-updates"},
        {"DisableLocalDNSOverrideViaNRPT", "disable-local-dns-override-via-nrpt"},
        {"DisableSkipStatusQueue", "disable-skip-status-queue"},
        {"DisableSplitDNSWhenNoCustomResolvers", "disable-split-dns-when-no-custom-resolvers"},
        {"DisableTUNTCPGRO", "disable-tun-tcp-gro"},
        {"DisableTUNUDPGRO", "disable-tun-udp-gro"},
        {"DisableUDPGRO", "disable-udp-gro"},
        {"DisableUDPGSO", "disable-udp-gso"},
        {"DisableUPnP", "debug-disable-upnp"},
        {"EmitRuntimeMetrics", "emit-runtime-metrics"},
        {"ForceBackgroundSTUN", "debug-always-stun"},
        {"ForceRegisterMagicDNSIPv4Only", "force-register-magicdns-ipv4-only"},
        {"LinuxForceIPTables", TAILCFG_CAP_LINUX_IPTABLES},
        {"LinuxForceNfTables", TAILCFG_CAP_LINUX_NFTABLES},
        {"NeverGSOEqualTail", "never-gso-equal-tail"},
        {"OneCGNAT", ""},
        {"PeerMTUEnable", "peer-mtu-enable"},
        {"ProbeUDPLifetime", "probe-udp-lifetime"},
        {"RandomizeClientPort", "randomize-client-port"},
        {"ScopeQuad100OnMacOS", "scope-quad100-macos"},
        {"SilentDisco", "silent-disco"},
        {"UserDialUseRoutes", "user-dial-routes"},
    };
    const struct nm_node *self = m ? netmap_self(m) : NULL;
    json_obj(w);
    for (size_t i = 0; i < sizeof knobs / sizeof knobs[0]; i++) {
        json_key(w, knobs[i].name);
        if (*knobs[i].cap)
            json_bool(w, netmap_node_has_cap(m, self, knobs[i].cap));
        else if (netmap_node_has_cap(m, self, "one-cgnat?v=true"))
            json_bool(w, 1);
        else if (netmap_node_has_cap(m, self, "one-cgnat?v=false"))
            json_bool(w, 0);
        else
            json_null(w);
    }
    json_obj_end(w);
}
