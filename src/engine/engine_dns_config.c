/* Quad100's DNS configuration: a snapshot of the netmap's DNS and the exit node's, kept while
 * it is unchanged, and handed to the OS configurator. A changed exit node reroutes queries.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _DEFAULT_SOURCE
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/log.h"
#include "dns/dns.h"
#include "dns/dns_fwd.h"
#include "dns/dns_os.h"
#include "dns/dns_peer.h"
#include "engine/engine.h"
#include "engine/engine_dns.h"
#include "engine/engine_routes.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>

_Alignas(4) static uint8_t config_mem[DNS_NETMAP_CAP + DNS_OS_BASE_RESERVE];
static struct dns_config config;
static int config_applied, config_overflow;
static char exit_id[sizeof((struct ipn_prefs *)0)->exit_node_id];
static char exit_ip[sizeof((struct ipn_prefs *)0)->exit_node_ip];
/* 0 for a new snapshot in config, 1 for one equal to the applied snapshot, -1 on failure. */
static int build_snapshot(const struct netmap *nm, const struct ipn_prefs *prefs)
{
    void *scratch =
        mmap(NULL, DNS_NETMAP_CAP, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (scratch == MAP_FAILED) {
        log_printf("dns: allocate configuration arena: %s", go_errno_text(errno));
        return -1;
    }
    struct dns_config next;
    int err = dns_config_from_netmap(&next, nm, prefs->corp_dns ? DNS_ACCEPT_ON : DNS_ACCEPT_OFF,
                                     scratch, DNS_NETMAP_CAP);
    if (!err && prefs->corp_dns)
        err = dns_config_exit(&next, nm, prefs->exit_node_id);
    int result = -1;
    if (!err) {
        next.exit_node = engine_exit_selected(prefs);
        result = config_applied && dns_config_same(&next, &config);
    }
    if (!err && !result) {
        dns_fwd_config_changing();
        memcpy(config_mem, next.mem, next.used);
        next.mem = config_mem;
        next.capacity = sizeof config_mem;
        config = next;
    } else if (err && !config_overflow) {
        log_printf("dns: configuration exceeds %u bytes", (unsigned)DNS_NETMAP_CAP);
    }
    config_overflow = !!err;
    munmap(scratch, DNS_NETMAP_CAP);
    return result;
}

void engine_dns_config(const struct netmap *nm, const struct ipn_prefs *prefs)
{
    int snapshot = nm ? build_snapshot(nm, prefs) : 0;
    if (snapshot < 0)
        return;
    const char *id = nm ? prefs->exit_node_id : "";
    const char *ip = nm && !*id ? prefs->exit_node_ip : "";
    bool reroute = strcmp(exit_id, id) != 0 || strcmp(exit_ip, ip) != 0;
    if (snapshot && !reroute)
        return;
    fmt_copy(exit_id, sizeof exit_id, id);
    fmt_copy(exit_ip, sizeof exit_ip, ip);
    config_applied = nm != NULL;
    if (!nm || reroute)
        engine_dns_cancel(nm ? ENGINE_DNS_CANCEL_FORWARDS : ENGINE_DNS_CANCEL_ALL);
    dns_os_use_config(nm ? &config : NULL);
    if (!nm) {
        config.mem = NULL;
        config_overflow = 0;
    }
}
struct dns_config *engine_dns_current(void)
{
    return config.mem ? &config : NULL;
}
int engine_peer_dns(const uint8_t *q, size_t n, void (*done)(void *, const uint8_t *, size_t),
                    void *ctx)
{
    return config.mem ? dns_peer_start(&config, q, n, done, ctx) : -1;
}
void engine_peer_dns_cancel(void *ctx)
{
    dns_fwd_cancel(ctx);
}
