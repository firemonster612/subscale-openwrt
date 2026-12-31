/* Exit node use: resolving the chosen node, suggestions and toggling, after
 * ipnlocal's resolveExitNodeIPLocked and SuggestExitNode. Without exit node use
 * (ts_omit_useexitnode) this file is not built, and ipn.h and ipn_internal.h
 * have the reference's stand-ins.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "base/random.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_policy.h"
#include "ipn/ipn_routecheck.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "netmap/exit_node.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include <stdint.h>
#include <string.h>

/* The last suggested exit node's StableID: the next suggestion's favourite. */
static char ipn_exit_suggested[64];

void ipn_exit_forget_suggestion(void)
{
    ipn_exit_suggested[0] = 0;
}

static int holds_address(const struct netmap *m, const struct nm_node *n, const struct netaddr *ip)
{
    for (const struct nm_prefix *a = netmap_first(m, n->addresses); a; a = netmap_next(m, a))
        if (a->prefix.family == ip->family && prefix_is_single(&a->prefix) &&
            !memcmp(a->prefix.ip, ip->ip, netaddr_ip_len(ip->family)))
            return 1;
    return 0;
}

int ipn_exit_resolve(struct ipn_prefs *p)
{
    const struct netmap *m = ipn_netmap();
    if (*p->auto_exit_node) {
        const char *error;
        (void)ipn_suggest_exit(&error);
        const char *id = IPN_EXIT_AUTO_ANY;
        if (*ipn_exit_suggested)
            id = ipn_exit_suggested;
        else if (*p->exit_node_id)
            id = p->exit_node_id;
        int changed = *p->exit_node_ip || strcmp(p->exit_node_id, id) != 0;
        if (id != p->exit_node_id)
            fmt_copy(p->exit_node_id, sizeof p->exit_node_id, id);
        p->exit_node_ip[0] = 0;
        return changed;
    }
    struct netaddr ip;
    if (!p->exit_node_ip[0] || netaddr_parse(&ip, p->exit_node_ip))
        return 0;
    /* The IP takes precedence over an ID. */
    int changed = p->exit_node_id[0] != 0;
    p->exit_node_id[0] = 0;
    if (!m)
        return changed;
    const struct nm_state *s = netmap_state(m);
    const struct nm_node *self = netmap_at(m, s->self), *found = NULL;
    if (self && holds_address(m, self, &ip))
        found = self;
    for (const struct nm_node *n = netmap_first(m, s->peers); n && !found; n = netmap_next(m, n))
        if (holds_address(m, n, &ip))
            found = n;
    if (!found)
        return changed;
    fmt_copy(p->exit_node_id, sizeof p->exit_node_id, netmap_string(m, found->stable_id));
    p->exit_node_ip[0] = 0;
    return 1;
}

void ipn_exit_count_selection(const char *id)
{
    const struct netmap *m = ipn_netmap();
    if (!UTS_HAS_CLIENTMETRICS || !m || !*id)
        return;
    for (const struct nm_node *p = netmap_first(m, netmap_state(m)->peers); p;
         p = netmap_next(m, p)) {
        if (strcmp(netmap_string(m, p->stable_id), id) != 0)
            continue;
        metric_inc(PREFS_EXIT_ON);
        if (p->wireguard_only)
            metric_inc(PREFS_EXIT_MULLVAD);
        if (!strcmp(ipn_exit_suggested, id))
            metric_inc(PREFS_EXIT_SUGGESTED);
        return;
    }
}

static uint32_t uniform(uint32_t bound)
{
    uint32_t value, threshold = (uint32_t)(0U - bound) % bound;
    do {
        random_bytes(&value, sizeof value);
    } while (value < threshold);
    return value % bound;
}

const struct nm_node *ipn_suggest_exit(const char **error)
{
    *error = NULL;
    const struct netmap *m = ipn_netmap();
    uint16_t preferred = magic_preferred_derp();
    struct exit_suggest s = {.preferred = preferred,
                             .previous = ipn_exit_suggested,
                             .latency = magic_region_latency,
                             .random = uniform,
                             .allowed = ipn_policy_exit_allowed,
                             .probe_reachable = ipn_routecheck_reachable,
                             .routecheck_enabled = ipn_routecheck_enabled()};
    const struct nm_node *node = exit_node_suggest(m, &s, error);
    if (*error)
        return NULL;
    const char *id = node ? netmap_string(m, node->stable_id) : "";
    if (strcmp(ipn_exit_suggested, id) != 0) {
        fmt_copy(ipn_exit_suggested, sizeof ipn_exit_suggested, id);
        ipn_notify_suggested_exit(id);
    }
    return node;
}

const char *ipn_set_exit_enabled(int enabled)
{
    const struct ipn_prefs *current = ipn_current_prefs();
    if (!!*current->exit_node_id == !!enabled)
        return NULL;
    if (enabled && !*current->internal_exit_node_prior)
        return *current->exit_node_ip
            ? "no prior exit node to enable"
            : "no exit node IP to enable & prior exit node IP was never resolved an a node";
    struct ipn_prefs p = {0};
    ipn_prefs_mask mask = {0};
    mask[IPF_EXIT_NODE_ID] = 1;
    if (enabled) {
        const char *prior = current->internal_exit_node_prior, *expr = ipn_exit_auto_expr(prior);
        if (expr) {
            mask[IPF_AUTO_EXIT_NODE] = 1;
            fmt_copy(p.auto_exit_node, sizeof p.auto_exit_node, expr);
            prior = IPN_EXIT_AUTO_ANY;
        }
        fmt_copy(p.exit_node_id, sizeof p.exit_node_id, prior);
    } else {
        mask[IPF_AUTO_EXIT_NODE] = mask[IPF_INTERNAL_EXIT_NODE_PRIOR] = 1;
        fmt(p.internal_exit_node_prior, sizeof p.internal_exit_node_prior,
            *current->auto_exit_node ? IPN_EXIT_AUTO_PREFIX "%s" : "%s",
            *current->auto_exit_node ? current->auto_exit_node : current->exit_node_id);
    }
    return ipn_edit_prefs(&p, mask);
}
