/* The update rules a full or delta MapResponse applies to the staged map: patchify, peer and
 * user upserts, packet filter groups, SSH policy, DERP map and the other map fields.
 * Map update rules ported from Tailscale control/controlclient/map.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/gotime.h"
#include "base/key.h"
#include "base/lit.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include "netmap/netmap_key.h"
#include "netmap/netmap_metadata.h"
#include "netmap/netmap_ssh.h"
#include "proto/json.h"
#include "proto/json_value.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static void upsert(struct netmap *m, nm_off *first, nm_off off)
{
    int64_t id = netmap_staged_id(m, off);
    nm_off *p = netmap_find(m, first, id), next = *p;
    if (next && netmap_staged_id(m, next) == id)
        next = *netmap_stage_link(m, next);
    *netmap_stage_link(m, off) = next;
    *p = off;
}
static void upgrade(struct netmap *m, struct nm_node *p)
{
    if (!p->allowed_ips.nonnil || p->unsigned_peer_api_only)
        p->allowed_ips = p->addresses;
    if (p->legacy_derp.len && !p->home_derp) {
        const char *s = netmap_stage(m, p->legacy_derp.off);
        if (p->legacy_derp.len > 11 && !memcmp(s, LIT("127.3.3.40:"))) {
            int64_t id;
            if (!json_parse_i64(s + 11, p->legacy_derp.len - 11, &id))
                p->home_derp = id;
        }
    }
    p->legacy_derp = (struct nm_str){0};
}
static int equal_time(struct gotime a, struct gotime b)
{
    return a.sec == b.sec && a.nsec == b.nsec;
}
static int changed_signature(struct netmap *m, const struct nm_node *old,
                             const struct nm_node *next)
{
    size_t len, previous_len;
    const char *sig = netmap_metadata_member(netmap_stage(m, next->metadata.off),
                                             next->metadata.len, NM_META_KEY_SIGNATURE, &len);
    const char *previous =
        netmap_metadata_member(netmap_stage(m, old->metadata.off), old->metadata.len,
                               NM_META_KEY_SIGNATURE, &previous_len);
    if (!sig || len == 2)
        return previous && previous_len > 2;
    return !previous || previous_len != len || memcmp(previous, sig, len) != 0;
}
/* Like patchifyPeersChanged, compare every changed node with the original map,
 * then append its diff after explicit patches. Nil Online/LastSeen transitions
 * do not produce patches. Zero DERP/Cap and nil Endpoints cannot clear fields. */
static void patchify(struct netmap *m, nm_off *peers, struct nm_response *r, int live)
{
    struct nm_node_ref *tail = &r->patches.first, *slot = &r->changed.first;
    while (tail->off)
        tail = &netmap_stage_at(m, *tail)->next;
    while (slot->off) {
        struct nm_node_ref changed = *slot;
        struct nm_node *n = netmap_stage_at(m, changed);
        upgrade(m, n);
        /* The first stored peer with this ID or above; only the same ID is the same node. */
        nm_off old = *netmap_find(m, peers, n->id);
        const struct nm_node *p = old ? netmap_stage(m, old) : NULL;
        if (!p || p->id != n->id || p->full_hash != n->full_hash ||
            !netmap_schema_equal(m, old, changed.off, NETMAP_S_NODE)) {
            slot = &n->next;
            continue;
        }
        n->present = 0;
        if (!key_node_equal(netmap_node_key(p), netmap_node_key(n)))
            n->present |= NETMAP_KEY_SET;
        if (!key_disco_equal(netmap_node_disco_key(p), netmap_node_disco_key(n)))
            n->present |= NETMAP_DISCO_SET;
        if (!equal_time(p->key_expiry, n->key_expiry))
            n->present |= NETMAP_EXPIRY_SET;
        struct gotime seen = netmap_session_last_seen(p);
        if (seen.present && n->last_seen.present && !equal_time(seen, n->last_seen))
            n->present |= NETMAP_SEEN_SET;
        if (p->online && n->online && p->online != n->online)
            n->present |= NETMAP_ONLINE_SET;
        if (p->dns_caps != n->dns_caps || p->capmap.len != n->capmap.len ||
            memcmp(netmap_stage(m, p->capmap.off), netmap_stage(m, n->capmap.off), p->capmap.len) !=
                0)
            n->present |= NETMAP_CAPS_SET;
        int derp_changed = p->home_derp != n->home_derp, cap_changed = p->cap != n->cap;
        if (!derp_changed)
            n->home_derp = 0;
        if (!cap_changed)
            n->cap = 0;
        struct nm_endpoint_ref u = p->endpoints.first, v = n->endpoints.first;
        for (; u.off && v.off; u = netmap_stage_at(m, u)->next, v = netmap_stage_at(m, v)->next)
            if (!netmap_schema_equal(m, u.off, v.off, NETMAP_S_ENDPOINT_ITEM))
                break;
        int endpoints_changed = u.off || v.off;
        if (!endpoints_changed)
            n->endpoints = (struct nm_endpoint_list){0};
        int signature_changed = changed_signature(m, p, n);
        if (!signature_changed)
            n->metadata = (struct nm_str){0};
        int equal = !n->present && !derp_changed && !cap_changed && !endpoints_changed &&
            !signature_changed;
        if (UTS_HAS_CLIENTMETRICS && live) {
            metric_inc(MAP_PATCHIFIED);
            if (equal)
                metric_inc(MAP_PATCHIFIED_EQUAL);
        }
        *slot = n->next;
        if (equal)
            continue;
        n->next.off = 0;
        *tail = changed;
        tail = &n->next;
    }
}
/* Named chunks are an allow-rule union. PacketFilter replaces "base";
 * named null deletes, named [] replaces with empty, and "*":null resets all. */
static void filter_group_update(struct netmap *m, struct nm_filter_group_ref *groups,
                                struct nm_filter_group_ref update)
{
    struct nm_filter_group *g = netmap_stage_at(m, update);
    struct nm_filter_group_ref *slot = groups;
    while (slot->off) {
        struct nm_filter_group *old = netmap_stage_at(m, *slot);
        if (old->name.len == g->name.len &&
            !memcmp(netmap_stage(m, old->name.off), netmap_stage(m, g->name.off), g->name.len))
            break;
        slot = &old->next;
    }
    struct nm_filter_group_ref next =
        slot->off ? netmap_stage_at(m, *slot)->next : (struct nm_filter_group_ref){0};
    if (g->rules.nonnil) {
        g->next = next;
        *slot = update;
    } else
        *slot = next;
}
static void apply_filters(struct netmap *m, struct nm_state *state, struct nm_response *r)
{
    if (r->filter.nonnil) {
        r->filter_replaced = 1;
        struct nm_filter_group_ref base = {netmap_alloc(m, sizeof(struct nm_filter_group))};
        if (!base.off)
            return;
        struct nm_filter_group *g = netmap_stage_at(m, base);
        g->name = netmap_copy_string(m, "base", 4);
        g->rules = r->filter;
        filter_group_update(m, &state->filters.first, base);
    }
    for (struct nm_filter_group_ref o = r->filters.first; o.off; o = netmap_stage_at(m, o)->next) {
        const struct nm_filter_group *g = netmap_stage_at(m, o);
        if (g->name.len == 1 && *(const char *)netmap_stage(m, g->name.off) == '*' &&
            !g->rules.nonnil) {
            state->filters = (struct nm_filter_group_list){0};
            r->filter_replaced = 1; /* "*": null resets every group: a complete replacement */
        }
    }
    for (struct nm_filter_group_ref o = r->filters.first; o.off;) {
        const struct nm_filter_group *g = netmap_stage_at(m, o);
        struct nm_filter_group_ref next = g->next;
        if (!(g->name.len == 1 && *(const char *)netmap_stage(m, g->name.off) == '*'))
            filter_group_update(m, &state->filters.first, o);
        o = next;
    }
}
static void apply_ssh_policy(struct netmap *m, struct nm_state *state, struct nm_response *r)
{
    if (r->ssh_policy_set) {
        state->ssh_policy = r->ssh_policy;
        r->ssh_policy_invalid = !r->ssh_policy.len ||
            !netmap_ssh_policy_valid(netmap_stage(m, r->ssh_policy.off), r->ssh_policy.len);
    }
}
static void apply_map_fields(struct netmap *m, struct nm_state *state, const struct nm_response *r)
{
    if (r->domain.len)
        state->domain = r->domain;
    if (r->display_messages.len)
        state->display_messages = netmap_display_messages_apply(m, r->display_messages);
    if ((UTS_HAS_DEBUG || UTS_HAS_CACHENETMAP || UTS_HAS_HEALTH) && r->health.nonnil)
        state->legacy_health = netmap_legacy_health(m, r->health);
    if (r->domain_audit_log_id.len)
        state->domain_audit_log_id = r->domain_audit_log_id;
    if (r->dns.off)
        state->dns = r->dns;
    if (r->client_version.len)
        state->client_version = r->client_version;
    if (r->debug_collect_services)
        state->debug_collect_services = r->debug_collect_services;
}
void netmap_apply_response(struct netmap *m, struct nm_response *r, int watch)
{
    struct nm_state *state = &m->state[1 - m->published];
    apply_filters(m, state, r);
    apply_ssh_policy(m, state, r);
    if (r->self.off) {
        state->self = r->self;
        netmap_metadata_legacy_caps(m, netmap_stage_at(m, r->self));
        upgrade(m, netmap_stage_at(m, r->self));
    }
    apply_map_fields(m, state, r);
    if (NETMAP_TKA && r->tka)
        m->tka_info[1 - m->published] = r->tka; /* a delta without TKAInfo keeps the last one */
    if (r->derp.off) {
        struct nm_derp *dm = netmap_stage_at(m, r->derp);
        if (state->derp.off) {
            const struct nm_derp *old = netmap_stage_at(m, state->derp);
            if (!dm->regions.nonnil) {
                dm->regions = old->regions;
                dm->omit_default = old->omit_default;
            }
            size_t len;
            const char *scores = json_value_member(netmap_stage(m, dm->home_params.off),
                                                   dm->home_params.len, "RegionScore", &len);
            if (!dm->home_params.len ||
                (old->home_params.len && (!scores || json_value_is_null(scores, len))))
                dm->home_params = old->home_params;
        }
        state->derp = r->derp;
    }
    for (struct nm_user_ref o = r->users.first; o.off;) {
        struct nm_user_ref next = netmap_stage_at(m, o)->next;
        if (watch)
            netmap_watch_user(o);
        upsert(m, &state->users.first.off, o.off);
        o = next;
    }
    patchify(m, &state->peers.first.off, r, watch);
    if (r->peers.first.off)
        state->peers = (struct nm_node_list){.nonnil = 1};
    else
        for (struct nm_change_ref o = r->removed.first; o.off; o = netmap_stage_at(m, o)->next) {
            struct nm_change *change = netmap_stage_at(m, o);
            nm_off *p = netmap_find(m, &state->peers.first.off, change->id);
            if (*p && netmap_staged_id(m, *p) == change->id) {
                netmap_cache_removed(change, *p);
                *p = *netmap_stage_link(m, *p);
            }
        }
    for (struct nm_node_ref o = r->peers.first.off ? r->peers.first : r->changed.first; o.off;) {
        struct nm_node *p = netmap_stage_at(m, o);
        struct nm_node_ref next = p->next;
        upgrade(m, p);
        if (watch && !r->peers.first.off)
            netmap_watch_upsert(o);
        upsert(m, &state->peers.first.off, o.off);
        o = next;
    }
    netmap_apply_changes(m, state, r, watch);
}
