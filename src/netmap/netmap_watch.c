/* Preserve the latest map response's mutations until the synchronous IPN delivery.
 * Ported from Tailscale types/netmap/nodemut.go and ipn/ipnlocal/local.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "netmap/netmap_watch.h"
#include "base/feature.h"
#include "base/gotime.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include "netmap/netmap_json.h"
#include "netmap/netmap_json_internal.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>

static struct {
    const struct netmap *map;
    struct nm_node_ref patches;
    struct nm_change_ref online, seen, removed;
    struct nm_node_ref changed[NETMAP_MAX_PEERS];
    struct nm_user_ref users[2 * NETMAP_MAX_PEERS + 1];
    struct nm_node_ref previous;
    unsigned previous_bank, changed_count, user_count, events;
} watch_delta;

void netmap_watch_begin(const struct netmap *m, unsigned old_bank, int in_place)
{
    watch_delta.map = m;
    watch_delta.events = watch_delta.changed_count = watch_delta.user_count = 0;
    watch_delta.previous_bank = old_bank;
    watch_delta.previous = in_place ? (struct nm_node_ref){0} : m->state[old_bank].peers.first;
}

void netmap_watch_upsert(struct nm_node_ref node)
{
    if (watch_delta.changed_count < NETMAP_MAX_PEERS)
        watch_delta.changed[watch_delta.changed_count++] = node;
}

void netmap_watch_user(struct nm_user_ref user)
{
    if (watch_delta.user_count < sizeof watch_delta.users / sizeof watch_delta.users[0])
        watch_delta.users[watch_delta.user_count++] = user;
}

static int updates_profiles(const struct netmap *m, int full)
{
    for (unsigned i = 0; i < watch_delta.user_count; i++)
        if (netmap_at(m, watch_delta.users[i])->id)
            return 1;
    for (unsigned i = 0; !full && i < watch_delta.changed_count; i++) {
        const struct nm_node *p = netmap_at(m, watch_delta.changed[i]);
        if ((p->user && netmap_user(m, p->user)) || (p->sharer && netmap_user(m, p->sharer)))
            return 1;
    }
    return 0;
}

static void count_mutations(const struct netmap *m, const struct nm_response *r)
{
    unsigned patched = 0, removed = 0;
    for (const struct nm_change *c = netmap_at_off(m, r->removed.first.off); c;
         c = netmap_at_off(m, c->next.off))
        removed++;
    for (const struct nm_change *c = netmap_at_off(m, r->online.first.off); c;
         c = netmap_at_off(m, c->next.off))
        patched++;
    for (const struct nm_change *c = netmap_at_off(m, r->seen.first.off); c;
         c = netmap_at_off(m, c->next.off))
        patched += c->value != 0;
    for (const struct nm_node *p = netmap_at(m, r->patches.first); p; p = netmap_next(m, p))
        patched += (p->home_derp != 0) + (p->endpoints.nonnil != 0) +
            ((p->present & NETMAP_SEEN_SET) != 0) + ((p->present & NETMAP_ONLINE_SET) != 0);
    if (patched)
        metric_change(NETMAP_DELTA_PATCH, patched);
    if (watch_delta.changed_count)
        metric_change(NETMAP_DELTA_UPSERT, watch_delta.changed_count);
    if (removed)
        metric_change(NETMAP_DELTA_REMOVE, removed);
}

static void count_response(const struct netmap *m, const struct nm_response *r, int full)
{
    if (!m->new_session && !netmap_node_has_cap(m, netmap_self(m), "disable-delta-updates")) {
        if (r->filter.nonnil || r->filters.first.off)
            metric_inc(NETMAP_FILTER_UPDATE);
        if (updates_profiles(m, full))
            metric_inc(NETMAP_USER_UPDATE);
        if (!full) {
            count_mutations(m, r);
            metric_inc(MAP_HANDLED_DELTA);
            return;
        }
    }
    metric_inc(MAP_HANDLED_FULL);
}

void netmap_watch_commit(struct netmap *m, const struct nm_response *r, int full)
{
    watch_delta.patches = r->patches.first;
    watch_delta.online = r->online.first;
    watch_delta.seen = r->seen.first;
    watch_delta.removed = r->removed.first;
    if (UTS_HAS_CLIENTMETRICS)
        count_response(m, r, full);
    if (full) {
        watch_delta.events = NETMAP_WATCH_FULL;
        return;
    }
    if (watch_delta.user_count || watch_delta.changed_count)
        watch_delta.events |= NETMAP_WATCH_USERS;
    if (watch_delta.changed_count || r->removed.first.off || r->online.first.off)
        watch_delta.events |= NETMAP_WATCH_PEERS;
    for (const struct nm_change *c = netmap_at_off(m, r->seen.first.off); c;
         c = netmap_at_off(m, c->next.off))
        if (c->value)
            watch_delta.events |= NETMAP_WATCH_PEERS;
    for (const struct nm_node *p = netmap_at(m, r->patches.first); p; p = netmap_next(m, p))
        if (p->present & (NETMAP_SEEN_SET | NETMAP_ONLINE_SET))
            watch_delta.events |= NETMAP_WATCH_PEERS;
}

void netmap_watch_full(const struct netmap *m)
{
    netmap_watch_begin(m, 0, 1);
    watch_delta.patches = (struct nm_node_ref){0};
    watch_delta.online = watch_delta.seen = watch_delta.removed = (struct nm_change_ref){0};
    watch_delta.events = NETMAP_WATCH_FULL;
}

unsigned netmap_watch_events(const struct netmap *m)
{
    return watch_delta.map == m ? watch_delta.events : 0;
}

struct patch_fields {
    const struct nm_node *endpoints;
    struct gotime seen;
    int64_t derp;
    uint8_t online;
};

static struct patch_fields peer_patch(const struct netmap *m, int64_t id)
{
    struct patch_fields fields = {0};
    for (const struct nm_node *p = netmap_at(m, watch_delta.patches); p; p = netmap_next(m, p)) {
        if (p->id != id)
            continue;
        if (p->home_derp)
            fields.derp = p->home_derp;
        if (p->endpoints.nonnil)
            fields.endpoints = p;
        if (p->present & NETMAP_ONLINE_SET)
            fields.online = p->online;
        if (p->present & NETMAP_SEEN_SET)
            fields.seen = p->last_seen;
    }
    for (const struct nm_change *c = netmap_at_off(m, watch_delta.online.off); c;
         c = netmap_at_off(m, c->next.off))
        if (c->id == id)
            fields.online = NETMAP_OFFLINE + c->value;
    for (const struct nm_change *c = netmap_at_off(m, watch_delta.seen.off); c;
         c = netmap_at_off(m, c->next.off))
        if (c->id == id && c->value)
            fields.seen = m->received;
    return fields;
}

static int has_patch(const struct patch_fields *p)
{
    return p->derp || p->endpoints || p->online || p->seen.present;
}

static void write_patch(struct json_w *w, const struct netmap *m, int64_t id,
                        const struct patch_fields *p)
{
    json_obj(w);
    json_key_i64(w, "NodeID", id);
    if (p->derp)
        json_key_i64(w, "DERPRegion", p->derp);
    if (p->endpoints && p->endpoints->endpoints.first.off)
        netmap_json_node_endpoints(w, m, p->endpoints);
    if (p->online)
        json_key_bool(w, "Online", p->online == NETMAP_ONLINE);
    if (p->seen.present)
        netmap_json_time(w, "LastSeen", &p->seen);
    json_obj_end(w);
}

static void open_array(struct json_w *w, const char *name, int *opened)
{
    if (!*opened) {
        json_key(w, name);
        json_arr(w);
        *opened = 1;
    }
}

static void write_patches(struct json_w *w, const struct netmap *m)
{
    int opened = 0;
    for (const struct nm_node *p = netmap_first(m, netmap_state(m)->peers); p;
         p = netmap_next(m, p)) {
        struct patch_fields fields = peer_patch(m, p->id);
        if (!has_patch(&fields))
            continue;
        open_array(w, "PeerChangedPatch", &opened);
        write_patch(w, m, p->id, &fields);
    }
    if (opened)
        json_arr_end(w);
}

static int upserted(const struct netmap *m, const struct nm_node *node)
{
    for (unsigned i = 0; i < watch_delta.changed_count; i++)
        if (node == netmap_at(m, watch_delta.changed[i]))
            return 1;
    return 0;
}

#ifndef UTS_OMIT_CACHENETMAP
int netmap_watch_cache_delta(const struct netmap *m, netmap_cache_peer_fn *update,
                             netmap_cache_peer_fn *remove, void *ctx)
{
    if (watch_delta.map != m)
        return 0;
    int rc = 0;
    for (const struct nm_node *p = netmap_first(m, netmap_state(m)->peers); p;
         p = netmap_next(m, p)) {
        struct patch_fields fields = peer_patch(m, p->id);
        if ((has_patch(&fields) || upserted(m, p)) && update(ctx, m, p))
            rc = -1;
    }
    for (const struct nm_change *c = netmap_at_off(m, watch_delta.removed.off); c;
         c = netmap_at_off(m, c->next.off)) {
        const struct nm_node *p = netmap_at(m, c->removed_node);
        if (p && remove(ctx, m, p))
            rc = -1;
    }
    /* The lock filter turned these peers into removals from the published map. */
    for (const struct nm_node *p = netmap_first(m, m->hidden_peers[m->published]); p;
         p = netmap_next(m, p))
        if (remove(ctx, m, p))
            rc = -1;
    return rc;
}
#endif

static void write_changed(struct json_w *w, const struct netmap *m, int full, int promote)
{
    int opened = 0;
    if (full)
        open_array(w, "PeersChanged", &opened);
    for (const struct nm_node *p = netmap_first(m, netmap_state(m)->peers); p;
         p = netmap_next(m, p)) {
        if (!full && !upserted(m, p))
            continue;
        open_array(w, "PeersChanged", &opened);
        netmap_json_node(w, m, p);
    }
    if (promote)
        for (const struct nm_node *p = netmap_first(m, netmap_state(m)->peers); p;
             p = netmap_next(m, p)) {
            struct patch_fields fields = peer_patch(m, p->id);
            if (!has_patch(&fields))
                continue;
            open_array(w, "PeersChanged", &opened);
            netmap_json_node(w, m, p);
        }
    if (opened)
        json_arr_end(w);
}

static void write_removed(struct json_w *w, const struct netmap *m, int full)
{
    int opened = 0;
    if (full && watch_delta.previous.off) {
        const uint8_t *bank = m->bank[watch_delta.previous_bank];
        const struct nm_node *p = netmap_first(m, netmap_state(m)->peers);
        for (struct nm_node_ref ref = watch_delta.previous; ref.off;) {
            const struct nm_node *old = (const struct nm_node *)(bank + ref.off);
            ref = old->next;
            while (p && p->id < old->id)
                p = netmap_next(m, p);
            if (p && p->id == old->id)
                continue;
            open_array(w, "PeersRemoved", &opened);
            json_i64(w, old->id);
        }
    } else {
        for (const struct nm_change *c = netmap_at_off(m, watch_delta.removed.off); c;
             c = netmap_at_off(m, c->next.off)) {
            open_array(w, "PeersRemoved", &opened);
            json_i64(w, c->id);
        }
    }
    if (opened)
        json_arr_end(w);
}

void netmap_watch_write_peers(struct json_w *w, const struct netmap *m, int patches)
{
    int full = (netmap_watch_events(m) & NETMAP_WATCH_FULL) != 0;
    if (!full && patches)
        write_patches(w, m);
    write_changed(w, m, full, !full && !patches);
    write_removed(w, m, full);
}

static int affected_user(const struct netmap *m, const struct nm_user *user)
{
    for (unsigned i = 0; i < watch_delta.user_count; i++)
        if (user == netmap_at(m, watch_delta.users[i]))
            return 1;
    for (unsigned i = 0; i < watch_delta.changed_count; i++) {
        const struct nm_node *p = netmap_at(m, watch_delta.changed[i]);
        if (user->id == p->user || user->id == p->sharer)
            return 1;
    }
    return 0;
}

const struct nm_user *netmap_watch_next_user(const struct netmap *m, const struct nm_user *after)
{
    int full = (netmap_watch_events(m) & NETMAP_WATCH_FULL) != 0;
    const struct nm_user *best = NULL;
    for (const struct nm_user *u = netmap_first(m, netmap_state(m)->users); u;
         u = netmap_next(m, u))
        if (u->id && (!after || netmap_json_user_cmp(after->id, u->id) < 0) &&
            (!best || netmap_json_user_cmp(u->id, best->id) < 0) && (full || affected_user(m, u)))
            best = u;
    return best;
}
