/* Per-peer deltas: OnlineChange, PeerSeenChange and PeersChangedPatch applied to the staged
 * peers, and what a published response changed, in the classes of controlclient's
 * NodeMutationsFromPatch, for consumers that narrow their work.
 * Map update rules ported from Tailscale control/controlclient/map.go and types/netmap.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/feature.h"
#include "base/gotime.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include "netmap/netmap_metadata.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Whether n's metadata carries a KeySignature other than null. */
static int has_signature(struct netmap *m, const struct nm_node *n)
{
    size_t len;
    return netmap_metadata_member(netmap_stage(m, n->metadata.off), n->metadata.len,
                                  NM_META_KEY_SIGNATURE, &len) != NULL;
}

static void apply_patch(struct netmap *m, struct nm_node *p, const struct nm_node *patch, int live)
{
    if (netmap_metadata_patch_signature(m, p, patch) && live)
        metric_inc(MAP_PATCH_SIGNATURE);
    if (patch->home_derp) {
        p->home_derp = patch->home_derp;
        if (UTS_HAS_CLIENTMETRICS && live)
            metric_inc(MAP_PATCH_DERP);
    }
    if (patch->cap) {
        p->cap = patch->cap;
        if (UTS_HAS_CLIENTMETRICS && live)
            metric_inc(MAP_PATCH_CAP);
    }
    if (patch->endpoints.nonnil) {
        p->endpoints = patch->endpoints;
        if (UTS_HAS_CLIENTMETRICS && live)
            metric_inc(MAP_PATCH_ENDPOINTS);
    }
    if (patch->present & NETMAP_KEY_SET) {
        memcpy(p->key, patch->key, 32);
        if (UTS_HAS_CLIENTMETRICS && live)
            metric_inc(MAP_PATCH_KEY);
    }
    if (patch->present & NETMAP_DISCO_SET) {
        memcpy(p->disco_key, patch->disco_key, 32);
        if (UTS_HAS_CLIENTMETRICS && live)
            metric_inc(MAP_PATCH_DISCO);
    }
    if (patch->present & NETMAP_EXPIRY_SET) {
        p->key_expiry = patch->key_expiry;
        if (UTS_HAS_CLIENTMETRICS && live)
            metric_inc(MAP_PATCH_EXPIRY);
    }
    if (patch->present & NETMAP_SEEN_SET) {
        p->last_seen = patch->last_seen;
        p->present &= ~NETMAP_SEEN_DEFERRED;
        if (UTS_HAS_CLIENTMETRICS && live)
            metric_inc(MAP_PATCH_SEEN);
    }
    if (patch->present & NETMAP_ONLINE_SET) {
        p->online = patch->online;
        if (UTS_HAS_CLIENTMETRICS && live)
            metric_inc(MAP_PATCH_ONLINE);
    }
    if (patch->present & NETMAP_CAPS_SET) {
        p->dns_caps = patch->dns_caps;
        p->capmap = patch->capmap;
        if (UTS_HAS_CLIENTMETRICS && live)
            metric_inc(MAP_PATCH_CAPMAP);
    }
}

static void restore_session_presence(struct netmap *m, const struct nm_state *state)
{
    for (struct nm_node_ref o = state->peers.first; o.off;) {
        struct nm_node *p = netmap_stage_at(m, o);
        if (p->present & NETMAP_SEEN_DEFERRED) {
            p->last_seen = (struct gotime){0};
            p->present &= ~NETMAP_SEEN_DEFERRED;
        }
        o = p->next;
    }
}

struct gotime netmap_session_last_seen(const struct nm_node *peer)
{
    return peer->present & NETMAP_SEEN_DEFERRED ? (struct gotime){0} : peer->last_seen;
}

static void apply_seen(struct nm_node *p, int seen, struct gotime now, int full)
{
    if (!seen && !full) {
        if (p->last_seen.present)
            p->present |= NETMAP_SEEN_DEFERRED;
        return;
    }
    p->last_seen = seen ? now : (struct gotime){0};
    p->present &= ~NETMAP_SEEN_DEFERRED;
}

void netmap_apply_changes(struct netmap *m, struct nm_state *state, const struct nm_response *r,
                          int live)
{
    if (r->peers.first.off) /* a full peer list replaced them */
        return;
    int full = netmap_publishes_full_map(m, r);
    if (full)
        restore_session_presence(m, state);
    const nm_off changes[] = {r->seen.first.off, r->online.first.off, r->patches.first.off};
    for (unsigned i = 0; i < 3; i++)
        for (nm_off o = changes[i]; o; o = *netmap_stage_link(m, o)) {
            int64_t id = i == 2 ? ((struct nm_node *)netmap_stage(m, o))->id
                                : ((struct nm_change *)netmap_stage(m, o))->id;
            nm_off *slot = netmap_find(m, &state->peers.first.off, id);
            if (!*slot)
                continue;
            struct nm_node *p = netmap_stage(m, *slot);
            if (p->id != id)
                continue;
            if (i == 0)
                apply_seen(p, ((struct nm_change *)netmap_stage(m, o))->value, m->received, full);
            else if (i == 1)
                p->online = NETMAP_OFFLINE + ((struct nm_change *)netmap_stage(m, o))->value;
            else
                apply_patch(m, p, netmap_stage(m, o), live);
        }
}

/* mapResponseContainsNonPatchFields: when mapSession publishes its full peer state. */
static int non_delta_fields(const struct netmap *m, const struct nm_response *r)
{
    return m->new_session || r->self.off || r->dns.off || r->derp.off || r->peers.nonnil ||
        r->ssh_policy_set || r->domain.len || r->client_version.len || r->debug_collect_services ||
        r->display_messages.len || r->domain_audit_log_id.len || r->tka ||
        ((UTS_HAS_DEBUG || UTS_HAS_CACHENETMAP || UTS_HAS_HEALTH) && r->health.nonnil);
}

static int non_patch_fields(const struct netmap *m, const struct nm_response *r)
{
    return non_delta_fields(m, r) || r->filter.nonnil || r->filters.first.off;
}

/* Plus what ipnlocal applies with a full reconfig: replaced and removed peers and user
 * profiles. */
static int whole_map(const struct netmap *m, const struct nm_response *r)
{
    return non_patch_fields(m, r) || r->changed.first.off || r->removed.first.off ||
        r->users.first.off;
}

static int full_patch_fields(const struct nm_node *patch)
{
    return patch->cap ||
        patch->present & (NETMAP_KEY_SET | NETMAP_DISCO_SET | NETMAP_EXPIRY_SET | NETMAP_CAPS_SET);
}

int netmap_publishes_full_map(struct netmap *m, const struct nm_response *r)
{
    if (non_delta_fields(m, r))
        return 1;
    for (struct nm_node_ref o = r->patches.first; o.off; o = netmap_stage_at(m, o)->next) {
        const struct nm_node *patch = netmap_stage_at(m, o);
        if (!patch->id || full_patch_fields(patch) || has_signature(m, patch))
            return 1;
    }
    return 0;
}

/* NodeMutationsFromPatch's fields. A KeySignature can change what the peer filter hides. */
static unsigned patch_class(struct netmap *m, const struct nm_node *patch)
{
    if (full_patch_fields(patch) || (m->peer_filter && has_signature(m, patch)))
        return NETMAP_CHANGED_ALL;
    unsigned what =
        patch->present & (NETMAP_SEEN_SET | NETMAP_ONLINE_SET) ? NETMAP_CHANGED_PRESENCE : 0;
    return patch->home_derp || patch->endpoints.nonnil ? what | NETMAP_CHANGED_PATHS : what;
}

static void note_path(struct netmap_changes *c, int64_t id)
{
    for (unsigned i = 0; i < c->count; i++)
        if (c->ids[i] == id)
            return;
    if (c->count == NETMAP_CHANGED_IDS)
        c->what |= NETMAP_CHANGED_ALL;
    else
        c->ids[c->count++] = id;
}

unsigned netmap_note_changes(struct netmap *m, const struct nm_response *r)
{
    struct netmap_changes *c = &m->changes;
    unsigned what = whole_map(m, r) ? NETMAP_CHANGED_ALL : 0;
    if (!what && (r->seen.first.off || r->online.first.off))
        what = NETMAP_CHANGED_PRESENCE;
    struct nm_node_ref none = {0};
    for (struct nm_node_ref o = what & NETMAP_CHANGED_ALL ? none : r->patches.first; o.off;
         o = netmap_stage_at(m, o)->next) {
        const struct nm_node *patch = netmap_stage_at(m, o);
        unsigned class = patch_class(m, patch);
        what |= class;
        if (class & NETMAP_CHANGED_PATHS)
            note_path(c, patch->id);
    }
    c->what |= (uint8_t)what;
    return what;
}

/* Whether apply could allocate for a peer change: a KeySignature rewrites its metadata. */
static int signed_change(struct netmap *m, struct nm_node_ref first)
{
    for (struct nm_node_ref o = first; o.off; o = netmap_stage_at(m, o)->next)
        if (has_signature(m, netmap_stage_at(m, o)))
            return 1;
    return 0;
}

/* Copying the whole map for every delta was most of a one-peer update's cost at 1,000 peers.
 * For these responses apply can neither fail nor allocate once their own objects are copied
 * into the published bank and the peers are known to fit, so the published map changes only
 * on success. What they replace stays behind until the bank has grown by a 32nd past its
 * last compaction, about 20 KiB at 1,000 peers; the next response takes the compacting copy. */
int netmap_stage_in_place(struct netmap *m, nm_off root, struct nm_response *r)
{
    unsigned live = m->published;
    uint32_t bytes = m->bank_used[1 - live], used = m->bank_used[live];
    if (non_patch_fields(m, r) || r->ping || /* a ping's payload is no schema field */
        used - m->compacted_used + bytes > m->compacted_used / 32 || bytes > m->bank_size - used ||
        signed_change(m, r->changed.first) || signed_change(m, r->patches.first) ||
        netmap_list_count(m->bank[live], m->state[live].peers.first.off) +
                netmap_list_count(m->bank[live], m->hidden_peers[live].first.off) +
                netmap_list_count(m->bank[1 - live], r->changed.first.off) >
            NETMAP_MAX_PEERS)
        return 0;
    netmap_intern_reset();
    m->published = 1 - live; /* the published bank becomes the staging one */
    if (r->changed.first.off)
        netmap_intern_existing_peers(m);
    nm_off copy = netmap_schema_clone(m, root, NETMAP_S_RESPONSE);
    if (!copy) { /* cannot happen: a copy is no larger than the parse */
        m->error = 0;
        m->bank_used[live] = used;
        m->published = live;
        netmap_intern_reset();
        return 0;
    }
    *r = *(struct nm_response *)netmap_stage(m, copy);
    netmap_filter_unhide(m);
    return 1;
}

struct netmap_changes netmap_take_changes(struct netmap *m)
{
    struct netmap_changes c = m->changes;
    m->changes = (struct netmap_changes){0};
    return c;
}
