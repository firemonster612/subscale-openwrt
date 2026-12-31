/* Tailnet lock's netmap peer filter, as ipnlocal/tailnet-lock.go's tkaFilterNetmapLocked and
 * its rotation tracker: which peers the authority in ipn_tka accepts, and the node keys kept
 * while a sync is outstanding. ipn_tka.c decides when it runs.
 * Ported from Tailscale v1.104.7, Copyright (c) Tailscale Inc & contributors.
 * SPDX-License-Identifier: BSD-3-Clause */
#include "base/bitset.h"
#include "base/key.h"
#include "base/log.h"
#include "ipn/ipn_tka_internal.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "netmap/netmap_metadata.h"
#include "proto/json_value.h"
#include "tka/tka.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* A rotation a peer's signature proves: of the peer at position peer, in rotation group
 * group (0 until resolved), from a direct signature (direct) whose wrapping key it carries,
 * after nprev earlier node keys. */
struct rotated {
    uint16_t peer, group;
    uint8_t nprev, direct, wrapping_len;
    uint8_t wrapping[32];
};
/* tkaSyncIfNeeded runs before tkaFilterNetmapLocked: while control names a head our
 * authority lacks and no sync attempt for it has ended, a missing update may remove a
 * trusted key, so the filter keeps only node keys it kept before (the reference keeps the
 * previous netmap). keys is the last unrestricted run's verdict, pruned by restricted ones;
 * synced is the head the last sync attempt was for. */
struct kept_peers {
    struct node_public keys[NETMAP_FILTER_MAX];
    unsigned n;
    struct tka_hash synced;
    uint8_t have_synced, restricted;
};
/* The filter's working state for the netmap being judged, by peer position. Peers past
 * NETMAP_FILTER_MAX are dropped. */
struct verdict {
    unsigned nrotated;
    uint8_t obsolete[NETMAP_FILTER_MAX / 8];
    struct rotated rotated[NETMAP_FILTER_MAX];
    uint8_t sig[TKA_NKS_MAX];
};
/* What the filter keeps between runs, and its working state for the netmap being judged. */
static struct {
    struct kept_peers kept;
    struct verdict verdict;
} ipn_tka_filter;

size_t ipn_tka_key_signature(const struct netmap *m, const struct nm_node *n,
                             uint8_t out[TKA_NKS_MAX])
{
    size_t len, sig_len;
    const char *v = netmap_metadata(m, n, NM_META_KEY_SIGNATURE, &len);
    if (!v || json_value_base64(v, len, out, TKA_NKS_MAX, &sig_len))
        return 0;
    return sig_len;
}

static const struct nm_node *first_peer(const struct netmap *m)
{
    return netmap_first(m, netmap_state(m)->peers);
}

/* Marks every peer whose node key is key as made obsolete by a rotation. */
static void obsolete_key(const struct netmap *m, const struct node_public *key)
{
    unsigned i = 0;
    for (const struct nm_node *p = first_peer(m); p && i < NETMAP_FILTER_MAX;
         p = netmap_next(m, p), i++)
        if (key_node_equal(netmap_node_key(p), key))
            bitset_set(ipn_tka_filter.verdict.obsolete, i);
}

/* rotationTracker.obsoleteKeys: of the rotations that began with the same direct signature's
 * wrapping key, only the one with the most previous keys survives, and none on a tie. */
static void resolve_rotations(void)
{
    struct verdict *v = &ipn_tka_filter.verdict;
    for (unsigned i = 0; i < v->nrotated; i++) {
        const struct rotated *r = &v->rotated[i];
        unsigned max = 0, at_max = 0;
        if (!r->direct || r->group || bitset_test(v->obsolete, r->peer))
            continue;
        for (unsigned j = i; j < v->nrotated; j++) {
            struct rotated *q = &v->rotated[j];
            if (q->group || !q->direct || bitset_test(v->obsolete, q->peer) ||
                q->wrapping_len != r->wrapping_len ||
                memcmp(q->wrapping, r->wrapping, r->wrapping_len) != 0)
                continue;
            q->group = (uint16_t)(i + 1);
            if (q->nprev > max) {
                max = q->nprev;
                at_max = 1;
            } else if (q->nprev == max) {
                at_max++;
            }
        }
        for (unsigned j = i; j < v->nrotated; j++) {
            const struct rotated *q = &v->rotated[j];
            if (q->group == i + 1 && (at_max > 1 || q->nprev != max))
                bitset_set(v->obsolete, q->peer);
        }
    }
}

/* Drops peer i unless its signature checks out; records the rotation it proves. */
static void check_peer(const struct netmap *m, const struct nm_node *p, unsigned i, uint8_t *drop)
{
    struct verdict *v = &ipn_tka_filter.verdict;
    struct tka_rotation d;
    if (p->unsigned_peer_api_only)
        return; /* not subject to tailnet lock */
    size_t n = ipn_tka_key_signature(m, p, v->sig);
    if (!n ||
        tka_node_key_authorized(&ipn_tka_authority()->state, netmap_node_key(p), v->sig, n, &d) !=
            0) {
        log_printf("Tailnet lock is dropping peer %lld(%s) due to %s", (long long)p->id,
                   netmap_string(m, p->stable_id),
                   n ? "failed signature check" : "missing signature");
        bitset_set(drop, i);
    } else if (d.rotation) {
        struct rotated *r = &v->rotated[v->nrotated++];
        *r = (struct rotated){(uint16_t)i, 0, d.nprev, d.initial_direct, d.wrapping_len, {0}};
        memcpy(r->wrapping, d.wrapping, d.wrapping_len);
        for (unsigned k = 0; k < d.nprev; k++)
            obsolete_key(m, &d.prev[k]);
    }
}

/* Whether control's head differs from ours and no sync attempt for it has ended. */
static int sync_outstanding(const struct netmap *m)
{
    const struct kept_peers *k = &ipn_tka_filter.kept;
    struct tka_hash head;
    return netmap_tka(m, &head) && !tka_hash_equal(&head, &ipn_tka_authority()->head) &&
        !(k->have_synced && tka_hash_equal(&head, &k->synced));
}

/* Records the node keys of the peers drop keeps. */
static void remember_kept(const struct netmap *m, const uint8_t *drop)
{
    struct kept_peers *k = &ipn_tka_filter.kept;
    unsigned i = 0;
    k->restricted = 0;
    k->n = 0;
    for (const struct nm_node *p = first_peer(m); p && i < NETMAP_FILTER_MAX;
         p = netmap_next(m, p), i++)
        if (!bitset_test(drop, i))
            k->keys[k->n++] = *netmap_node_key(p);
}

/* Also drops the peers whose node key the last unrestricted run did not keep, and forgets
 * kept keys no peer has now. */
static void restrict_to_kept(const struct netmap *m, uint8_t *drop)
{
    struct kept_peers *k = &ipn_tka_filter.kept;
    uint8_t still[NETMAP_FILTER_MAX / 8] = {0};
    unsigned i = 0, n = 0;
    k->restricted = 1;
    for (const struct nm_node *p = first_peer(m); p && i < NETMAP_FILTER_MAX;
         p = netmap_next(m, p), i++) {
        if (bitset_test(drop, i))
            continue;
        unsigned j = 0;
        while (j < k->n && !key_node_equal(&k->keys[j], netmap_node_key(p)))
            j++;
        if (j == k->n)
            bitset_set(drop, i);
        else
            bitset_set(still, j);
    }
    for (unsigned j = 0; j < k->n; j++)
        if (bitset_test(still, j))
            k->keys[n++] = k->keys[j];
    k->n = n;
}

void ipn_tka_filter_forget(void)
{
    struct kept_peers *k = &ipn_tka_filter.kept;
    k->n = k->have_synced = k->restricted = 0;
}

void ipn_tka_filter_synced(const struct tka_hash *head)
{
    ipn_tka_filter.kept.synced = *head;
    ipn_tka_filter.kept.have_synced = 1;
}

bool ipn_tka_filter_restricted(void)
{
    return ipn_tka_filter.kept.restricted;
}

void ipn_tka_filter_hold(const struct netmap *m, uint8_t *drop)
{
    unsigned i = 0;
    for (const struct nm_node *p = first_peer(m); p && i < NETMAP_FILTER_MAX;
         p = netmap_next(m, p), i++)
        if (!p->unsigned_peer_api_only)
            bitset_set(drop, i);
    remember_kept(m, drop);
}

bool ipn_tka_filter_judge(const struct netmap *m, uint8_t *drop)
{
    struct verdict *v = &ipn_tka_filter.verdict;
    unsigned i = 0;
    memset(v->obsolete, 0, sizeof v->obsolete);
    v->nrotated = 0;
    const struct nm_node *self = netmap_self(m);
    size_t n = self ? ipn_tka_key_signature(m, self, v->sig) : 0;
    bool locked_out = self &&
        tka_node_key_authorized(&ipn_tka_authority()->state, netmap_node_key(self), v->sig, n,
                                NULL);
    for (const struct nm_node *p = first_peer(m); p && i < NETMAP_FILTER_MAX;
         p = netmap_next(m, p), i++)
        check_peer(m, p, i, drop);
    resolve_rotations();
    for (size_t k = 0; k < sizeof v->obsolete; k++)
        drop[k] |= v->obsolete[k];
    if (sync_outstanding(m))
        restrict_to_kept(m, drop);
    else
        remember_kept(m, drop);
    return locked_out;
}
