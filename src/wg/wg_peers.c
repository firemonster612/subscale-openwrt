/* WireGuard peer table: slots in a caller-owned array, indexed by public key, and each
 * peer's counters.
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: MIT */
#include "base/key.h"
#include "base/key_bucket.h"
#include "crypto/crypto.h"
#include "wg/wg.h"
#include "wg/wg_internal.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Head of the hash chain for a public key. Keys are public, so plain memcmp finds them. */
static struct wg_peer_slot *chain(struct wg *w, const struct node_public *pub)
{
    return w->peer_chains + key_bucket(pub->b, WG_PEER_CHAINS);
}
struct wg_peer *wg_lookup(struct wg *w, const struct node_public *pub)
{
    for (struct wg_peer_slot slot = *chain(w, pub); wg_peer_slot_used(slot);) {
        struct wg_peer *p = wg_peer_at(w, slot);
        if (key_node_equal(pub, &p->public_key))
            return p;
        slot = p->next;
    }
    return 0;
}
struct wg_peer *wg_add(struct wg *w, const struct node_public *pub)
{
    uint8_t dh[32], zero[32] = {0};
    struct wg_peer *p = wg_lookup(w, pub);
    if (p)
        return p;
    if (key_node_equal(pub, &w->public_key))
        return 0;
    crypto_x25519(dh, w->private_key.b, pub->b);
    int invalid = crypto_equal(dh, zero, 32);
    crypto_wipe(dh, 32);
    if (invalid)
        return 0;
    /* Reuse a removed slot, else hand out the next never-used one. */
    struct wg_peer_slot slot = w->peer_free;
    if (wg_peer_slot_used(slot))
        w->peer_free = wg_peer_at(w, slot)->next;
    else if (w->peers_used < w->npeers)
        slot.one_based = ++w->peers_used;
    else
        return 0;
    p = wg_peer_at(w, slot);
    memset(p, 0, sizeof *p);
    p->used = 1;
    p->public_key = *pub;
    struct wg_peer_slot *head = chain(w, pub);
    p->next = *head;
    *head = slot;
    return p;
}
void wg_remove(struct wg *w, struct wg_peer *p)
{
    if (!p->used)
        return;
    struct wg_peer_slot *link = chain(w, &p->public_key), slot = wg_peer_slot(w, p);
    while (link->one_based != slot.one_based)
        link = &wg_peer_at(w, *link)->next;
    if (p->session)
        wg_session_release(w, p->session);
    *link = p->next;
    crypto_wipe(p, sizeof *p);
    p->next = w->peer_free;
    w->peer_free = slot;
}
/* A peer without a session whose evicted session's keys would not yet be erased: wireguard-go,
 * which has no session pool, still holds it. */
static int evicted_live(const struct wg_peer *p, uint64_t now)
{
    return p->io.handshake && now - p->io.handshake < WG_KEY_ERASE_AFTER;
}
void wg_peer_resume(struct wg_peer *p, uint64_t now)
{
    if (!evicted_live(p, now))
        p->io = (struct wg_io_stats){0};
}
int wg_peer_io(const struct wg_peer *p, uint64_t now, struct wg_io_stats *io)
{
    int held = p && (p->session || evicted_live(p, now));
    *io = held ? p->io : (struct wg_io_stats){0};
    return held;
}
void wg_peer_sent(struct wg_peer *p, size_t n)
{
    if (p)
        p->io.tx += n;
}
