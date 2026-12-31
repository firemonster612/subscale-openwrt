/* A peer's disco keys, after endpoint.go's endpointDisco: the key control sent, the key
 * the peer advertised over TSMP when a WireGuard session began, and which of the two disco
 * uses. Ported from Tailscale wgengine/magicsock (endpoint.go, magicsock.go).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/bitset.h"
#include "base/key.h"
#include "base/key_bucket.h"
#include "base/log.h"
#include "crypto/crypto.h"
#include "crypto/key_private.h"
#include "magic/magic_disco_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "netmap/netmap_key.h"
#include "netmap/netmap_peers.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Our disco key, the one every path's shared secret is derived with. */
static struct disco_private disco_priv;
static struct disco_public disco_pub;

/* discoInfo: the secret shared with each peer disco key, derived once. Only netmap peers'
 * keys and paths' keys come here, so every key in use fits; stale keys that fill it make it
 * start over. Slots fill in order, so untouched ones cost no RAM. Chains are one-based. */
enum {
    DISCO_SECRETS = NETMAP_MAX_PEERS + MAGIC_PATHS
};
_Static_assert(DISCO_SECRETS < UINT16_MAX, "secret slots are uint16_t");
static struct {
    uint16_t used, head[DISCO_SECRETS], next[DISCO_SECRETS];
    uint8_t low_order[BITSET_BYTES(DISCO_SECRETS)];
    struct {
        struct disco_public key;
        struct disco_shared shared;
    } slot[DISCO_SECRETS];
} secrets;

static void secrets_clear(void)
{
    crypto_wipe(secrets.slot, secrets.used * sizeof secrets.slot[0]);
    memset(secrets.head, 0, sizeof secrets.head);
    memset(secrets.low_order, 0, sizeof secrets.low_order);
    secrets.used = 0;
}
int magic_disco_secret(struct disco_shared *out, const struct disco_public *peer)
{
    uint16_t *head = &secrets.head[key_bucket(peer->b, DISCO_SECRETS)], slot = *head;
    while (slot && !key_disco_equal(&secrets.slot[slot - 1].key, peer))
        slot = secrets.next[slot - 1];
    if (!slot) {
        if (secrets.used == DISCO_SECRETS)
            secrets_clear();
        slot = ++secrets.used;
        secrets.slot[slot - 1].key = *peer;
        if (magic_disco_shared_key(&secrets.slot[slot - 1].shared, peer))
            bitset_set(secrets.low_order, slot - 1u);
        secrets.next[slot - 1] = *head;
        *head = slot;
    }
    if (bitset_test(secrets.low_order, slot - 1u))
        return -1;
    *out = secrets.slot[slot - 1].shared;
    return 0;
}

void magic_disco_new_key(void)
{
    crypto_x25519_generate(disco_priv.b);
    key_disco_public(&disco_pub, &disco_priv);
    secrets_clear();
    for (struct path *p = NULL; (p = magic_path_next(p));)
        magic_path_set_disco(p, &p->disco);
}
const struct disco_public *magic_disco_public(void)
{
    return &disco_pub;
}
int magic_disco_shared_key(struct disco_shared *out, const struct disco_public *peer)
{
    return key_disco_shared(out, &disco_priv, peer);
}

const struct disco_public *magic_disco_control_key(const struct path *p)
{
    return p->tsmp_active ? &p->alt : &p->disco;
}
static const struct disco_public *tsmp_key(const struct path *p)
{
    return p->tsmp_active ? &p->disco : &p->alt;
}
int magic_path_has_disco(const struct path *p, const struct disco_public *key)
{
    return key_disco_equal(&p->disco, key) ||
        (!key_disco_is_zero(&p->alt) && key_disco_equal(&p->alt, key));
}
/* The first netmap peer with this disco key, or NULL. */
static const struct nm_node *netmap_peer_by_disco(const struct disco_public *key)
{
    const struct netmap *nm = magic_netmap();
    for (const struct nm_node *n = nm ? netmap_first(nm, netmap_state(nm)->peers) : NULL; n;
         n = netmap_next(nm, n))
        if (key_disco_equal(netmap_node_disco_key(n), key))
            return n;
    return NULL;
}
/* A netmap peer without a path stands for the key control sent it, the one its path would
 * start with. */
static int fresh_peer(const struct node_public *node, const struct disco_public *sender)
{
    const struct nm_node *n = magic_netmap_peer(node);
    return n && !magic_path_find(node) && key_disco_equal(netmap_node_disco_key(n), sender);
}
struct magic_disco_from magic_disco_from(const struct magic_src *src,
                                         const struct disco_public *sender)
{
    struct magic_disco_from f = {.sender = sender};
    const struct node_public *derp = src->derp_node;
    f.p = derp ? magic_path_find(derp) : NULL;
    if (f.p && f.p->has_disco && magic_path_has_disco(f.p, sender))
        return f;
    f.p = NULL;
    if (derp && fresh_peer(derp, sender)) {
        f.fresh = derp;
        return f;
    }
    f.p = magic_path_for_disco(sender);
    const struct nm_node *n = f.p ? NULL : netmap_peer_by_disco(sender);
    if (n && fresh_peer(netmap_node_key(n), sender))
        f.fresh = netmap_node_key(n);
    return f;
}
const struct disco_shared *magic_disco_from_secret(const struct magic_disco_from *f,
                                                   struct disco_shared *scratch)
{
    if (f->p && key_disco_equal(&f->p->disco, f->sender))
        return &f->p->shared;
    if (!f->p && !f->fresh)
        return NULL;
    return magic_disco_secret(scratch, f->sender) ? NULL : scratch;
}
struct path *magic_disco_from_path(const struct magic_disco_from *f)
{
    struct path *p = f->p ? f->p : magic_path_get(f->fresh);
    return p && p->has_disco && magic_path_has_disco(p, f->sender) ? p : NULL;
}
/* Make active the key disco uses and other the one kept beside it, then
 * changedActiveDiscoLocked: data keeps going to best, untrusted, and over DERP until a
 * pong under the new key confirms a path. */
static void set_keys(struct path *p, const struct disco_public *active,
                     const struct disco_public *other, int tsmp)
{
    struct disco_public keys[2] = {*active, *other};
    magic_path_set_disco(p, &keys[0]);
    p->alt = keys[1];
    p->tsmp_active = (uint8_t)(tsmp & 1);
    magic_relay_stop(p);
    p->last_relay_discovery = 0;
    p->trust_until = p->last_send_ext = p->last_full_ping = 0;
    for (size_t i = 0; i < PATH_EPS; i++)
        p->eps[i].last_ping = 0;
    if (!p->wireguard_only)
        memset(p->pings, 0, sizeof p->pings);
}
/* updateDiscoKey keeps an advertised key active, and makes it active when control's
 * key becomes zero. */
void magic_disco_control(struct path *p, const struct disco_public *key)
{
    const struct disco_public *advertised = tsmp_key(p);
    int tsmp = (p->tsmp_active || key_disco_is_zero(key)) && !key_disco_is_zero(advertised);
    if (tsmp)
        set_keys(p, advertised, key, 1);
    else
        set_keys(p, key, advertised, 0);
}
void magic_disco_seen(struct path *p, const struct disco_public *sender)
{
    if (!key_disco_equal(&p->disco, sender) && magic_path_has_disco(p, sender))
        set_keys(p, &p->alt, &p->disco, !p->tsmp_active);
}
/* HandleDiscoKeyAdvertisement: a key other than the one last advertised becomes active.
 * The engine has checked that it came through the peer's own session. */
void magic_tsmp_disco_key(const struct node_public *peer, const struct disco_public *disco)
{
    if (key_disco_is_zero(disco))
        return;
    metric_inc(TSMP_DISCO_RECEIVED);
    char node[KEY_NODE_SHORT_MAX], short_disco[KEY_DISCO_SHORT_MAX];
    key_node_short(node, peer);
    struct path *p = magic_path_get(peer);
    if (!p) {
        log_printf("magicsock: endpoint not found for node [%s]", node);
        return;
    }
    if (key_disco_equal(tsmp_key(p), disco)) {
        metric_inc(TSMP_DISCO_UNCHANGED);
        return;
    }
    set_keys(p, disco, magic_disco_control_key(p), 1);
    metric_inc(TSMP_DISCO_APPLIED);
    key_disco_short(short_disco, disco);
    log_printf("magicsock: updated disco key for peer [%s] to %s", node, short_disco);
}
