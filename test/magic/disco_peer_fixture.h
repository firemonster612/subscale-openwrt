/* A peer the test plays in disco: its node key and the disco key pair it seals with. Tests
 * put it in netmaps by these keys and move magicsock's path to it the way a real peer
 * does, by answering its pings, instead of setting the path's fields. */
#ifndef SUBSCALE_TEST_DISCO_PEER_FIXTURE_H
#define SUBSCALE_TEST_DISCO_PEER_FIXTURE_H
#include "../support/check.h"
#include "base/key.h"
#include "base/random.h"
#include "crypto/key_private.h"
#include "magic/magicsock.h"
#include "proto/disco.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct disco_peer {
    struct node_public node;
    struct disco_private disco_priv;
    struct disco_public disco;
};
/* A new disco key pair, as a peer restarting with a new key. */
static inline void disco_peer_new_disco(struct disco_peer *p)
{
    random_bytes(p->disco_priv.b, sizeof p->disco_priv.b);
    key_disco_public(&p->disco, &p->disco_priv);
}
/* A peer with a random node key and disco key pair. */
static inline void disco_peer_new(struct disco_peer *p)
{
    random_bytes(p->node.b, sizeof p->node.b);
    disco_peer_new_disco(p);
}
/* m sealed under the peer's disco key for magicsock's, in pkt; returns its length. */
static inline size_t disco_peer_seal(const struct disco_peer *p, const struct disco_msg *m,
                                     uint8_t *pkt, size_t cap)
{
    struct disco_shared shared;
    CHECK(!key_disco_shared(&shared, &p->disco_priv, magic_disco_public()));
    int n = disco_seal(pkt, cap, &p->disco, &shared, m);
    CHECK(n > 0);
    return (size_t)n;
}
/* Whether the peer's disco key opens the n bytes of pkt, as m. */
static inline int disco_peer_open(const struct disco_peer *p, const uint8_t *pkt, size_t n,
                                  struct disco_msg *m)
{
    struct disco_shared shared;
    CHECK(!key_disco_shared(&shared, &p->disco_priv, magic_disco_public()));
    return !disco_open(m, pkt, n, &shared);
}
/* The Pong answering ping, which reached the peer from src. */
static inline struct disco_msg disco_peer_pong(const struct disco_msg *ping,
                                               const struct netaddr *src)
{
    struct disco_msg pong = {.type = DISCO_PONG, .endpoints = {*src}, .nendpoints = 1};
    memcpy(pong.txid, ping->txid, sizeof pong.txid);
    return pong;
}
/* A Ping from the peer's node key with a fresh transaction ID. */
static inline struct disco_msg disco_peer_ping(const struct disco_peer *p)
{
    struct disco_msg ping = {.type = DISCO_PING};
    random_bytes(ping.txid, sizeof ping.txid);
    memcpy(ping.node_key.b, p->node.b, sizeof ping.node_key);
    return ping;
}
#endif
