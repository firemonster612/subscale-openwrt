/* The peer relay client's state machine without its transmit side: the test stands in
 * for magic_disco_tx.c, records every disco message the client sends, and plays the
 * relay servers and the peers by feeding the client their replies. */
#ifndef SUBSCALE_TEST_RELAY_CLIENT_FIXTURE_H
#define SUBSCALE_TEST_RELAY_CLIENT_FIXTURE_H
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/random.h"
#include "crypto/crypto.h"
#include "magic/magic_disco_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_path.h"
#include "magic/magic_relay.h"
#include "proto/disco.h"
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "disco_send_fixture.h"

struct relay_client_keys {
    uint8_t priv[32], pub[32];
};
/* Peers' disco keys are their node keys. */
static struct relay_client_keys relay_client_self_node, relay_client_peer, relay_client_peer2,
    relay_client_servers[18], relay_client_server_disco, relay_client_server_disco2;
static struct netmap relay_client_nm;
static uint8_t relay_client_arena[65536];
static char relay_client_json[32768];
/* The sources that grant us relay-target: the servers, or self alone. */
static const char *relay_client_grant = "\"100.64.0.8/29\",\"100.64.0.16/28\"";

static inline void relay_client_keypair(struct relay_client_keys *k)
{
    crypto_x25519_generate(k->priv);
    crypto_x25519_base(k->pub, k->priv);
}
/* k's public key as the node key, and as the disco key it doubles as. */
static inline const struct node_public *relay_client_node_of(const struct relay_client_keys *k)
{
    return KEY_AT(struct node_public, k->pub);
}
static inline const struct disco_public *relay_client_disco_of(const struct relay_client_keys *k)
{
    return KEY_AT(struct disco_public, k->pub);
}
static inline size_t relay_client_node_json(char *out, size_t cap, int id,
                                            const struct relay_client_keys *node,
                                            const uint8_t disco[32], int capver)
{
    char key[73], dk[74];
    fmt_key(key, "nodekey:", node->pub);
    fmt_key(dk, "discokey:", disco);
    return fmt(out, cap,
               "{\"ID\":%d,\"User\":1,\"Key\":\"%s\",\"DiscoKey\":\"%s\",\"Cap\":%d,"
               "\"HomeDERP\":1,\"Addresses\":[\"100.64.0.%d/32\"]}",
               id, key, dk, capver, id);
}
/* Self is 100.64.0.1, the peers .2 and .3, servers from .10; the servers, not self
 * or the peers, grant us relay-target. self_attrs is the self CapMap. */
static inline void relay_client_apply(size_t nservers, const char *self_attrs)
{
    char key[73];
    fmt_key(key, "nodekey:", relay_client_self_node.pub);
    size_t n = fmt(relay_client_json, sizeof relay_client_json,
                   "{\"Node\":{\"ID\":1,\"User\":1,\"Key\":\"%s\",\"Addresses\":"
                   "[\"100.64.0.1/32\"],\"CapMap\":{%s}},\"Peers\":[",
                   key, self_attrs);
    n += relay_client_node_json(relay_client_json + n, sizeof relay_client_json - n, 2,
                                &relay_client_peer, relay_client_peer.pub, 130);
    relay_client_json[n++] = ',';
    n += relay_client_node_json(relay_client_json + n, sizeof relay_client_json - n, 3,
                                &relay_client_peer2, relay_client_peer2.pub, 130);
    for (size_t i = 0; i < nservers; i++) {
        relay_client_json[n++] = ',';
        n += relay_client_node_json(relay_client_json + n, sizeof relay_client_json - n,
                                    10 + (int)i, &relay_client_servers[i],
                                    relay_client_servers[i].pub, i == 1 ? 120 : 130);
    }
    n += fmt(relay_client_json + n, sizeof relay_client_json - n,
             "],\"PacketFilter\":[{\"SrcIPs\":[%s],\"CapGrant\":[{\"Dsts\":"
             "[\"100.64.0.1/32\"],\"Caps\":[\"tailscale.com/cap/relay-target\"]}]}]}",
             relay_client_grant);
    netmap_fixture(&relay_client_nm, relay_client_arena, sizeof relay_client_arena,
                   relay_client_json, n);
    magic_set_config(KEY_AT(struct node_private, relay_client_self_node.priv), &relay_client_nm);
}
/* key.NewSortedPairOfDiscoPublic of our disco key and the peer's. */
static inline void relay_client_disco_pair_of(const struct relay_client_keys *who,
                                              struct disco_public out[2])
{
    int ours = memcmp(magic_disco_public()->b, who->pub, 32) < 0;
    out[!ours] = *magic_disco_public();
    memcpy(out[ours].b, who->pub, 32);
}
static inline void relay_client_disco_pair(struct disco_public out[2])
{
    relay_client_disco_pair_of(&relay_client_peer, out);
}
static const struct magic_addr relay_client_relay_v4 = {
    .ap = {.family = AF_INET, .ip = {127, 0, 0, 1}, .port = 40000}, .vni = 7};
/* A server endpoint for the peer with this server key, VNI and Lamport ID. */
static inline void relay_client_endpoint(struct disco_msg *m, uint8_t type,
                                         const struct relay_client_keys *server, uint32_t vni,
                                         uint64_t lamport, uint64_t bind_ms)
{
    memset(m, 0, sizeof *m);
    m->type = type;
    memcpy(m->relay.server_key.b, server->pub, 32);
    relay_client_disco_pair(m->relay.client_keys);
    m->relay.vni = vni;
    m->relay.lamport_id = lamport;
    m->relay.bind_lifetime = bind_ms * 1000000;
    m->relay.steady_state_lifetime = UINT64_C(300000000000);
    m->endpoints[0] = relay_client_relay_v4.ap;
    m->endpoints[1] = (struct netaddr){.family = AF_INET6, .ip = {[15] = 1}, .port = 40000};
    m->nendpoints = 2;
}
static inline size_t relay_client_count(uint8_t type)
{
    size_t c = 0;
    for (size_t i = 0; i < disco_send_count; i++)
        c += disco_send_log[i].m.type == type;
    return c;
}
static inline const struct disco_send_entry *relay_client_last(uint8_t type)
{
    for (size_t i = disco_send_count; i-- > 0;)
        if (disco_send_log[i].m.type == type)
            return &disco_send_log[i];
    return NULL;
}
static inline struct magic_src relay_client_via_derp(const struct relay_client_keys *from)
{
    return (struct magic_src){.addr = magic_derp_addr(1), .derp_node = relay_client_node_of(from)};
}
/* The relay server's BindChallenge through relay_v4 for its endpoint vni, bound for the peer
 * whose disco key is remote's. Returns whether the client answered it, which it does once,
 * while a handshake for that endpoint waits: the answer to the server, then a ping to the
 * peer through the relay. */
static inline int relay_client_challenge_answered(const struct relay_client_keys *server,
                                                  uint32_t vni,
                                                  const struct relay_client_keys *remote)
{
    struct disco_msg m = {.type = DISCO_BIND_UDP_RELAY_ENDPOINT_CHALLENGE};
    m.bind.vni = vni;
    memcpy(m.bind.remote_key.b, remote->pub, 32);
    random_bytes(m.bind.challenge, sizeof m.bind.challenge);
    struct disco_shared shared;
    uint8_t pkt[512];
    CHECK(!crypto_box_beforenm(shared.b, magic_disco_public()->b, server->priv));
    int n = disco_seal(pkt, sizeof pkt, relay_client_disco_of(server), &shared, &m);
    CHECK(n > 0);
    struct magic_src src = {.addr = relay_client_relay_v4.ap, .vni = vni};
    size_t before = disco_send_count;
    magic_relay_control(&src, pkt, (size_t)n);
    if (disco_send_count == before)
        return 0;
    CHECK(disco_send_count == before + 2);
    CHECK(disco_send_log[before].m.type == DISCO_BIND_UDP_RELAY_ENDPOINT_ANSWER);
    CHECK(!memcmp(disco_send_log[before].m.bind.challenge, m.bind.challenge, 32));
    CHECK(magic_addr_equal(&disco_send_log[before].to,
                           &(struct magic_addr){.ap = relay_client_relay_v4.ap, .vni = vni}));
    CHECK(disco_send_log[before + 1].m.type == DISCO_PING);
    return 1;
}
/* The server challenges our handshake with the peer on vni, which answers it; a second
 * challenge is dropped, as servers answer the first source only. */
static inline void relay_client_challenge(const struct relay_client_keys *server, uint32_t vni)
{
    CHECK(relay_client_challenge_answered(server, vni, &relay_client_peer));
    CHECK(!relay_client_challenge_answered(server, vni, &relay_client_peer));
}
static inline void relay_client_pong(struct path *p, const struct disco_send_entry *ping,
                                     uint32_t vni)
{
    struct disco_msg m = {.type = DISCO_PONG};
    memcpy(m.txid, ping->m.txid, 12);
    struct magic_src src = {.addr = relay_client_relay_v4.ap, .vni = vni};
    magic_relay_disco(p, &src, &m, loop_now());
}
static inline void relay_client_recv_packet(const struct magic_src *s, uint8_t *p, size_t n)
{
    (void)s;
    (void)p;
    (void)n;
}
/* magicsock without a portmapper, every key made, and the netmap with three servers,
 * server 1 (capability version 120) not relay capable. */
static inline void relay_client_init(void)
{
    CHECK(!setenv("TS_DISABLE_PORTMAPPER", "1", 1));
    static const struct magic_cb cb = {.recv = relay_client_recv_packet};
    CHECK(!loop_init());
    CHECK(!magic_init(0, &cb));
    relay_client_keypair(&relay_client_self_node);
    relay_client_keypair(&relay_client_peer);
    relay_client_keypair(&relay_client_peer2);
    relay_client_keypair(&relay_client_server_disco);
    relay_client_keypair(&relay_client_server_disco2);
    for (size_t i = 0; i < 18; i++)
        relay_client_keypair(&relay_client_servers[i]);
    relay_client_apply(3, "");
}
#endif
