/* Relay session clients for tests: keys, sealed bind and data packets, allocation requests
 * and the session table as relay_session_json shows it. */
#ifndef SUBSCALE_TEST_RELAY_FIXTURE_H
#define SUBSCALE_TEST_RELAY_FIXTURE_H
#include "../support/check.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "crypto/crypto.h"
#include "proto/disco.h"
#include "proto/geneve.h"
#include "proto/json_write.h"
#include "relay/relay_internal.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct relay_test_client {
    uint8_t priv[32], pub[32], shared[32];
    struct netaddr addr;
};
static struct disco_msg relay_test_msg, relay_test_req, relay_test_resp;
static uint8_t relay_test_pkt[512];
static uint64_t relay_test_now = 1000;
static struct netaddr relay_test_candidate;

static inline void relay_test_client_init(struct relay_test_client *c, uint8_t seed, const char *ip,
                                          uint16_t port)
{
    /* X25519 clamps the scalar itself (RFC 7748 section 5), so any seed is a key. */
    memset(c->priv, seed, sizeof c->priv);
    crypto_x25519_base(c->pub, c->priv);
    CHECK(!netaddr_parse(&c->addr, ip));
    c->addr.port = port;
}
/* A Geneve control packet carrying a sealed bind message from c. */
static inline size_t relay_test_bind_packet(const struct relay_test_client *c, uint8_t type,
                                            uint32_t vni, uint32_t generation,
                                            const uint8_t remote[32], const uint8_t challenge[32])
{
    const struct geneve_header h = {
        .vni = vni, .protocol = GENEVE_PROTOCOL_DISCO, .control = true, .vni_set = true};
    CHECK(!geneve_encode(relay_test_pkt, sizeof relay_test_pkt, &h));
    memset(&relay_test_msg, 0, offsetof(struct disco_msg, endpoints));
    relay_test_msg.type = type;
    relay_test_msg.bind.vni = vni;
    relay_test_msg.bind.generation = generation;
    memcpy(relay_test_msg.bind.remote_key.b, remote, 32);
    if (challenge)
        memcpy(relay_test_msg.bind.challenge, challenge, 32);
    int n = disco_seal(relay_test_pkt + GENEVE_FIXED_HEADER_SIZE,
                       sizeof relay_test_pkt - GENEVE_FIXED_HEADER_SIZE,
                       KEY_AT(struct disco_public, c->pub), KEY_AT(struct disco_shared, c->shared),
                       &relay_test_msg);
    CHECK(n > 0);
    return GENEVE_FIXED_HEADER_SIZE + (size_t)n;
}
static inline size_t relay_test_data_packet(uint32_t vni, uint8_t relay_test_fill)
{
    const struct geneve_header h = {
        .vni = vni, .protocol = GENEVE_PROTOCOL_WIREGUARD, .vni_set = true};
    CHECK(!geneve_encode(relay_test_pkt, sizeof relay_test_pkt, &h));
    memset(relay_test_pkt + GENEVE_FIXED_HEADER_SIZE, relay_test_fill, 100);
    return GENEVE_FIXED_HEADER_SIZE + 100;
}
static inline const uint8_t *relay_test_input(const struct netaddr *from, size_t n, size_t *len,
                                              struct netaddr *to)
{
    struct relay_datagram d = {.from = from, .p = relay_test_pkt, .n = n, .now = relay_test_now};
    const uint8_t *out = relay_session_input(&d);
    *len = d.len;
    *to = d.to;
    return out;
}
/* Bind's challenge for c, opened as c would. */
static inline void relay_test_challenge_for(const struct relay_test_client *c,
                                            const uint8_t remote[32], uint32_t vni,
                                            uint32_t generation, uint8_t out[32])
{
    size_t len;
    struct netaddr to;
    const uint8_t *reply = relay_test_input(
        &c->addr,
        relay_test_bind_packet(c, DISCO_BIND_UDP_RELAY_ENDPOINT, vni, generation, remote, NULL),
        &len, &to);
    CHECK(reply && netaddr_equal(&to, &c->addr));
    struct geneve_header h = {0};
    CHECK(!geneve_decode(&h, reply, len) && h.control && h.vni == vni &&
          h.protocol == GENEVE_PROTOCOL_DISCO);
    CHECK(!disco_open(&relay_test_msg, reply + GENEVE_FIXED_HEADER_SIZE,
                      len - GENEVE_FIXED_HEADER_SIZE, KEY_AT(struct disco_shared, c->shared)));
    CHECK(relay_test_msg.type == DISCO_BIND_UDP_RELAY_ENDPOINT_CHALLENGE &&
          relay_test_msg.bind.vni == vni && relay_test_msg.bind.generation == generation &&
          !memcmp(relay_test_msg.bind.remote_key.b, remote, 32));
    memcpy(out, relay_test_msg.bind.challenge, 32);
}
static inline void relay_test_answer(const struct relay_test_client *c, const struct netaddr *from,
                                     const uint8_t remote[32], uint32_t vni, uint32_t generation,
                                     const uint8_t challenge[32])
{
    size_t len;
    struct netaddr to;
    CHECK(!relay_test_input(from,
                            relay_test_bind_packet(c, DISCO_BIND_UDP_RELAY_ENDPOINT_ANSWER, vni,
                                                   generation, remote, challenge),
                            &len, &to));
}
static inline bool relay_test_bound(const char *endpoint)
{
    static char out[32768];
    struct json_w w;
    json_w_init(&w, out, sizeof out - 1);
    relay_session_json(&w);
    out[w.len] = 0;
    return strstr(out, endpoint) != NULL;
}
static inline bool relay_test_has_vni(uint32_t vni)
{
    char key[24];
    fmt(key, sizeof key, "\"VNI\":%u,", (unsigned)vni);
    return relay_test_bound(key);
}
/* An allocation request for clients a and b from the node whose key is all node bytes. */
static inline const struct disco_msg *relay_test_make_request(const uint8_t a[32],
                                                              const uint8_t b[32], uint8_t node)
{
    memset(&relay_test_req, 0, offsetof(struct disco_msg, endpoints));
    relay_test_req.type = DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST;
    memcpy(relay_test_req.relay.client_keys[0].b, a, 32);
    memcpy(relay_test_req.relay.client_keys[1].b, b, 32);
    relay_test_req.generation = 9;
    memset(relay_test_req.node_key.b, node, 32);
    return &relay_test_req;
}
static inline int relay_test_request(const uint8_t a[32], const uint8_t b[32], uint8_t node)
{
    return relay_session_allocate(relay_test_make_request(a, b, node), relay_test_now,
                                  &relay_test_resp);
}
static inline uint32_t relay_test_allocate(const struct relay_test_client *a,
                                           const struct relay_test_client *b)
{
    CHECK(!relay_test_request(a->pub, b->pub, 1));
    return relay_test_resp.relay.vni;
}

/* A new server with an empty table. */
static inline void relay_test_fresh(void)
{
    relay_session_stop();
    relay_session_start();
    relay_session_set_addrs(&relay_test_candidate, 1);
}
/* Pair p of the keys, p + 1 distinct pairs from p + 2 keys, requested by node. */
static inline uint32_t relay_test_fill(const struct relay_test_client *k, size_t p, uint8_t node)
{
    CHECK(!relay_test_request(k[p].pub, k[p + 1].pub, node));
    return relay_test_resp.relay.vni;
}
/* Both clients' bind handshakes on a just-allocated endpoint. */
static inline void relay_test_bind_both(struct relay_test_client *a, struct relay_test_client *b,
                                        uint32_t vni)
{
    uint8_t mac[32];
    CHECK(!crypto_box_beforenm(a->shared, relay_test_resp.relay.server_key.b, a->priv));
    CHECK(!crypto_box_beforenm(b->shared, relay_test_resp.relay.server_key.b, b->priv));
    relay_test_challenge_for(a, b->pub, vni, 5, mac);
    relay_test_answer(a, &a->addr, b->pub, vni, 5, mac);
    relay_test_challenge_for(b, a->pub, vni, 5, mac);
    relay_test_answer(b, &b->addr, a->pub, vni, 5, mac);
}
#endif
