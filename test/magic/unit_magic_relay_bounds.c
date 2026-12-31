/* The relay client's handshake table under hostile input, with the transmit side
 * replaced (relay_client_fixture.h): endpoints no Bind may go to, the bind lifetime, fair
 * eviction at the bound, and discovery that renewed handshakes cannot hold off. */
#define _GNU_SOURCE
#include "relay_client_fixture.h"

static size_t binds_to_derp(void)
{
    size_t c = 0;
    for (size_t i = 0; i < disco_send_count; i++)
        c += disco_send_log[i].m.type == DISCO_BIND_UDP_RELAY_ENDPOINT &&
            magic_is_derp(&disco_send_log[i].to.ap);
    return c;
}
/* Endpoints that are not a relay server's UDP address: the DERP magic address with
 * region 1 (every node's home) and 999 (no region), unspecified addresses, port 0. */
static void bad_endpoints(struct disco_msg *m)
{
    m->endpoints[0] = magic_derp_addr(1);
    m->endpoints[1] = magic_derp_addr(999);
    m->endpoints[2] = (struct netaddr){.family = AF_INET, .port = 7};
    m->endpoints[3] = (struct netaddr){.family = AF_INET6, .port = 7};
    m->endpoints[4] = (struct netaddr){.family = AF_INET, .ip = {192, 0, 2, 1}};
    m->nendpoints = 5;
}
/* VNI 0, a zero server key, and endpoint lists no Bind may go to, in a CallMeMaybeVia
 * and in an allocation response; a valid address among them is still bound. */
static void test_malformed(struct path *p, uint64_t now)
{
    struct disco_msg m;
    struct magic_src from_peer = relay_client_via_derp(&relay_client_peer);
    disco_send_count = 0;
    relay_client_endpoint(&m, DISCO_CALL_ME_MAYBE_VIA, &relay_client_server_disco, 0, 5, 30000);
    magic_relay_disco(p, &from_peer, &m, now);
    memset(m.relay.server_key.b, 0, 32);
    m.relay.vni = 10;
    magic_relay_disco(p, &from_peer, &m, now);
    CHECK(!disco_send_count);
    relay_client_endpoint(&m, DISCO_CALL_ME_MAYBE_VIA, &relay_client_server_disco, 20, 1, 30000);
    bad_endpoints(&m);
    magic_relay_disco(p, &from_peer, &m, now);
    CHECK(!disco_send_count && !magic_relay_handshakes(p));
    magic_relay_discover(p, now);
    CHECK(relay_client_count(DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST) == 2);
    relay_client_endpoint(&m, DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE,
                          &relay_client_server_disco, 21, 1, 30000);
    m.generation = disco_send_log[0].m.generation;
    bad_endpoints(&m);
    struct magic_src from_server = relay_client_via_derp(&relay_client_servers[0]);
    magic_relay_disco(magic_path_get(relay_client_node_of(&relay_client_servers[0])), &from_server,
                      &m, now);
    CHECK(!binds_to_derp() && !relay_client_count(DISCO_BIND_UDP_RELAY_ENDPOINT) &&
          !magic_relay_handshakes(p));
    relay_client_endpoint(&m, DISCO_CALL_ME_MAYBE_VIA, &relay_client_server_disco, 22, 1, 30000);
    bad_endpoints(&m);
    m.endpoints[m.nendpoints++] = relay_client_relay_v4.ap;
    magic_relay_disco(p, &from_peer, &m, now);
    const struct disco_send_entry *bind = relay_client_last(DISCO_BIND_UDP_RELAY_ENDPOINT);
    CHECK(relay_client_count(DISCO_BIND_UDP_RELAY_ENDPOINT) == 1 && !binds_to_derp());
    CHECK(magic_addr_equal(&bind->to,
                           &(struct magic_addr){.ap = relay_client_relay_v4.ap, .vni = 22}));
    magic_relay_stop(p);
    CHECK(magic_relay_tick(now + RELAY_ALLOC_TIMEOUT_MS) == UINT64_MAX);
}
/* A 5 s bind lifetime ends the handshake at 5 s. */
static void test_lifetime(struct path *p, uint64_t now)
{
    struct disco_msg m;
    struct magic_src from_peer = relay_client_via_derp(&relay_client_peer);
    relay_client_endpoint(&m, DISCO_CALL_ME_MAYBE_VIA, &relay_client_server_disco, 11, 6, 5000);
    magic_relay_disco(p, &from_peer, &m, now);
    CHECK(magic_relay_handshakes(p) == 1 && magic_relay_tick(now) == now + 5000);
    magic_relay_tick(now + 5000);
    CHECK(!magic_relay_handshakes(p) &&
          !relay_client_challenge_answered(&relay_client_server_disco, 11, &relay_client_peer));
}
static void flood(const struct relay_client_keys *server, uint32_t vni, uint64_t now)
{
    struct disco_msg m;
    struct magic_src from = relay_client_via_derp(&relay_client_peer2);
    relay_client_endpoint(&m, DISCO_CALL_ME_MAYBE_VIA, server, vni, 1, 30000);
    size_t before = disco_send_count;
    magic_relay_disco(magic_path_get(relay_client_node_of(&relay_client_peer2)), &from, &m, now);
    CHECK(disco_send_count == before + 2);
}
/* peer2 fills the table with made-up servers. Our own allocation for peer still gets a
 * handshake, taking peer2's oldest; peer2, now the largest holder, then only evicts its
 * own, and peer's handshake stays. */
static void test_fair(struct path *p, uint64_t now)
{
    struct relay_client_keys fake[RELAY_HANDSHAKES + 1];
    for (size_t i = 0; i < RELAY_HANDSHAKES; i++) {
        relay_client_keypair(&fake[i]);
        flood(&fake[i], 100 + (uint32_t)i, now + i);
    }
    disco_send_count = 0;
    magic_relay_discover(p, now + 10);
    struct disco_msg m;
    relay_client_endpoint(&m, DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE,
                          &relay_client_server_disco, 200, 1, 30000);
    m.generation = disco_send_log[0].m.generation;
    struct magic_src from_server = relay_client_via_derp(&relay_client_servers[0]);
    magic_relay_disco(magic_path_get(relay_client_node_of(&relay_client_servers[0])), &from_server,
                      &m, now + 10);
    CHECK(relay_client_count(DISCO_BIND_UDP_RELAY_ENDPOINT) == 2 &&
          !relay_client_challenge_answered(&fake[0], 100, &relay_client_peer2));
    relay_client_keypair(&fake[RELAY_HANDSHAKES]);
    flood(&fake[RELAY_HANDSHAKES], 100 + RELAY_HANDSHAKES, now + 20);
    CHECK(!relay_client_challenge_answered(&fake[1], 101, &relay_client_peer2) &&
          relay_client_challenge_answered(&fake[2], 102, &relay_client_peer2));
    CHECK(relay_client_challenge_answered(&fake[RELAY_HANDSHAKES], 100 + RELAY_HANDSHAKES,
                                          &relay_client_peer2));
    /* Ours is still there, pinging the peer it is for. */
    CHECK(relay_client_challenge_answered(&relay_client_server_disco, 200, &relay_client_peer));
    struct disco_shared to_peer;
    CHECK(!crypto_box_beforenm(to_peer.b, magic_disco_public()->b, relay_client_peer.priv));
    CHECK(!memcmp(&relay_client_last(DISCO_PING)->shared, &to_peer, sizeof to_peer));
    magic_relay_stop(p);
    magic_relay_stop(magic_path_get(relay_client_node_of(&relay_client_peer2)));
    CHECK(magic_relay_tick(now + RELAY_ALLOC_TIMEOUT_MS + 10) == UINT64_MAX);
}
/* A peer's handshake skips our discovery for its path once, as the reference does,
 * but renewing it does not skip the next round. */
static void test_renewal(uint64_t now)
{
    struct path *q = magic_path_get(relay_client_node_of(&relay_client_peer2));
    flood(&relay_client_server_disco2, 300, now);
    disco_send_count = 0;
    magic_relay_discover(q, now);
    CHECK(!relay_client_count(DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST));
    struct disco_msg m;
    struct magic_src from = relay_client_via_derp(&relay_client_peer2);
    relay_client_endpoint(&m, DISCO_CALL_ME_MAYBE_VIA, &relay_client_server_disco2, 300, 2, 30000);
    magic_relay_disco(q, &from, &m, now + RELAY_DISCOVER_EVERY_MS - 1);
    /* The renewal replaced the handshake, binding again. */
    CHECK(relay_client_count(DISCO_BIND_UDP_RELAY_ENDPOINT) == 2 && magic_relay_handshakes(q) == 1);
    magic_relay_discover(q, now + RELAY_DISCOVER_EVERY_MS);
    CHECK(relay_client_count(DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST) == 2);
    magic_relay_stop(q);
}
int main(void)
{
    relay_client_init();
    uint64_t now = loop_now();
    struct path *p = magic_path_get(relay_client_node_of(&relay_client_peer));
    CHECK(p);
    test_malformed(p, now);
    test_lifetime(p, now + 20000);
    test_fair(p, now + 40000);
    test_renewal(now + 80000);
    magic_close();
    return 0;
}
