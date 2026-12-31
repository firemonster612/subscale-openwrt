/* The relay server's endpoints without sockets: allocation, both binds, forwarding,
 * unbound and unknown sources, wrong VNIs, MAC rotation, lifetimes and fairness at the
 * session bound. Then the whole server across a change of node. */
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "crypto/crypto.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "proto/disco.h"
#include "proto/geneve.h"
#include "relay/relay.h"
#include "relay/relay_internal.h"
#include "relay_fixture.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static void allocation(struct relay_test_client *a, struct relay_test_client *b)
{
    CHECK(!netaddr_parse(&relay_test_candidate, "192.0.2.1"));
    relay_test_candidate.port = 7777;
    CHECK(relay_test_request(a->pub, b->pub, 1) == -1); /* not ready */
    relay_session_set_addrs(&relay_test_candidate, 1);
    static const uint8_t zero[32];
    CHECK(relay_test_request(a->pub, zero, 1) == -1);
    uint32_t vni = relay_test_allocate(b, a);
    CHECK(vni == 1 && relay_test_resp.relay.lamport_id == 1 && relay_test_resp.generation == 9);
    CHECK(relay_test_resp.relay.bind_lifetime == UINT64_C(30000000000) &&
          relay_test_resp.relay.steady_state_lifetime == UINT64_C(300000000000));
    CHECK(relay_test_resp.nendpoints == 1 &&
          netaddr_equal(&relay_test_resp.endpoints[0], &relay_test_candidate));
    const struct relay_test_client *lo = memcmp(a->pub, b->pub, 32) < 0 ? a : b,
                                   *hi = lo == a ? b : a;
    CHECK(!memcmp(relay_test_resp.relay.client_keys[0].b, lo->pub, 32) &&
          !memcmp(relay_test_resp.relay.client_keys[1].b, hi->pub, 32));
    CHECK(relay_test_request(a->pub, relay_test_resp.relay.server_key.b, 1) == -1);
    CHECK(relay_test_allocate(a, b) == 1 &&
          relay_test_resp.relay.lamport_id == 1); /* the pair's endpoint again */
    CHECK(!crypto_box_beforenm(a->shared, relay_test_resp.relay.server_key.b, a->priv));
    CHECK(!crypto_box_beforenm(b->shared, relay_test_resp.relay.server_key.b, b->priv));
}
static void binds_and_forwarding(const struct relay_test_client *a,
                                 const struct relay_test_client *b)
{
    static const char b_endpoint[] = "\"Endpoint\":\"[2001:db8::20]:2000\"";
    uint8_t mac[32], other[32];
    size_t len;
    struct netaddr to, stranger = a->addr;
    stranger.port++;
    /* Generation zero, a wrong VNI in the message and a wrong remote key get no challenge. */
    CHECK(!relay_test_input(
        &a->addr, relay_test_bind_packet(a, DISCO_BIND_UDP_RELAY_ENDPOINT, 1, 0, b->pub, NULL),
        &len, &to));
    size_t n = relay_test_bind_packet(a, DISCO_BIND_UDP_RELAY_ENDPOINT, 2, 5, b->pub, NULL);
    const struct geneve_header h = {
        .vni = 1, .protocol = GENEVE_PROTOCOL_DISCO, .control = 1, .vni_set = 1};
    CHECK(!geneve_encode(relay_test_pkt, sizeof relay_test_pkt, &h) &&
          !relay_test_input(&a->addr, n, &len, &to));
    CHECK(!relay_test_input(
        &a->addr, relay_test_bind_packet(a, DISCO_BIND_UDP_RELAY_ENDPOINT, 1, 5, a->pub, NULL),
        &len, &to));
    /* An unknown VNI in the Geneve header is dropped before anything else. */
    CHECK(!relay_test_input(
        &a->addr, relay_test_bind_packet(a, DISCO_BIND_UDP_RELAY_ENDPOINT, 7, 5, b->pub, NULL),
        &len, &to));

    relay_test_challenge_for(a, b->pub, 1, 5, mac);
    memcpy(other, mac, 32);
    other[0] ^= 1;
    relay_test_answer(a, &a->addr, b->pub, 1, 5, other); /* wrong challenge */
    relay_test_answer(a, &stranger, b->pub, 1, 5, mac);  /* the MAC covers the source */
    relay_test_answer(a, &a->addr, b->pub, 1, 6, mac);   /* another generation */
    CHECK(!relay_test_bound("192.0.2.10"));
    relay_test_answer(a, &a->addr, b->pub, 1, 5, mac);
    CHECK(relay_test_bound("\"Endpoint\":\"192.0.2.10:1000\"") && !relay_test_bound(b_endpoint));
    relay_test_answer(a, &a->addr, b->pub, 1, 5, mac); /* the handshake is spent */

    /* Only a both-bound endpoint forwards. */
    CHECK(!relay_test_input(&a->addr, relay_test_data_packet(1, 0xaa), &len, &to));
    /* A new bind generation supersedes the previous challenge across a MAC rotation. */
    relay_test_challenge_for(b, a->pub, 1, 3, mac);
    relay_test_now += RELAY_MAC_ROTATION_MS;
    relay_test_challenge_for(b, a->pub, 1, 4, other); /* rotates; b's generation is now 4 */
    relay_test_answer(b, &b->addr, a->pub, 1, 3, mac);
    CHECK(!relay_test_bound(b_endpoint));
    relay_test_answer(b, &b->addr, a->pub, 1, 4, other);
    CHECK(relay_test_bound(b_endpoint));

    const uint8_t *out = relay_test_input(&a->addr, relay_test_data_packet(1, 0xaa), &len, &to);
    CHECK(out == relay_test_pkt && len == 108 && netaddr_equal(&to, &b->addr));
    out = relay_test_input(&b->addr, relay_test_data_packet(1, 0xbb), &len, &to);
    CHECK(out == relay_test_pkt && netaddr_equal(&to, &a->addr));
    CHECK(!relay_test_input(&stranger, relay_test_data_packet(1, 0xcc), &len,
                            &to)); /* unbound source */
    CHECK(!relay_test_input(&a->addr, relay_test_data_packet(2, 0xcc), &len, &to)); /* wrong VNI */
    CHECK(relay_test_bound("\"PacketsTx\":1,\"BytesTx\":108"));
}
static void lifetimes(const struct relay_test_client *a, const struct relay_test_client *b,
                      const struct relay_test_client *c)
{
    size_t len;
    struct netaddr to;
    uint32_t pending = relay_test_allocate(a, c);
    CHECK(pending == 2 && relay_test_resp.relay.lamport_id == 2);
    relay_test_now += RELAY_BIND_LIFETIME_MS;
    relay_session_gc(relay_test_now);
    CHECK(relay_test_allocate(c, a) == pending); /* exactly the bind lifetime is not past it */
    relay_test_now += 1;
    relay_session_gc(relay_test_now);
    CHECK(relay_test_allocate(a, c) == 3 && relay_test_resp.relay.lamport_id == 3);
    /* The bound pair lives while both clients send within the steady-state lifetime;
     * one silent client past it ends the endpoint. */
    CHECK(relay_test_input(&a->addr, relay_test_data_packet(1, 1), &len, &to));
    CHECK(relay_test_input(&b->addr, relay_test_data_packet(1, 1), &len, &to));
    relay_test_now += RELAY_STEADY_LIFETIME_MS;
    relay_session_gc(relay_test_now);
    CHECK(relay_test_input(&a->addr, relay_test_data_packet(1, 1), &len, &to));
    relay_test_now += 1;
    relay_session_gc(relay_test_now);
    CHECK(!relay_test_input(&a->addr, relay_test_data_packet(1, 1), &len, &to));
    CHECK(!relay_test_bound("192.0.2.10"));
}
/* One node fills the table with pairs of its own key and made-up ones; an honest pair is
 * served at once, keeps its slot while that node refills, and is served again after. */
static void one_node_fills_the_table(const struct relay_test_client *k,
                                     const struct relay_test_client *h)
{
    relay_test_fresh();
    for (size_t i = 1; i <= RELAY_SESSIONS; i++)
        CHECK(!relay_test_request(k[0].pub, k[i].pub, 0x10));
    CHECK(!relay_test_request(h[0].pub, h[1].pub, 0x20));
    uint32_t honest = relay_test_resp.relay.vni;
    CHECK(honest == RELAY_SESSIONS + 1 && !relay_test_has_vni(1) && relay_test_has_vni(2));
    for (size_t p = 1; p <= RELAY_SESSIONS; p++)
        relay_test_fill(k, p, 0x10); /* the noisy node only displaces itself */
    CHECK(relay_test_has_vni(honest));
    relay_test_now += RELAY_BIND_LIFETIME_MS + 1;
    for (size_t i = 1; i <= RELAY_SESSIONS; i++)
        CHECK(!relay_test_request(k[0].pub, k[i].pub, 0x10));
    CHECK(!relay_test_request(h[0].pub, h[1].pub, 0x20) &&
          relay_test_has_vni(relay_test_resp.relay.vni));
}
/* Two heavy nodes and a light one: the light one and the lighter heavy one take from the
 * heaviest, whichever that is at the time. */
static void heavy_and_light(const struct relay_test_client *k, const struct relay_test_client *h)
{
    _Static_assert(RELAY_SESSIONS == 64, "the fairness case fills 40 + 24 slots");
    relay_test_fresh();
    for (size_t p = 0; p < 40; p++)
        relay_test_fill(k, p, 0xa0); /* VNIs 1-40 */
    for (size_t p = 40; p < RELAY_SESSIONS; p++)
        relay_test_fill(k, p, 0xb0); /* VNIs 41-64 */
    CHECK(!relay_test_request(h[0].pub, h[1].pub, 0x20));
    CHECK(!relay_test_has_vni(1) && relay_test_has_vni(2) && relay_test_has_vni(41));
    for (size_t i = 2; i < 10; i++) /* 0xb0 takes eight of 0xa0's, ending 32 to 31 */
        CHECK(!relay_test_request(h[0].pub, k[i].pub, 0xb0));
    CHECK(!relay_test_has_vni(9) && relay_test_has_vni(10) && relay_test_has_vni(41));
    CHECK(!relay_test_request(h[1].pub, k[0].pub, 0x20));
    CHECK(!relay_test_has_vni(41) && relay_test_has_vni(10) && relay_test_has_vni(42));
}
/* The heaviest requester replaces its own oldest session, not the light node's. */
static void requester_heaviest(const struct relay_test_client *k, const struct relay_test_client *h)
{
    relay_test_fresh();
    for (size_t p = 0; p < RELAY_SESSIONS - 1; p++)
        relay_test_fill(k, p, 0xa0);
    CHECK(!relay_test_request(h[0].pub, h[1].pub, 0x20) &&
          relay_test_resp.relay.vni == RELAY_SESSIONS);
    relay_test_fill(k, RELAY_SESSIONS, 0xa0);
    CHECK(!relay_test_has_vni(1) && relay_test_has_vni(2) && relay_test_has_vni(RELAY_SESSIONS));
}
/* A node's unbound sessions go before its bound ones, even older ones; once one session
 * is all anyone holds, a requester replaces its own, and the evicted bound endpoint stops
 * forwarding. */
static void eviction_order(const struct relay_test_client *k, struct relay_test_client *a,
                           struct relay_test_client *b)
{
    size_t len;
    struct netaddr to;
    relay_test_fresh();
    relay_test_bind_both(a, b, relay_test_allocate(a, b)); /* VNI 1, node 1's bound session */
    relay_test_fill(k, 0, 1);                              /* VNI 2, node 1's unbound session */
    for (size_t p = 1; p < RELAY_SESSIONS - 1; p++)
        relay_test_fill(k, p, (uint8_t)(100 + p)); /* one per remaining slot */
    CHECK(!relay_test_request(a->pub, k[RELAY_SESSIONS].pub, 0x20));
    CHECK(relay_test_has_vni(1) && !relay_test_has_vni(2) && relay_test_has_vni(3));
    CHECK(relay_test_input(&a->addr, relay_test_data_packet(1, 0xaa), &len, &to));
    CHECK(!relay_test_request(b->pub, k[RELAY_SESSIONS].pub, 1));
    CHECK(!relay_test_has_vni(1) && relay_test_has_vni(3) &&
          !relay_test_input(&a->addr, relay_test_data_packet(1, 0xaa), &len, &to));
}
/* At the bound, a request whose client key yields no shared secret (a low-order point) is
 * refused before any session is evicted. */
static void invalid_key_at_bound(const struct relay_test_client *k)
{
    static const uint8_t low_order[32] = {1};
    relay_test_fresh();
    for (size_t p = 0; p < RELAY_SESSIONS; p++)
        relay_test_fill(k, p, 0xa0);
    CHECK(relay_test_request(low_order, k[0].pub, 0x20) == -1);
    for (uint32_t vni = 1; vni <= RELAY_SESSIONS; vni++)
        CHECK(relay_test_has_vni(vni));
}
/* Prefs for a relay server on a free port with one static candidate, logged in as node. */
static const struct ipn_prefs *relay_prefs(const char *node)
{
    static struct ipn_prefs prefs;
    ipn_prefs_default(&prefs, IPN_ROUTES_INPUT);
    prefs.relay_server_port.set = 1;
    strcpy(prefs.raw_relay_server_static_endpoints, "[\"192.0.2.1:7777\"]");
    fmt(prefs.persist.node_id, sizeof prefs.persist.node_id, "%s", node);
    return &prefs;
}
/* Another node (a profile switch) restarts the server with new keys and an empty table,
 * and resets the old self node's disable-relay-server; the same node keeps its sessions. */
static void node_change(struct relay_test_client *a, struct relay_test_client *b)
{
    static uint8_t arena[8192];
    static struct netmap map;
    static const char disabled[] =
        "{\"Node\":{\"ID\":1,\"CapMap\":{\"disable-relay-server\":null}}}";
    uint8_t key[32];
    size_t len;
    struct netaddr to;
    CHECK(!loop_init());
    relay_test_now = loop_now();
    relay_session_stop();
    CHECK(relay_reconfig(NULL, relay_prefs("")) == 1);
    CHECK(relay_reconfig(NULL, relay_prefs("n1")) == 0 && relay_session_running());
    CHECK(!relay_allocate(relay_test_make_request(a->pub, b->pub, 1), &relay_test_resp));
    memcpy(key, relay_test_resp.relay.server_key.b, 32);
    uint32_t vni = relay_test_resp.relay.vni;
    relay_test_bind_both(a, b, vni);
    CHECK(!relay_reconfig(NULL, relay_prefs("n1")));
    CHECK(!relay_allocate(relay_test_make_request(a->pub, b->pub, 1), &relay_test_resp));
    CHECK(relay_test_resp.relay.vni == vni && !memcmp(relay_test_resp.relay.server_key.b, key, 32));
    CHECK(relay_test_input(&a->addr, relay_test_data_packet(vni, 0xaa), &len, &to));

    CHECK(!relay_reconfig(NULL, relay_prefs("n2")) && relay_session_running());
    CHECK(!relay_test_has_vni(vni) &&
          !relay_test_input(&a->addr, relay_test_data_packet(vni, 0xaa), &len, &to));
    CHECK(!relay_allocate(relay_test_make_request(a->pub, b->pub, 1), &relay_test_resp));
    CHECK(memcmp(relay_test_resp.relay.server_key.b, key, 32) != 0);

    netmap_fixture(&map, arena, sizeof arena, disabled, strlen(disabled));
    CHECK(!relay_reconfig(&map, relay_prefs("n2")) && !relay_session_running());
    CHECK(!relay_reconfig(NULL, relay_prefs("n3")) && relay_session_running());
    CHECK(relay_reconfig(NULL, NULL) == 1 && !relay_session_running());
}

int main(void)
{
    static struct relay_test_client a, b, c, k[RELAY_SESSIONS + 2], h[2];
    for (size_t i = 0; i < RELAY_SESSIONS + 2; i++)
        relay_test_client_init(&k[i], (uint8_t)(100 + i), "192.0.2.30", (uint16_t)i);
    relay_test_client_init(&h[0], 4, "192.0.2.50", 5000);
    relay_test_client_init(&h[1], 5, "192.0.2.60", 6000);
    relay_test_client_init(&a, 1, "192.0.2.10", 1000);
    relay_test_client_init(&b, 2, "2001:db8::20", 2000);
    relay_test_client_init(&c, 3, "192.0.2.40", 4000);
    relay_session_start();
    allocation(&a, &b);
    binds_and_forwarding(&a, &b);
    lifetimes(&a, &b, &c);
    one_node_fills_the_table(k, h);
    heavy_and_light(k, h);
    requester_heaviest(k, h);
    eviction_order(k, &a, &b);
    invalid_key_at_bound(k);
    node_change(&a, &b);
    relay_session_stop();
    CHECK(!relay_session_running());
    struct relay_datagram d = {.from = &a.addr,
                               .p = relay_test_pkt,
                               .n = relay_test_data_packet(1, 0),
                               .now = relay_test_now};
    CHECK(!relay_session_input(&d));
    return 0;
}
