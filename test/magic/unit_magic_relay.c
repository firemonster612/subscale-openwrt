/* The relay client's allocation, handshake, path selection and server bounds, with the
 * transmit side replaced (relay_client_fixture.h). unit_magic_relay_bounds covers the handshake
 * table's bounds and malformed endpoints. Time is virtual: trust and discovery rounds lapse
 * as the test moves the clock. */
#define _GNU_SOURCE
#include "../support/clock.h"
#include "prefs/ipn_prefs.h"
#include "proto/geneve.h"
#include "relay/relay.h"
#include "relay_client_fixture.h"
#include "tailcfg/tailcfg.h"

/* m sealed under from's disco key, arriving from src. */
static void disco_in(const struct relay_client_keys *from, const struct magic_src *src,
                     const struct disco_msg *m)
{
    struct disco_shared shared;
    uint8_t pkt[512];
    CHECK(!crypto_box_beforenm(shared.b, magic_disco_public()->b, from->priv));
    int n = disco_seal(pkt, sizeof pkt, relay_client_disco_of(from), &shared, m);
    CHECK(n > 0 && magic_disco_input(src, pkt, (size_t)n));
}
/* The box key between our disco key and the peer's, which seals what we send it. */
static struct disco_shared peer_shared(void)
{
    struct disco_shared shared;
    CHECK(!crypto_box_beforenm(shared.b, magic_disco_public()->b, relay_client_peer.priv));
    return shared;
}
/* The peer pings us from the direct address a, then answers our discovery ping there: its
 * path is trusted to a. A discovery ping, unlike `tailscale ping`, starts no relay discovery. */
static void trust_direct(struct path *p, const struct netaddr *a)
{
    const struct magic_src from = {.addr = *a};
    struct disco_msg ping = {.type = DISCO_PING};
    random_bytes(ping.txid, sizeof ping.txid);
    memcpy(ping.node_key.b, relay_client_peer.pub, 32);
    disco_in(&relay_client_peer, &from, &ping);
    magic_start_ping(p, &(struct magic_addr){.ap = *a}, loop_now(),
                     &(struct magic_ping_req){.purpose = MAGIC_PING_DISCOVERY});
    const struct disco_send_entry *ours = relay_client_last(DISCO_PING);
    CHECK(ours && netaddr_equal(&ours->to.ap, a) && !ours->to.vni);
    struct disco_msg pong = {.type = DISCO_PONG, .endpoints = {*a}, .nendpoints = 1};
    memcpy(pong.txid, ours->m.txid, DISCO_TXID_SIZE);
    disco_in(&relay_client_peer, &from, &pong);
}
/* The path a WireGuard send to the peer takes now, as magic_peer_path reports it: direct in
 * cur, through a relay in relay. */
static void path_of_peer(struct path *p, char cur[MAGIC_ADDR_TEXT], char relay[MAGIC_ADDR_TEXT])
{
    magic_note_send(p, loop_now());
    magic_peer_path(relay_client_node_of(&relay_client_peer), cur, relay);
}

/* Allocation on two servers, one silent: requests, the retry, the timeout. */
static struct path *test_allocation(uint64_t now)
{
    struct path *p = magic_path_get(relay_client_node_of(&relay_client_peer));
    CHECK(p);
    magic_relay_discover(p, now);
    CHECK(relay_client_count(DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST) == 2);
    struct disco_public pair[2];
    struct disco_shared shared;
    relay_client_disco_pair(pair);
    const struct disco_send_entry *req = &disco_send_log[0];
    CHECK(req->via_derp &&
          key_node_equal(&req->derp_node, relay_client_node_of(&relay_client_servers[0])));
    CHECK(magic_is_derp(&req->to.ap) && req->to.ap.port == 1);
    CHECK(!memcmp(req->m.relay.client_keys, pair, sizeof pair));
    CHECK(!magic_disco_shared_key(&shared, relay_client_disco_of(&relay_client_servers[0])));
    CHECK(!memcmp(&req->shared, &shared, sizeof shared));
    /* Discovery waits 30 s between rounds. */
    magic_relay_discover(p, now + 1000);
    CHECK(disco_send_count == 2);
    CHECK(magic_relay_tick(now + 1000) == now + RELAY_ALLOC_RETRY_MS);
    magic_relay_tick(now + RELAY_ALLOC_RETRY_MS);
    CHECK(disco_send_count == 4 &&
          disco_send_log[3].m.generation == disco_send_log[1].m.generation);
    /* Both time out, leaving nothing to wait for. */
    CHECK(magic_relay_tick(now + RELAY_ALLOC_TIMEOUT_MS) == UINT64_MAX);
    return p;
}
/* The response, the CallMeMaybeVia, the binds, the challenge, the probe, the path, which
 * carries a full-MTU probe, and a newer endpoint on the same server. */
static void test_handshake(struct path *p, uint64_t now)
{
    disco_send_count = 0;
    magic_relay_discover(p, now);
    CHECK(disco_send_count == 2);
    struct disco_msg resp;
    relay_client_endpoint(&resp, DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_RESPONSE,
                          &relay_client_server_disco, 7, 1, 30000);
    resp.generation = disco_send_log[0].m.generation + 1; /* a stale generation is ignored */
    struct path *server = magic_path_get(relay_client_node_of(&relay_client_servers[0]));
    struct magic_src src = relay_client_via_derp(&relay_client_servers[0]);
    magic_relay_disco(server, &src, &resp, now);
    CHECK(disco_send_count == 2);
    resp.generation = disco_send_log[0].m.generation;
    magic_relay_disco(server, &src, &resp, now);
    /* Only the silent server's allocation is left to retry. */
    size_t before = disco_send_count;
    magic_relay_tick(now + RELAY_ALLOC_RETRY_MS);
    CHECK(disco_send_count == before + 1 &&
          key_node_equal(&disco_send_log[before].derp_node,
                         relay_client_node_of(&relay_client_servers[2])));
    const struct disco_send_entry *via = relay_client_last(DISCO_CALL_ME_MAYBE_VIA);
    CHECK(via && via->via_derp &&
          key_node_equal(&via->derp_node, relay_client_node_of(&relay_client_peer)));
    const struct disco_shared to_peer = peer_shared();
    CHECK(!memcmp(&via->shared, &to_peer, 32) && via->m.relay.vni == 7);
    CHECK(relay_client_count(DISCO_BIND_UDP_RELAY_ENDPOINT) == 2);
    const struct disco_send_entry *bind = relay_client_last(DISCO_BIND_UDP_RELAY_ENDPOINT);
    CHECK(bind->to.vni == 7 && !memcmp(bind->m.bind.remote_key.b, relay_client_peer.pub, 32));
    CHECK(magic_relay_handshakes(p) == 1 && magic_relay_handshakes_tick(now) == now + 30000);
    /* The same endpoint again, as the peer's CallMeMaybeVia, changes nothing. */
    struct disco_msg cmm;
    relay_client_endpoint(&cmm, DISCO_CALL_ME_MAYBE_VIA, &relay_client_server_disco, 7, 1, 30000);
    struct magic_src from_peer = relay_client_via_derp(&relay_client_peer);
    before = disco_send_count;
    magic_relay_disco(p, &from_peer, &cmm, now);
    CHECK(disco_send_count == before);
    relay_client_challenge(&relay_client_server_disco, 7);
    const struct disco_send_entry *ping = relay_client_last(DISCO_PING);
    CHECK(!memcmp(&ping->shared, &to_peer, 32));
    /* The peer's ping through the relay gets a pong and a fresh ping. */
    struct disco_msg in = {.type = DISCO_PING};
    random_bytes(in.txid, DISCO_TXID_SIZE);
    struct magic_src relayed = {.addr = relay_client_relay_v4.ap, .vni = 7};
    before = disco_send_count;
    magic_relay_disco(p, &relayed, &in, now);
    CHECK(disco_send_count == before + 2 && disco_send_log[before].m.type == DISCO_PONG);
    CHECK(!memcmp(disco_send_log[before].m.txid, in.txid, DISCO_TXID_SIZE) &&
          disco_send_log[before].to.vni == 7);
    relay_client_pong(p, ping, 7);
    CHECK(!magic_relay_handshakes(p));
    char cur[MAGIC_ADDR_TEXT], relay[MAGIC_ADDR_TEXT];
    path_of_peer(p, cur, relay);
    CHECK(!*cur && !strcmp(relay, "127.0.0.1:40000:vni:7"));
    magic_ping(relay_client_node_of(&relay_client_peer),
               TAILCFG_SAFE_WIRE_MTU - 28 - GENEVE_FIXED_HEADER_SIZE, NULL, NULL);
    CHECK(magic_addr_equal(&relay_client_last(DISCO_PING)->to, &relay_client_relay_v4));
    /* A newer endpoint on the same server replaces the trusted relay path. */
    relay_client_endpoint(&cmm, DISCO_CALL_ME_MAYBE_VIA, &relay_client_server_disco, 10, 2, 30000);
    magic_relay_disco(p, &from_peer, &cmm, now);
    relay_client_challenge(&relay_client_server_disco, 10);
    relay_client_pong(p, relay_client_last(DISCO_PING), 10);
    path_of_peer(p, cur, relay);
    CHECK(!*cur && !strcmp(relay, "127.0.0.1:40000:vni:10"));
}
/* Direct beats relay both ways; a relay endpoint never displaces a trusted direct
 * path, but replaces an untrusted one. A trusted direct path stops discovery, even once
 * a relay upgrade is due. */
static void test_selection(void)
{
    const struct magic_addr direct = {
        .ap = {.family = AF_INET, .ip = {192, 0, 2, 1}, .port = 41641}};
    const struct magic_quality slow_direct = {direct, 90000, TAILCFG_SAFE_WIRE_MTU};
    const struct magic_quality fast_relay = {relay_client_relay_v4, 1000, TAILCFG_SAFE_WIRE_MTU};
    CHECK(magic_better_addr(&slow_direct, &fast_relay));
    CHECK(!magic_better_addr(&fast_relay, &slow_direct));
    struct path *p = magic_path_get(relay_client_node_of(&relay_client_peer));
    trust_direct(p, &direct.ap);
    struct disco_msg cmm;
    relay_client_endpoint(&cmm, DISCO_CALL_ME_MAYBE_VIA, &relay_client_server_disco2, 8, 1, 30000);
    struct magic_src from_peer = relay_client_via_derp(&relay_client_peer);
    magic_relay_disco(p, &from_peer, &cmm, loop_now());
    relay_client_challenge(&relay_client_server_disco2, 8);
    relay_client_pong(p, relay_client_last(DISCO_PING), 8);
    char cur[MAGIC_ADDR_TEXT], relay[MAGIC_ADDR_TEXT];
    path_of_peer(p, cur, relay);
    CHECK(!strcmp(cur, "192.0.2.1:41641") && !*relay);
    test_clock_skip(RELAY_UPGRADE_EVERY_MS);
    magic_relay_tick(loop_now());
    trust_direct(p, &direct.ap);
    size_t before = disco_send_count;
    magic_relay_discover(p, loop_now());
    CHECK(disco_send_count == before);
    /* Untrusted, the next relay endpoint takes over. */
    test_clock_skip(MAGIC_TRUST_UDP_ADDR_DURATION_MS + 1);
    relay_client_endpoint(&cmm, DISCO_CALL_ME_MAYBE_VIA, &relay_client_server_disco2, 9, 2, 30000);
    magic_relay_disco(p, &from_peer, &cmm, loop_now());
    relay_client_challenge(&relay_client_server_disco2, 9);
    relay_client_pong(p, relay_client_last(DISCO_PING), 9);
    path_of_peer(p, cur, relay);
    CHECK(!*cur && !strcmp(relay, "127.0.0.1:40000:vni:9"));
}
/* Eighteen relay-target nodes, one too old: sixteen servers, sixteen allocations, and
 * no slot left for a second peer. The attribute disables the client. */
static void test_server_bounds(uint64_t now)
{
    magic_relay_tick(now); /* the silent server's allocation from test_handshake times out */
    relay_client_apply(18, "");
    struct path *p = magic_path_get(relay_client_node_of(&relay_client_peer)),
                *q = magic_path_get(relay_client_node_of(&relay_client_peer2));
    disco_send_count = 0;
    magic_relay_discover(p, now);
    CHECK(disco_send_count == RELAY_ALLOCS);
    for (size_t i = 0; i < disco_send_count; i++)
        CHECK(!key_node_equal(&disco_send_log[i].derp_node,
                              relay_client_node_of(&relay_client_servers[1])));
    /* q's round found no slot, and still counts as its round. */
    magic_relay_discover(q, now);
    CHECK(disco_send_count == RELAY_ALLOCS);
    magic_relay_tick(now + RELAY_ALLOC_TIMEOUT_MS);
    magic_relay_discover(q, now + RELAY_ALLOC_TIMEOUT_MS);
    CHECK(disco_send_count == RELAY_ALLOCS);
    relay_client_apply(2, "\"disable-relay-client\":null");
    magic_relay_discover(p, now + RELAY_UPGRADE_EVERY_MS);
    CHECK(disco_send_count == RELAY_ALLOCS);
    struct disco_msg cmm;
    relay_client_endpoint(&cmm, DISCO_CALL_ME_MAYBE_VIA, &relay_client_server_disco, 12, 1, 30000);
    struct magic_src from_peer = relay_client_via_derp(&relay_client_peer);
    disco_send_count = 0;
    magic_disco_cmm(&from_peer, p, &cmm, now);
    CHECK(!disco_send_count);
}
/* With our own server the only candidate, allocation is a direct call: no request
 * crosses DERP, and the peer hears of the endpoint and we bind to its address. */
static void test_self_allocation(uint64_t now)
{
    static struct ipn_prefs prefs;
    ipn_prefs_default(&prefs, IPN_ROUTES_INPUT);
    prefs.relay_server_port.set = 1;
    strcpy(prefs.raw_relay_server_static_endpoints, "[\"192.0.2.1:7777\"]");
    relay_reconfig(NULL, &prefs);
    relay_client_grant = "\"100.64.0.1/32\"";
    relay_client_apply(0, "");
    struct path *p = magic_path_get(relay_client_node_of(&relay_client_peer));
    disco_send_count = 0;
    magic_relay_discover(p, now);
    CHECK(!relay_client_count(DISCO_ALLOCATE_UDP_RELAY_ENDPOINT_REQUEST));
    struct disco_public pair[2];
    relay_client_disco_pair(pair);
    const struct disco_send_entry *via = relay_client_last(DISCO_CALL_ME_MAYBE_VIA);
    CHECK(via && !memcmp(via->m.relay.client_keys, pair, sizeof pair));
    const struct disco_send_entry *bind = relay_client_last(DISCO_BIND_UDP_RELAY_ENDPOINT);
    CHECK(bind && bind->to.vni == via->m.relay.vni && bind->to.ap.port == 7777);
    /* The allocation is done: nothing is left to retry. */
    size_t before = disco_send_count;
    magic_relay_tick(now + RELAY_ALLOC_RETRY_MS);
    CHECK(disco_send_count == before);
    magic_relay_stop(p);
    relay_reconfig(NULL, NULL);
}
int main(void)
{
    relay_client_init();
    struct path *p = test_allocation(loop_now());
    test_clock_skip(40000);
    test_handshake(p, loop_now());
    test_selection();
    test_clock_skip(RELAY_UPGRADE_EVERY_MS);
    test_server_bounds(loop_now());
    test_clock_skip(RELAY_UPGRADE_EVERY_MS);
    test_self_allocation(loop_now());
    char text[MAGIC_ADDR_TEXT];
    magic_addr_format(&relay_client_relay_v4, text);
    CHECK_STR(text, "127.0.0.1:40000:vni:7");
    magic_addr_format(&(struct magic_addr){.ap = {.family = AF_INET6, .ip = {[15] = 1}, .port = 1}},
                      text);
    CHECK_STR(text, "[::1]:1");
    magic_close();
    return 0;
}
