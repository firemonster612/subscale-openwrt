/* The engine's packet filter wiring: the local nets it builds from the netmap and
 * prefs, the flows of packets it injects past the outbound filter, and the TSMP reject
 * it sends the peer whose SYN it dropped. */
#include "../netmap/netmap_fixture.h"
#include "../prefs/routes_fixture.h"
#include "../support/wrap.h"
#include "base/bytes.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "crypto/crypto.h"
#include "engine/engine.h"
#include "engine/engine_filter.h"
#include "engine/engine_internal.h"
#include "engine/engine_routes.h"
#include "engine/engine_testing.h"
#include "engine/engine_tsmp.h"
#include "engine_fixture.h"
#include "netstack/netstack.h"
#include "prefs/ipn_prefs.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include "wg/wg.h"
#include <string.h>

static struct netmap nm;
static uint8_t arena[16384];
static struct node_private priv = {{1}};
static struct node_public peer_pub;
static const uint8_t us[4] = {100, 64, 0, 1}, them[4] = {100, 64, 0, 2};
static unsigned netstack_inputs;

void __wrap_engine_netstack_input(const struct packet *q)
{
    (void)q;
    netstack_inputs++;
}
WRAP_STUB(engine_netstack_input);
/* A map with one peer, our extra Node members, and rules. The peer also routes the
 * link-local 169.254.0.0/16, installed only when prefs accept routes. */
static void reconfig(const char *self, const char *rules, const struct ipn_prefs *prefs)
{
    struct node_public pub;
    struct node_private peer_priv = {{8}}; /* X25519 clears the low 3 bits: {2} is us */
    char self_hex[73], peer_hex[73], json[1024];
    engine_fixture_node_key(&priv, &pub, self_hex);
    engine_fixture_node_key(&peer_priv, &peer_pub, peer_hex);
    fmt(json, sizeof json,
        "{\"Node\":{\"ID\":1,\"Key\":\"%s\",\"Addresses\":[\"100.64.0.1/32\"]%s},"
        "\"Peers\":[{\"ID\":2,\"Key\":\"%s\",\"HomeDERP\":1,\"Addresses\":[\"100.64.0.2/"
        "32\"],"
        "\"AllowedIPs\":[\"100.64.0.2/32\",\"169.254.0.0/16\"]}],\"PacketFilter\":%s}",
        self_hex, self, peer_hex, rules);
    netmap_fixture(&nm, arena, sizeof arena, json, strlen(json));
    engine_reconfig(&nm, &priv, prefs);
}
/* A UDP datagram from src:sport to dst:dport, left in the engine's IP buffer. */
static size_t udp(const uint8_t *src, const uint8_t *dst, unsigned sport, unsigned dport,
                  struct packet *q)
{
    const uint8_t header[8] = {
        (uint8_t)(sport >> 8), (uint8_t)sport, (uint8_t)(dport >> 8), (uint8_t)dport, 0, 8};
    size_t n = engine_build_ip(
        &(struct engine_ip){.family = AF_INET, .src = src, .dst = dst, .proto = PROTO_UDP}, header,
        sizeof header);
    CHECK(!packet_parse(q, engine_ip_buffer(), n));
    return n;
}
/* Whether the filter admits a TCP SYN from the peer to dst:80. */
static int syn_to(const char *dst)
{
    struct netaddr ip;
    CHECK(!netaddr_parse(&ip, dst));
    const uint8_t header[20] = {4, 0, 0, 80, [12] = 0x50, 2};
    struct packet q;
    size_t n = engine_build_ip(
        &(struct engine_ip){.family = ip.family,
                            .src = ip.family == AF_INET ? them : (const uint8_t[16]){0xfd},
                            .dst = ip.ip,
                            .proto = PROTO_TCP},
        header, sizeof header);
    CHECK(!packet_parse(&q, engine_ip_buffer(), n));
    return engine_filter_packet(ENGINE_FILTER_IN, &q);
}
/* tstun's injectedRead records UDP flows of injected packets. No rule lets the peer in. */
static void injected_flow(void)
{
    reconfig("", "[]", &(struct ipn_prefs){0});
    struct packet q;
    udp(them, us, 53, 40000, &q);
    CHECK(!engine_filter_packet(ENGINE_FILTER_IN, &q));
    engine_send_ip(&peer_pub, udp(us, them, 40000, 53, &q));
    udp(them, us, 53, 40000, &q);
    CHECK(engine_filter_packet(ENGINE_FILTER_IN, &q));
    udp(them, us, 53, 40001, &q);
    CHECK(!engine_filter_packet(ENGINE_FILTER_IN, &q));
}
/* updateFilterLocked's local nets: our addresses, our VIP service addresses, and every
 * advertised route, approved or not; an approved route no longer advertised is not. */
static void local_nets(void)
{
    static struct ipn_prefs prefs;
    ipn_prefs_clear(&prefs, IPN_ROUTES_INPUT);
    routes_fixture_set(&prefs, "[\"192.168.1.0/24\"]");
    reconfig(",\"AllowedIPs\":[\"100.64.0.1/32\",\"10.9.0.0/24\"],\"CapMap\":{\"service-host\":"
             "[{\"svc:web\":[\"100.65.0.7\",\"fd7a:115c:a1e0::7\"]}]}",
             "[{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"Last\":65535}}]}]",
             &prefs);
    CHECK(syn_to("100.64.0.1"));
    CHECK(syn_to("192.168.1.10") == UTS_HAS_ADVERTISEROUTES);
    CHECK(syn_to("100.65.0.7"));
    CHECK(syn_to("fd7a:115c:a1e0::7"));
    CHECK(!syn_to("10.9.0.5"));
    CHECK(!syn_to("100.65.0.8"));
}

static void connector_dns_probe(void)
{
    static const struct ipn_prefs prefs = {.app_connector.advertise = 1};
    reconfig("",
             "[{\"SrcIPs\":[\"100.64.0.2\"],\"DstPorts\":[{\"IP\":\"0.0.0.0\","
             "\"Ports\":{\"First\":53,\"Last\":53}}]}]",
             &prefs);
    struct netaddr src, dst = {.family = AF_INET, .port = 53};
    CHECK(!netaddr_parse(&src, "100.64.0.2"));
    CHECK(engine_tcp_allowed(&src, &dst) == UTS_HAS_APPCONNECTORS);
    dst.port = 54;
    CHECK(!engine_tcp_allowed(&src, &dst));
}
/* Generated by the reference's packet.Generate(TailscaleRejectedHeader{...}) for a SYN
 * from 100.64.0.2:40000 to 100.64.0.1:22, with RejectedDueToACLs; ...ShieldsUp has 'S'. */
static const uint8_t acl[27] = {0x45, 0, 0,   0x1b, 0, 0, 0,   0, 0x40, 0x63, 0xb1, 0xfd, 100, 64,
                                0,    1, 100, 64,   0, 2, '!', 6, 'A',  0x9c, 0x40, 0,    22};
/* A TCP segment with flags from the peer's port 40000 to dst:22. */
static void tcp_from_peer(uint8_t flags, const uint8_t dst[4], struct packet *q)
{
    const uint8_t header[20] = {0x9c, 0x40, 0, 22, [12] = 0x50, flags};
    CHECK(!packet_parse(
        q, engine_ip_buffer(),
        engine_build_ip(
            &(struct engine_ip){.family = AF_INET, .src = them, .dst = dst, .proto = PROTO_TCP},
            header, sizeof header)));
}
static void tsmp_reject(void)
{
    struct packet q;
    tcp_from_peer(2, us, &q);
    uint8_t syn[40];
    memcpy(syn, engine_ip_buffer(), sizeof syn);
    CHECK(!packet_parse(&q, syn, sizeof syn));
    CHECK(engine_tsmp_reject(&q, 0) == sizeof acl);
    CHECK(!memcmp(engine_ip_buffer(), acl, sizeof acl));
    CHECK(engine_tsmp_reject(&q, 1) == sizeof acl);
    CHECK(engine_ip_buffer()[22] == 'S' && !memcmp(engine_ip_buffer() + 23, acl + 23, 4));
}
/* The packets waiting for the peer's first WireGuard session; the newest in *newest. */
static unsigned staged_for_peer(const struct wg_staged **newest)
{
    unsigned count;
    *newest = engine_test_staged(&peer_pub, &count);
    return count;
}
/* Drops a segment with flags from the peer to dst:22. Returns the reason of the TSMP
 * reject the engine staged for that peer, or 0 when it staged none. */
static char reject_reason(uint8_t flags, const uint8_t dst[4])
{
    const struct wg_staged *before, *after;
    unsigned count = staged_for_peer(&before);
    struct packet q;
    tcp_from_peer(flags, dst, &q);
    CHECK(!engine_filter_packet(ENGINE_FILTER_IN, &q));
    if (staged_for_peer(&after) == count && after == before)
        return 0;
    const uint8_t *ip = after->packet + 16;
    CHECK(after->len == sizeof acl && !memcmp(ip, acl, 22) && !memcmp(ip + 23, acl + 23, 4));
    return (char)ip[22];
}
/* filterPacketInboundFromWireGuard answers a dropped IPv4 TCP SYN with a TSMP reject to
 * the peer that sent it, by rule or under shields-up. A non-SYN segment is dropped only
 * when its destination is not local, and gets no reject. */
static void reject_sent(void)
{
    static const uint8_t elsewhere[4] = {100, 64, 0, 9};
    reconfig("", "[]", &(struct ipn_prefs){0});
    CHECK(reject_reason(2, us) == 'A');
    CHECK(reject_reason(0x10, elsewhere) == 0);
    engine_filter_shields_up(1);
    CHECK(reject_reason(2, us) == 'S');
    engine_filter_shields_up(0);
}
/* Our ICMP and TSMP pings skip the outbound filter, as tstun's InjectOutbound does, so
 * one to a link-local address the peer routes goes out to that peer. */
static void ping_link_local(void)
{
    static const struct ipn_prefs prefs = {.route_all = 1};
    static const enum engine_ping_type types[] = {ENGINE_PING_ICMP, ENGINE_PING_TSMP};
    static const uint8_t protos[] = {PROTO_ICMP4, PROTO_TSMP};
    struct netaddr ip;
    CHECK(!netaddr_parse(&ip, "169.254.1.1"));
    reconfig("", "[]", &prefs);
    for (unsigned i = 0; i < 2; i++) {
        const struct wg_staged *before, *after;
        unsigned count = staged_for_peer(&before);
        engine_ping(&nm, &ip, types[i], 0, engine_fixture_ping_done, NULL);
        CHECK(staged_for_peer(&after) != count || after != before);
        CHECK(after->packet[16 + 9] == protos[i] && !memcmp(after->packet + 16 + 16, ip.ip, 4));
    }
    engine_ping_cancel(NULL);
}
static void ingress_shared_subnet(void)
{
    static const struct ipn_prefs prefs = {.route_all = 1};
    reconfig("", "[]", &prefs);
    struct node_private other_priv = {{16}};
    struct node_public other_key;
    char hex[73], json[320];
    engine_fixture_node_key(&other_priv, &other_key, hex);
    fmt(json, sizeof json,
        "{\"PeersChanged\":[{\"ID\":3,\"Key\":\"%s\",\"HomeDERP\":1,"
        "\"AllowedIPs\":[\"169.254.0.0/16\"]}]}",
        hex);
    netmap_apply(&nm, json, strlen(json));
    engine_reconfig(&nm, &priv, &prefs);
    const struct netaddr shared = {.family = AF_INET, .ip = {169, 254, 1, 1}};
    const struct node_public *winner = engine_route_peer(&shared);
    CHECK(winner && key_node_equal(winner, &peer_pub));
    CHECK(engine_test_has_peer(&other_key));
    const uint8_t ping[9] = {'p'};
    const uint8_t outside[4] = {169, 253, 1, 1};
    size_t n = engine_build_ip(
        &(struct engine_ip){.family = AF_INET, .src = outside, .dst = us, .proto = PROTO_TSMP},
        ping, sizeof ping);
    unsigned staged;
    engine_test_deliver(&other_key, engine_ip_buffer(), n);
    CHECK(!engine_test_staged(&other_key, &staged));
    n = engine_build_ip(
        &(struct engine_ip){.family = AF_INET, .src = shared.ip, .dst = us, .proto = PROTO_TSMP},
        ping, sizeof ping);
    engine_test_deliver(&other_key, engine_ip_buffer(), n);
    CHECK(engine_test_staged(&other_key, &staged) && staged == 1);
}

static void ingress_local_drive(void)
{
    if (!UTS_HAS_DRIVE || !UTS_HAS_NETSTACK)
        return;
    reconfig(",\"CapMap\":{\"service-host\":[{\"svc:local\":[\"" TAILCFG_SERVICE_IP4_TEXT "\"]}]}",
             "[{\"SrcIPs\":[\"*\"],\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"Last\":65535}}]}]",
             &(struct ipn_prefs){0});
    const uint8_t dst[4] = TAILCFG_SERVICE_IP4;
    uint8_t tcp[20] = {4, 0, 0, 0, [12] = 0x50, PACKET_TCP_FLAG_SYN};
    put_be16(tcp + 2, TAILCFG_DRIVE_PORT);
    size_t n = engine_build_ip(
        &(struct engine_ip){.family = AF_INET, .src = them, .dst = dst, .proto = PROTO_TCP}, tcp,
        sizeof tcp);
    struct packet q;
    CHECK(!packet_parse(&q, engine_ip_buffer(), n));
    CHECK(engine_filter_packet(ENGINE_FILTER_IN, &q));
    CHECK(netstack_wants(&q));
    unsigned before = netstack_inputs;
    engine_test_deliver(&peer_pub, engine_ip_buffer(), n);
    CHECK_INT(netstack_inputs, before);
}

static int route_slot(const char *text)
{
    struct netaddr ip;
    CHECK(!netaddr_parse(&ip, text));
    return engine_routes_lookup(&ip);
}

static const struct node_public *route_peer(const char *text)
{
    struct netaddr ip;
    CHECK(!netaddr_parse(&ip, text));
    return engine_route_peer(&ip);
}

/* nmcfg's classification: AllowedIPs alone builds the routes and the ingress set, so an
 * address left out of them is neither; packets to it still follow NodeByAddr to its
 * owner, as LocalBackend.lookupPeerByIP does, even with another peer as the exit. */
static void allowed_ips_membership(void)
{
    struct ipn_prefs prefs = {0};
    reconfig("", "[]", &prefs);
    struct node_private owner_priv = {{16}}, exit_priv = {{24}};
    struct node_public owner_key, exit_key;
    char owner_hex[73], exit_hex[73], json[640];
    engine_fixture_node_key(&owner_priv, &owner_key, owner_hex);
    engine_fixture_node_key(&exit_priv, &exit_key, exit_hex);
    fmt(json, sizeof json,
        "{\"PeersChanged\":[{\"ID\":3,\"Key\":\"%s\",\"HomeDERP\":1,"
        "\"Addresses\":[\"100.64.0.3/32\",\"192.0.2.3/32\"],"
        "\"AllowedIPs\":[\"100.64.0.4/32\",\"192.0.2.3/32\",\"192.0.2.4/32\"]},"
        "{\"ID\":4,\"Key\":\"%s\",\"HomeDERP\":1,\"StableID\":\"exit\","
        "\"Addresses\":[\"100.64.0.5/32\"],\"AllowedIPs\":[\"100.64.0.5/32\",\"0.0.0.0/0\"]}]}",
        owner_hex, exit_hex);
    netmap_apply(&nm, json, strlen(json));
    engine_reconfig(&nm, &priv, &prefs);
    CHECK(engine_test_has_peer(&owner_key));
    int slot = route_slot("100.64.0.4");
    CHECK(slot >= 0 && key_node_equal(route_peer("100.64.0.4"), &owner_key));
    CHECK(route_slot("100.64.0.3") == -1);
    CHECK(route_slot("192.0.2.3") == slot && route_slot("192.0.2.4") == -1);
    struct netaddr excluded;
    CHECK(!netaddr_parse(&excluded, "100.64.0.3"));
    CHECK(!engine_routes_peer_allows((size_t)slot, &excluded));
    CHECK(key_node_equal(route_peer("100.64.0.3"), &owner_key));

    strcpy(prefs.exit_node_id, "exit");
    engine_reconfig(&nm, &priv, &prefs);
    const struct node_public *exit = route_peer("8.8.8.8");
    CHECK(exit && key_node_equal(exit, &exit_key));
    CHECK(route_slot("100.64.0.3") != slot);
    const struct node_public *to = route_peer("100.64.0.3");
    CHECK(to && key_node_equal(to, &owner_key));
    CHECK(!engine_routes_peer_allows((size_t)slot, &excluded));
}

/* peerConfig refuses a peer whose AllowedIPs hold nothing eligible, so wireguard-go has no
 * peer for it: packets to its Addresses go nowhere, while NodeByAddr still finds it. */
static void peer_without_eligible_prefixes(void)
{
    struct ipn_prefs prefs = {0};
    reconfig("", "[]", &prefs);
    struct node_private empty_priv = {{16}}, subnet_priv = {{24}};
    struct node_public empty_key, subnet_key;
    char empty_hex[73], subnet_hex[73], json[512];
    engine_fixture_node_key(&empty_priv, &empty_key, empty_hex);
    engine_fixture_node_key(&subnet_priv, &subnet_key, subnet_hex);
    fmt(json, sizeof json,
        "{\"PeersChanged\":[{\"ID\":3,\"Key\":\"%s\",\"HomeDERP\":1,"
        "\"Addresses\":[\"100.64.0.3/32\"],\"AllowedIPs\":[]},"
        "{\"ID\":4,\"Key\":\"%s\",\"HomeDERP\":1,"
        "\"Addresses\":[\"100.64.0.4/32\"],\"AllowedIPs\":[\"10.9.0.0/24\"]}]}",
        empty_hex, subnet_hex);
    netmap_apply(&nm, json, strlen(json));
    engine_reconfig(&nm, &priv, &prefs);
    CHECK(!engine_test_has_peer(&empty_key) && !route_peer("100.64.0.3"));
    CHECK(!engine_test_has_peer(&subnet_key) && !route_peer("100.64.0.4"));
    const struct node_public *kept = route_peer("100.64.0.2"); /* AllowedIPs: still by address */
    CHECK(kept && key_node_equal(kept, &peer_pub));

    prefs.route_all = 1;
    engine_reconfig(&nm, &priv, &prefs);
    const struct node_public *subnet = route_peer("100.64.0.4");
    CHECK(subnet && key_node_equal(subnet, &subnet_key) && route_peer("10.9.0.1") == subnet);
    CHECK(!engine_test_has_peer(&empty_key) && !route_peer("100.64.0.3"));
}

static void peer_relay_eligibility(void)
{
    static const struct ipn_prefs prefs = {0};
    reconfig("", "[]", &prefs);
    struct node_private relay_priv = {{16}}, wg_only_priv = {{24}};
    struct node_public relay_key, wg_only_key;
    char relay_hex[73], wg_only_hex[73], json[640];
    engine_fixture_node_key(&relay_priv, &relay_key, relay_hex);
    engine_fixture_node_key(&wg_only_priv, &wg_only_key, wg_only_hex);
    fmt(json, sizeof json,
        "{\"Peers\":[{\"ID\":3,\"Key\":\"%s\",\"AllowedIPs\":[\"100.64.0.3/32\"]},"
        "{\"ID\":4,\"Key\":\"%s\",\"IsWireGuardOnly\":true,"
        "\"AllowedIPs\":[\"100.64.0.4/32\"]}]}",
        relay_hex, wg_only_hex);
    netmap_apply(&nm, json, strlen(json));
    engine_reconfig(&nm, &priv, &prefs);
    struct netaddr ip;
    CHECK(!netaddr_parse(&ip, "100.64.0.4"));
    CHECK(engine_route_peer(&ip) && engine_test_has_peer(&wg_only_key));
    CHECK(!netaddr_parse(&ip, "100.64.0.3"));
    CHECK(!engine_route_peer(&ip) && !engine_test_has_peer(&relay_key));

    (void)netmap_take_changes(&nm);
    static const char patch[] = "{\"PeersChangedPatch\":[{\"NodeID\":3,\"DERPRegion\":1}]}";
    netmap_apply(&nm, patch, sizeof patch - 1);
    const struct netmap_changes changes = netmap_take_changes(&nm);
    CHECK(netmap_changes_narrow(&changes));
    engine_netmap_changed(&nm, &changes);
    CHECK(engine_route_peer(&ip) && engine_test_has_peer(&relay_key));

    netmap_apply(&nm, json, strlen(json));
    engine_reconfig(&nm, &priv, &prefs);
    CHECK(!engine_route_peer(&ip) && !engine_test_has_peer(&relay_key));
}

int main(void)
{
    engine_fixture_init(NULL);
    injected_flow();
    local_nets();
    connector_dns_probe();
    tsmp_reject();
    reject_sent();
    ping_link_local();
    ingress_shared_subnet();
    ingress_local_drive();
    allowed_ips_membership();
    peer_relay_eligibility();
    peer_without_eligible_prefixes();
    engine_close();
    return 0;
}
