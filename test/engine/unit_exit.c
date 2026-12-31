/* Exit node routing, the exit node's shrunk default route and masquerade NAT,
 * through the engine's internal interfaces. */
#include "../netmap/netmap_fixture.h"
#include "base/bytes.h"
#include "base/netaddr.h"
#include "engine/engine_internal.h"
#include "engine/engine_lan.h"
#include "engine/engine_masq.h"
#include "engine/engine_routes.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include "proto/packet.h"
#include <string.h>
#include <sys/socket.h>

static struct netmap nm;
static uint8_t arena[65536];

static struct netaddr ip(const char *text)
{
    struct netaddr a;
    CHECK(!netaddr_parse(&a, text));
    return a;
}

static int in_set(const struct netprefix *set, size_t n, const char *text)
{
    struct netaddr a = ip(text);
    for (size_t i = 0; i < n; i++)
        if (prefix_contains(&set[i], &a))
            return 1;
    return 0;
}

/* An exit node offers everything but its LAN, except its own address there,
 * and never private, link-local, multicast or Tailscale ranges. */
static void test_shrink_default(void)
{
    struct engine_lan lan = {.nexternal = 2, .ninternal = 1, .nhosts = 3};
    struct netprefix out[256];
    CHECK(!prefix_parse(&lan.external[0], "198.51.100.0/24"));
    CHECK(!prefix_parse(&lan.external[1], "2001:db8:1::/64"));
    CHECK(!prefix_parse(&lan.internal[0], "127.0.0.0/8"));
    CHECK(!prefix_parse(&lan.hosts[0], "198.51.100.1/32"));
    CHECK(!prefix_parse(&lan.hosts[1], "2001:db8:1::1/128"));
    CHECK(!prefix_parse(&lan.hosts[2], "127.0.0.1/32"));
    size_t n = engine_lan_shrink_default(&lan, AF_INET, out, 256);
    static const char *const yes4[] = {"8.8.8.8",         "198.51.100.1",   "1.0.0.0",
                                       "255.255.255.255", "100.63.255.255", "100.128.0.0",
                                       "127.0.0.1"};
    static const char *const no4[] = {"198.51.100.2", "10.1.2.3",  "172.16.0.1", "192.168.1.1",
                                      "169.254.1.1",  "224.0.0.1", "100.64.0.1", "127.0.0.2"};
    for (unsigned i = 0; i < sizeof yes4 / sizeof yes4[0]; i++)
        CHECK(in_set(out, n, yes4[i]));
    for (unsigned i = 0; i < sizeof no4 / sizeof no4[0]; i++)
        CHECK(!in_set(out, n, no4[i]));
    for (size_t i = 1; i < n; i++) { /* address order, no overlap */
        struct netaddr next = prefix_addr(&out[i]);
        CHECK(memcmp(out[i - 1].ip, out[i].ip, 4) < 0 && !prefix_contains(&out[i - 1], &next));
    }
    n = engine_lan_shrink_default(&lan, AF_INET6, out, 256);
    CHECK(in_set(out, n, "2001:4860::8888") && in_set(out, n, "2001:db8:1::1"));
    CHECK(!in_set(out, n, "2001:db8:1::2") && !in_set(out, n, "fe80::1"));
    CHECK(!in_set(out, n, "ff02::1") && !in_set(out, n, "fd7a:115c:a1e0::1"));
    CHECK(engine_lan_shrink_default(&lan, AF_INET, out, 3) == 3); /* bounded */
}

static void apply(const char *json)
{
    netmap_reset(&nm);
    netmap_apply(&nm, json, strlen(json));
}

static const char map[] =
    "{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.1/32\",\"fd7a:115c:a1e0::1/128\"]},"
    "\"Peers\":[{\"ID\":2,\"StableID\":\"exit\",\"Addresses\":[\"100.64.0.2/32\"],"
    "\"AllowedIPs\":[\"100.64.0.2/32\",\"0.0.0.0/0\",\"::/0\",\"192.0.2.0/24\"],"
    "\"SelfNodeV4MasqAddrForThisPeer\":\"10.64.0.5\","
    "\"SelfNodeV6MasqAddrForThisPeer\":\"fc00::5\"},"
    "{\"ID\":3,\"StableID\":\"plain\",\"Addresses\":[\"100.64.0.3/32\"]}]}";

/* Slots 7 and 9 stand in for the peers' WireGuard slots. */
static void configure(const struct ipn_prefs *prefs)
{
    const struct nm_state *s = netmap_state(&nm);
    const struct nm_node *exit = netmap_first(&nm, s->peers), *plain = netmap_next(&nm, exit);
    engine_routes_reset(&nm);
    engine_masq_reset(&nm, netmap_at(&nm, s->self));
    for (int use = ENGINE_ROUTE_SELF; use <= ENGINE_ROUTE_SUBNET; use++) {
        CHECK(!engine_routes_add(&nm, exit, 7, prefs, use));
        CHECK(!engine_routes_add(&nm, plain, 9, prefs, use));
    }
    engine_masq_add_peer(&nm, exit, 7);
    engine_masq_add_peer(&nm, plain, 9);
}

static int lookup(const char *text)
{
    struct netaddr a = ip(text);
    return engine_routes_lookup(&a);
}

/* Only the chosen exit node owns the default routes; subnet routes still need RouteAll. */
static void test_exit_routes(void)
{
    struct ipn_prefs prefs;
    memset(&prefs, 0, sizeof prefs);
    configure(&prefs);
    CHECK(lookup("100.64.0.2") == 7 && lookup("100.64.0.3") == 9);
    CHECK(lookup("8.8.8.8") < 0 && lookup("192.0.2.1") < 0);
    CHECK(!engine_exit_selected(&prefs));
    strcpy(prefs.exit_node_id, "exit");
    configure(&prefs);
    CHECK(engine_exit_selected(&prefs));
    CHECK(lookup("8.8.8.8") == 7 && lookup("2001:4860::8888") == 7 && lookup("100.64.0.3") == 9);
    CHECK(lookup("192.0.2.1") == 7); /* through the exit route, not the subnet route */
    strcpy(prefs.exit_node_id, "plain");
    prefs.route_all = 1;
    configure(&prefs);
    CHECK(lookup("8.8.8.8") < 0 && lookup("192.0.2.1") == 7);
}

static uint8_t pkt[128];

static size_t udp4(const char *src, const char *dst)
{
    struct netaddr s = ip(src), d = ip(dst);
    memset(pkt, 0, sizeof pkt);
    pkt[0] = 0x45;
    put_be16(pkt + 2, 20 + 8 + 4);
    pkt[8] = 64;
    pkt[9] = PROTO_UDP;
    memcpy(pkt + 12, s.ip, 4);
    memcpy(pkt + 16, d.ip, 4);
    put_be16(pkt + 10, packet_checksum(pkt, 20, 0));
    put_be16(pkt + 20, 1234);
    put_be16(pkt + 22, 53);
    put_be16(pkt + 24, 12);
    memcpy(pkt + 28, "ping", 4);
    put_be16(
        pkt + 26,
        packet_checksum(pkt + 20, 12,
                        (uint32_t)PROTO_UDP + 12 + (uint16_t)~packet_checksum(pkt + 12, 8, 0)));
    return 32;
}

/* A valid checksum over data folds to zero. */
static void assert_udp4_valid(void)
{
    CHECK(packet_checksum(pkt, 20, 0) == 0);
    CHECK(packet_checksum(pkt + 20, 12,
                          (uint32_t)PROTO_UDP + 12 + (uint16_t)~packet_checksum(pkt + 12, 8, 0)) ==
          0);
}

static size_t icmp6(const char *src, const char *dst)
{
    struct netaddr s = ip(src), d = ip(dst);
    memset(pkt, 0, sizeof pkt);
    pkt[0] = 0x60;
    put_be16(pkt + 4, 8);
    pkt[6] = PROTO_ICMP6;
    pkt[7] = 64;
    memcpy(pkt + 8, s.ip, 16);
    memcpy(pkt + 24, d.ip, 16);
    pkt[40] = 128; /* echo request */
    put_be16(pkt + 44, 0x1234);
    put_be16(
        pkt + 42,
        packet_checksum(pkt + 40, 8,
                        (uint32_t)PROTO_ICMP6 + 8 + (uint16_t)~packet_checksum(pkt + 8, 32, 0)));
    return 48;
}

static void assert_icmp6_valid(void)
{
    CHECK(packet_checksum(pkt + 40, 8,
                          (uint32_t)PROTO_ICMP6 + 8 + (uint16_t)~packet_checksum(pkt + 8, 32, 0)) ==
          0);
}

/* Traffic to a masquerading peer leaves from the address it knows us by,
 * and its replies to that address come back to our own, checksums intact. */
static void test_masquerade(void)
{
    struct ipn_prefs prefs;
    struct packet q;
    memset(&prefs, 0, sizeof prefs);
    strcpy(prefs.exit_node_id, "exit");
    configure(&prefs);
    size_t n = udp4("100.64.0.1", "8.8.8.8");
    CHECK(!packet_parse(&q, pkt, n));
    engine_masq_snat(pkt, &q);
    CHECK(!memcmp(pkt + 12, ip("10.64.0.5").ip, 4) && !memcmp(q.src.ip, ip("10.64.0.5").ip, 4));
    assert_udp4_valid();
    n = udp4("8.8.8.8", "10.64.0.5");
    CHECK(!packet_parse(&q, pkt, n));
    engine_masq_dnat(pkt, &q);
    CHECK(!memcmp(pkt + 16, ip("100.64.0.1").ip, 4) && !memcmp(q.dst.ip, ip("100.64.0.1").ip, 4));
    assert_udp4_valid();
    /* Not from our native address, or to a peer without masquerade: untouched. */
    n = udp4("192.168.1.9", "8.8.8.8");
    CHECK(!packet_parse(&q, pkt, n));
    engine_masq_snat(pkt, &q);
    CHECK(!memcmp(pkt + 12, ip("192.168.1.9").ip, 4));
    n = udp4("100.64.0.1", "100.64.0.3");
    CHECK(!packet_parse(&q, pkt, n));
    engine_masq_snat(pkt, &q);
    CHECK(!memcmp(pkt + 12, ip("100.64.0.1").ip, 4));
    n = icmp6("fd7a:115c:a1e0::1", "2001:4860::8888");
    CHECK(!packet_parse(&q, pkt, n));
    engine_masq_snat(pkt, &q);
    CHECK(!memcmp(pkt + 8, ip("fc00::5").ip, 16));
    assert_icmp6_valid();
    n = icmp6("2001:4860::8888", "fc00::5");
    CHECK(!packet_parse(&q, pkt, n));
    engine_masq_dnat(pkt, &q);
    CHECK(!memcmp(pkt + 24, ip("fd7a:115c:a1e0::1").ip, 16));
    assert_icmp6_valid();
}

int main(void)
{
    netmap_init(&nm, arena, sizeof arena);
    apply(map);
    test_shrink_default();
    test_exit_routes();
    test_masquerade();
    return 0;
}
