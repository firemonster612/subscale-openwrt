/* Compare outbound longest-prefix lookup through the engine's route API. */
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "engine/engine_internal.h"
#include "engine/engine_lan.h"
#include "engine/engine_routes.h"
#include "netmap/netmap.h"
#include "prefs/ipn_prefs.h"
#include <string.h>

enum {
    PEERS = 8,
    ROUTES_PER_PEER = 448,
    ROUTES = PEERS * ROUTES_PER_PEER
};
static struct netmap nm;
static uint8_t arena[256 * 1024];
static struct netprefix generated[ROUTES];

static void configure(const char *exit_node)
{
    struct ipn_prefs prefs = {.route_all = 1};
    strcpy(prefs.exit_node_id, exit_node);
    CHECK(netmap_end(&nm) == 1);
    engine_routes_reset(&nm);
    const struct nm_node *peers = netmap_first(&nm, netmap_state(&nm)->peers);
    unsigned slot = 0;
    for (const struct nm_node *n = peers; n; n = netmap_next(&nm, n))
        CHECK(!engine_routes_add(&nm, n, slot++, &prefs, ENGINE_ROUTE_SELF));
    slot = 0;
    for (const struct nm_node *n = peers; n; n = netmap_next(&nm, n))
        CHECK(!engine_routes_add(&nm, n, slot++, &prefs, ENGINE_ROUTE_EXIT));
    slot = 0;
    for (const struct nm_node *n = peers; n; n = netmap_next(&nm, n))
        CHECK(!engine_routes_add(&nm, n, slot++, &prefs, ENGINE_ROUTE_SUBNET));
}

static int lookup(const char *text)
{
    struct netaddr addr;
    CHECK(!netaddr_parse(&addr, text));
    return engine_routes_lookup(&addr);
}

static void test_edges(void)
{
    netmap_feed_text(&nm,
                     "{\"Node\":{\"ID\":1},\"Peers\":["
                     "{\"ID\":2,\"AllowedIPs\":[\"10.1.2.255/24\",\"10.1.2.80/32\","
                     "\"2001:db8:1::1234/48\",\"2001:db8:1::1/128\"]},"
                     "{\"ID\":3,\"AllowedIPs\":[\"10.1.2.0/24\",\"10.0.0.0/8\",\"2001:db8::/32\"]},"
                     "{\"ID\":4,\"Addresses\":[\"fd7a:115c:a1e0::5/128\"]},"
                     "{\"ID\":5,\"StableID\":\"exit\",\"AllowedIPs\":[\"0.0.0.0/0\",\"::/0\"]}]}");
    configure("exit");
    CHECK(lookup("8.8.8.8") == 3 && lookup("2001:4860::8888") == 3);
    CHECK(lookup("10.1.2.1") == 0 && lookup("10.1.2.80") == 0 && lookup("10.3.4.5") == 1);
    CHECK(lookup("2001:db8:1::1") == 0 && lookup("2001:db8:1::ffff") == 0);
    CHECK(lookup("2001:db8:2::1") == 1 && lookup("fd7a:115c:a1e0::5") == 2);

    /* OS-only routes must not enter the lookup. */
    const struct engine_lan lan = {0};
    engine_routes_apply(&nm, netmap_self(&nm), (struct engine_exit_config){0}, &lan);
    CHECK(lookup("10.1.2.1") == 0 && lookup("10.1.2.80") == 0);
    CHECK(lookup("fd7a:115c:a1e0::5") == 2 && lookup("fd7a:115c:a1e0::6") == 3);
    CHECK(lookup("100.100.100.100") == 3);
    engine_routes_reset(NULL);
    CHECK(lookup("10.1.2.1") == -1 && lookup("fd7a:115c:a1e0::5") == -1);
}

static void test_os_route_tie(void)
{
    netmap_reset(&nm);
    netmap_feed_text(&nm,
                     "{\"Node\":{\"ID\":1},\"Peers\":["
                     "{\"ID\":2,\"Addresses\":[\"10.1.2.0/24\"],"
                     "\"AllowedIPs\":[\"10.1.2.0/24\",\"192.0.2.20/32\"]},"
                     "{\"ID\":3,\"Addresses\":[\"10.1.2.0/24\",\"192.0.2.20/32\"],"
                     "\"AllowedIPs\":[\"10.1.2.0/24\",\"fd7a:115c:a1e0::1/128\","
                     "\"fd7a:115c:a1e0::2/128\",\"fd7a:115c:a1e0::3/128\",\"192.0.2.20/32\"]}]}");
    configure("");
    CHECK(lookup("10.1.2.1") == 0);

    const struct engine_lan lan = {0};
    engine_routes_apply(&nm, netmap_self(&nm), (struct engine_exit_config){0}, &lan);
    CHECK(lookup("10.1.2.1") == 0);
    CHECK(lookup("192.0.2.20") == 0);
}

static uint32_t next_word(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return *state = x;
}

static void random_ip(uint8_t *ip, uint32_t *state)
{
    for (unsigned i = 0; i < 16; i++)
        ip[i] = (uint8_t)next_word(state);
}

static int linear_lookup(int family, const uint8_t *ip)
{
    int bits = -1, slot = -1;
    for (unsigned i = 0; i < ROUTES; i++) {
        const struct netprefix *p = &generated[i];
        struct netaddr a = {.family = (uint8_t)family};
        memcpy(a.ip, ip, netaddr_ip_len(family));
        if (p->bits > bits && prefix_contains(p, &a)) {
            bits = p->bits;
            slot = (int)(i / ROUTES_PER_PEER);
        }
    }
    return slot;
}

static void test_generated(void)
{
    uint32_t seed = 0x51d3eba7;
    netmap_reset(&nm);
    netmap_feed_text(&nm, "{\"Node\":{\"ID\":1},\"Peers\":[");
    for (unsigned slot = 0; slot < PEERS; slot++) {
        char text[NETADDR_PREFIX_TEXT_MAX];
        fmt(text, sizeof text, "%s{\"ID\":%u,\"AllowedIPs\":[", slot ? "," : "", slot + 2);
        netmap_feed_text(&nm, text);
        for (unsigned i = 0; i < ROUTES_PER_PEER; i++) {
            struct netprefix *p = &generated[slot * ROUTES_PER_PEER + i];
            p->family = i % 2 ? AF_INET : AF_INET6;
            unsigned width = netaddr_bit_len(p->family);
            /* Half are host routes, kept apart from the trie; some repeat an earlier one. */
            p->bits = (uint8_t)(next_word(&seed) % 2 ? width : 1 + next_word(&seed) % width);
            random_ip(p->ip, &seed);
            size_t g = slot * ROUTES_PER_PEER + i; /* repeats cross peers too */
            if (g >= 14 && next_word(&seed) % 8 == 0)
                *p = generated[g - 2 * (1 + next_word(&seed) % 7)];
            CHECK(!prefix_format(p, text, sizeof text));
            netmap_feed_text(&nm, i ? ",\"" : "\"");
            netmap_feed_text(&nm, text);
            netmap_feed_text(&nm, "\"");
        }
        netmap_feed_text(&nm, "]}");
    }
    netmap_feed_text(&nm, "]}");
    configure("");
    for (unsigned i = 0; i < ROUTES; i++) {
        const struct netprefix *p = &generated[i];
        struct netaddr route = prefix_addr(p), addr = {.family = p->family};
        random_ip(addr.ip, &seed);
        CHECK(engine_routes_lookup(&route) == linear_lookup(p->family, p->ip));
        CHECK(engine_routes_lookup(&addr) == linear_lookup(addr.family, addr.ip));
    }
}

int main(void)
{
    netmap_init(&nm, arena, sizeof arena);
    CHECK(lookup("1.2.3.4") == -1 && lookup("::1") == -1);
    test_edges();
    test_os_route_tie();
    test_generated();
    return 0;
}
