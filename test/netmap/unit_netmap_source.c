/* Check exact address lookup against the peer-list walk across map updates. */
#include "base/feature.h"
#include "netmap/netmap.h"
#include "netmap/netmap_internal.h"
#include "netmap_fixture.h"
#include <stdio.h>
#include <string.h>

static uint8_t arena[NETMAP_STORE_BYTES];
static struct netmap map;
static uint32_t seed = 0x6e6d6170;

static uint32_t next_random(void)
{
    seed ^= seed << 13;
    seed ^= seed >> 17;
    seed ^= seed << 5;
    return seed;
}

static const struct nm_node *scan(const struct netmap *m, const struct netaddr *addr)
{
    const struct nm_state *state = netmap_state(m);
    const struct nm_node *self = netmap_at(m, state->self);
    for (const struct nm_node *n = self ? self : netmap_first(m, state->peers); n;
         n = n == self ? netmap_first(m, state->peers) : netmap_next(m, n))
        for (const struct nm_prefix *p = netmap_first(m, n->addresses); p; p = netmap_next(m, p))
            if (prefix_is_single(&p->prefix) && prefix_contains(&p->prefix, addr))
                return n;
    return NULL;
}

static int64_t lookup(const char *text)
{
    struct netaddr addr;
    CHECK(!netaddr_parse(&addr, text));
    const struct nm_node *n = netmap_source_node(&map, &addr);
    CHECK(n == scan(&map, &addr));
    return n ? n->id : 0;
}

static void feed(const char *json)
{
    CHECK(!netmap_feed(&map, (const uint8_t *)json, strlen(json)));
}

static void random_maps(void)
{
    for (unsigned round = 0; round < 12; round++) {
        netmap_reset(&map);
        feed("{\"Node\":{\"ID\":1,\"Addresses\":[\"0.0.0.0/0\",\"100.64.0.1/32\",\"::/"
             "0\"]},\"Peers\":[");
        unsigned peers = round ? 1 + next_random() % NETMAP_MAX_PEERS : NETMAP_MAX_PEERS;
        for (unsigned i = 0; i < peers; i++) {
            unsigned v4 = next_random() % 512, v6 = next_random() % 512;
            char json[160];
            fmt(json, sizeof json,
                "%s{\"ID\":%u,\"Addresses\":[\"100.64.%u.%u/32\",\"fd7a:115c:a1e0::%x/128\","
                "\"100.64.0.0/16\",\"fd7a:115c:a1e0::/48\"]}",
                i ? "," : "", i + 2, v4 / 256, v4 % 256, v6);
            feed(json);
        }
        feed("]}");
        CHECK(netmap_end(&map) == 1);
        CHECK(lookup("100.64.0.1") == 1);
        for (unsigned j = 0; j < 1024; j++) {
            unsigned value = next_random() % 768;
            char ip[NETADDR_TEXT_MAX];
            if (j % 2)
                fmt(ip, sizeof ip, "100.64.%u.%u", value / 256, value % 256);
            else
                fmt(ip, sizeof ip, "fd7a:115c:a1e0::%x", value);
            (void)lookup(ip);
        }
    }
}

static int hide_first_peer(const struct netmap *m, uint8_t drop[NETMAP_FILTER_MAX / 8])
{
    (void)m;
    drop[0] = 1;
    return 0;
}

static void apply(const char *json)
{
    netmap_apply(&map, json, strlen(json));
}

static void map_updates(void)
{
    netmap_reset(&map);
    apply("{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":3,\"Addresses\":[\"100.64.0.3/32\"]},"
          "{\"ID\":2,\"Addresses\":[\"100.64.0.3/32\"]}]}");
    CHECK(lookup("100.64.0.3") == 2);
    netmap_set_filter(&map, hide_first_peer);
    netmap_refilter(&map);
    CHECK(lookup("100.64.0.3") == 3);
    apply("{\"PeersChanged\":[{\"ID\":2,\"Addresses\":[\"100.64.0.2/32\"]}]}");
    CHECK(lookup("100.64.0.2") == 0);
    netmap_set_filter(&map, NULL);
    netmap_refilter(&map);
    CHECK(lookup("100.64.0.2") == 2);
    apply("{\"PeersRemoved\":[3]}");
    CHECK(lookup("100.64.0.3") == 0);
    netmap_reset(&map);
    CHECK(lookup("100.64.0.2") == 2);
    apply("{\"Node\":{\"ID\":4,\"Addresses\":[\"100.64.0.2/32\"]}}");
    CHECK(lookup("100.64.0.2") == 4);
}

static void many_addresses(void)
{
    enum {
        ADDRESSES = 5 * NETMAP_MAX_PEERS
    };
    netmap_reset(&map);
    feed("{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2,\"Addresses\":[");
    for (unsigned i = 0; i < ADDRESSES; i++) {
        char json[32];
        fmt(json, sizeof json, "%s\"100.64.%u.%u/32\"", i ? "," : "", i / 256, i % 256);
        feed(json);
    }
    feed("]}]}");
    CHECK(netmap_end(&map) == 1);
    CHECK(map.source_indexed);
    char last[NETADDR_TEXT_MAX];
    fmt(last, sizeof last, "100.64.%u.%u", (ADDRESSES - 1u) / 256, (ADDRESSES - 1u) % 256);
    CHECK(lookup(last) == 2);
}

/* Peers share one address list, so the addresses counted pass NETMAP_SOURCE_MAX while the
 * bank holds only ADDRESSES distinct ones. Self owns the first; peer 2 owns the rest. */
static void shared_addresses(void)
{
    enum {
        ADDRESSES = NETMAP_SOURCE_MAX / NETMAP_MAX_PEERS + 1
    };
    netmap_reset(&map);
    feed("{\"Node\":{\"ID\":1,\"Addresses\":[\"fd7a:115c:a1e0::1/128\"]},\"Peers\":[");
    for (unsigned peer = 0; peer < NETMAP_MAX_PEERS; peer++) {
        char json[64];
        fmt(json, sizeof json, "%s{\"ID\":%u,\"Addresses\":[", peer ? "," : "", peer + 2);
        feed(json);
        for (unsigned i = 1; i <= ADDRESSES; i++) {
            fmt(json, sizeof json, "%s\"fd7a:115c:a1e0::%x/128\"", i > 1 ? "," : "", i);
            feed(json);
        }
        feed("]}");
    }
    feed("]}");
    CHECK(netmap_end(&map) == 1);
    CHECK(lookup("fd7a:115c:a1e0::1") == 1);
    for (unsigned i = 2; i <= ADDRESSES; i++) {
        char ip[NETADDR_TEXT_MAX];
        fmt(ip, sizeof ip, "fd7a:115c:a1e0::%x", i);
        CHECK(lookup(ip) == 2);
    }
    CHECK(lookup("fd7a:115c:a1e0::") == 0);
}

/* Every commit moves each node, so the index is rebuilt after each delta, a patch included. */
static void full_map_deltas(void)
{
    netmap_reset(&map);
    feed("{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.255.1/32\"]},\"Peers\":[");
    for (unsigned i = 0; i < NETMAP_MAX_PEERS; i++) {
        char json[128];
        fmt(json, sizeof json,
            "%s{\"ID\":%u,\"Addresses\":[\"100.64.%u.%u/32\",\"fd7a:115c:a1e0::%x/128\"]}",
            i ? "," : "", i + 2, i / 256, i % 256, i);
        feed(json);
    }
    feed("]}");
    CHECK(netmap_end(&map) == 1);
    apply("{\"OnlineChange\":{\"5\":true}}");
    apply("{\"PeersChangedPatch\":[{\"NodeID\":7,\"Endpoints\":[\"192.0.2.1:41641\"]}]}");
    for (unsigned i = 0; i < NETMAP_MAX_PEERS; i++) {
        char v4[NETADDR_TEXT_MAX], v6[NETADDR_TEXT_MAX];
        fmt(v4, sizeof v4, "100.64.%u.%u", i / 256, i % 256);
        fmt(v6, sizeof v6, "fd7a:115c:a1e0::%x", i);
        CHECK(lookup(v4) == i + 2 && lookup(v6) == i + 2);
    }
    CHECK(lookup("100.64.255.1") == 1 && lookup("100.64.255.2") == 0);
}

int main(void)
{
    netmap_init(&map, arena, sizeof arena);
    CHECK(lookup("100.64.0.2") == 0);
    random_maps();
    if (UTS_HAS_TAILNETLOCK)
        map_updates(); /* its peer filter */
    many_addresses();
    shared_addresses();
    full_map_deltas();
    return 0;
}
