/* magicsock's path table past its size: lookups by node and disco key, slots
 * handed out in order, a busy table refusing a new peer, least-recently-used
 * eviction once the busy window passes, slot reuse after a peer leaves, and a path delta
 * reaching one path of a full table. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/clock.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/random.h"
#include "magic/magic_path.h"
#include <stdlib.h>
#include <string.h>

#define PEERS (MAGIC_PATHS + 4)

static void recv_packet(const struct magic_src *src, uint8_t *pkt, size_t n)
{
    (void)src;
    (void)pkt;
    (void)n;
}

static struct node_private self_key;
static struct node_public node_keys[PEERS];
static struct disco_public disco_keys[PEERS];
static struct netmap nm;
static uint8_t arena[PEERS * 2048];
static char json[PEERS * 320];

/* A netmap with every peer but `skip` (PEERS for none). */
static void apply(size_t skip)
{
    char key[73], disco[74];
    fmt_key(key, "nodekey:", self_key.b);
    size_t n = fmt(json, sizeof json,
                   "{\"Node\":{\"ID\":1,\"User\":1,\"Key\":\"%s\",\"Addresses\":"
                   "[\"100.64.0.1/32\"]},\"Peers\":[",
                   key);
    for (size_t i = 0; i < PEERS; i++) {
        if (i == skip)
            continue;
        fmt_key(key, "nodekey:", node_keys[i].b);
        fmt_key(disco, "discokey:", disco_keys[i].b);
        n += fmt(json + n, sizeof json - n,
                 "%s{\"ID\":%u,\"User\":1,\"Key\":\"%s\",\"DiscoKey\":\"%s\",\"HomeDERP\":1,"
                 "\"Addresses\":[\"100.65.%u.%u/32\"]}",
                 n > 0 && json[n - 1] == '[' ? "" : ",", (unsigned)i + 2, key, disco,
                 (unsigned)(i >> 8), (unsigned)(i & 255));
    }
    n += fmt(json + n, sizeof json - n, "]}");
    CHECK(n < sizeof json - 1);
    netmap_fixture(&nm, arena, sizeof arena, json, n);
    magic_set_config(&self_key, &nm);
}
static size_t paths_in_use(void)
{
    size_t n = 0;
    for (struct path *p = NULL; (p = magic_path_next(p));)
        n++;
    return n;
}
static void probe_paths(void)
{
    if (!UTS_HAS_ROUTECHECK)
        return;
    magic_paths_clear();
    struct path *cold = magic_path_probe(&node_keys[0]);
    CHECK(cold && !cold->last_used);
    for (size_t i = 1; i < MAGIC_PATHS; i++)
        CHECK(magic_path_probe(&node_keys[i]) == cold);
    CHECK_INT(paths_in_use(), 1);
    for (size_t i = 0; i < MAGIC_PATHS - 1; i++)
        CHECK(magic_path_get(&node_keys[i]));
    CHECK(magic_path_get(&node_keys[MAGIC_PATHS]) == cold);
    CHECK(!magic_path_find(&node_keys[MAGIC_PATHS - 1]));
}
int main(void)
{
    CHECK(!setenv("TS_DISABLE_PORTMAPPER", "1", 1));
    static const struct magic_cb cb = {.recv = recv_packet};
    CHECK(!loop_init());
    CHECK(!magic_init(0, &cb));
    random_bytes(self_key.b, 32);
    random_bytes(node_keys, sizeof node_keys);
    random_bytes(disco_keys, sizeof disco_keys);
    apply(PEERS);
    /* Slots go out in order, and both keys find each path. */
    static struct path *slots[MAGIC_PATHS];
    for (size_t i = 0; i < MAGIC_PATHS; i++) {
        struct path *p = slots[i] = magic_path_get(&node_keys[i]);
        CHECK(p && magic_path_next(i ? slots[i - 1] : NULL) == p && paths_in_use() == i + 1);
        CHECK(magic_path_find(&node_keys[i]) == p && magic_path_for_disco(&disco_keys[i]) == p);
        CHECK(magic_path_next_disco(&disco_keys[i], p) == NULL);
    }
    /* Every path is busy: a new peer waits instead of evicting one. */
    CHECK(!magic_path_get(&node_keys[MAGIC_PATHS]) && !magic_path_find(&node_keys[MAGIC_PATHS]));
    CHECK(paths_in_use() == MAGIC_PATHS);
    /* Past the busy window the least recently used path goes, here the second. */
    test_clock_skip(WG_SESSION_BUSY);
    magic_path_touch(slots[0], loop_now());
    struct path *p = magic_path_get(&node_keys[MAGIC_PATHS]);
    CHECK(p == slots[1] && magic_path_find(&node_keys[MAGIC_PATHS]) == p);
    CHECK(!magic_path_find(&node_keys[1]) && !magic_path_next_disco(&disco_keys[1], NULL));
    CHECK(magic_path_find(&node_keys[0]) == slots[0]);
    /* A peer that leaves frees its slot for the next newcomer, busy table or not. */
    for (size_t i = 0; i < MAGIC_PATHS; i++)
        magic_path_touch(slots[i], loop_now());
    apply(2);
    CHECK(!magic_path_find(&node_keys[2]) && !slots[2]->used);
    CHECK(magic_path_get(&node_keys[MAGIC_PATHS + 1]) == slots[2]);
    CHECK(!magic_path_get(&node_keys[MAGIC_PATHS + 2]));
    /* A new disco key moves the path to that key's chain. */
    random_bytes(disco_keys[0].b, 32);
    apply(PEERS);
    CHECK(magic_path_for_disco(&disco_keys[0]) == slots[0]);
    /* A path delta reaches its peer's path through the full table; the others stay. */
    const char patch[] =
        "{\"PeersChangedPatch\":[{\"NodeID\":7,\"Endpoints\":[\"192.0.2.5:5\"],\"DERPRegion\":3}]}";
    (void)netmap_take_changes(&nm);
    netmap_apply(&nm, patch, sizeof patch - 1);
    struct netmap_changes changes = netmap_take_changes(&nm);
    CHECK(netmap_changes_narrow(&changes));
    magic_netmap_changed(&changes);
    struct netaddr ep = {.family = AF_INET, .ip = {192, 0, 2, 5}, .port = 5};
    p = magic_path_find(&node_keys[5]);
    CHECK(p && p->home_derp == 3 && magic_ep_find(p, &ep));
    p = magic_path_find(&node_keys[MAGIC_PATHS - 1]);
    CHECK(p && p->home_derp == 1 && paths_in_use() == MAGIC_PATHS);
    /* A new identity forgets every path, keeping the slots for reuse. */
    magic_set_config(NULL, NULL);
    for (size_t i = 0; i < PEERS; i++)
        CHECK(!magic_path_find(&node_keys[i]));
    apply(PEERS);
    CHECK(magic_path_get(&node_keys[3]) == slots[0] && paths_in_use() == 1);
    probe_paths();
    magic_close();
    fd_printf(1, "size struct path: %zu bytes\n", sizeof(struct path));
    return 0;
}
