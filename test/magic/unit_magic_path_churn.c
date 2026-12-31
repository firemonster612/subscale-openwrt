/* Fixed-seed churn on magicsock's path table: gets, netmaps that drop a
 * peer, disco key changes (including two peers sharing one), identity resets and
 * clock jumps; checks both indexes and their lookups against the paths after each step. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/clock.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/loop.h"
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
static int present[PEERS];
static void apply(void)
{
    char key[73], disco[74];
    fmt_key(key, "nodekey:", self_key.b);
    size_t n = fmt(json, sizeof json,
                   "{\"Node\":{\"ID\":1,\"User\":1,\"Key\":\"%s\",\"Addresses\":"
                   "[\"100.64.0.1/32\"]},\"Peers\":[",
                   key);
    for (size_t i = 0; i < PEERS; i++) {
        if (!present[i])
            continue;
        fmt_key(key, "nodekey:", node_keys[i].b);
        fmt_key(disco, "discokey:", disco_keys[i].b);
        n += fmt(json + n, sizeof json - n,
                 "%s{\"ID\":%u,\"User\":1,\"Key\":\"%s\",\"DiscoKey\":\"%s\",\"HomeDERP\":1,"
                 "\"Addresses\":[\"100.65.%u.%u/32\"]}",
                 json[n - 1] == '[' ? "" : ",", (unsigned)i + 2, key, disco, (unsigned)(i >> 8),
                 (unsigned)(i & 255));
    }
    n += fmt(json + n, sizeof json - n, "]}");
    CHECK(n < sizeof json - 1);
    netmap_fixture(&nm, arena, sizeof arena, json, n);
    magic_set_config(&self_key, &nm);
}
/* Every path in use is found once by its node key and once among its disco key's paths,
 * and no peer without a path is found. */
static void check(void)
{
    CHECK(magic_path_indexes_valid());
    unsigned used = 0;
    for (struct path *p = NULL; (p = magic_path_next(p));) {
        used++;
        CHECK(used <= MAGIC_PATHS);
        CHECK(magic_path_find(&p->node) == p);
        int seen = 0;
        for (struct path *r = NULL; (r = magic_path_next_disco(&p->disco, r));)
            seen += r == p;
        CHECK(seen == 1);
        unsigned k = le32(p->node.b) - 1;
        CHECK(k < PEERS && present[k] && key_node_equal(&node_keys[k], &p->node));
        CHECK(key_disco_equal(&p->disco, &disco_keys[k]));
    }
    unsigned found = 0, by_disco = 0;
    for (unsigned k = 0; k < PEERS; k++) {
        found += magic_path_find(&node_keys[k]) != NULL;
        int first = 1; /* count each disco key's chain once */
        for (unsigned j = 0; j < k && first; j++)
            first = !key_disco_equal(&disco_keys[j], &disco_keys[k]);
        for (struct path *r = NULL; first && (r = magic_path_next_disco(&disco_keys[k], r));)
            by_disco++;
    }
    CHECK(found == used && by_disco == used);
}
int main(void)
{
    srand(1);
    CHECK(!setenv("TS_DISABLE_PORTMAPPER", "1", 1));
    static const struct magic_cb cb = {.recv = recv_packet};
    CHECK(!loop_init());
    CHECK(!magic_init(0, &cb));
    self_key.b[4] = 1;
    unsigned disco_id = 8;
    for (unsigned i = 0; i < PEERS; i++) {
        put_le32(node_keys[i].b, i + 1);
        put_le32(disco_keys[i].b, disco_id++);
        present[i] = 1;
    }
    apply();
    for (unsigned i = 0; i < MAGIC_PATHS; i++)
        CHECK(magic_path_get(&node_keys[i]));
    CHECK(!magic_path_get(&node_keys[MAGIC_PATHS]));
    for (unsigned step = 0; step < 2000; step++) {
        int op = rand() % 100, i = rand() % PEERS;
        if (op < 50) {
            struct path *p = magic_path_get(&node_keys[i]);
            if (p) {
                CHECK(present[i]);
                magic_path_touch(p, loop_now());
            }
        } else if (op < 55) {
            present[i] = !present[i];
            apply();
        } else if (op < 60) {
            unsigned shared = (unsigned)rand() % PEERS;
            put_le32(disco_keys[i].b, rand() % 2 ? disco_id++ : le32(disco_keys[shared].b));
            apply();
        } else if (op < 61) {
            magic_set_config(NULL, NULL);
            apply();
        } else
            test_clock_skip((uint64_t)(rand() % (op < 95 ? 3 : 20)) * 1000);
        check();
    }
    magic_close();
    return 0;
}
