/* Populate magicsock's endpoint history at the peer limit. */
#ifndef SUBSCALE_TEST_HISTORY_FIXTURE_H
#define SUBSCALE_TEST_HISTORY_FIXTURE_H
#include "../netmap/netmap_fixture.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/hex.h"
#include "base/loop.h"
#include "magic/magic_debug.h"
#include "magic/magicsock.h"
#include "proto/json_write.h"
#include <stdlib.h>
#include <string.h>

static struct netmap history_nm;
static uint8_t history_arena[NETMAP_STORE_BYTES]; /* ipn's block */
static const struct node_private history_priv = {{1}};

static void history_packet(const struct magic_src *s, uint8_t *p, size_t n)
{
    (void)s;
    (void)p;
    (void)n;
}
static void history_endpoints(const struct tailcfg_endpoint *e, size_t n)
{
    (void)e;
    (void)n;
}
static void history_info(const char *s)
{
    (void)s;
}
static void history_derps(unsigned n)
{
    (void)n;
}

static void history_key_of(struct node_public *key, unsigned id)
{
    memset(key, 0, sizeof *key);
    put_le32(key->b, id * 2654435761u); /* spread over the index's slots */
    put_le32(key->b + 28, id);
}
static void history_feed_peer(unsigned id, int first)
{
    struct node_public key;
    char hex[65], json[256];
    history_key_of(&key, id);
    hex_encode(hex, key.b, 32);
    fmt(json, sizeof json, "%s{\"ID\":%u,\"Key\":\"nodekey:%s\",\"Endpoints\":[\"192.0.2.%u:%u\"]}",
        first ? "" : ",", id, hex, id % 250 + 1, 1000 + id);
    netmap_feed_text(&history_nm, json);
}
static void history_publish(void)
{
    CHECK(netmap_end(&history_nm) == 1);
    (void)netmap_take_changes(&history_nm);
    magic_set_config(&history_priv, &history_nm);
}
/* How many endpoint events peer id has, or -1 when the history does not know it. */
static int history_events_of(unsigned id, const char *name)
{
    static char buf[4096];
    struct node_public key;
    history_key_of(&key, id);
    struct json_w w;
    json_w_init(&w, buf, sizeof buf);
    if (magic_debug_peer_changes(&w, &key))
        return -1;
    CHECK(!w.overflow && w.len < sizeof buf);
    buf[w.len] = 0;
    int n = 0;
    for (const char *p = buf; (p = strstr(p, name)); p++)
        n++;
    return n;
}
static int history_events(unsigned id)
{
    return history_events_of(id, "updateFromNode-new-Endpoints");
}

static inline void history_start(void)
{
    CHECK(!setenv("TS_DISABLE_PORTMAPPER", "1", 1));
    static const struct magic_cb cb = {.recv = history_packet,
                                       .endpoints = history_endpoints,
                                       .netinfo = history_info,
                                       .derps = history_derps};
    CHECK(!loop_init());
    CHECK(!magic_init(0, &cb));
    netmap_init(&history_nm, history_arena, sizeof history_arena);
    netmap_feed_text(&history_nm, "{\"Node\":{\"ID\":1},\"Peers\":[");
    for (unsigned id = 2; id < 2 + NETMAP_MAX_PEERS; id++)
        history_feed_peer(id, id == 2);
    netmap_feed_text(&history_nm, "]}");
    history_publish();
}

static inline void history_patch(void)
{
    const char patch[] =
        "{\"PeersChangedPatch\":[{\"NodeID\":9,\"Endpoints\":[\"198.51.100.9:9\"]}]}";
    netmap_apply(&history_nm, patch, sizeof patch - 1);
    struct netmap_changes c = netmap_take_changes(&history_nm);
    CHECK(netmap_changes_narrow(&c));
    magic_netmap_changed(&c);
}
#endif
