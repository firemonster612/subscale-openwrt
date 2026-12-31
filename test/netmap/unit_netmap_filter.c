/* The peer filter hides the peers its decide function drops, keeps them up to date while
 * hidden, forgets removed ones, and decides again on netmap_refilter. */
#include "netmap/netmap.h"
#include "netmap_fixture.h"
#include <string.h>

static uint8_t arena[65536];
static struct netmap map;
static int64_t hide; /* the peer ID the stub drops, or 0 */

static int decide(const struct netmap *m, uint8_t drop[NETMAP_FILTER_MAX / 8])
{
    unsigned i = 0;
    for (const struct nm_node *p = netmap_first(m, netmap_state(m)->peers); p;
         p = netmap_next(m, p), i++)
        if (p->id == hide)
            drop[i / 8] |= (uint8_t)(1u << (i % 8));
    return 0;
}

/* The IDs on a list, as digits: "24" for peers 2 and 4. */
static const char *ids(const struct nm_node *p)
{
    static char out[16];
    size_t n = 0;
    for (; p && n + 1 < sizeof out; p = netmap_next(&map, p))
        out[n++] = (char)('0' + p->id);
    out[n] = 0;
    return out;
}
static const char *peers(void)
{
    return ids(netmap_first(&map, netmap_state(&map)->peers));
}
static const char *hidden(void)
{
    return ids(netmap_hidden_peers(&map));
}
static void apply(const char *json)
{
    netmap_apply(&map, json, strlen(json));
}

int main(void)
{
    netmap_init(&map, arena, sizeof arena);
    netmap_set_filter(&map, decide);
    hide = 3;
    apply("{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2},{\"ID\":3,\"Name\":\"old\"},{\"ID\":4}]}");
    CHECK(!strcmp(peers(), "24") && !strcmp(hidden(), "3"));

    /* A delta updates the hidden peer, which stays hidden. */
    apply("{\"PeersChanged\":[{\"ID\":3,\"Name\":\"new\"}]}");
    const struct nm_node *p = netmap_hidden_peers(&map);
    CHECK(!strcmp(peers(), "24") && p && p->id == 3 && p->name.len == 3);
    CHECK(!memcmp(netmap_string(&map, p->name), "new", 3));

    /* A new decision brings it back in ID order, with the update. */
    hide = 4;
    netmap_refilter(&map);
    CHECK(!strcmp(peers(), "23") && !strcmp(hidden(), "4"));

    /* Removing a hidden peer forgets it. */
    apply("{\"PeersRemoved\":[4]}");
    CHECK(!strcmp(peers(), "23") && !*hidden());
    hide = 0;
    netmap_refilter(&map);
    CHECK(!strcmp(peers(), "23") && !*hidden());
    return 0;
}
