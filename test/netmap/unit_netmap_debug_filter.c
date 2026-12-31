/* A packet filter reply written in steps runs to its end on one map and past a presence
 * change, and fails once a new map moves its rules, even one with the same rules. */
#include "base/fmt.h"
#include "netmap/netmap.h"
#include "netmap/netmap_debug.h"
#include "netmap_fixture.h"
#include "proto/json_write.h"
#include <string.h>

static uint8_t arena[256 * 1024];
static struct netmap map;
static char out[4096];

static void apply(const char *json)
{
    netmap_apply(&map, json, strlen(json));
}

int main(void)
{
    static const char filter[] =
        "{\"PacketFilter\":[{\"SrcIPs\":[\"100.64.0.2\"],\"DstPorts\":[{\"IP\":\"*\","
        "\"Ports\":{\"First\":22,\"Last\":22}}]},{\"SrcIPs\":[\"100.64.0.3\"],"
        "\"DstPorts\":[{\"IP\":\"*\",\"Ports\":{\"First\":80,\"Last\":80}}]}]}";
    /* Enough peers that a presence change stays under a 32nd of the bank and applies in place. */
    netmap_init(&map, arena, sizeof arena);
    netmap_feed_text(&map, "{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2}");
    for (unsigned id = 100; id < 200; id++) {
        char peer[64];
        fmt(peer, sizeof peer, ",{\"ID\":%u,\"Name\":\"filler-%u.example.com.\"}", id, id);
        netmap_feed_text(&map, peer);
    }
    apply("]}");
    apply(filter);

    struct json_w w;
    json_w_init(&w, out, sizeof out);
    struct netmap_debug_filter_cursor c = {.matches = 1};
    unsigned steps = 0;
    while (netmap_debug_filter_step(&w, &map, &c))
        steps++;
    CHECK(steps == 2 && !w.overflow && out[0] == '[' && out[w.len - 1] == ']');

    json_w_init(&w, out, sizeof out);
    c = (struct netmap_debug_filter_cursor){0};
    CHECK(netmap_debug_filter_step(&w, &map, &c) && !w.overflow);
    apply("{\"OnlineChange\":{\"2\":true}}");
    CHECK(netmap_debug_filter_step(&w, &map, &c) && !w.overflow);
    apply(filter);
    CHECK(!netmap_debug_filter_step(&w, &map, &c) && w.overflow);
}
