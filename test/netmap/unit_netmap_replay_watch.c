/* A map loaded from the cache is announced whole, as ipnlocal announces a cached netmap, even
 * when the last cached response changed nothing a watcher sees. */
#include "netmap/netmap.h"
#include "netmap/netmap_watch.h"
#include "netmap_fixture.h"
#include "proto/json_write.h"
#include <string.h>

static uint8_t arena[65536];
static struct netmap map;

int main(void)
{
    static const char full[] = "{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2},{\"ID\":3}]}";
    static const char quiet[] = "{\"PeerSeenChange\":{\"3\":false}}";
    netmap_init(&map, arena, sizeof arena);
    netmap_set_replaying(&map, 1);
    netmap_apply(&map, full, sizeof full - 1);
    netmap_apply(&map, quiet, sizeof quiet - 1);
    CHECK(netmap_watch_events(&map) == 0); /* the last response alone announces nothing */
    netmap_set_replaying(&map, 0);
    CHECK(netmap_watch_events(&map) == NETMAP_WATCH_FULL);
    char out[1024];
    struct json_w w;
    json_w_init(&w, out, sizeof out);
    json_obj(&w);
    netmap_watch_write_peers(&w, &map, 1);
    json_obj_end(&w);
    CHECK(!w.overflow && w.len < sizeof out);
    out[w.len] = 0;
    CHECK(strstr(out, "\"PeersChanged\":[{\"ID\":2,") && strstr(out, "{\"ID\":3,"));
    CHECK(!strstr(out, "PeersRemoved") && !strstr(out, "PeerChangedPatch"));
    return 0;
}
