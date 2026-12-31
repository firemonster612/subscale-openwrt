/* Keep all eight listeners when replacing an address at capacity. */
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "peerapi/peerapi.h"
#include "peerapi_tun.h"
#include "proto/json_write.h"
#include <string.h>
static struct netmap map;
static uint8_t arena[16384];
static struct ipn_prefs prefs;
static void update(const char *last)
{
    char text[1024];
    size_t n =
        fmt(text, sizeof text,
            "{\"Node\":{\"ID\":1,\"Addresses\":[\"127.0.0.1/32\",\"127.0.0.2/32\",\"127.0.0.3/"
            "32\",\"127.0.0.4/32\",\"127.0.0.5/32\",\"127.0.0.6/32\",\"127.0.0.7/32\",\"%s/32\"]}}",
            last);
    netmap_apply(&map, text, n);
    peerapi_reconfig(&map, &prefs);
}
static unsigned count(void)
{
    char text[1024];
    struct json_w w;
    json_w_init(&w, text, sizeof text - 1);
    json_obj(&w);
    peerapi_services(&w, NULL);
    json_obj_end(&w);
    text[w.len] = 0;
    unsigned n = 0;
    for (char *p = text; (p = strstr(p, "peerapi4")); p++)
        n++;
    return n;
}
int main(void)
{
    CHECK(!loop_init());
    peerapi_tun_init();
    netmap_init(&map, arena, sizeof arena);
    update("127.0.0.8");
    unsigned initial = count();
    update("127.0.0.9");
    unsigned after = count();
    fd_printf(1, "listeners initial=%u after replacing one address=%u expected=8\n", initial,
              after);
    CHECK(initial == 8 && after == 8);
    peerapi_reconfig(NULL, NULL);
    return 0;
}
