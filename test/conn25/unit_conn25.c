/* Exercise installed conn25 configuration through its public state view. */
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "base/lit.h"
#include "conn25/conn25.h"
#include "proto/json_write.h"
#include <string.h>

static struct netmap map;
static unsigned char arena[32 * 1024];

static void expect_state(const char *want)
{
    char text[1024];
    struct json_w w;
    json_w_init(&w, text, sizeof text);
    conn25_state(&w);
    CHECK(!w.overflow && w.len == strlen(want) && !memcmp(text, want, w.len));
}

int main(void)
{
    const char *inactive = "{\"configured\":false}";
    const char *active = "{\"configured\":true,\"client\":{\"ipPoolStats\":{"
                         "\"ipv4MagicIPsInUse\":0,\"ipv4MagicIPsCapacity\":0,"
                         "\"ipv6MagicIPsInUse\":0,\"ipv6MagicIPsCapacity\":0,"
                         "\"ipv4TransitIPsInUse\":0,\"ipv4TransitIPsCapacity\":5,"
                         "\"ipv6TransitIPsInUse\":0,\"ipv6TransitIPsCapacity\":2}}}";
    netmap_init(&map, arena, sizeof arena);
    netmap_apply(&map, LIT("{\"Node\":{\"ID\":1}}"));
    conn25_reconfig(&map);
    conn25_reset();
    expect_state(inactive);
    netmap_apply(&map,
                 LIT("{\"Node\":{\"ID\":1,\"CapMap\":{"
                     "\"tailscale.com/app-connectors-experimental\":[{\"name\":\"app\"}],"
                     "\"tailscale.com/app-connectors-experimental-ippools\":[{"
                     "\"v4TransitIPPool\":[\"198.18.0.3-198.18.0.5\",\"198.18.0.1-198.18.0.4\"],"
                     "\"v6TransitIPPool\":[\"fd00::ffff-fd00::1:0\"]}]}}}"));
    conn25_reconfig(&map);
    expect_state(active);
    netmap_apply(&map,
                 LIT("{\"Node\":{\"ID\":1,\"CapMap\":{"
                     "\"tailscale.com/app-connectors-experimental\":[{\"name\":\"app\"}],"
                     "\"tailscale.com/app-connectors-experimental-ippools\":[{"
                     "\"v4TransitIPPool\":[\"198.18.0.5-198.18.0.1\"]}]}}}"));
    conn25_reconfig(&map);
    expect_state(active);
    netmap_apply(&map,
                 LIT("{\"Node\":{\"ID\":1,\"CapMap\":{"
                     "\"tailscale.com/app-connectors-experimental\":[]}}}"));
    conn25_reconfig(&map);
    expect_state(inactive);
    conn25_reset();
    return 0;
}
