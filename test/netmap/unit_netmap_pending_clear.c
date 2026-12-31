/* netmap_clear, the network map cache's re-init of a map, drops a parse left open, so the
 * next map can parse. */
#include "base/fmt.h"
#include "netmap_pending_fixture.h"

int main(void)
{
    netmap_pending_start();
    CHECK(netmap_pending_feed(&netmap_pending_b, "{\"Domain\":") == 0);
    CHECK(netmap_pending_feed(&netmap_pending_a, "{}") == NETMAP_BUSY);
    netmap_clear(&netmap_pending_b);
    CHECK(netmap_pending_apply(&netmap_pending_a, "{\"Domain\":\"a1\"}") == 1 &&
          !strcmp(netmap_pending_domain(&netmap_pending_a), "a1"));
    return 0;
}
