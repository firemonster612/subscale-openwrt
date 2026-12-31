/* A node can manage shares only when control grants its sharing capability. */
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "ipn/ipn_drive.h"
#include "netmap/netmap.h"
#include <stdint.h>

int main(void)
{
    static struct netmap map;
    static uint8_t arena[16384];
    static const char access[] = "{\"Node\":{\"ID\":1,\"CapMap\":{\"drive:access\":[]}}}";
    static const char share[] = "{\"Node\":{\"ID\":1,\"CapMap\":{\"drive:share\":[]}}}";
    CHECK(!ipn_drive_sharing_enabled(NULL));
    netmap_fixture(&map, arena, sizeof arena, access, sizeof access - 1);
    CHECK(!ipn_drive_sharing_enabled(&map));
    netmap_apply(&map, share, sizeof share - 1);
    CHECK(ipn_drive_sharing_enabled(&map));
    return 0;
}
