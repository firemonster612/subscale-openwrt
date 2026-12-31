/* Exit-node suggestions use recent latency, location priority, and the previous choice. */
#include "../support/check.h"
#include "netmap/exit_node.h"
#include <string.h>

static uint32_t latency(uint16_t region)
{
    return region == 1 ? 20000 : region == 2 ? 10000 : 0;
}
static uint32_t first(uint32_t bound)
{
    return bound - 1;
}
static int allow_slow(const char *id)
{
    return !strcmp(id, "slow");
}

int main(void)
{
    static struct netmap m;
    static uint8_t arena[16384];
    const char *map =
        "{\"DERPMap\":{\"Regions\":{\"1\":{\"RegionID\":1}}},"
        "\"Peers\":[{\"ID\":1,\"StableID\":\"slow\",\"HomeDERP\":1,\"Online\":true,"
        "\"AllowedIPs\":[\"0.0.0.0/0\",\"::/0\"],\"CapMap\":{\"suggest-exit-node\":[]}},"
        "{\"ID\":2,\"StableID\":\"fast\",\"HomeDERP\":2,\"Online\":true,"
        "\"AllowedIPs\":[\"0.0.0.0/0\",\"::/0\"],\"CapMap\":{\"suggest-exit-node\":[]}}]}";
    netmap_init(&m, arena, sizeof arena);
    CHECK(netmap_feed(&m, (const uint8_t *)map, strlen(map)) == 0);
    CHECK(netmap_end(&m) == 1);
    struct exit_suggest s = {
        .preferred = 1, .previous = "slow", .latency = latency, .random = first};
    const char *error;
    const struct nm_node *n = exit_node_suggest(&m, &s, &error);
    CHECK(!error);
    CHECK(n && !strcmp(netmap_string(&m, n->stable_id), "fast"));
    s.allowed = allow_slow;
    n = exit_node_suggest(&m, &s, &error);
    CHECK(!error && n && !strcmp(netmap_string(&m, n->stable_id), "slow"));
    s.allowed = NULL;
    const char *geo =
        "{\"Peers\":[{\"ID\":1,\"StableID\":\"low\",\"Online\":true,"
        "\"Hostinfo\":{\"Location\":{\"Latitude\":0,\"Longitude\":0,\"Priority\":1}},"
        "\"AllowedIPs\":[\"0.0.0.0/0\",\"::/0\"],\"CapMap\":{\"suggest-exit-node\":[]}},"
        "{\"ID\":2,\"StableID\":\"high\",\"Online\":true,"
        "\"Hostinfo\":{\"Location\":{\"Latitude\":0,\"Longitude\":0,\"Priority\":10}},"
        "\"AllowedIPs\":[\"0.0.0.0/0\",\"::/0\"],\"CapMap\":{\"suggest-exit-node\":[]}}]}";
    CHECK(netmap_feed(&m, (const uint8_t *)geo, strlen(geo)) == 0);
    CHECK(netmap_end(&m) == 1);
    s.previous = "low";
    n = exit_node_suggest(&m, &s, &error);
    CHECK(!error);
    CHECK(n && !strcmp(netmap_string(&m, n->stable_id), "high"));
    return 0;
}
