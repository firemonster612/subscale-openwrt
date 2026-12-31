/* Routecheck selects routers sharing a prefix and snapshots their report fields. */
#include "../support/check.h"
#include "netmap/netmap.h"
#include "netmap/netmap_routecheck.h"
#include <stdint.h>
#include <string.h>

static void candidates(void)
{
    struct netmap map;
    static uint8_t arena[16384];
    const char *json =
        "{\"Node\":{\"ID\":1,\"Addresses\":[\"fd7a:115c:a1e0::1/128\"],"
        "\"CapMap\":{\"client-side-reachability\":[],\"client-side-reachability-routecheck\":[]}},"
        "\"Peers\":["
        "{\"ID\":2,\"Name\":\"router2.\",\"Addresses\":[\"100.64.0.2/32\",\"fd7a:115c:a1e0::2/"
        "128\"],"
        "\"AllowedIPs\":[\"100.64.0.2/32\",\"fd7a:115c:a1e0::2/128\",\"192.0.2.0/24\",\"::/0\"]},"
        "{\"ID\":3,\"Name\":\"router3.\",\"Addresses\":[\"100.64.0.3/32\",\"fd7a:115c:a1e0::3/"
        "128\"],"
        "\"AllowedIPs\":[\"fd7a:115c:a1e0::3/128\",\"192.0.2.0/24\"],\"IsWireGuardOnly\":true,"
        "\"Hostinfo\":{\"Location\":{\"Priority\":50}}},"
        "{\"ID\":4,\"Addresses\":[\"fd7a:115c:a1e0::4/128\"],"
        "\"AllowedIPs\":[\"fd7a:115c:a1e0::4/128\",\"192.0.2.0/25\"]},"
        "{\"ID\":5,\"Addresses\":[\"100.64.0.5/32\"],"
        "\"AllowedIPs\":[\"100.64.0.5/32\",\"192.0.2.0/24\"]}]}";
    netmap_init(&map, arena, sizeof arena);
    CHECK_INT(netmap_feed(&map, (const uint8_t *)json, strlen(json)), 0);
    CHECK_INT(netmap_end(&map), 1);
    CHECK(netmap_routecheck_enabled(&map));

    struct routecheck_snapshot snapshot = {0};
    CHECK_INT(netmap_routecheck_snapshot(&map, &snapshot), 0);
    const struct routecheck_peer *head = snapshot.head;
    CHECK(head && head->next && !head->next->next);
    CHECK_INT(head->id, 3);
    CHECK(head->wireguard_only);
    CHECK_INT(head->next->id, 2);
    const char *expected = "{\"id\":2,\"name\":\"router2.\",\"addr\":\"fd7a:115c:a1e0::2\","
                           "\"routes\":[\"192.0.2.0/24\",\"::/0\"]}";
    CHECK_INT(head->next->len, strlen(expected));
    CHECK(!memcmp(head->next->json, expected, head->next->len));

    netmap_routecheck_release(&snapshot);
}

int main(void)
{
    CHECK(!netmap_routecheck_enabled(NULL));
    candidates();
}
