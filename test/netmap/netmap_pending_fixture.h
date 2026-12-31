/* Two netmaps with their own arenas and one published response each, for tests of the
 * rule that one response parses at a time. */
#ifndef SUBSCALE_TEST_NETMAP_PENDING_FIXTURE_H
#define SUBSCALE_TEST_NETMAP_PENDING_FIXTURE_H
#include "../support/check.h"
#include "netmap/netmap.h"
#include <string.h>

static uint8_t netmap_pending_arenas[2][16384];
static struct netmap netmap_pending_a, netmap_pending_b;

static int netmap_pending_feed(struct netmap *m, const char *json)
{
    return netmap_feed(m, (const uint8_t *)json, strlen(json));
}
static int netmap_pending_apply(struct netmap *m, const char *json)
{
    int rc = netmap_pending_feed(m, json);
    return rc ? rc : netmap_end(m);
}
static const char *netmap_pending_domain(const struct netmap *m)
{
    return netmap_string(m, netmap_state(m)->domain);
}
static void netmap_pending_start(void)
{
    netmap_init(&netmap_pending_a, netmap_pending_arenas[0], sizeof netmap_pending_arenas[0]);
    netmap_init(&netmap_pending_b, netmap_pending_arenas[1], sizeof netmap_pending_arenas[1]);
    CHECK(netmap_pending_apply(&netmap_pending_a, "{\"Domain\":\"a0\"}") == 1);
    CHECK(netmap_pending_apply(&netmap_pending_b, "{\"Domain\":\"b0\"}") == 1);
}
#endif
