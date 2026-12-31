/* The netcheck probe plan. A full round tries each region's nodes in turn, three times
 * 100 ms apart, Avoid regions included. An incremental one tries the two fastest regions
 * of the last report twice and home four times, spaced by 120% of their last latency.
 * A node listed by HostName alone is resolved. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "magic/magic_net_internal.h"
#include "magic/magicsock.h"
#include "magic/netcheck.h"
#include "netmap/netmap.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

static struct netmap nm;
static uint8_t arena[8192];
static struct netcheck_probe probes[NETCHECK_PROBES];

static const char map[] =
    "{\"Node\":{\"ID\":1},\"DERPMap\":{\"Regions\":{"
    "\"1\":{\"RegionID\":1,\"Nodes\":[{\"Name\":\"1a\",\"RegionID\":1,\"IPv4\":\"192.0.2.1\"},"
    "{\"Name\":\"1b\",\"RegionID\":1,\"IPv4\":\"192.0.2.2\",\"STUNPort\":3479}]},"
    "\"2\":{\"RegionID\":2,\"Nodes\":[{\"Name\":\"2a\",\"RegionID\":2,"
    "\"HostName\":\"stun.example\",\"IPv6\":\"none\"}]},"
    "\"3\":{\"RegionID\":3,\"NoMeasureNoHome\":true,\"Nodes\":[{\"Name\":\"3a\",\"RegionID\":3,"
    "\"IPv4\":\"192.0.2.3\"}]},"
    "\"4\":{\"RegionID\":4,\"Avoid\":true,\"Nodes\":[{\"Name\":\"4a\",\"RegionID\":4,"
    "\"IPv4\":\"192.0.2.4\"}]}}}}";

struct want {
    uint16_t region;
    uint8_t node;
    uint16_t at_ms;
};
static void expect(enum magic_check_round round, uint16_t home, const struct want *want,
                   size_t count)
{
    CHECK(magic_check_plan(&nm, round, home, probes) == count);
    for (size_t i = 0; i < count; i++)
        CHECK(probes[i].region == want[i].region && probes[i].node == want[i].node &&
              probes[i].at_ms == want[i].at_ms && probes[i].to.family == AF_INET);
}

static void full_test(void)
{
    static const struct want full[] = {{1, 0, 0}, {1, 1, 100}, {1, 0, 200},
                                       {2, 0, 0}, {2, 0, 100}, {2, 0, 200},
                                       {4, 0, 0}, {4, 0, 100}, {4, 0, 200}};
    expect(MAGIC_CHECK_FULL, 0, full, sizeof full / sizeof full[0]);
    const char *host = NULL;
    CHECK(!magic_check_target(&nm, &probes[1], &host) && !host);
    char text[NETADDR_PORT_TEXT_MAX];
    netaddr_format_port(&probes[1].to, text, sizeof text);
    CHECK(!strcmp(text, "192.0.2.2:3479"));
    CHECK(magic_check_target(&nm, &probes[3], &host) == 1 && !strcmp(host, "stun.example"));
    CHECK(probes[3].to.family == AF_INET && probes[3].to.port == 3478);
    /* Without a last report, an incremental round plans a full one. */
    expect(MAGIC_CHECK_INCREMENTAL, 0, full, sizeof full / sizeof full[0]);
}

static void incremental_test(void)
{
    const struct netcheck_probe last[] = {
        {.region = 1, .latency_us = 50000, .mapped = {.family = AF_INET}},
        {.region = 2, .latency_us = 100000, .mapped = {.family = AF_INET}},
        {.region = 4, .latency_us = 20000, .mapped = {.family = AF_INET}}};
    magic_netcheck_history(&(const struct netcheck_result){.probes = last, .nprobes = 3});
    /* Avoid region 4 is left out; home 2 gets four tries, 120 ms apart plus 50 ms each
     * from the third. */
    static const struct want home[] = {{1, 0, 0},   {1, 1, 60},  {2, 0, 0},
                                       {2, 0, 120}, {2, 0, 340}, {2, 0, 510}};
    expect(MAGIC_CHECK_INCREMENTAL, 2, home, sizeof home / sizeof home[0]);
    static const struct want no_home[] = {{1, 0, 0}, {1, 1, 60}, {2, 0, 0}, {2, 0, 120}};
    expect(MAGIC_CHECK_INCREMENTAL, 0, no_home, sizeof no_home / sizeof no_home[0]);
}

int main(void)
{
    CHECK(!loop_init());
    struct netaddr v4;
    CHECK(!netaddr_parse(&v4, "127.0.0.1"));
    CHECK(!magic_check_bind(&v4, 0));
    netmap_fixture(&nm, arena, sizeof arena, map, sizeof map - 1);
    full_test();
    incremental_test();
    magic_close();
    return 0;
}
