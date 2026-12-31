/* Our advertised endpoints: a netcheck round that only reorders the set uploads
 * nothing, as setEndpoints with endpointSetsEqual, and STUN mappings seen twice are
 * published besides the first, as GetGlobalAddrs. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "magic/magic_net_internal.h"
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

static unsigned uploads;
static struct tailcfg_endpoint last[TAILCFG_MAX_ENDPOINTS];
static size_t nlast;
static void recv_packet(const struct magic_src *src, uint8_t *pkt, size_t n)
{
    (void)src;
    (void)pkt;
    (void)n;
}
static void on_endpoints(const struct tailcfg_endpoint *eps, size_t n)
{
    memcpy(last, eps, n * sizeof *eps);
    nlast = n;
    uploads++;
}
static void on_netinfo(const char *json)
{
    (void)json;
}
/* A round whose STUN probes saw us as 192.0.2.last:41641. */
static void round_from(uint8_t last)
{
    struct netcheck_result r = {
        .global = {{.family = AF_INET, .ip = {192, 0, 2, last}, .port = 41641}}};
    magic_report(&r);
}

static int published(uint8_t last_octet, uint16_t port)
{
    for (size_t i = 0; i < nlast; i++)
        if (last[i].type == TAILCFG_ENDPOINT_STUN && last[i].addr.ip[3] == last_octet &&
            last[i].addr.port == port)
            return 1;
    return 0;
}
/* Regions mapped us to 192.0.2.9 ports 1, 2, 2 and 3: the first and the repeated one go
 * out, the one seen once does not. */
static void repeated_mappings(void)
{
    struct netcheck_probe probes[4] = {{.region = 1}, {.region = 2}, {.region = 3}, {.region = 4}};
    const uint16_t ports[] = {1, 2, 2, 3};
    for (size_t i = 0; i < 4; i++)
        probes[i].mapped =
            (struct netaddr){.family = AF_INET, .ip = {192, 0, 2, 9}, .port = ports[i]};
    struct netcheck_result r = {.probes = probes, .nprobes = 4, .global = {probes[0].mapped}};
    magic_report(&r);
    CHECK(published(9, 1) && published(9, 2) && !published(9, 3));
}

int main(void)
{
    CHECK(!setenv("TS_DISABLE_PORTMAPPER", "1", 1));
    static const struct magic_cb cb = {
        .recv = recv_packet, .endpoints = on_endpoints, .netinfo = on_netinfo};
    CHECK(!loop_init());
    CHECK(!magic_init(0, &cb));
    round_from(1);
    CHECK(uploads == 1);
    /* A second address, the first one cached behind it: a new set. */
    round_from(2);
    CHECK(uploads == 2);
    /* The first address back in front: the same set reordered. */
    round_from(1);
    CHECK(uploads == 2);
    repeated_mappings();
    magic_close();
    return 0;
}
