/* Standalone reports complete asynchronously even when a map has no probe targets. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/loop_drive.h"
#include "base/loop.h"
#include "magic/magicsock.h"
#include "magic/netcheck.h"
#include "netmap/netmap.h"
#include <stdint.h>
#include <stdlib.h>
#include <sys/socket.h>

static unsigned reports;
static struct netmap map;
static uint8_t memory[4096];
static void report(const struct netcheck_result *result, void *ctx)
{
    (void)ctx;
    CHECK(!result->nprobes);
    CHECK(!result->global[0].family && !result->global[1].family);
    reports++;
    loop_stop();
}
int main(void)
{
    const struct netcheck_probe probes[] = {
        {.region = 1, .to = {.family = AF_INET}, .latency_us = 100},
        {.region = 1, .to = {.family = AF_INET6}, .latency_us = 90},
        {.region = 2, .to = {.family = AF_INET}}};
    const struct netcheck_result result = {.probes = probes, .nprobes = 3};
    CHECK(magic_netcheck_latency(&result, 1, 0) == 90);
    CHECK(magic_netcheck_latency(&result, 1, AF_INET) == 100);
    CHECK(!magic_netcheck_latency(&result, 2, 0));
    CHECK(!setenv("TS_DISABLE_PORTMAPPER", "1", 1));
    CHECK(!loop_init());
    netmap_init(&map, memory, sizeof memory);
    magic_check_start(&map, MAGIC_CHECK_FULL, report, NULL, NULL);
    CHECK(!reports);
    loop_drive_run(100);
    CHECK(reports == 1);
    magic_close();
    return 0;
}
