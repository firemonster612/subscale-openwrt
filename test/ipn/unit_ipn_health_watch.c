/* Verify the registry through the same serializers status, c2n and the IPN bus use. */
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "../support/loop_drive.h"
#include "../support/wrap.h"
#include "base/feature.h"
#include "base/lit.h"
#include "base/loop.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "ipn/ipn.h"
#include "ipn/ipn_health_watch.h"
#include "proto/json_write.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

static time_t wall;
static unsigned health_sent;

struct timespec __wrap_loop_wall_clock(void)
{
    return (struct timespec){.tv_sec = wall};
}
WRAP_STUB(loop_wall_clock);

static void count_health(const struct ipn_notify *n)
{
    health_sent += n->health;
}

static const char *snapshot_actions(const struct netmap *map, int actions)
{
    static char out[4096];
    struct json_w w;
    json_w_init(&w, out, sizeof out - 1);
    ipn_health_snapshot_json(&w, map, actions);
    CHECK(!w.overflow);
    out[w.len] = 0;
    return out;
}

static const char *snapshot(const struct netmap *map)
{
    return snapshot_actions(map, 1);
}

static const char *status_snapshot(const struct netmap *map)
{
    static char status[512];
    struct json_w w;
    json_w_init(&w, status, sizeof status - 1);
    json_arr(&w);
    ipn_health_status_json(&w, map);
    json_arr_end(&w);
    CHECK(!w.overflow);
    status[w.len] = 0;
    return status;
}

static void serializers(void)
{
    health_set(HEALTH_STOPPED, "NoState");
    CHECK_STR(status_snapshot(NULL), "[\"Tailscale is stopped.\"]");
    char lines[64];
    CHECK_INT(ipn_health_lines(lines, sizeof lines), 1);
    CHECK_STR(lines, "Tailscale is stopped.");

    CHECK_STR(snapshot(NULL),
              "{\"Warnings\":{\"wantrunning-false\":{"
              "\"WarnableCode\":\"wantrunning-false\",\"Severity\":\"low\","
              "\"Title\":\"Tailscale off\",\"Text\":\"Tailscale is stopped.\","
              "\"BrokenSince\":\"1970-01-01T00:00:00Z\",\"Args\":{\"State\":\"NoState\"},"
              "\"DependsOn\":[\"warming-up\"],"
              "\"ETag\":\"511c9fb1941fc3116d16c993ae3a65e277466318a7395397159fe36cdf9fdeb8\"}}}");
}

/* The bus hears each change once, from the loop; a new watch first flushes a pending one. */
static void bus(void)
{
    unsigned before = health_sent;
    ipn_health_watch_open();
    CHECK_INT(health_sent, before + 1);
    loop_drive(1);
    CHECK_INT(health_sent, before + 1);

    wall = 1;
    health_set(HEALTH_STOPPED, "Stopped");
    CHECK(strstr(snapshot(NULL), "\"BrokenSince\":\"1970-01-01T00:00:00Z\""));
    CHECK(strstr(snapshot(NULL),
                 "\"ETag\":\"4205f6c0816786402041f00cd2535c4ea85f0e8a581b3904ef5e330155808ff9\""));
    loop_drive(1);
    CHECK_INT(health_sent, before + 2);

    health_clear(HEALTH_STOPPED);
    CHECK_STR(snapshot(NULL), "{\"Warnings\":null}");
    health_set(HEALTH_STOPPED, "Stopped");
    CHECK(strstr(snapshot(NULL), "\"BrokenSince\":\"1970-01-01T00:00:01Z\""));
    loop_drive(1);
    CHECK_INT(health_sent, before + 3);
}

/* DependsOn lists the row's dependencies by id, then warming-up. */
static void depends_on(void)
{
    health_clear(HEALTH_STOPPED);
    health_set_args(HEALTH_DERP_ERROR, (const char *const[]){"1", "permission denied"});
    CHECK(strstr(snapshot(NULL),
                 "\"Args\":{\"derp-region-id\":\"1\",\"error\":\"permission denied\"},"
                 "\"DependsOn\":[\"network-status\",\"warming-up\"]"));
    health_clear(HEALTH_DERP_ERROR);
    health_set(HEALTH_MAP_POLL, NULL);
    CHECK_STR(snapshot(NULL), "{\"Warnings\":null}");
}

static void control_messages(void)
{
    static struct netmap map;
    static uint8_t arena[4096];
    netmap_fixture(
        &map, arena, sizeof arena,
        LIT("{\"Node\":{\"ID\":1},\"Health\":[\"legacy\",\"legacy\"],\"DisplayMessages\":{"
            "\"other\":{\"Text\":\"Other\",\"PrimaryAction\":{\"URL\":\"https://example.com\"}},"
            "\"notice\":{\"Severity\":\"high\",\"Title\":\"Notice\",\"Text\":\"Details\","
            "\"ImpactsConnectivity\":true,\"PrimaryAction\":{"
            "\"Label\":\"Help\",\"URL\":\"https://tailscale.com/help\"}}}}"));
    CHECK_STR(snapshot(&map),
              "{\"Warnings\":{\"control-health.notice\":{"
              "\"WarnableCode\":\"control-health.notice\",\"Severity\":\"high\","
              "\"Title\":\"Notice\",\"Text\":\"Details\",\"ImpactsConnectivity\":true,"
              "\"PrimaryAction\":{\"URL\":\"https://tailscale.com/help\",\"Label\":\"Help\"},"
              "\"ETag\":\"7be19dbadb5937dac3879eefe886667f8da1ff52f5da6a7f296370e24dca74f4\"},"
              "\"control-health.other\":{\"WarnableCode\":\"control-health.other\","
              "\"Severity\":\"medium\",\"Title\":\"\",\"Text\":\"Other\","
              "\"ETag\":\"6c162064f61070996d6c9c7d0e5cef325ec7ca2313f7e2bd1a04a0caef6837e8\"}}}");
    CHECK_STR(status_snapshot(&map),
              "[\"Notice: Details Help: https://tailscale.com/help\",\"Other\"]");
    const char *legacy = snapshot_actions(&map, 0);
    CHECK(strstr(legacy, "\"Text\":\"Details Help: https://tailscale.com/help\""));
    CHECK(!strstr(legacy, "PrimaryAction"));
    CHECK(strstr(legacy, "7be19dbadb5937dac3879eefe886667f8da1ff52f5da6a7f296370e24dca74f4"));
    unsigned before = health_sent;
    ipn_health_control_changed(&map);
    ipn_health_watch_open();
    CHECK_INT(health_sent, before + 1);
    netmap_apply(&map, LIT("{\"DisplayMessages\":null}"));
    CHECK_STR(status_snapshot(&map),
              "[\"Notice: Details Help: https://tailscale.com/help\",\"Other\"]");
    ipn_health_control_changed(&map);
    ipn_health_watch_open();
    CHECK_INT(health_sent, before + 1);
    netmap_apply(&map, LIT("{\"DisplayMessages\":{\"other\":null,\"z\":{\"Title\":\"First\"}}}"));
    CHECK_STR(status_snapshot(&map),
              "[\"First.\",\"Notice: Details Help: https://tailscale.com/help\"]");
    netmap_apply(&map, LIT("{\"DisplayMessages\":{\"*\":null}}"));
    CHECK_STR(status_snapshot(&map),
              "[\"Coordination server reports an issue: The coordination server is reporting "
              "a health issue: legacy\"]");
    netmap_apply(&map, LIT("{\"Health\":[]}"));
    CHECK_STR(status_snapshot(&map), "[]");
    CHECK_STR(snapshot(&map), "{\"Warnings\":null}");
    ipn_health_control_changed(&map);
    ipn_health_watch_open();
    CHECK_INT(health_sent, before + 2);
}

/* The rendered text is sorted by decoded bytes, and equal messages both appear. */
static void control_status_order(void)
{
    static struct netmap map;
    static uint8_t arena[4096];
    netmap_fixture(&map, arena, sizeof arena,
                   LIT("{\"Node\":{\"ID\":1},\"DisplayMessages\":{"
                       "\"other\":{\"Text\":\"A\"},\"html\":{\"Text\":\"<\"},"
                       "\"again\":{\"Text\":\"A\"},\"nul\":{\"Text\":\"\\u0000\"},"
                       "\"separator\":{\"Text\":\"\\u2028\"}}}"));
    CHECK_STR(status_snapshot(&map), "[\"\\u0000\",\"\\u003c\",\"A\",\"A\",\"\\u2028\"]");
}

int main(void)
{
    static const struct ipn_cb cb = {.notify = count_health};
    CHECK(loop_init() == 0 && ipn_init("mem:", -1, &cb) == 0);
    serializers();
    bus();
    depends_on();
    control_messages();
    control_status_order();
    return 0;
}
