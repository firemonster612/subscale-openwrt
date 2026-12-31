/* The map stream: length-prefixed, optionally zstd-compressed MapResponse frames decoded
 * into the netmap, the frame in progress and the netmap's peer filter. Protocol behavior ported from Tailscale control/controlclient.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _POSIX_C_SOURCE 200809L
#include "base/bytes.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/pages.h"
#include "control/control.h"
#include "control/control_internal.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "logtail/logtail.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "netmap/netmap_limit.h"
#include "proto/zstd_stream.h"
#include <stdint.h>
#include <string.h>
#include <time.h>

/* The largest zstd window a map may need; a bigger one turns compression off. */
enum {
    CONTROL_WINDOW_CAP = 256 * 1024
};
/* The map stream and the netmap it decodes into. The frame being received: its 4-byte length
 * prefix, the bytes still to come and the JSON decoded so far. For the client's life, from
 * control_start: the bound the last rejected map exceeded, until a map commits; and whether
 * the server's zstd window was too big, so maps come uncompressed. */
static struct {
    struct netmap map;
    struct loop_timer idle;
    uint8_t prefix[4];
    size_t prefix_n, decoded;
    uint32_t remaining;
    int uncompressed;
    uint8_t frame_open, seen_map;
    struct zstd_stream z;
} control_map_stream;

static void discard_idle_bank(struct loop_timer *timer)
{
    (void)timer;
    netmap_discard_inactive(&control_map_stream.map);
}
static void finish_frame(void)
{
    if (!control_map_stream.frame_open)
        return;
    control_map_stream.frame_open = 0;
    if (UTS_HAS_C2N)
        control_ping_resume();
    control_map_stream.idle.cb = discard_idle_bank;
    loop_timer_set(&control_map_stream.idle, PAGES_DISCARD_IDLE_MS);
}

void control_map_start(void)
{
    health_clear(HEALTH_MAP_LIMIT);
    control_map_stream.uncompressed = 0;
}
void control_map_stop(void)
{
    loop_timer_stop(&control_map_stream.idle);
    control_map_stream.frame_open = 0;
}
int control_map_parsing(void)
{
    return control_map_stream.frame_open;
}
const struct netmap *control_netmap(void)
{
    return &control_map_stream.map;
}
void control_map_init(void *mem, size_t len)
{
    control_map_stop();
    netmap_init(&control_map_stream.map, mem, len);
}
struct netmap_changes control_map_changes(void)
{
    return netmap_take_changes(&control_map_stream.map);
}
void control_map_poll_started(void)
{
    control_map_stream.seen_map = 0;
    netmap_reset(&control_map_stream.map);
}
int control_maps_compressed(void)
{
    return !control_map_stream.uncompressed;
}

static int map_json(void *ctx, const uint8_t *p, size_t n)
{
    (void)ctx;
    if (n > NETMAP_JSON_BYTES_MAX - control_map_stream.decoded)
        return -1;
    control_map_stream.decoded += n;
    return netmap_feed(&control_map_stream.map, p, n);
}

static void frame_begin(int compressed, int64_t seconds, uint32_t nanoseconds)
{
    loop_timer_stop(&control_map_stream.idle);
    control_map_stream.frame_open = 1;
    control_map_stream.decoded = 0;
    if (compressed)
        zstd_stream_init(&control_map_stream.z, CONTROL_WINDOW_CAP);
    netmap_set_time(&control_map_stream.map, seconds, nanoseconds);
}

static int frame_feed(int compressed, const uint8_t *data, size_t len)
{
    return compressed ? zstd_stream_feed(&control_map_stream.z, data, len, map_json, NULL)
                      : map_json(NULL, data, len);
}

static int frame_end(void)
{
    zstd_stream_close(&control_map_stream.z);
    int rc = netmap_end(&control_map_stream.map);
    finish_frame();
    return rc;
}

#ifndef UTS_OMIT_CACHENETMAP
const struct netmap *control_load_cached_map(control_cache_source *read, void *ctx)
{
    netmap_reset(&control_map_stream.map);
    netmap_set_replaying(&control_map_stream.map, 1);
    frame_begin(0, 0, 0);
    int loaded = read(ctx, map_json, NULL) ? -1 : frame_end();
    netmap_set_replaying(&control_map_stream.map, 0);
    if (loaded == 1)
        return &control_map_stream.map;
    netmap_clear(&control_map_stream.map);
    netmap_reset(&control_map_stream.map);
    finish_frame();
    return NULL;
}
#endif

/* A map the netmap rejected. An update too big to stage beside the current map gets the
 * usual backoff, since a fresh session's full map stages nothing beside it. Past a hard limit
 * the same map would come back, so name the limit and wait the longest backoff. */
static void map_failed(const char *why)
{
    const char *bound;
    enum netmap_limit limit = netmap_limit_exceeded(&control_map_stream.map, &bound);
    if (limit == NETMAP_LIMIT_UPDATE)
        why = "map update does not fit beside the current network map; fetching a full map";
    if (limit == NETMAP_LIMIT_PEERS || limit == NETMAP_LIMIT_MEMORY) {
        health_set(HEALTH_MAP_LIMIT, bound);
        why = control_problem_message();
        fmt(control_problem_message(), CONTROL_PROBLEM_MAX,
            "map response exceeds this client's limit on %s", bound);
        control_backoff_saturate();
    }
    control_problem(why);
}

static void count_response(int committed)
{
    metric_inc(MAP_RESPONSE);
    struct netmap_ping ping;
    if (netmap_ping(&control_map_stream.map, &ping))
        metric_inc(MAP_RESPONSE_PING);
    if (!committed) {
        metric_inc(MAP_KEEPALIVE);
        return;
    }
    metric_inc(MAP_RESPONSE_MAP);
    if (control_map_stream.seen_map)
        metric_inc(MAP_RESPONSE_DELTA);
    control_map_stream.seen_map = 1;
}

void control_map_data(const uint8_t *p, size_t n)
{
    while (n && !control_failure()) {
        if (control_map_stream.prefix_n < 4) {
            size_t take = 4 - control_map_stream.prefix_n;
            if (take > n)
                take = n;
            memcpy(control_map_stream.prefix + control_map_stream.prefix_n, p, take);
            control_map_stream.prefix_n += take;
            p += take;
            n -= take;
            if (control_map_stream.prefix_n < 4)
                continue;
            control_map_stream.remaining = le32(control_map_stream.prefix);
            if (!control_map_stream.remaining ||
                control_map_stream.remaining > CONTROL_MAP_FRAME_MAX) {
                control_problem("invalid map response length");
                return;
            }
            struct timespec now = loop_wall_clock();
            frame_begin(!control_map_stream.uncompressed, now.tv_sec, (uint32_t)now.tv_nsec);
        }
        if (!n)
            break; /* a read ending right after the prefix: json_feed treats 0 bytes as EOF */
        size_t take = control_map_stream.remaining;
        if (take > n)
            take = n;
        int rc = frame_feed(!control_map_stream.uncompressed, p, take);
        if (rc == ZSTD_STREAM_EWINDOW && !control_map_stream.uncompressed) {
            control_map_stream.uncompressed = 1;
            control_problem("map zstd window exceeds 256 KiB; retrying without compression");
            return;
        }
        if (rc < 0) {
            map_failed(control_map_stream.uncompressed ? "invalid map response"
                                                       : "invalid compressed map response");
            return;
        }
        p += take;
        n -= take;
        control_map_stream.remaining -= (uint32_t)take;
        if (control_map_stream.remaining)
            continue;
        if (!control_map_stream.uncompressed && rc != ZSTD_STREAM_DONE) {
            control_problem("truncated zstd map response");
            return;
        }
        int committed = frame_end();
        if (committed == NETMAP_NO_NODE) {
            control_problem("initial MapResponse lacked node");
            return;
        }
        if (committed < 0) {
            map_failed("invalid map response");
            return;
        }
        count_response(committed);
        control_map_poll_received(); /* GotStreamedMapResponse includes KeepAlive. */
        control_map_stream.prefix_n = 0;
        control_watchdog_set(CONTROL_WATCHDOG_MS);
        control_ping_take();
        /* KeepAlive does not publish a netmap and has no application ACK. */
        if (!committed)
            continue;
        if (netmap_disable_logtail(&control_map_stream.map))
            logtail_disable();
        control_backoff_reset();
        health_clear(HEALTH_MAP_LIMIT); /* until a map commits */
        control_report_map();
    }
}

void control_map_disconnected(void)
{
    control_map_poll_ended();
    zstd_stream_close(&control_map_stream.z);
    control_map_stream.prefix_n = control_map_stream.remaining = 0;
    /* A canceled/checksum-failed frame must never commit staged JSON. */
    netmap_abort(&control_map_stream.map);
    finish_frame();
}
void control_set_peer_filter(netmap_filter_fn *f)
{
    netmap_set_filter(&control_map_stream.map, f);
}
void control_refilter(void)
{
    if (control_running())
        netmap_refilter(&control_map_stream.map);
}
