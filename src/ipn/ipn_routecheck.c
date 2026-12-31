/* Refresh reachability reports on router changes, network rebinds and explicit requests.
 * After Tailscale net/routecheck and feature/routecheck.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "ipn/ipn_routecheck.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netlink.h"
#include "engine/engine.h"
#include "ipn/ipn.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "netmap/netmap_routecheck.h"
#include "os/netmon.h"
#include "proto/json_write.h"
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#define ROUTECHECK_FORCE_ENV "TS_DEBUG_FORCE_CLIENT_SIDE_REACHABILITY_ROUTECHECK"

struct routecheck_ping {
    struct loop_timer timer;
    struct routecheck_peer *peer;
};

static struct {
    struct loop_timer advance;
    struct routecheck_snapshot report, working;
    struct ipn_routecheck_request *requests;
    struct routecheck_peer *next_peer;
    struct routecheck_ping pings[ROUTECHECK_PARALLEL];
    struct timespec done;
    int64_t self;
    uint64_t routers, timeout_ms;
    unsigned readers;
    int force;
    bool disabled, enabled, refresh, bootstrapped, running, background, has_report;
} routecheck;

static void kick(uint64_t delay)
{
    loop_timer_set(&routecheck.advance, delay);
}

static void publish_report(struct routecheck_snapshot *snapshot)
{
    netmap_routecheck_release(&routecheck.report);
    routecheck.report = *snapshot;
    routecheck.report.head = NULL;
    for (struct routecheck_peer *p = snapshot->head, *next; p; p = next) {
        next = p->next;
        if (!p->reachable)
            continue;
        struct routecheck_peer **at = &routecheck.report.head;
        while (*at && (*at)->id < p->id)
            at = &(*at)->next;
        p->next = *at;
        *at = p;
    }
    *snapshot = (struct routecheck_snapshot){0};
    if (!routecheck.report.head)
        netmap_routecheck_release(&routecheck.report);
    routecheck.done = loop_wall_clock();
    routecheck.has_report = true;
}

int ipn_routecheck_registered(void)
{
    return !routecheck.disabled;
}

int ipn_routecheck_available(void)
{
    return ipn_routecheck_registered() && routecheck.force != 0;
}

int ipn_routecheck_enabled(void)
{
    return routecheck.enabled;
}

int ipn_routecheck_hold_report(void)
{
    metric_inc(ROUTECHECK_REPORT);
    if (!routecheck.has_report)
        return 0;
    routecheck.readers++;
    return 1;
}

void ipn_routecheck_release_report(void)
{
    if (--routecheck.readers)
        return;
    if (!routecheck.has_report)
        netmap_routecheck_release(&routecheck.report);
    if (routecheck.running || routecheck.refresh || routecheck.requests)
        kick(0);
}

int ipn_routecheck_reachable(int64_t id)
{
    if (!routecheck.enabled || !routecheck.has_report)
        return false;
    const struct routecheck_peer *p = routecheck.report.head;
    while (p && p->id < id)
        p = p->next;
    return p && p->id == id;
}

void ipn_routecheck_report(struct json_w *w)
{
    char done[40];
    fmt_time_local(done, sizeof done, routecheck.done.tv_sec, (uint32_t)routecheck.done.tv_nsec);
    json_obj(w);
    json_key_str(w, "done", done);
    json_key(w, "reachable");
    if (!routecheck.report.head)
        json_null(w);
    else {
        json_arr(w);
        for (const struct routecheck_peer *p = routecheck.report.head; p; p = p->next)
            json_raw(w, p->json, p->len);
        json_arr_end(w);
    }
    json_obj_end(w);
}

static void stop_ping(struct routecheck_ping *ping)
{
    if (!ping->peer)
        return;
    magic_ping_cancel(ping);
    loop_timer_stop(&ping->timer);
    ping->peer = NULL;
}

static void ping_timeout(struct loop_timer *timer)
{
    metric_inc(ROUTECHECK_PING_TIMEOUT);
    stop_ping(container_of(timer, struct routecheck_ping, timer));
    kick(0);
}

static void pong(void *ctx, const struct magic_addr *path, uint64_t latency_us)
{
    (void)path;
    (void)latency_us;
    struct routecheck_ping *ping = ctx;
    metric_inc(ROUTECHECK_PING_REACHABLE);
    ping->peer->reachable = 1;
    ping->peer = NULL;
    loop_timer_stop(&ping->timer);
    kick(0);
}

static void fill_ping(struct routecheck_ping *ping, const struct netmap *map)
{
    if (ping->peer)
        return;
    while (routecheck.next_peer) {
        struct routecheck_peer *p = routecheck.next_peer;
        routecheck.next_peer = p->next;
        if (p->wireguard_only) {
            p->reachable = 1;
            continue;
        }
        metric_inc(ROUTECHECK_PING);
        if (!engine_routecheck_ping(map, &p->addr, pong, ping)) {
            /* The reference counts any non-nil result, including Err. */
            metric_inc(ROUTECHECK_PING_REACHABLE);
            p->reachable = 1;
            continue;
        }
        ping->peer = p;
        if (routecheck.timeout_ms) {
            ping->timer.cb = ping_timeout;
            loop_timer_set(&ping->timer, routecheck.timeout_ms);
            return;
        }
        metric_inc(ROUTECHECK_PING_TIMEOUT);
        stop_ping(ping);
    }
}

static void stop_refresh(void)
{
    for (size_t i = 0; i < ROUTECHECK_PARALLEL; i++) {
        if (routecheck.pings[i].peer)
            metric_inc(ROUTECHECK_PING_ERROR);
        stop_ping(&routecheck.pings[i]);
    }
    netmap_routecheck_release(&routecheck.working);
    routecheck.next_peer = NULL;
    routecheck.running = false;
}

static void bootstrap(const struct netmap *map)
{
    struct routecheck_snapshot peers = {0};
    if (!netmap_routecheck_snapshot(map, &peers)) {
        for (struct routecheck_peer *p = peers.head; p; p = p->next)
            p->reachable = p->online;
        publish_report(&peers);
    }
    netmap_routecheck_release(&peers);
}

static void finish_refresh(const char *error)
{
    stop_refresh();
    struct ipn_routecheck_request **at = &routecheck.requests;
    while (*at) {
        struct ipn_routecheck_request *req = *at;
        if (req->timeout_ms != routecheck.timeout_ms) {
            at = &req->next;
            continue;
        }
        *at = req->next;
        req->done(req, error);
    }
    if (routecheck.refresh || routecheck.requests)
        kick(0);
}

static void start_refresh(const struct netmap *map)
{
    metric_inc(ROUTECHECK_REFRESH);
    routecheck.background = routecheck.refresh && routecheck.enabled;
    routecheck.timeout_ms =
        routecheck.background ? ROUTECHECK_TIMEOUT_MS : routecheck.requests->timeout_ms;
    if (routecheck.background) {
        routecheck.refresh = false;
        if (!routecheck.bootstrapped && !routecheck.readers) {
            bootstrap(map);
            routecheck.bootstrapped = true;
        }
    }
    if (netmap_routecheck_snapshot(map, &routecheck.working)) {
        finish_refresh("error refreshing routers: out of memory");
        return;
    }
    metric_inc(ROUTECHECK_PROBE);
    routecheck.next_peer = routecheck.working.head;
    routecheck.running = true;
}

static void advance(struct loop_timer *timer)
{
    (void)timer;
    const struct netmap *map = ipn_netmap();
    if (!map)
        return;
    if (!routecheck.running) {
        if ((!routecheck.refresh || !routecheck.enabled) && !routecheck.requests)
            return;
        start_refresh(map);
        if (!routecheck.running)
            return;
    }
    bool pending = false;
    for (size_t i = 0; i < ROUTECHECK_PARALLEL; i++) {
        fill_ping(&routecheck.pings[i], map);
        pending |= routecheck.pings[i].peer != NULL;
    }
    if (pending || routecheck.readers)
        return;
    publish_report(&routecheck.working);
    finish_refresh(NULL);
}

void ipn_routecheck_refresh(struct ipn_routecheck_request *req)
{
    struct ipn_routecheck_request **at = &routecheck.requests;
    while (*at)
        at = &(*at)->next;
    req->next = NULL;
    *at = req;
    kick(0);
}

void ipn_routecheck_cancel(struct ipn_routecheck_request *req)
{
    struct ipn_routecheck_request **at = &routecheck.requests;
    while (*at && *at != req)
        at = &(*at)->next;
    if (!*at)
        return;
    *at = req->next;
    if (!routecheck.running || routecheck.background || req->timeout_ms != routecheck.timeout_ms)
        return;
    for (const struct ipn_routecheck_request *r = routecheck.requests; r; r = r->next)
        if (r->timeout_ms == routecheck.timeout_ms)
            return;
    stop_refresh();
    kick(0);
}

static void rebind(const struct netlink_change *change)
{
    if (change->rebind && routecheck.enabled) {
        if (!routecheck.refresh)
            metric_inc(ROUTECHECK_NEEDS_REFRESH);
        routecheck.refresh = true;
        kick(0);
    }
}

void ipn_routecheck_netmap(const struct netmap *map)
{
    const struct nm_node *self = map ? netmap_self(map) : NULL;
    bool enabled = self && ipn_routecheck_available() &&
        (routecheck.force > 0 || netmap_routecheck_enabled(map));
    if (enabled) {
        int64_t id = self->id;
        uint64_t routers = netmap_routecheck_routers(map);
        if (!routecheck.enabled || id != routecheck.self || routers != routecheck.routers) {
            if (!routecheck.refresh)
                metric_inc(ROUTECHECK_NEEDS_REFRESH);
            routecheck.refresh = true;
            routecheck.routers = routers;
            routecheck.self = id;
        }
    }
    routecheck.enabled = enabled;
    if (routecheck.refresh || routecheck.requests)
        kick(0);
}

void ipn_routecheck_reset(void)
{
    stop_refresh();
    loop_timer_stop(&routecheck.advance);
    routecheck.has_report = false;
    if (!routecheck.readers)
        netmap_routecheck_release(&routecheck.report);
    routecheck.enabled = routecheck.refresh = routecheck.bootstrapped = false;
}

void ipn_routecheck_init(void)
{
    ipn_routecheck_reset();
    routecheck.advance.cb = advance;
    routecheck.force = flag_env_opt_bool(ROUTECHECK_FORCE_ENV);
    routecheck.disabled = false;
    const char *list = flag_env_disabled_features();
    char name[FLAG_ENV_FEATURE_NAME_MAX];
    while (flag_env_next_disabled_feature(&list, name))
        if (!strcmp(name, "routecheck"))
            routecheck.disabled = true;
    if (ipn_routecheck_available())
        (void)netmon_watch(rebind);
}

void ipn_routecheck_shutdown(void)
{
    ipn_routecheck_reset();
    routecheck.requests = NULL;
    netmon_unwatch(rebind);
}
