/* magicsock's DERP connections: the home region plus the regions of peers we
 * send to, reconnecting with backoff and closing idle non-home regions, after
 * Tailscale wgengine/magicsock/derp.go. Go has no cap; this keeps at most
 * DERPCONN_MAX and replaces the least recently written non-home region.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/go_errno.h"
#include "base/key.h"
#include "base/lifecycle.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "base/random.h"
#include "derp/derpconn.h"
#include "magic/magic_debug.h"
#include "magic/magic_derp_internal.h"
#include "magic/magic_derp_region_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include "magic/magic_path.h"
#include "magic/magicsock.h"
#include "metrics/metrics.h"
#include "proto/derp.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum {
    INACTIVE_CLEANUP_MS = 60000,     /* derpInactiveCleanupTime */
    CLEAN_STALE_INTERVAL_MS = 15000, /* derpCleanStaleInterval */
    MAX_BACKOFF_MS = 5000,           /* runDerpReader's backoff limit */
    HEARD_RECORD_MS = 5000,          /* runDerpReader's frameReceiveRecordRate */
    BUSY_WAIT_MS = 10,               /* the next look while a closed connection is busy */
    PONG_WAIT_MS = 3000, /* a pong due after a link change before the region reconnects */
};

/* A release can come from any state, FREE included (a failed ping's drop may already have
 * released the region its reconnect releases), and a drop from any but FREE. */
static const uint16_t region_successors[] = {
    [REGION_FREE] = TO(REGION_DIALING) | TO(REGION_FREE), /* connect_region, or release */
    [REGION_DIALING] = TO(REGION_CONNECTED) | TO(REGION_DIALING) | TO(REGION_FREE),
    [REGION_CONNECTED] = TO(REGION_PINGING) | TO(REGION_DIALING) | TO(REGION_FREE),
    [REGION_PINGING] = TO(REGION_CONNECTED) | TO(REGION_PINGING) | TO(REGION_DIALING) |
        TO(REGION_FREE), /* pong, link change, drop or release */
};
static struct region regions[DERPCONN_MAX];
/* Apart from the regions, so their buffers stay untouched until dialed. */
static struct derpconn conns[DERPCONN_MAX];
static struct loop_timer cleanup;
static unsigned active_reported;
static bool first_dial_done; /* Go's derpStarted closes when the first Connect returns. */
static const struct magic_cb *upcalls;
static uint16_t home; /* the home region, zero for none */
static uint8_t
    home_def[MAGIC_DERP_HASH_SIZE]; /* the home region's definition when it became home */

struct derpconn *magic_derp_conn(struct region *r)
{
    return &conns[r - regions];
}
static void region_enter(struct region *r, enum region_state next)
{
    lifecycle_check(region_successors, r->state, next);
    r->state = (uint8_t)next;
}

static void report_regions(void)
{
    magic_derp_health_refresh();
    unsigned active = 0;
    for (size_t i = 0; i < DERPCONN_MAX; i++)
        active += regions[i].state != REGION_FREE;
    metric_gauge(MAGIC_DERP_CONNS, active);
    if (!first_dial_done || active == active_reported)
        return;
    active_reported = active;
    upcalls->derps(active);
}
static void first_dial_returned(void)
{
    first_dial_done = true;
    report_regions();
}
static void on_client_info_sent(void *ctx)
{
    (void)ctx;
    first_dial_returned();
}
void magic_derp_init(const struct magic_cb *cb)
{
    upcalls = cb;
    first_dial_done = false;
}
static void release(struct region *r)
{
    magic_derp_routes_drop(r->id);
    loop_timer_stop(&r->retry);
    derpconn_close(magic_derp_conn(r));
    magic_derp_stream_drop(&r->large);
    region_enter(r, REGION_FREE);
    magic_derp_health_problem(r->id, NULL, 0);
    r->heard = 0;
    r->pending_len = 0;
    report_regions();
}

/* runDerpReader notes a received frame at most every frameReceiveRecordRate. */
static void heard(struct region *r)
{
    uint64_t now = loop_now();
    if (!r->heard || now - r->heard > HEARD_RECORD_MS) {
        r->heard = now;
        if (r->id == home)
            magic_derp_health_refresh();
    }
}
/* runDerpReader adds the sender's route for every received packet, before reading it. */
static void on_packet(void *ctx, const struct node_public *src, const uint8_t *p, size_t n)
{
    struct region *r = ctx;
    struct magic_src from = {magic_derp_addr(r->id), src, 0};
    magic_derp_route_learn(src, r->id);
    magic_input(&from, p, n);
}
/* An oversized frame, streamed through the region's large. */
static void on_large(void *ctx, const uint8_t *p, size_t n, size_t offset, size_t total)
{
    struct region *r = ctx;
    heard(r);
    magic_derp_stream_feed(&r->large, r->id, p, n, offset, total);
}
static void on_gone(void *ctx, const struct node_public *peer, uint8_t reason)
{
    struct region *r = ctx;
    if (reason == DERP_GONE_NOT_HERE)
        metric_inc(DERP_NOT_HERE);
    else if (reason != DERP_GONE_DISCONNECTED)
        metric_inc(DERP_GONE_UNKNOWN);
    magic_derp_route_forget(peer, r->id);
}
static void schedule_retry(struct region *r)
{
    /* Try every eligible node before delaying a new region dial. */
    r->node_index++;
    if (!magic_derp_node(r->id, r->node_index, &r->node, r->text, sizeof r->text))
        loop_timer_set(&r->retry, 0);
    else {
        r->node_index = 0;
        loop_timer_set(&r->retry, loop_backoff(&r->failures, MAX_BACKOFF_MS));
    }
}
static void on_state(void *ctx, int connected, struct derpconn_error error)
{
    struct region *r = ctx;
    first_dial_done = true; /* before release or retry below report a count */
    region_enter(r, connected ? REGION_CONNECTED : REGION_DIALING);
    if (connected) {
        magic_derp_health_problem(r->id, NULL, 0);
        heard(r);
        r->failures = 0;
        log_printf("magicsock: derp-%u connected", r->id);
        magic_derp_send_pending(r);
        (void)derpconn_note_preferred(magic_derp_conn(r), r->id == home);
    } else {
        magic_derp_stream_drop(&r->large);
        log_printf("magicsock: derp-%u: %s", r->id,
                   derpconn_error_is_system(error) ? go_errno_text(derpconn_error_code(error))
                                                   : "protocol error");
        magic_derp_routes_drop(r->id); /* Go drops routes learned via a closed connection */
        /* A broken DERP connection may mean the network changed. */
        magic_restun("derp-recv-error");
        if (r->id == home || loop_now() - r->last_write < INACTIVE_CLEANUP_MS)
            schedule_retry(r);
        else
            release(r);
    }
    first_dial_returned();
}
static void on_packet_error(void *ctx)
{
    (void)ctx;
    metric_inc(DERP_SEND_ERROR);
}
static void on_health(void *ctx, const uint8_t *problem, size_t len)
{
    const struct region *r = ctx;
    magic_derp_health_problem(r->id, problem, len);
}
static void on_message(void *ctx, const struct derp_frame *frame)
{
    struct region *r = ctx;
    heard(r);
    if (frame->type == DERP_PONG && frame->pong && r->state == REGION_PINGING &&
        !memcmp(frame->pong, r->ping, sizeof r->ping)) {
        region_enter(r, REGION_CONNECTED);
        loop_timer_stop(&r->retry);
    }
}
static void reconnect(struct region *r)
{
    uint16_t id = r->id;
    bool was_home = id == home;
    release(r);
    if (was_home)
        (void)magic_derp_connect_region(id);
}
static void start(struct region *r)
{
    static const struct derpconn_cb cb = {.packet = on_packet,
                                          .peer_gone = on_gone,
                                          .state = on_state,
                                          .health = on_health,
                                          .large = on_large,
                                          .message = on_message,
                                          .packet_error = on_packet_error,
                                          .client_info_sent = on_client_info_sent,
                                          .track_tls_health = 1};
    if (derpconn_busy(magic_derp_conn(r))) {
        loop_timer_set(&r->retry, BUSY_WAIT_MS);
        return;
    }
    if (magic_derp_node(r->id, r->node_index, &r->node, r->text, sizeof r->text)) {
        log_printf("magicsock: derp-%u not in the DERP map", r->id);
        release(r);
        return;
    }
    if (!derpconn_start(magic_derp_conn(r), &r->node, &magic_identity()->priv, &cb, r))
        return;
    /* A failed start retries. EBUSY: a closed connection's DNS lookup is still running. */
    schedule_retry(r);
    first_dial_returned();
}
static void retry(struct loop_timer *t)
{
    struct region *r = container_of(t, struct region, retry);
    if (r->state == REGION_PINGING)
        reconnect(r);
    else
        start(r);
}
/* cleanStaleDerp: close non-home regions nothing has written to in a minute. */
static void clean_stale(struct loop_timer *t)
{
    int others = 0;
    for (size_t i = 0; i < DERPCONN_MAX; i++) {
        struct region *r = &regions[i];
        if (r->state == REGION_FREE || r->id == home)
            continue;
        if (loop_now() - r->last_write > INACTIVE_CLEANUP_MS) {
            metric_inc(DERP_STALE_CLEANED);
            log_printf("magicsock: closing idle derp-%u", r->id);
            release(r);
        } else
            others = 1;
    }
    if (others)
        loop_timer_set(t, CLEAN_STALE_INTERVAL_MS);
}
struct region *magic_derp_find(uint16_t id)
{
    if (!id)
        return NULL;
    for (size_t i = 0; i < DERPCONN_MAX; i++)
        if (regions[i].state != REGION_FREE && regions[i].id == id)
            return &regions[i];
    return NULL;
}
struct region *magic_derp_connect_region(uint16_t id)
{
    struct region *r = magic_derp_find(id);
    if (r || !id || !magic_identity()->have_key || !magic_network_up())
        return r;
    for (size_t i = 0; i < DERPCONN_MAX && !r; i++)
        if (regions[i].state == REGION_FREE && !derpconn_busy(&conns[i]))
            r = &regions[i];
    for (size_t i = 0; i < DERPCONN_MAX && (!r || r->state != REGION_FREE); i++) {
        struct region *s = &regions[i];
        if (s->state != REGION_FREE && s->id != home && (!r || s->last_write < r->last_write))
            r = s;
    }
    if (!r)
        return NULL;
    if (r->state != REGION_FREE) {
        log_printf("magicsock: closing derp-%u for derp-%u", r->id, id);
        release(r); /* start waits while it is busy: a DNS lookup out, or this its own feed */
    }
    log_printf("magicsock: adding connection to derp-%u", id);
    r->id = id;
    region_enter(r, REGION_DIALING);
    r->failures = 0;
    r->node_index = 0;
    r->last_write = loop_now();
    magic_derp_region_def(id, r->def);
    r->retry.cb = retry;
    /* scheduleCleanStaleDerpLocked for every new connection: a home that moves on goes. */
    cleanup.cb = clean_stale;
    loop_timer_set(&cleanup, CLEAN_STALE_INTERVAL_MS);
    report_regions();
    start(r);
    return r->state != REGION_FREE ? r : NULL;
}

void magic_derp_set_home(uint16_t region)
{
    if (magic_debug_homeless())
        region = 0;
    if (region != home) {
        if (region && home)
            metric_inc(DERP_HOME_CHANGE);
        log_printf("magicsock: home is now derp-%u", region);
        home = region;
        magic_derp_region_def(region, home_def);
        for (size_t i = 0; i < DERPCONN_MAX; i++)
            if (magic_derp_region_live(&regions[i]))
                (void)derpconn_note_preferred(&conns[i], regions[i].id == region);
    }
    (void)magic_derp_connect_region(region);
    magic_derp_health_refresh();
}
uint64_t magic_derp_activity(uint16_t region, enum magic_derp_clock clock)
{
    const struct region *r = magic_derp_find(region);
    if (!r)
        return 0;
    return clock == MAGIC_DERP_HEARD ? r->heard : r->last_write;
}
int magic_derp_connected(uint16_t region)
{
    const struct region *r = magic_derp_find(region);
    return r && magic_derp_region_live(r);
}
void magic_derp_map_changed(void)
{
    uint8_t def[MAGIC_DERP_HASH_SIZE];
    for (size_t i = 0; i < DERPCONN_MAX; i++) {
        if (regions[i].state == REGION_FREE)
            continue;
        magic_derp_region_def(regions[i].id, def);
        if (memcmp(def, regions[i].def, sizeof def) != 0) {
            log_printf("magicsock: closing derp-%u: derp-region-redefined", regions[i].id);
            release(&regions[i]);
        }
    }
    magic_derp_region_def(home, def);
    if (home && memcmp(def, home_def, sizeof def) != 0)
        home = 0;
    magic_derp_health_refresh();
}
void magic_derp_close_all(void)
{
    for (size_t i = 0; i < DERPCONN_MAX; i++)
        if (regions[i].state != REGION_FREE)
            release(&regions[i]);
    loop_timer_stop(&cleanup);
}
void magic_derp_forget_home(void)
{
    home = 0;
    magic_derp_health_refresh();
}
uint16_t magic_preferred_derp(void)
{
    return home;
}

/* Whether local lies in a prefix of the default interface's addresses. */
static bool on_default_interface(const struct netlink_change *change, const struct netaddr *local)
{
    for (size_t j = 0; j < change->address_count; j++)
        if (change->addresses[j].index == change->default_index &&
            prefix_contains(&change->addresses[j].prefix, local))
            return true;
    return false;
}
/* Ping r's server: a failed ping, or no pong within PONG_WAIT_MS, reconnects it. */
static void ping_server(struct region *r)
{
    random_bytes(r->ping, sizeof r->ping);
    region_enter(r, REGION_PINGING);
    if (derpconn_ping(magic_derp_conn(r), r->ping))
        reconnect(r);
    else
        loop_timer_set(&r->retry, PONG_WAIT_MS);
}
/* Keep and ping connections whose local address belongs to the new default
 * interface's prefixes. A missing address or a failed ping reconnects home. */
void magic_derp_rebind(const struct netlink_change *change)
{
    bool have_default = false;
    for (size_t i = 0; i < change->address_count; i++)
        have_default |= change->addresses[i].index == change->default_index;
    if (!have_default)
        return;
    for (size_t i = 0; i < DERPCONN_MAX; i++) {
        struct region *r = regions + i;
        if (r->state == REGION_FREE)
            continue;
        struct netaddr local;
        if (magic_derp_region_live(r) && !derpconn_local_address(magic_derp_conn(r), &local) &&
            on_default_interface(change, &local))
            ping_server(r);
        else
            reconnect(r);
    }
}
