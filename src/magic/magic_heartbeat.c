/* magicsock's path timer: disco ping timeouts, heartbeats that keep an active session's
 * best path alive and look for a better one, and the relay client's deadlines. Ported from
 * Tailscale wgengine/magicsock (endpoint.go).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/loop.h"
#include "magic/magic_disco_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_path.h"
#include <stddef.h>
#include <stdint.h>

static void tick(struct loop_timer *t);
static struct loop_timer timer = {.cb = tick};
static uint64_t timer_at;

void magic_arm(uint64_t when)
{
    if (timer_at && timer_at <= when)
        return;
    uint64_t now = loop_now();
    timer_at = when;
    loop_timer_set(&timer, when > now ? when - now : 0);
}
void magic_disarm(void)
{
    loop_timer_stop(&timer);
    timer_at = 0;
}
static int want_full_ping(const struct path *p, uint64_t now)
{
    if (!p->best.addr.ap.family || p->best.addr.vni || !p->last_full_ping || now > p->trust_until)
        return 1;
    if (p->best.latency_us <= MAGIC_GOOD_ENOUGH_LATENCY_US)
        return 0;
    return now - p->last_full_ping >= MAGIC_UPGRADE_UDP_DIRECT_INTERVAL_MS;
}
void magic_note_send(struct path *p, uint64_t now)
{
    p->last_send_ext = now;
    if (!p->heartbeat_at) {
        p->heartbeat_at = now + MAGIC_HEARTBEAT_INTERVAL_MS;
        magic_arm(p->heartbeat_at);
    }
}
/* heartbeat: keep the best path alive and look for a better one while the
 * session is active. UDP lifetime probing is not implemented. */
static void heartbeat(struct path *p, uint64_t now)
{
    p->heartbeat_at = 0;
    if (!p->last_send_ext || now - p->last_send_ext > MAGIC_SESSION_ACTIVE_TIMEOUT_MS)
        return;
    static const struct magic_ping_req heartbeat_ping = {.purpose = MAGIC_PING_HEARTBEAT};
    if (p->best.addr.ap.family)
        magic_start_ping(p, &p->best.addr, now, &heartbeat_ping);
    if (want_full_ping(p, now))
        magic_send_pings(p, now, 1);
    magic_relay_discover(p, now);
    p->heartbeat_at = now + MAGIC_HEARTBEAT_INTERVAL_MS;
}
static void tick(struct loop_timer *t)
{
    (void)t;
    timer_at = 0;
    uint64_t now = loop_now(), now_us = loop_now_us(), next = UINT64_MAX;
    for (struct path *p = NULL; (p = magic_path_next(p));) {
        for (size_t k = 0; k < PATH_PINGS; k++) {
            struct ping *s = &p->pings[k];
            if (!s->used || now_us - s->at_us < MAGIC_PING_TIMEOUT_MS * UINT64_C(1000))
                continue;
            /* discoPingTimeout */
            if (s->purpose != MAGIC_PING_WIREGUARD && magic_addr_equal(&s->to, &p->best.addr) &&
                now > p->trust_until)
                magic_path_clear_best(p);
            s->used = 0;
        }
        if (p->heartbeat_at && now >= p->heartbeat_at)
            heartbeat(p, now);
        if (p->heartbeat_at && p->heartbeat_at < next)
            next = p->heartbeat_at;
        for (size_t k = 0; k < PATH_PINGS; k++) {
            uint64_t due = p->pings[k].at_us / 1000 + MAGIC_PING_TIMEOUT_MS;
            if (p->pings[k].used && due < next)
                next = due;
        }
    }
    uint64_t relay = magic_relay_tick(now);
    if (relay < next)
        next = relay;
    if (next != UINT64_MAX)
        magic_arm(next);
}
