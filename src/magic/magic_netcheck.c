/* magicsock's netcheck: STUN every DERP region to pick the home region by
 * latency and learn our public address, and probe for port mapping; then
 * magic_report.c publishes endpoints and NetInfo.
 * After Tailscale net/netcheck (GetReport, runProbe, preferred DERP choice) and
 * magicsock's updateEndpoints, determineEndpoints and updateNetInfo. The probe plan
 * is magic_netcheck_plan.c's. Standalone callers add fallback probes and keep recent
 * reports.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/feature.h"
#include "base/log.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "base/opt_bool.h"
#include "base/random.h"
#include "magic/magic_debug.h"
#include "magic/magic_derp_internal.h"
#include "magic/magic_disco_internal.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include "magic/magicsock.h"
#include "magic/netcheck.h"
#include "metrics/metrics.h"
#include "netmap/netmap.h"
#include "portmap/portmap.h"
#include "proto/stun.h"
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

enum {
    STUN_PROBE_TIMEOUT_MS = 3000,     /* stunProbeTimeout */
    FULL_REPORT_INTERVAL_MS = 300000, /* fullReportInterval */
    ENOUGH_REGIONS = 3
};

static struct {
    struct netcheck_probe probes[NETCHECK_PROBES];
    size_t nprobes;
    struct loop_timer timer;
    uint64_t give_up; /* while probing: when unanswered probes are abandoned */
    uint64_t started; /* when the round started, ms */
    uint64_t full_at; /* the daemon's last full round, 0 for none */
    const char *again;
    uint8_t probing, map_hash[MAGIC_DERP_HASH_SIZE];
    uint8_t portmap_pending; /* while probing: the port mapper's probe is outstanding */
    struct portmap_probe portmap_probe;
    struct netaddr global[NETADDR_SLOTS]; /* STUN-mapped addresses by family */
    uint8_t varies;                       /* enum opt_bool: MappingVariesByDestIP */
    uint16_t preferred;
    enum magic_check_round round;
    void (*standalone)(const struct netcheck_result *);
    magic_check_log *log;
} nc;
/* magic_set_control's map poll state, kept apart from nc, which magic_netcheck_stop wipes. */
static bool in_map_poll;

static void finish(void);
static int probes_done(void)
{
    for (size_t i = 0; i < nc.nprobes; i++)
        if (!nc.probes[i].done)
            return 0;
    return 1;
}
static int all_done(void)
{
    return !nc.portmap_pending && probes_done();
}
int magic_check_stun_done(void)
{
    return (nc.global[NETADDR_V4].family || nc.global[NETADDR_V6].family) && probes_done();
}
static void portmap_probed(int error, struct portmap_probe result)
{
    if (!nc.probing || !nc.portmap_pending)
        return;
    nc.portmap_probe = error ? (struct portmap_probe){0} : result;
    nc.portmap_pending = 0;
    /* STUN may already have finished while gateway discovery was pending. */
    if (all_done())
        finish();
}
/* periodicReSTUN: tstime.RandomDurationBetween(20s, 26s), the maximum excluded. */
enum {
    RESTUN_MIN_MS = 20000,
    RESTUN_MAX_MS = 26000
};
static bool same_set(const struct netcheck_probe *a, const struct netcheck_probe *b)
{
    return a->region == b->region && a->to.family == b->to.family;
}
/* cancelSet: the set's later probes stay unsent and its lookups stop; replies to its
 * sent probes still count. */
static void end_set(const struct netcheck_probe *p)
{
    for (size_t i = 0; i < nc.nprobes; i++) {
        struct netcheck_probe *q = &nc.probes[i];
        if (!same_set(q, p))
            continue;
        q->done = 1;
        magic_check_lookup_cancel(q);
    }
}
/* A set none of whose probes could be sent ends, as if the interface lacked the family. */
static void end_set_if_failed(const struct netcheck_probe *p)
{
    for (size_t i = 0; i < nc.nprobes; i++) {
        const struct netcheck_probe *q = &nc.probes[i];
        if (same_set(q, p) && (q->phase != MAGIC_PROBE_FIRED || q->sent))
            return;
    }
    end_set(p);
}
static void send_probe(struct netcheck_probe *pr)
{
    uint8_t req[STUN_REQUEST_SIZE];
    random_bytes(pr->txid, sizeof pr->txid);
    stun_request(req, sizeof req, pr->txid);
    if (pr->to.family == AF_INET6)
        metric_inc(STUN_SEND6);
    else
        metric_inc(STUN_SEND4);
    pr->phase = MAGIC_PROBE_FIRED;
    pr->sent_us = loop_now_us();
    if (!magic_udp_send(&pr->to, req, sizeof req))
        pr->sent = 1;
    else
        end_set_if_failed(pr);
    if (nc.log) {
        char addr[NETADDR_PORT_TEXT_MAX];
        netaddr_format_port(&pr->to, addr, sizeof addr);
        nc.log("sent to %s", addr);
    }
}
void magic_check_resolved(struct netcheck_probe *p, const struct netaddr *addr, int error,
                          const struct netaddr *server)
{
    if (addr) {
        uint16_t port = p->to.port;
        p->to = *addr;
        p->to.port = port;
        send_probe(p);
    } else {
        magic_check_no_address(p, error, server, nc.log);
        end_set_if_failed(p);
    }
    /* The timer finishes the round, outside the lookups' callbacks. */
    if (all_done())
        loop_timer_set(&nc.timer, 0);
}

static void stop_dns(void)
{
    for (size_t i = 0; i < nc.nprobes; i++)
        magic_check_lookup_cancel(&nc.probes[i]);
}

/* probeWouldHelp: a region without a latency yet, the first IPv6 latency, or a second
 * IPv4 mapping to learn MappingVariesByDestIP. */
static bool would_help(const struct netcheck_probe *p)
{
    const struct netcheck_result r = {.probes = nc.probes, .nprobes = nc.nprobes};
    if (!magic_netcheck_latency(&r, p->region, 0))
        return true;
    if (p->to.family == AF_INET6)
        return !nc.global[NETADDR_V6].family;
    return nc.varies == OPT_UNSET;
}

/* runProbe once the probe's delay has passed. */
static void fire(struct netcheck_probe *p)
{
    const char *host;
    if (!would_help(p)) {
        end_set(p);
        return;
    }
    int target = magic_check_target(magic_netmap(), p, &host);
    if (target > 0) {
        p->phase = MAGIC_PROBE_QUEUED;
        magic_check_lookups(nc.probes, nc.nprobes);
    } else if (target < 0) {
        magic_check_no_address(p, 0, NULL, nc.log);
        p->phase = MAGIC_PROBE_FIRED;
        end_set_if_failed(p);
    } else
        send_probe(p);
}

static void fire_due(uint64_t now)
{
    for (size_t i = 0; i < nc.nprobes; i++) {
        struct netcheck_probe *p = &nc.probes[i];
        if (!p->done && p->phase == MAGIC_PROBE_PLANNED && nc.started + p->at_ms <= now)
            fire(p);
    }
}

/* Wake for the next due probe, or to give up. */
static void arm_timer(uint64_t now)
{
    uint64_t next = nc.give_up;
    for (size_t i = 0; i < nc.nprobes; i++) {
        const struct netcheck_probe *p = &nc.probes[i];
        if (!p->done && p->phase == MAGIC_PROBE_PLANNED && nc.started + p->at_ms < next)
            next = nc.started + p->at_ms;
    }
    loop_timer_set(&nc.timer, next > now ? next - now : 0);
}

/* GetReport's choice: the daemon runs a full round first and every fullReportInterval. */
static void choose_round(uint64_t now)
{
    if (nc.standalone)
        return;
    nc.round = nc.full_at && now - nc.full_at <= FULL_REPORT_INTERVAL_MS ? MAGIC_CHECK_INCREMENTAL
                                                                         : MAGIC_CHECK_FULL;
    if (nc.round == MAGIC_CHECK_FULL)
        nc.full_at = now;
}

static void start(const char *why)
{
    if (why && magic_debug_logging())
        log_printf("[v1] magicsock: starting endpoint update (%s)", why);
    uint64_t now = loop_now();
    choose_round(now);
    metric_inc(NETCHECK_REPORT);
    if (nc.round == MAGIC_CHECK_FULL)
        metric_inc(NETCHECK_FULL);
    nc.probing = 1;
    nc.started = now;
    nc.give_up = now + STUN_PROBE_TIMEOUT_MS;
    nc.portmap_pending = !magic_portmap_disabled();
    nc.portmap_probe = (struct portmap_probe){0};
    nc.again = NULL;
    nc.varies = OPT_UNSET;
    memset(nc.global, 0, sizeof nc.global);
    nc.nprobes = magic_check_plan(magic_netmap(), nc.round, nc.preferred, nc.probes);
    fire_due(now);
    arm_timer(now);
    if (nc.portmap_pending) {
        /* The standalone check maps no particular port. */
        enum magic_portmap_state state =
            magic_portmap_ensure(nc.standalone ? 0 : magic_socket_port(NETADDR_V4));
        if (state == MAGIC_PORTMAP_STOPPING)
            nc.portmap_pending = 0;
        else if (state == MAGIC_PORTMAP_READY)
            portmap_probe_start(portmap_probed);
        else
            portmap_probed(EIO, (struct portmap_probe){0});
    }
    if (nc.probing && all_done()) {
        if (nc.standalone)
            loop_timer_set(&nc.timer, 0);
        else
            finish();
    }
}
void magic_restun(const char *why)
{
    metric_inc(RESTUN);
    if (!magic_identity()->have_key || !magic_network_up() || !magic_derp_map())
        return;
    if (nc.probing) {
        if (magic_debug_logging() && (!nc.again || strcmp(nc.again, why) != 0))
            log_printf(
                "[v1] magicsock: ReSTUN: endpoint update active, need another later (\"%s\")", why);
        nc.again = why;
    } else
        start(why);
}
static void timer_fired(struct loop_timer *t)
{
    (void)t;
    if (!nc.probing) {
        magic_restun("periodic");
        return;
    }
    uint64_t now = loop_now();
    if (now < nc.give_up) {
        fire_due(now);
        if (!all_done()) {
            arm_timer(now);
            return;
        }
    }
    stop_dns();
    for (size_t i = 0; i < nc.nprobes; i++)
        nc.probes[i].done = 1;
    finish();
}
/* addNodeLatency: once three regions answered, the round ends twice the slowest of them
 * later, if that is sooner. */
static void enough_regions(void)
{
    if (nc.log)
        return; /* verbose reports wait for every region */
    const struct netcheck_result result = {.probes = nc.probes, .nprobes = nc.nprobes};
    unsigned regions = 0;
    uint32_t slowest = 0;
    for (size_t i = 0; i < nc.nprobes; i++) {
        uint16_t region = nc.probes[i].region;
        size_t first = 0;
        while (first < i && (nc.probes[first].region != region || !nc.probes[first].latency_us))
            first++;
        if (!nc.probes[i].latency_us || first < i)
            continue;
        regions++;
        uint32_t lat = magic_netcheck_latency(&result, region, 0);
        slowest = lat > slowest ? lat : slowest;
    }
    unsigned multiplier = nc.round == MAGIC_CHECK_INCREMENTAL ? 1 : 2;
    uint64_t now = loop_now(), when = now + (multiplier * (uint64_t)slowest + 999) / 1000;
    if (regions != ENOUGH_REGIONS || when >= nc.give_up)
        return;
    nc.give_up = when;
    arm_timer(now);
}
void magic_stun_input(const struct stun_packet *stun, const struct netaddr *from)
{
    struct netaddr mapped;
    uint8_t txid[STUN_TXID_SIZE];
    if (!nc.probing || stun_response(&mapped, txid, stun, NULL))
        return;
    if (nc.log && from) {
        char addr[NETADDR_PORT_TEXT_MAX];
        netaddr_format_port(from, addr, sizeof addr);
        nc.log("received STUN packet from %s", addr);
    }
    /* inFlight: each sent probe counts its first reply, even after its set ended. */
    struct netcheck_probe *pr = NULL;
    for (size_t i = 0; i < nc.nprobes && !pr; i++) {
        struct netcheck_probe *p = &nc.probes[i];
        if (p->sent && !p->latency_us && !memcmp(p->txid, txid, sizeof txid))
            pr = p;
    }
    if (!pr)
        return;
    end_set(pr);
    pr->mapped = mapped;
    if (mapped.family == AF_INET6)
        metric_inc(STUN_RECV6);
    else
        metric_inc(STUN_RECV4);
    uint64_t lat = loop_now_us() - pr->sent_us;
    if (!lat)
        lat = 1;
    pr->latency_us = lat > UINT32_MAX ? UINT32_MAX : (uint32_t)lat;
    enum netaddr_slot slot = netaddr_slot(mapped.family);
    if (!nc.global[slot].family)
        nc.global[slot] = mapped;
    else if (slot == NETADDR_V4)
        nc.varies = netaddr_equal(&nc.global[NETADDR_V4], &mapped) && nc.varies != OPT_TRUE
            ? OPT_FALSE
            : OPT_TRUE;
    if (all_done())
        finish();
    else
        enough_regions();
}

/* The round's preferred region (magic_home.c); maybeSetNearestDERP falls back to the
 * current home, then a random region. */
static uint16_t pick_home(void)
{
    const struct netcheck_result result = {.probes = nc.probes, .nprobes = nc.nprobes};
    uint16_t best = magic_preferred_region(&result, &nc.preferred, nc.started);
    if (best)
        return best;
    if (magic_preferred_derp())
        return magic_preferred_derp();
    const struct netmap *nm = magic_netmap();
    uint32_t count = 0, pick;
    for (const struct nm_region *g = netmap_regions(nm); g; g = netmap_next(nm, g))
        count++;
    if (!count)
        return 0;
    metric_inc(DERP_HOME_FALLBACK);
    random_bytes(&pick, sizeof pick);
    pick %= count;
    for (const struct nm_region *g = netmap_regions(nm); g; g = netmap_next(nm, g))
        if (!pick--)
            return netmap_u16(g->region_id);
    return 0;
}

static void finish(void)
{
    if (nc.portmap_pending)
        return;
    loop_timer_stop(&nc.timer);
    nc.probing = 0;
    int portmap_checked = nc.standalone ? UTS_HAS_PORTMAPPER : !magic_portmap_disabled();
    struct netcheck_result r = {.probes = nc.probes,
                                .nprobes = nc.nprobes,
                                .portmapped = magic_portmap_external(),
                                .global = {nc.global[NETADDR_V4], nc.global[NETADDR_V6]},
                                .varies = nc.varies,
                                .portmap = portmap_checked ? &nc.portmap_probe : NULL};
    if (nc.standalone) {
        nc.standalone(&r);
        return;
    }
    r.home = pick_home();
    r.home = magic_debug_home(r.home);
    /* maybeSetNearestDERP: peers learn a new home only through control. */
    if (!in_map_poll && magic_preferred_derp()) {
        metric_inc(DERP_HOME_NO_CONTROL);
        r.home = magic_preferred_derp();
    }
    magic_netcheck_history(&r);
    magic_derp_set_home(r.home);
    magic_report(&r);
    magic_endpoints_refreshed();
    if (nc.again)
        start(nc.again);
    else if (magic_want_periodic_restun()) {
        uint32_t jitter;
        random_bytes(&jitter, sizeof jitter);
        loop_timer_set(&nc.timer, RESTUN_MIN_MS + jitter % (RESTUN_MAX_MS - RESTUN_MIN_MS));
    }
}

/* SetDERPMap: a changed map closes the regions it redefined and measures again. The last
 * report's home keeps its hysteresis, as netcheck's c.last survives the change. */
void magic_netcheck_config(void)
{
    uint8_t hash[MAGIC_DERP_HASH_SIZE];
    static const uint8_t none[MAGIC_DERP_HASH_SIZE];
    nc.timer.cb = timer_fired;
    magic_derp_map_hash(hash);
    if (!memcmp(hash, nc.map_hash, sizeof hash))
        return;
    /* Replies to the old map must not publish its measurements or home. */
    loop_timer_stop(&nc.timer);
    stop_dns();
    nc.again = NULL;
    nc.probing = 0;
    nc.nprobes = 0;
    if (memcmp(nc.map_hash, none, sizeof none) != 0)
        magic_derp_map_changed();
    memcpy(nc.map_hash, hash, sizeof hash);
    magic_restun("derp-map-update");
}
void magic_set_control(int connected)
{
    in_map_poll = connected != 0;
}
void magic_netcheck_stop(void)
{
    stop_dns();
    loop_timer_stop(&nc.timer);
    memset(&nc, 0, sizeof nc);
    magic_report_reset();
    magic_netcheck_history_reset();
    magic_portmap_stop();
}
void magic_netcheck_link_change(const struct netlink_change *change)
{
    if (!change->any_up) {
        loop_timer_stop(&nc.timer);
        stop_dns();
        nc.again = NULL;
        nc.probing = nc.portmap_pending = 0;
        magic_portmap_link_change(change);
        return;
    }
    magic_portmap_link_change(change);
    magic_restun("link-change");
}
void magic_netcheck_standalone(enum magic_check_round round,
                               void (*done)(const struct netcheck_result *), magic_check_log *log)
{
    nc.timer.cb = timer_fired;
    nc.standalone = done;
    nc.round = round;
    nc.log = log;
    start(NULL);
}

void magic_check_report(struct netcheck_result *r)
{
    magic_netcheck_history(r);
    nc.preferred = r->home = magic_check_preferred(r, nc.preferred);
}
