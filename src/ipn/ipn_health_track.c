/* health.Tracker's builtin Warnables: SetIPNState, the map poll setters and
 * updateBuiltinWarnablesLocked (health/health.go), with the backend's IP forwarding, Docker
 * and sync checks that run with them.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/loop.h"
#include "control/control.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "health/health_tls.h"
#include "ipn/ipn.h"
#include "ipn/ipn_captive.h"
#include "ipn/ipn_health_watch.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_state.h"
#include "magic/magicsock.h"
#include "netmap/netmap_policy.h"
#include "netmap/netmap_ssh.h"
#include "os/router.h"
#include "prefs/ipn_prefs.h"
#include <net/if.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    MAP_POLL_GRACE_MS = 10 * 1000, /* out of the poll this long before not-in-map-poll */
    MAP_RESPONSE_IDLE_S = 125,
    WARMING_MS = 5000,
    SELF_CHECK_MS = 60 * 1000
};

static void warming_done(struct loop_timer *timer);
static void self_check(struct loop_timer *timer);

/* The tracker's inputs: WantRunning, when it last turned on, and the map poll,
 * with when it last ended (0 before any poll). */
static struct {
    struct loop_timer warming, self_check;
    uint64_t want_running_since, poll_ended_at, last_response;
    bool want_running, in_poll;
} ipn_health_run;

static bool docker_stateful_filtering(const struct ipn_prefs *p)
{
    if (!ipn_tun() || !ipn_netmap() || !p->want_running ||
        (ipn_state() != IPN_STARTING && ipn_state() != IPN_RUNNING) ||
        p->no_stateful_filtering != OPT_FALSE)
        return false;
    return ipn_prefs_count(p, IPF_ADVERTISE_ROUTES) && if_nametoindex("docker0");
}

#ifndef UTS_OMIT_ADVERTISEEXITNODE
static bool exit_without_snat(const struct ipn_prefs *p)
{
    return p->no_snat && ipn_prefs_advertises_exit(p);
}
#endif

static const struct {
    enum health_id id;
    bool (*broken)(const struct ipn_prefs *p);
} prefs_warnings[] = {
    {HEALTH_DOCKER, docker_stateful_filtering},
#ifndef UTS_OMIT_ADVERTISEEXITNODE
    {HEALTH_EXIT_SNAT, exit_without_snat},
#endif
};

static bool update_map_poll(void)
{
    uint64_t now = loop_now(), age = now - ipn_health_run.poll_ended_at;
    if (!ipn_health_run.in_poll && (!ipn_health_run.poll_ended_at || age > MAP_POLL_GRACE_MS)) {
        health_set(HEALTH_MAP_POLL, NULL);
        return false;
    }
    health_clear(HEALTH_MAP_POLL);
    uint64_t idle = (now - ipn_health_run.last_response + 500) / 1000;
    if (idle > MAP_RESPONSE_IDLE_S) {
        char duration[FMT_DURATION_MAX];
        fmt_duration(duration, sizeof duration, (int64_t)idle * 1000000000);
        health_set(HEALTH_MAP_TIMEOUT, duration);
        return false;
    }
    health_clear(HEALTH_MAP_TIMEOUT);
    return true;
}

/* updateBuiltinWarnablesLocked: while stopped, or after a login error, the map poll
 * warning keeps its state and BrokenSince. */
static bool update_control_health(const struct ipn_prefs *p)
{
    if (!p->want_running) {
        health_set(HEALTH_STOPPED, ipn_state_name(ipn_state()));
        return false;
    }
    health_clear(HEALTH_STOPPED);
    const char *login = ipn_login_error();
    if (*login) {
        health_set(HEALTH_LOGIN, login);
        return false;
    }
    health_clear(HEALTH_LOGIN);
    return update_map_poll();
}

void ipn_health_check(void)
{
    health_tls_refresh();
    const struct ipn_prefs *p = ipn_current_prefs();
    bool forwarding_broken = ipn_forwarding_broken();
    health_set_if(HEALTH_FORWARDING, forwarding_broken);
    if (ipn_control_running()) {
        const char *flags[] = {"warn-ip-forwarding-off"};
        control_set_health_flags(router_reconcile_error() != 0, flags, forwarding_broken);
    }
    health_set_if(HEALTH_SYNC, p->sync == OPT_FALSE);
    for (size_t i = 0; i < sizeof prefs_warnings / sizeof *prefs_warnings; i++)
        health_set_if(prefs_warnings[i].id, prefs_warnings[i].broken(p));
    bool recently_on = ipn_health_run.want_running_since &&
        loop_now() - ipn_health_run.want_running_since < WARMING_MS;
    magic_derp_health_check(ipn_health_run.in_poll && !recently_on, p->want_running,
                            update_control_health(p));
}

static const struct {
    enum health_id id;
    int (*broken)(const struct netmap *m);
} netmap_warnings[] = {
    {HEALTH_INVALID_FILTER, netmap_policy_unlocked},
#ifndef UTS_OMIT_SSH
    {HEALTH_SSH_LIMIT, netmap_ssh_overflow},
#endif
};

void ipn_health_netmap(const struct netmap *m)
{
    for (size_t i = 0; i < sizeof netmap_warnings / sizeof *netmap_warnings; i++)
        health_set_if(netmap_warnings[i].id, m && netmap_warnings[i].broken(m));
    ipn_health_control_changed(m);
    ipn_captive_state_changed();
}

void ipn_health_map_poll(void *ctx, int in_poll)
{
    (void)ctx;
    ipn_health_run.in_poll = in_poll;
    if (in_poll)
        ipn_health_run.last_response = loop_now();
    else
        ipn_health_run.poll_ended_at = loop_now();
    ipn_health_check();
}

void ipn_health_reset(void)
{
    ipn_health_netmap(NULL);
    const uint64_t tracked = HEALTH_BIT(STOPPED) | HEALTH_BIT(LOGIN) | HEALTH_BIT(MAP_POLL) |
        HEALTH_BIT(WARMING) | HEALTH_BIT(SYNC) | HEALTH_BIT(FORWARDING) | HEALTH_BIT(MAP_TIMEOUT);
    for (unsigned id = 0; id < HEALTH_COUNT; id++)
        if (tracked >> id & 1)
            health_clear(id);
    for (size_t i = 0; i < sizeof prefs_warnings / sizeof *prefs_warnings; i++)
        health_clear(prefs_warnings[i].id);
    loop_timer_stop(&ipn_health_run.warming);
    loop_timer_stop(&ipn_health_run.self_check);
    memset(&ipn_health_run, 0, sizeof ipn_health_run);
    ipn_health_run.warming.cb = warming_done;
    ipn_health_run.self_check.cb = self_check;
    loop_timer_set(&ipn_health_run.self_check, SELF_CHECK_MS);
    health_watch(ipn_notify_health);
    magic_derp_health_check(0, 0, 0);
}

static void warming_done(struct loop_timer *timer)
{
    (void)timer;
    if (ipn_health_run.want_running)
        health_clear(HEALTH_WARMING);
    ipn_health_check();
}

static void self_check(struct loop_timer *timer)
{
    ipn_health_check();
    loop_timer_set(timer, SELF_CHECK_MS);
}

void ipn_health_state(void)
{
    ipn_captive_state_changed();
    bool want = ipn_current_prefs()->want_running;
    bool turning_on = want && !ipn_health_run.want_running;
    if (turning_on)
        ipn_health_run.want_running_since = loop_now();
    if (ipn_state() == IPN_RUNNING) {
        health_clear(HEALTH_WARMING);
    } else if (turning_on) {
        health_set(HEALTH_WARMING, NULL);
        loop_timer_set(&ipn_health_run.warming, WARMING_MS);
    }
    ipn_health_run.want_running = want;
    ipn_health_check();
}
