/* Race TS2021 control paths and retain the first authenticated Noise connection.
 * Protocol behavior ported from Tailscale control/controlhttp and control/ts2021.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "control/control_probe.h"
#include "base/feature.h"
#include "base/flag_env.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "control/control_dial.h"
#include "control/control_probe_internal.h"
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

enum {
    KEY_TIMEOUT_MS = 30000,
    DIAL_MIN_MS = 10000,
    DIAL_EXTRA_MS = 5000,
    DIAL_MAX_MS = 60000,
    WHOAMI_TIMEOUT_MS = 10000,
    RECENT_DIAL_MS = 120000
};
struct probe_group {
    struct probe_path paths[2]; /* Plain HTTP and its delayed HTTPS fallback. */
    struct loop_timer start, timer;
    const struct control_probe_candidate *candidate;
    char error[512];
};
static struct {
    const struct control_probe *probe;
    struct control_probe_result *result;
    struct probe_group *groups;
    size_t groups_bytes;
    struct probe_path *winner;
    struct loop_timer timer;
    const char *failed[CONTROL_PROBE_CANDIDATES];
    unsigned count, failures;
    uint64_t last_dial;
    int use_plan, force_tls, recent_logged;
} probe_race;

void control_probe_log_time(void)
{
    struct timespec now = loop_wall_clock();
    int64_t local = (int64_t)now.tv_sec + fmt_time_local_offset(now.tv_sec);
    unsigned seconds = (unsigned)((local % 86400 + 86400) % 86400);
    fd_printf_stdout("%02u:%02u:%02u.%06ld ", seconds / 3600, seconds / 60 % 60, seconds % 60,
                     now.tv_nsec / 1000);
}
void control_probe_log(const char *format, ...)
{
    char message[1024];
    va_list ap;
    va_start(ap, format);
    vfmt(message, sizeof message, format, ap);
    va_end(ap);
    control_probe_log_time();
    fd_printf_stdout("%s\n", message);
}
static void close_group(struct probe_group *g, const struct probe_path *keep)
{
    loop_timer_stop(&g->start);
    loop_timer_stop(&g->timer);
    for (unsigned i = 0; i < 2; i++)
        if (&g->paths[i] != keep && g->paths[i].phase != PROBE_DONE)
            control_probe_path_close(&g->paths[i]);
}
static void close_race(const struct probe_path *keep)
{
    loop_timer_stop(&probe_race.timer);
    for (unsigned i = 0; i < probe_race.count; i++)
        close_group(&probe_race.groups[i], keep);
}
static const char *candidate_name(const struct control_probe_candidate *c,
                                  char ip[NETADDR_TEXT_MAX])
{
    netaddr_format(&c->ip, ip, NETADDR_TEXT_MAX);
    return c->ace[0] ? c->ace : ip;
}
static void log_candidate(const struct control_probe *p, const struct control_probe_candidate *c)
{
    char ip[NETADDR_TEXT_MAX];
    const char *name = candidate_name(c, ip);
    unsigned hundredths = c->delay_ms / 10 + (c->delay_ms % 10 >= 5);
    if (c->ace[0])
        control_probe_log(
            "[v2] controlhttp: waited %u.%02u seconds, dialing \"%s\" via ACE %s (%s)",
            hundredths / 100, hundredths % 100, p->url.host, name,
            c->ip.family ? ip : "invalid IP");
    else
        control_probe_log("[v2] controlhttp: waited %u.%02u seconds, dialing \"%s\" @ %s",
                          hundredths / 100, hundredths % 100, p->url.host,
                          c->ip.family ? ip : "invalid IP");
}
static void timeout(struct loop_timer *timer)
{
    (void)timer;
    if (!probe_race.winner && probe_race.use_plan)
        control_probe_log("controlhttp: context aborted dialing");
    const char *message =
        probe_race.winner || probe_race.use_plan || probe_race.groups[0].paths[0].route == PROBE_KEY
        ? "context deadline exceeded"
        : "connection attempts aborted by context: context deadline exceeded";
    fmt_copy(probe_race.result->error, sizeof probe_race.result->error, message);
    loop_stop();
}
int control_probe_path_won(struct probe_path *p)
{
    if (probe_race.winner)
        return probe_race.winner == p ? 0 : -1;
    probe_race.winner = p;
    close_race(p);
    if (p->candidate) {
        char ip[NETADDR_TEXT_MAX];
        const char *name = candidate_name(p->candidate, ip);
        control_probe_log("[v1] controlhttp: succeeded dialing \"%s\" @ %s from dial plan",
                          p->probe->url.host,
                          p->candidate->ace[0] || p->candidate->ip.family ? name : "invalid IP");
    }
    control_probe_log("GotConn: *ts2021.Conn");
    control_probe_log("did noise handshake");
    control_probe_path_log_addresses(p, NULL);
    loop_timer_set(&probe_race.timer, WHOAMI_TIMEOUT_MS);
    return control_probe_begin_whoami(p);
}
static void setup_path(struct probe_group *g, unsigned index,
                       const struct control_probe_candidate *candidate, enum probe_route route,
                       uint64_t delay)
{
    struct probe_path *p = &g->paths[index];
    memset(p, 0, offsetof(struct probe_path, tx_buffer));
    p->group = g;
    p->probe = probe_race.probe;
    p->candidate = candidate;
    p->route = route;
    control_probe_path_schedule(p, delay);
}
static int force_tls(void)
{
    if (probe_race.force_tls)
        return 1;
    uint64_t now = loop_now();
    int recent = probe_race.last_dial && now - probe_race.last_dial < RECENT_DIAL_MS;
    probe_race.last_dial = now;
    if (recent && !probe_race.recent_logged) {
        control_probe_log("controlhttp: forcing port 443 dial due to recent noise dial");
        probe_race.recent_logged = 1;
    }
    return recent;
}
static void group_expired(struct loop_timer *timer);
static void start_group(struct loop_timer *timer)
{
    struct probe_group *g = container_of(timer, struct probe_group, start);
    const struct control_probe_candidate *c = g->candidate;
    if (c) {
        log_candidate(probe_race.probe, c);
        g->timer.cb = group_expired;
        loop_timer_set(&g->timer, c->timeout_ms);
    }
    int force = force_tls();
    int ace = c && c->ace[0];
    if (ace && !UTS_HAS_ACE)
        return;
    if (!force || ace)
        setup_path(g, 0, c, PROBE_HTTP, 0);
    else
        fmt_copy(g->paths[0].error, sizeof g->paths[0].error, "TLS forced: no port 80 dialed");
    if (!ace)
        setup_path(g, 1, c, PROBE_HTTPS, force ? 0 : CONTROL_HTTPS_FALLBACK_MS);
}
static void setup_direct(struct probe_group *g, const struct control_probe_candidate *c)
{
    g->candidate = c;
    g->paths[0].phase = g->paths[1].phase = PROBE_DONE;
    g->start.cb = start_group;
    loop_timer_set(&g->start, c ? c->delay_ms : 0);
}
static void fallback_to_dns(void)
{
    control_probe_log_time();
    fd_printf_stdout("controlhttp: failed dialing using DialPlan, falling back to DNS; errs=");
    for (unsigned i = 0; i < probe_race.count; i++)
        fd_printf_stdout("%s\n", probe_race.failed[i]);
    probe_race.count = 1;
    probe_race.use_plan = 0;
    setup_direct(&probe_race.groups[0], NULL);
}
static void group_failed(struct probe_group *g)
{
    if (!probe_race.use_plan) {
        fmt_copy(probe_race.result->error, sizeof probe_race.result->error, g->error);
        loop_stop();
        return;
    }
    loop_timer_stop(&g->timer);
    probe_race.failed[probe_race.failures++] = g->error;
    if (probe_race.failures == probe_race.count)
        fallback_to_dns();
}
static void group_expired(struct loop_timer *timer)
{
    struct probe_group *g = container_of(timer, struct probe_group, timer);
    close_group(g, NULL);
    fmt_copy(g->error, sizeof g->error,
             "connection attempts aborted by context: context deadline exceeded");
    group_failed(g);
}
void control_probe_path_finished(struct probe_path *p)
{
    struct probe_group *g = p->group;
    if (p->route == PROBE_KEY || probe_race.winner == p) {
        if (p->error[0] && !probe_race.result->error[0])
            fmt_copy(probe_race.result->error, sizeof probe_race.result->error, p->error);
        loop_stop();
        return;
    }
    if (p->candidate && p->candidate->ace[0])
        return; /* controlhttp awaits the candidate context when there is no fallback. */
    if (p->route == PROBE_HTTP && g->paths[1].phase == PROBE_WAIT) {
        control_probe_path_begin(&g->paths[1]);
        return;
    }
    if (g->paths[0].phase != PROBE_DONE || g->paths[1].phase != PROBE_DONE)
        return;
    fmt(g->error, sizeof g->error, "all connection attempts failed (HTTP: %s, HTTPS: %s)",
        g->paths[0].error, g->paths[1].error);
    group_failed(g);
}
static int begin_race(const struct control_probe *p, struct control_probe_result *result,
                      unsigned n)
{
    control_probe_response_init(result);
    probe_race.groups_bytes = (n ? n : 1) * sizeof *probe_race.groups;
    probe_race.groups = mmap(NULL, probe_race.groups_bytes, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (probe_race.groups == MAP_FAILED) {
        fmt_copy(result->error, sizeof result->error, "allocating control paths failed");
        return -1;
    }
    probe_race.probe = p;
    probe_race.result = result;
    probe_race.timer.cb = timeout;
    probe_race.winner = NULL;
    probe_race.count = 1;
    probe_race.failures = 0;
    probe_race.use_plan = probe_race.recent_logged = 0;
    return 0;
}
static int run_race(struct control_probe_result *result)
{
    int rc = loop_run();
    close_race(NULL);
    munmap(probe_race.groups, probe_race.groups_bytes);
    probe_race.groups = NULL;
    if (rc && !result->error[0])
        fmt_copy(result->error, sizeof result->error, "control event loop failed");
    return rc || result->error[0] || !control_probe_response_done() ? -1 : 0;
}
int control_probe_fetch(struct control_probe *p, struct control_probe_result *result)
{
    if (begin_race(p, result, 0))
        return -1;
    if (loop_init() || resolve_init(NULL, NULL)) {
        munmap(probe_race.groups, probe_race.groups_bytes);
        probe_race.groups = NULL;
        fmt_copy(result->error, sizeof result->error, "initializing control event loop failed");
        return -1;
    }
    probe_race.last_dial = 0;
    probe_race.groups[0].paths[1].phase = PROBE_DONE;
    setup_path(&probe_race.groups[0], 0, NULL, PROBE_KEY, 0);
    loop_timer_set(&probe_race.timer, KEY_TIMEOUT_MS);
    if (run_race(result))
        return -1;
    return control_probe_response_key(&p->server);
}
static uint64_t setup_plan(const struct control_probe_plan *plan)
{
    uint64_t timeout_ms = DIAL_MIN_MS;
    probe_race.count = plan->count;
    probe_race.use_plan = 1;
    for (unsigned i = 0; i < plan->count; i++) {
        struct probe_group *g = &probe_race.groups[i];
        const struct control_probe_candidate *c = &plan->candidates[i];
        uint64_t expires = (uint64_t)c->delay_ms + c->timeout_ms;
        if (timeout_ms < expires + DIAL_EXTRA_MS)
            timeout_ms = expires + DIAL_EXTRA_MS;
        setup_direct(g, c);
    }
    return timeout_ms < DIAL_MAX_MS ? timeout_ms : DIAL_MAX_MS;
}
int control_probe_whoami(const struct control_probe *p, const struct control_probe_plan *plan,
                         struct control_probe_result *result)
{
    unsigned candidates = flag_env_bool_default_true("TS_USE_CONTROL_DIAL_PLAN") ? plan->count : 0;
    if (begin_race(p, result, candidates))
        return -1;
    probe_race.force_tls = p->force_port == 443 || flag_env_bool("TS_FORCE_NOISE_443");
    uint64_t timeout_ms = DIAL_MIN_MS;
    if (candidates)
        timeout_ms = setup_plan(plan);
    else
        setup_direct(&probe_race.groups[0], NULL);
    loop_timer_set(&probe_race.timer, timeout_ms);
    return run_race(result);
}
