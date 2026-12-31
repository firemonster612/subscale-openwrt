/* Debug mutations of the backend, using the normal engine and control interfaces.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#define _GNU_SOURCE
#include "base/flag_integer.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "control/control.h"
#include "ipn/ipn.h"
#include "ipn/ipn_internal.h"
#include "ipn/ipn_policy.h"
#include "magic/magic_debug.h"
#include "magic/magicsock.h"
#include "prefs/ipn_prefs.h"
#include "proto/json_value.h"
#include "proto/json_write.h"
#include "tailcfg/tailcfg.h"
#include <netinet/tcp.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

enum {
    DEBUG_MAGICSOCK,
    DEBUG_SYSPOLICY,
    DEBUG_COMPONENTS
};
static const char *const components[DEBUG_COMPONENTS] = {
    [DEBUG_MAGICSOCK] = "magicsock", [DEBUG_SYSPOLICY] = "syspolicy"};
static struct loop_timer component_timers[DEBUG_COMPONENTS];

static void component_set_logging(size_t i, int enabled)
{
    if (i == DEBUG_MAGICSOCK)
        magic_debug_set_logging(enabled);
    else
        ipn_policy_set_debug_logging(enabled);
}

static void component_expired(struct loop_timer *timer)
{
    size_t i = (size_t)(timer - component_timers);
    component_set_logging(i, 0);
    log_printf("debugging logging for component \"%s\" disabled (by timer)", components[i]);
}

static void component_key(char out[32], size_t i)
{
    fmt(out, 32, "_debug_%s_until", components[i]);
}

static void component_log_until(size_t i, int64_t until, uint64_t delay_ns)
{
    uint64_t started = loop_now_ns();
    char key[32], stored[32];
    component_key(key, i);
    size_t len = fmt(stored, sizeof stored, "%lld", (long long)until);
    ipn_store_put_cached(key, stored, len);
    uint64_t elapsed = loop_now_ns() - started;
    delay_ns = delay_ns > elapsed ? delay_ns - elapsed : 0;
    struct loop_timer *timer = &component_timers[i];
    loop_timer_stop(timer);
    component_set_logging(i, delay_ns != 0);
    if (!delay_ns) {
        log_printf("debugging logging for component \"%s\" disabled", components[i]);
        return;
    }
    timer->cb = component_expired;
    loop_timer_set(timer, (delay_ns + 999999) / 1000000);
    char stamp[40], duration[FMT_DURATION_MAX];
    fmt_time(stamp, sizeof stamp, until, 0, 0);
    fmt_duration(duration, sizeof duration,
                 (int64_t)((delay_ns + 500000000) / 1000000000 * 1000000000));
    log_printf("debugging logging for component \"%s\" enabled for %s (until %s)", components[i],
               duration, stamp);
}

void ipn_debug_component_restore(void)
{
    struct timespec now = loop_wall_clock();
    for (size_t i = 0; i < DEBUG_COMPONENTS; i++) {
        component_set_logging(i, 0);
        char key[32];
        component_key(key, i);
        loop_timer_stop(&component_timers[i]);
        const char *value = ipn_store_get(key, NULL);
        int64_t until;
        if (value && !flag_integer_atoi(value, &until) && until > now.tv_sec &&
            (uint64_t)until - (uint64_t)now.tv_sec <= INT64_MAX / 1000000000)
            component_log_until(
                i, until, (uint64_t)(until - now.tv_sec) * 1000000000 - (uint64_t)now.tv_nsec);
    }
}

void ipn_debug_component_log(const char *name, int64_t seconds, char *error, size_t cap)
{
    for (size_t i = 0; i < DEBUG_COMPONENTS; i++) {
        if (strcmp(name, components[i]) != 0)
            continue;
        /* The Go API converts whole seconds to a signed, 64-bit nanosecond duration. */
        int64_t ns = (int64_t)((uint64_t)seconds * 1000000000);
        struct timespec now = loop_wall_clock();
        int64_t until = now.tv_sec + ns / 1000000000;
        int64_t nsec = now.tv_nsec + ns % 1000000000;
        until += (nsec >= 1000000000) - (nsec < 0);
        component_log_until(i, until, ns > 0 ? (uint64_t)ns : 0);
        error[0] = 0;
        return;
    }
    char quoted[512];
    flag_quote(quoted, sizeof quoted, name);
    fmt(error, cap, "unknown component %s", quoted);
}

int ipn_debug_record_logs_start(void)
{
    enum {
        RECORD_LOG_SECONDS = 12 * 60 * 60
    };
    if (component_timers[DEBUG_MAGICSOCK].when > loop_now())
        return 0;
    component_log_until(DEBUG_MAGICSOCK, loop_wall_clock().tv_sec + RECORD_LOG_SECONDS,
                        RECORD_LOG_SECONDS * UINT64_C(1000000000));
    return 1;
}

void ipn_debug_record_logs_stop(void)
{
    component_log_until(DEBUG_MAGICSOCK, 0, 0);
}

static void pick_netinfo(void)
{
    char text[TAILCFG_NETINFO_JSON_MAX], name[64];
    struct json_w w;
    json_w_init(&w, text, sizeof text - 1);
    size_t cursor = 0, len;
    const char *v;
    int seen = 0;
    const char *netinfo = ipn_netinfo_json();
    json_obj(&w);
    while ((v = json_value_next(netinfo, strlen(netinfo), &cursor, name, sizeof name, &len))) {
        json_key(&w, name);
        if (!strcmp(name, "PreferredDERP")) {
            json_u64(&w, magic_preferred_derp());
            seen = 1;
        } else
            json_raw(&w, v, len);
    }
    if (!seen)
        json_key_u64(&w, "PreferredDERP", magic_preferred_derp());
    json_obj_end(&w);
    if (!w.overflow) {
        text[w.len] = 0;
        ipn_engine_netinfo(text);
    }
}

static void break_tcp(void)
{
    for (int fd = 0; fd < 1000; fd++) {
        struct tcp_info info;
        socklen_t size = sizeof info;
        if (!getsockopt(fd, SOL_TCP, TCP_INFO, &info, &size))
            (void)shutdown(fd, SHUT_RDWR);
    }
}

const char *ipn_debug_action(const char *action, int64_t value)
{
    if (!strcmp(action, "force-netmap-update")) {
        ipn_reconfig();
        return NULL;
    }
    if (!strcmp(action, "clear-netmap-cache")) {
        ipn_cache_clear();
        return NULL;
    }
    if (!strcmp(action, "break-tcp-conns")) {
        break_tcp();
        return NULL;
    }
    const char *err = magic_debug_action(action, value);
    if (!err && !strcmp(action, "pick-new-derp"))
        pick_netinfo();
    if (err || strcmp(action, "rotate-disco-key") != 0)
        return err;
    control_debug_disco_key(magic_disco_public());
    if (ipn_current_prefs()->want_running)
        ipn_reconfig();
    return NULL;
}
