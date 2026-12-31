/* DERP Warnables from Tailscale health/health.go and wgengine/magicsock/derp.go.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/loop.h"
#include "derp/derpconn.h"
#include "health/health.h"
#include "health/health_ids.h"
#include "magic/magic_debug.h"
#include "magic/magic_derp_internal.h"
#include "magic/magic_internal.h"
#include "magic/magicsock.h"
#include "netmap/netmap.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    DERP_PROBLEM_INLINE = 256,
    DERP_IDLE_MS = 125000 /* Go's tooIdle: two minutes plus the frame sample interval */
};

static void idle_check(struct loop_timer *timer);
static struct loop_timer derp_idle = {.cb = idle_check};
static int derp_poll_ready, derp_want_running, derp_show_error;

/* At most one live problem per connected region. The reference picks one
 * problem from a map and allows any of them to be shown. */
static struct {
    uint16_t region;
    char text[DERP_PROBLEM_INLINE];
} derp_problems[DERPCONN_MAX];

/* Go accepts health frames up to DERP_MAX_FRAME. derpconn retains the first
 * HEALTH_DERP_PROBLEM_MAX bytes. Keep one full problem, plus inline prefixes
 * for the other relays. */
static char derp_overflow[HEALTH_DERP_PROBLEM_MAX + 1];
static uint16_t derp_overflow_region;

static void report_problem(void)
{
    for (size_t i = 0; derp_show_error && i < DERPCONN_MAX; i++) {
        if (!derp_problems[i].region)
            continue;
        char id[sizeof "65535"];
        fmt(id, sizeof id, "%u", derp_problems[i].region);
        const char *text =
            derp_problems[i].region == derp_overflow_region ? derp_overflow : derp_problems[i].text;
        health_set_args(HEALTH_DERP_ERROR, (const char *const[]){id, text});
        return;
    }
    health_clear(HEALTH_DERP_ERROR);
}

void magic_derp_health_problem(uint16_t region, const uint8_t *problem, size_t len)
{
    size_t slot = DERPCONN_MAX;
    for (size_t i = 0; i < DERPCONN_MAX; i++) {
        if (derp_problems[i].region == region) {
            slot = i;
            break;
        }
        if (!derp_problems[i].region && slot == DERPCONN_MAX)
            slot = i;
    }
    if (slot == DERPCONN_MAX || (!len && !derp_problems[slot].region))
        return;
    char *text = derp_problems[slot].text;
    size_t cap = sizeof derp_problems[slot].text;
    if (derp_overflow_region == region)
        derp_overflow_region = 0;
    if (len >= cap && !derp_overflow_region) {
        text = derp_overflow;
        cap = sizeof derp_overflow;
        derp_overflow_region = region;
    }
    size_t n = len < cap ? len : cap - 1;
    derp_problems[slot].region = n ? region : 0;
    if (n)
        memcpy(text, problem, n);
    text[n] = 0;
    report_problem();
}

void magic_derp_health_refresh(void)
{
    uint16_t home = magic_preferred_derp();
    if (!derp_poll_ready) {
        health_clear(HEALTH_DERP_HOME);
        health_clear(HEALTH_DERP_CONNECTION);
        health_clear(HEALTH_DERP_TIMEOUT);
    } else {
        health_set_if(HEALTH_DERP_HOME, derp_want_running && !home && !magic_debug_homeless());
    }
    loop_timer_stop(&derp_idle);
    if (!home) {
        health_clear(HEALTH_DERP_CONNECTION);
        return;
    }
    const struct netmap *m = magic_netmap();
    const struct nm_region *region = netmap_region(m, home);
    const char *name = region ? netmap_string(m, region->name) : "";
    char id[sizeof "65535"];
    fmt(id, sizeof id, "%u", home);
    if (!magic_derp_connected(home)) {
        health_set_args(HEALTH_DERP_CONNECTION, (const char *const[]){name, id});
        return;
    }
    health_clear(HEALTH_DERP_CONNECTION);
    uint64_t age = loop_now() - magic_derp_activity(home, MAGIC_DERP_HEARD);
    if (age < DERP_IDLE_MS) {
        loop_timer_set(&derp_idle, DERP_IDLE_MS - age);
        health_clear(HEALTH_DERP_TIMEOUT);
    } else {
        char duration[FMT_DURATION_MAX];
        fmt_duration(duration, sizeof duration, (int64_t)((age + 500) / 1000) * 1000000000);
        health_set_args(HEALTH_DERP_TIMEOUT, (const char *const[]){name, id, duration});
    }
}

static void idle_check(struct loop_timer *timer)
{
    (void)timer;
    magic_derp_health_refresh();
}

void magic_derp_health_check(int poll_ready, int want_running, int show_server_errors)
{
    derp_poll_ready = poll_ready;
    derp_want_running = want_running;
    derp_show_error = show_server_errors;
    magic_derp_health_refresh();
    report_problem();
}
