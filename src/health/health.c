/* The Warnable registry and its timing, as health.Tracker's setUnhealthyLocked,
 * setHealthyLocked, IsVisible and isEffectivelyHealthyLocked (health/health.go).
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "health/health.h"
#include "base/flag_quote.h"
#include "base/fmt.h"
#include "base/gotime.h"
#include "base/loop.h"
#include "health/health_ids.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

static void publish_timer(struct loop_timer *timer);

static struct health_args health_args;
static struct {
    struct gotime since[HEALTH_COUNT];
    uint64_t broken_ms[HEALTH_COUNT];
    /* Unhealthy Warnables, those whose argument or BrokenSince changed since the last
     * publish, and those shown then. */
    uint64_t unhealthy, dirty, published;
    bool control_dirty;
    void (*changed)(void);
} health_state;
/* Publishes changes, and when a delayed Warnable shows; apart, so health_state stays in .bss. */
static struct loop_timer health_timer = {.cb = publish_timer};

static char *stored_arg(enum health_id id)
{
    return (char *)&health_args + health_warnables[id].arg_at;
}

/* ARG_CAP: the argument buffers sit back to back, each with its NUL. */
static size_t arg_cap(enum health_id id)
{
    size_t end = id + 1 < HEALTH_COUNT ? health_warnables[id + 1].arg_at : sizeof health_args;
    return end - health_warnables[id].arg_at - 1;
}

static bool copy_arg(char *stored, const char *arg, size_t len)
{
    bool changed = memcmp(stored, arg, len) != 0 || stored[len] != 0;
    memmove(stored, arg, len);
    stored[len] = 0;
    return changed;
}

static void set_args_at(enum health_id id, const char *const *args, unsigned count,
                        const struct timespec *since)
{
    uint64_t bit = UINT64_C(1) << id;
    char *stored = stored_arg(id);
    size_t cap = arg_cap(id);
    bool changed = !(health_state.unhealthy & bit);
    if (changed) {
        struct timespec t = since ? *since : loop_wall_clock();
        health_state.since[id] =
            (struct gotime){t.tv_sec + GO_UNIX_OFFSET, (uint32_t)t.tv_nsec, 0, 1};
        health_state.broken_ms[id] = loop_now();
        health_state.unhealthy |= bit;
    }
    for (unsigned i = 0; i < count; i++) {
        const char *arg = args[i] ? args[i] : "";
        size_t len = 0, limit = cap - (count - i - 1);
        while (len < limit && arg[len])
            len++;
        changed |= copy_arg(stored, arg, len);
        if (i + 1 < count) {
            cap -= len + 1;
            stored += len + 1;
        }
    }
    if (changed) {
        health_state.dirty |= bit;
        loop_timer_set(&health_timer, 0);
    }
}

void health_set_at(enum health_id id, const char *arg, const struct timespec *since)
{
    set_args_at(id, &arg, 1, since);
}

void health_set_args(enum health_id id, const char *const *args)
{
    set_args_at(id, args, health_warnables[id].arg_count, NULL);
}

void health_clear(enum health_id id)
{
    uint64_t bit = UINT64_C(1) << id;
    if (!(health_state.unhealthy & bit))
        return;
    health_state.unhealthy &= ~bit;
    loop_timer_set(&health_timer, 0);
}

/* Unhealthy with no effectively unhealthy dependency. Rows depend only on rows above them,
 * so one pass in id order settles each dependency first. */
static uint64_t effectively_unhealthy(void)
{
    uint64_t effective = 0;
    for (unsigned id = 0; id < HEALTH_COUNT; id++)
        if (health_state.unhealthy >> id & 1 && !(health_warnables[id].depends_on & effective))
            effective |= UINT64_C(1) << id;
    return effective;
}

/* The Warnables shown at now; *next becomes the earliest later moment one shows. */
static uint64_t visible_at(uint64_t now, uint64_t *next)
{
    uint64_t visible = 0, effective = effectively_unhealthy();
    for (unsigned id = 0; id < HEALTH_COUNT; id++) {
        const struct health_warnable *w = &health_warnables[id];
        if (!(effective >> id & 1))
            continue;
        uint64_t due = health_state.broken_ms[id] + w->visible_after_s * UINT64_C(1000);
        if (now >= due)
            visible |= UINT64_C(1) << id;
        else if (due < *next)
            *next = due;
    }
    return visible;
}

int health_is_unhealthy(enum health_id id)
{
    return (health_state.unhealthy & (UINT64_C(1) << id)) != 0;
}

uint64_t health_visible(void)
{
    uint64_t next = UINT64_MAX;
    return visible_at(loop_now(), &next);
}

void health_publish(void)
{
    uint64_t now = loop_now(), next = UINT64_MAX;
    uint64_t visible = visible_at(now, &next);
    if (next == UINT64_MAX)
        loop_timer_stop(&health_timer);
    else
        loop_timer_set(&health_timer, next - now);
    bool changed = visible != health_state.published || health_state.dirty & visible ||
        health_state.control_dirty;
    health_state.published = visible;
    health_state.dirty = 0;
    health_state.control_dirty = false;
    if (changed && health_state.changed)
        health_state.changed();
}

static void publish_timer(struct loop_timer *timer)
{
    (void)timer;
    health_publish();
}

void health_watch(void (*changed)(void))
{
    health_state.changed = changed;
}

void health_control_changed(void)
{
    health_state.control_dirty = true;
    loop_timer_set(&health_timer, 0);
}

static size_t derp_text(enum health_id id, char out[HEALTH_TEXT_MAX], const char *const *args)
{
    const char *name = args[0], *region = args[1], *duration = args[2];
    if (id == HEALTH_DERP_CONNECTION) {
        const char *hint = "Your Internet connection might be down, or the server might be "
                           "temporarily unavailable.";
        if (*name)
            return fmt(out, HEALTH_TEXT_MAX,
                       "Tailscale could not connect to the '%s' relay server. %s", name, hint);
        return fmt(out, HEALTH_TEXT_MAX,
                   "Tailscale could not connect to the relay server with ID '%s'. %s", region,
                   hint);
    }
    const char *hint =
        "The server might be temporarily unavailable, or your Internet connection might be down.";
    if (*name)
        return fmt(out, HEALTH_TEXT_MAX,
                   "Tailscale hasn't heard from the '%s' relay server in %s. %s", name, duration,
                   hint);
    return fmt(out, HEALTH_TEXT_MAX,
               "Tailscale hasn't heard from the home relay server (region ID '%s') in %s. %s",
               region, duration, hint);
}

size_t health_text(enum health_id id, char out[HEALTH_TEXT_MAX])
{
    const struct health_warnable *w = &health_warnables[id];
    const char *values[HEALTH_ARG_MAX] = {stored_arg(id), "", ""};
    for (unsigned i = 1; i < w->arg_count; i++)
        values[i] = values[i - 1] + strlen(values[i - 1]) + 1;
    if (id == HEALTH_DERP_CONNECTION || id == HEALTH_DERP_TIMEOUT)
        return derp_text(id, out, values);
    char quoted[4 * 256 + 3];
    if (id == HEALTH_TLS_CONNECTION) {
        flag_quote(quoted, sizeof quoted, values[0]);
        values[0] = quoted;
    }
    // NOLINTNEXTLINE(clang-diagnostic-format-nonliteral) -- trusted Warnable text templates.
    return fmt(out, HEALTH_TEXT_MAX, w->text, values[0], values[1]);
}

const char *health_arg_at(enum health_id id, unsigned index)
{
    const char *arg = stored_arg(id);
    while (index--)
        arg += strlen(arg) + 1;
    return arg;
}
const struct gotime *health_since(enum health_id id)
{
    return &health_state.since[id];
}
