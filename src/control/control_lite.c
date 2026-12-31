/* Lite updates: the MapRequest without peers that reports a changed input (Hostinfo,
 * endpoints, health, TKAHead or disco key), when one is due, its deadline, and the wait a 429
 * sets before the next. Protocol behavior ported from Tailscale control/controlclient.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/loop.h"
#include "control/control_internal.h"
#include <stdint.h>
#include <string.h>

/* Each input change bumps update_gen; a lite request carries gen, and once acknowledged it
 * becomes sent_gen. A 429 holds the next one in retry, whose when is 0 when idle, for
 * retry_after ms. */
static struct {
    struct loop_timer watchdog, retry;
    uint64_t update_gen, sent_gen, gen, retry_after;
} control_lite;

static void lite_timed_out(struct loop_timer *t)
{
    (void)t;
    control_problem("map response long-poll timed out!");
}
/* A zero when means no wait; a fired timer keeps its when. */
static void lite_retry_fire(struct loop_timer *t)
{
    t->when = 0;
    control_schedule();
}
void control_lite_start(void)
{
    memset(&control_lite, 0, sizeof control_lite);
    control_lite.watchdog.cb = lite_timed_out;
    control_lite.retry.cb = lite_retry_fire;
    control_lite.update_gen = 1;
}
void control_lite_stop(void)
{
    loop_timer_stop(&control_lite.retry);
}
void control_inputs_changed(void)
{
    control_lite.update_gen++;
    control_schedule();
}
void control_lite_forget_sent(void)
{
    control_lite.sent_gen = 0;
}
int control_lite_due(void)
{
    return !control_request_stream(CONTROL_KIND_LITE) && !control_lite.retry.when &&
        control_lite.sent_gen != control_lite.update_gen;
}
void control_lite_sent(void)
{
    control_lite.gen = control_lite.update_gen;
    control_lite.retry_after = 0;
    loop_timer_set(&control_lite.watchdog, CONTROL_WATCHDOG_MS);
}
void control_lite_reply_started(void)
{
    loop_timer_set(&control_lite.watchdog, CONTROL_WATCHDOG_MS);
}
uint64_t control_lite_retry_after(void)
{
    return control_lite.retry_after;
}
void control_lite_rate_limited(uint64_t wait_ms)
{
    control_lite.retry_after = wait_ms;
}
void control_lite_ended(void)
{
    if (!control_failure() && !control_lite.retry_after)
        control_lite.sent_gen = control_lite.gen;
    control_request_ended(CONTROL_KIND_LITE);
    loop_timer_stop(&control_lite.watchdog);
    if (control_lite.retry_after)
        loop_timer_set(&control_lite.retry, control_lite.retry_after);
    control_schedule();
}
void control_lite_disconnected(void)
{
    loop_timer_stop(&control_lite.watchdog); /* retry paces across a reconnect */
}
