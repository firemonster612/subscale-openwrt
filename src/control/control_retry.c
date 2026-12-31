/* Reconnect scheduling and backoff, ported from Tailscale util/backoff.
 * Copyright (c) Tailscale Inc & contributors. SPDX-License-Identifier: BSD-3-Clause */
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "control/control_internal.h"
#include "control/control_testing.h"
#include <stddef.h>
#include <stdint.h>

/* When the session takes its next step (control_work), the pending failure and the backoff
 * after it. Every file records a failure through control_problem; error holds formatted
 * messages. */
static struct {
    struct loop_timer work;
    const char *failure;
    int visible; /* failure is for the user to read: control_problem_visible */
    char error[CONTROL_PROBLEM_MAX];
    unsigned failures;
    uint64_t at, after;
} control_retry;

static uint64_t backoff(void)
{
    return loop_backoff(&control_retry.failures, 30000);
}
void control_retry_start(void)
{
    control_retry_reset();
    control_retry.failures = 0;
    control_retry.work.cb = control_work;
}
void control_retry_reset(void)
{
    control_retry.failure = NULL;
    control_retry.at = control_retry.after = 0;
}
const char *control_failure(void)
{
    return control_retry.failure;
}
void control_failure_clear(void)
{
    control_retry.failure = NULL;
}
void control_backoff_reset(void)
{
    control_retry.failures = 0;
}
void control_backoff_saturate(void)
{
    control_retry.failures = LOOP_BACKOFF_SATURATED;
}
uint64_t control_server_wait(void)
{
    return control_retry.after;
}
void control_set_server_wait(uint64_t ms)
{
    control_retry.after = ms;
}
void control_retry_later(void)
{
    control_retry.at = loop_now() + backoff();
    control_schedule();
}
char *control_problem_message(void)
{
    return control_retry.error;
}

void control_schedule(void)
{
    uint64_t now = loop_now();
    loop_timer_set(&control_retry.work,
                   !control_restarting() && !control_retry.failure && control_retry.at > now
                       ? control_retry.at - now
                       : 0);
}
void control_problem(const char *why)
{
    if (!control_retry.failure) {
        control_retry.failure = why;
        control_retry.visible = 0;
    }
    control_schedule();
}
void control_problem_visible(const char *why)
{
    int first = !control_retry.failure;
    control_problem(why);
    if (first)
        control_retry.visible = 1;
}
/* Report the pending failure, close the connection and wait out the backoff. */
void control_back_off(void)
{
    const char *why = control_retry.failure;
    int visible = control_retry.visible;
    if (why != control_retry.error)
        fmt(control_retry.error, sizeof control_retry.error, "%s", why);
    uint64_t delay = control_retry.after ? control_retry.after : backoff();
    control_retry.after = 0;
    control_retry.failure = NULL;
    control_keys_forget(); /* a retry chooses its keys afresh, as TryLogin */
    control_close_connection();
    control_report_failure(control_retry.error, visible);
    if (!control_running() || control_restarting())
        return;
    control_phase_enter(CONTROL_PHASE_BACKOFF);
    log_printf("control: %s; backoff: %u msec", control_retry.error, (unsigned)delay);
    control_retry.at = loop_now() + delay;
    loop_timer_set(&control_retry.work, delay);
}
void control_unschedule(void)
{
    loop_timer_stop(&control_retry.work);
}
uint64_t control_test_next_step(void)
{
    return control_retry.work.when;
}
