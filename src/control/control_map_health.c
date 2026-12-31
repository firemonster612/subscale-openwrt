/* health.Tracker's map poll input: report each streamed response and when its poll ends. */
#include "control/control.h"
#include "control/control_internal.h"

static struct {
    void (*cb)(void *ctx, int in_poll);
    void *ctx;
    int in_poll;
} control_map_poll;

void control_map_health_start(const struct control_cb *cb, void *ctx)
{
    control_map_poll.cb = cb->map_poll;
    control_map_poll.ctx = ctx;
    control_map_poll.in_poll = 0;
}

static void report(int in_poll)
{
    if (!in_poll && !control_map_poll.in_poll)
        return;
    control_map_poll.in_poll = in_poll;
    if (control_map_poll.cb)
        control_map_poll.cb(control_map_poll.ctx, in_poll);
}

void control_map_poll_received(void)
{
    report(1);
}

void control_map_poll_ended(void)
{
    report(0);
}
