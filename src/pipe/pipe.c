/* The pipeline as a whole: configure both rings, drain them, stop them, guard against draining
 * from inside a drain, and register with wg as the holder of leases that outlive a loop
 * callback. */
#include "pipe/pipe.h"
#include "pipe/pipe_ring.h"
#include "wg/wg_lease.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

static int holds(int fd)
{
    return fd >= 0 && (pipe_tx_holds(fd) || pipe_rx_holds(fd));
}
static const struct wg_lease_holder holder = {
    .recall = pipe_drain,
    .ready = pipe_tx_ready,
    .forget = pipe_rx_forget,
    .holds = holds,
    .enabled = pipe_enabled,
};
static unsigned running; /* enum pipe_work bits */

void pipe_enter(enum pipe_work work)
{
    if (running & (work == PIPE_DRAIN ? ~0u : (unsigned)work))
        abort();
    running |= work;
}
void pipe_leave(enum pipe_work work)
{
    running &= ~(unsigned)work;
}
void pipe_configure(unsigned helpers, const struct pipe_host *host)
{
    wg_lease_hold(&holder);
    pipe_tx_configure(helpers);
    pipe_rx_configure(helpers, host);
}
void pipe_drain(void)
{
    pipe_enter(PIPE_DRAIN);
    pipe_tx_drain();
#if PIPE_RX_DEPTH
    pipe_rx_close();
    pipe_tx_drain();
#endif
    pipe_leave(PIPE_DRAIN);
}
/* Daemon shutdown and reconfiguration, one of the four places the pipeline drains
 * (wg_lease.h). */
void pipe_stop(void)
{
    pipe_drain();
    pipe_tx_close();
    pipe_configure(0, NULL);
}
