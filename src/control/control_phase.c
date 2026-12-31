/* The control connection's phase and its legal steps: control_phase_enter, its one writer,
 * checks every step against control_phase_successors. */
#include "base/lifecycle.h"
#include "control/control_internal.h"
#include "control/control_testing.h"
#include <stdint.h>

static enum control_phase control_phase;

/* Each phase's legal successors, the phase's diagram. The connect sequence is IDLE -> RESOLVING
 * -> CONNECTING [-> TLS_HANDSHAKE] -> KEY -> KEY_DONE, then a close and a new dial, KEY_DONE ->
 * IDLE -> RESOLVING -> CONNECTING [-> TLS_HANDSHAKE] -> UPGRADE -> SESSION. Later attempts
 * runs RESOLVING -> CONNECTING [-> TLS_HANDSHAKE] -> UPGRADE. control_close_connection takes
 * every phase but OFF to IDLE: a failure's backoff, a login, logout or pause, a shutdown, a
 * finished logout and the TLS fallback each close. test/control/unit_control_phase.c drives
 * every step. */
static const uint16_t control_phase_successors[] = {
    [CONTROL_PHASE_OFF] = TO(CONTROL_PHASE_IDLE), /* control_start */
    /* IDLE -> CONNECTING: the upgrade's dial, and the TLS fallback's, each after a close.
     * IDLE -> IDLE: a close with nothing open, as when a failure recorded while idle backs off,
     * or a restart or shutdown comes before the dial. IDLE -> BACKOFF: control_back_off, after
     * its close. IDLE -> OFF: control_shutdown, after its close. */
    [CONTROL_PHASE_IDLE] = TO(CONTROL_PHASE_RESOLVING) | TO(CONTROL_PHASE_CONNECTING) |
        TO(CONTROL_PHASE_IDLE) | TO(CONTROL_PHASE_BACKOFF) | TO(CONTROL_PHASE_OFF),
    [CONTROL_PHASE_RESOLVING] = TO(CONTROL_PHASE_CONNECTING) | TO(CONTROL_PHASE_IDLE),
    /* CONNECTING -> CONNECTING: the dial failed, and the next address is dialed. */
    [CONTROL_PHASE_CONNECTING] = TO(CONTROL_PHASE_CONNECTING) | TO(CONTROL_PHASE_TLS_HANDSHAKE) |
        TO(CONTROL_PHASE_KEY) | TO(CONTROL_PHASE_UPGRADE) | TO(CONTROL_PHASE_IDLE),
    [CONTROL_PHASE_TLS_HANDSHAKE] =
        TO(CONTROL_PHASE_KEY) | TO(CONTROL_PHASE_UPGRADE) | TO(CONTROL_PHASE_IDLE),
    [CONTROL_PHASE_KEY] = TO(CONTROL_PHASE_KEY_DONE) | TO(CONTROL_PHASE_IDLE),
    [CONTROL_PHASE_KEY_DONE] = TO(CONTROL_PHASE_IDLE),
    [CONTROL_PHASE_UPGRADE] = TO(CONTROL_PHASE_SESSION) | TO(CONTROL_PHASE_IDLE),
    [CONTROL_PHASE_SESSION] = TO(CONTROL_PHASE_IDLE),
    /* BACKOFF -> IDLE: the wait ended (control_work), or a close: a restart, a shutdown, or a
     * failure recorded while waiting. */
    [CONTROL_PHASE_BACKOFF] = TO(CONTROL_PHASE_IDLE),
};

void control_phase_enter(enum control_phase next)
{
    lifecycle_check(control_phase_successors, control_phase, next);
    control_phase = next;
}
enum control_phase control_phase_current(void)
{
    return control_phase;
}
void control_test_reach_upgrade(void)
{
    static const enum control_phase walk[] = {CONTROL_PHASE_BACKOFF, CONTROL_PHASE_IDLE,
                                              CONTROL_PHASE_RESOLVING, CONTROL_PHASE_CONNECTING,
                                              CONTROL_PHASE_UPGRADE};
    for (unsigned i = 0; i + 1 < sizeof walk / sizeof *walk; i++)
        if (control_phase == walk[i])
            control_phase_enter(walk[i + 1]);
}
