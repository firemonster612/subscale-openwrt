/* Test-only entry points into the control client, for states that only a live server or the
 * kernel would otherwise produce. Product code never calls these. */
#ifndef SUBSCALE_CONTROL_TESTING_H
#define SUBSCALE_CONTROL_TESTING_H

#include "base/loop.h"
#include "control/control.h"
#include <stdint.h>

/* The connection's socket is fd, already connected, with Noise up on it (its keys all zero):
 * a test sees the real Noise writes and the socket's backpressure. Returns the socket's loop
 * registration, whose callback takes readiness events as the loop delivers them, or NULL when
 * the loop refuses fd. */
struct loop_fd *control_test_adopt_socket(int fd);
/* The phase steps from BACKOFF, IDLE, RESOLVING or CONNECTING up to UPGRADE through its checked
 * writer, as a dial whose Noise upgrade went out leaves it; from UPGRADE or SESSION it stays. */
void control_test_reach_upgrade(void);
/* When the session's watchdog fires, on loop_now's clock, or 0 when it is not armed. */
uint64_t control_test_watchdog(void);
/* When control_work runs next, on loop_now's clock, or 0 when nothing is scheduled. */
uint64_t control_test_next_step(void);
/* The status the session's next callback reports, as it stands. */
const struct control_status *control_test_report(void);
#endif
