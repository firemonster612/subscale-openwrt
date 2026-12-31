/* Asks sudo whether a local user may run tailscale as root, without blocking the event loop:
 * `sudo --other-user=<user> --list tailscale` with its stdio on /dev/null, allowed when it exits
 * 0 within three seconds, as the reference's Linux admin check. */
#ifndef SUBSCALE_LOCALAPI_SUDO_H
#define SUBSCALE_LOCALAPI_SUDO_H
#include "base/loop.h"
#include "base/loop_child.h"

struct localapi_sudo;
typedef void localapi_sudo_fn(struct localapi_sudo *s, int allowed);
struct localapi_sudo {
    struct loop_timer timer;
    struct loop_child child;
    localapi_sudo_fn *done;
};
/* Starts the check in s, which done receives with the answer. Returns -1 when sudo cannot be
 * started; done then never runs. */
int localapi_sudo_start(struct localapi_sudo *s, const char *user, localapi_sudo_fn *done);
/* Ends a check that is still running, without calling done: kills sudo and reaps it. */
void localapi_sudo_stop(struct localapi_sudo *s);
#endif
