/* The asynchronous sudo check of localapi_sudo.h. */
#define _GNU_SOURCE
#include "localapi/localapi_sudo.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/loop_child.h"
#include "base/proc.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

enum {
    SUDO_TIMEOUT_MS = 3000
};

void localapi_sudo_stop(struct localapi_sudo *s)
{
    loop_timer_stop(&s->timer);
    loop_child_cancel(&s->child);
}

static void sudo_exited(struct loop_fd *f, uint32_t events)
{
    (void)events;
    struct loop_child *child = container_of(f, struct loop_child, readiness);
    int status = loop_child_reap_watch(child, NULL);
    struct localapi_sudo *s = container_of(child, struct localapi_sudo, child);
    loop_timer_stop(&s->timer);
    s->done(s, status == 0);
}
static void sudo_timeout(struct loop_timer *timer)
{
    struct localapi_sudo *s = container_of(timer, struct localapi_sudo, timer);
    (void)loop_child_expire(&s->child);
}

int localapi_sudo_start(struct localapi_sudo *s, const char *user, localapi_sudo_fn *done)
{
    char arg[288];
    if (fmt(arg, sizeof arg, "--other-user=%s", user) >= sizeof arg)
        return -1;
    const char *const argv[] = {"sudo", arg, "--list", "tailscale", NULL};
    pid_t pid;
    if (proc_spawn(argv[0], argv, -1, -1, &pid))
        return -1;
    loop_child_watch(&s->child, pid, sudo_exited);
    s->done = done;
    s->timer.cb = sudo_timeout;
    loop_timer_set(&s->timer, SUDO_TIMEOUT_MS);
    return 0;
}
