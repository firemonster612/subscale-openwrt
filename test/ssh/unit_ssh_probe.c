/* Check the inherited environment at exec in the SSH login capability probe. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "ssh/ssh_internal.h"
#include "ssh/ssh_session_internal.h"
#include <pwd.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

enum {
    PROBE_CLEAN = 1,
    PROBE_INHERITED_SOCKET
};
static volatile int *probe_result;
static struct ssh_conn conn;

uid_t __wrap_geteuid(void)
{
    return 0;
}
WRAP_STUB(geteuid);

int __wrap_execl(const char *path, const char *arg, ...)
{
    (void)path;
    (void)arg;
    *probe_result = getenv("NOTIFY_SOCKET") ? PROBE_INHERITED_SOCKET : PROBE_CLEAN;
    _exit(0);
}
WRAP_STUB(execl);

int main(void)
{
    int *result =
        mmap(NULL, sizeof *result, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(result != MAP_FAILED);
    probe_result = result;
    CHECK(!setenv("NOTIFY_SOCKET", "@systemd-test", 1));
    const struct passwd *user = getpwuid(getuid());
    CHECK(user);
    fmt_copy(conn.grant.local_user, sizeof conn.grant.local_user, user->pw_name);
    fmt_copy(conn.grant.account, sizeof conn.grant.account, user->pw_name);
    conn.grant.uid = user->pw_uid;
    conn.grant.gid = user->pw_gid;
    /* With no PTY device, startup stops after the capability probe. */
    struct ssh_chan ch = {.conn = &conn, .pty = 1};
    CHECK_INT(ssh_child_start(&ch, NULL), 1);
    CHECK_INT(*probe_result, PROBE_CLEAN);
    CHECK_STR(getenv("NOTIFY_SOCKET"), "@systemd-test");
    CHECK(!munmap(result, sizeof *result));
    return 0;
}
