/* Check that stalled and idle loopback connections cannot hold the child's workers or slots. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/listener.h"
#include "../support/scratch.h"
#include "drive/drive_internal.h"
#include "drive/drive_lock.h"
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

enum {
    IDLE_MS = 200,
    REPLY_MS = 3000,
};

static const char token[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

static int dial(const struct netaddr *a)
{
    union sockaddr_inet sa;
    socklen_t len = netaddr_sockaddr(a, &sa);
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0 && !connect(fd, &sa.sa, len));
    return fd;
}

static int answered(const struct netaddr *a)
{
    int fd = dial(a);
    fd_printf(fd, "OPTIONS /%s/docs/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", token);
    struct pollfd p = {.fd = fd, .events = POLLIN};
    int r = poll(&p, 1, REPLY_MS);
    CHECK(!close(fd));
    return r == 1;
}

static pid_t serve(const char *root, struct netaddr *a)
{
    *a = listener_loopback(AF_INET);
    int l = listener_open(a, SOCK_CLOEXEC);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        static uint64_t generations[1];
        drive_lock_init(generations, 1, 1);
        char *pairs[] = {"docs", (char *)root};
        const struct drive_shares s = {.token = token, .pairs = pairs, .count = 2};
        _exit(drive_server(l, &s, IDLE_MS));
    }
    CHECK(!close(l));
    return pid;
}

/* One byte each puts every worker in a blocking read for the rest of a request head. */
static void stalled_workers(const struct netaddr *a)
{
    int stalled[DRIVE_WORKERS];
    for (unsigned i = 0; i < DRIVE_WORKERS; i++) {
        stalled[i] = dial(a);
        CHECK(write(stalled[i], "G", 1) == 1);
    }
    CHECK(answered(a));
    for (unsigned i = 0; i < DRIVE_WORKERS; i++)
        CHECK(!close(stalled[i]));
}

/* Silent connections fill every poller slot, so accept stops until idle ones close. */
static void idle_slots(const struct netaddr *a)
{
    int idle[DRIVE_CONNECTIONS];
    for (unsigned i = 0; i < DRIVE_CONNECTIONS; i++)
        idle[i] = dial(a);
    CHECK(answered(a));
    for (unsigned i = 0; i < DRIVE_CONNECTIONS; i++)
        CHECK(!close(idle[i]));
}

int main(void)
{
    char root[SCRATCH_PATH_MAX];
    scratch_dir(root, sizeof root, "drive-deadline");
    struct netaddr a;
    pid_t pid = serve(root, &a);
    CHECK(answered(&a));
    stalled_workers(&a);
    idle_slots(&a);
    CHECK(!kill(pid, SIGKILL));
    CHECK(waitpid(pid, NULL, 0) == pid);
    return 0;
}
