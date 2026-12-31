/* Check systemd notification datagrams at a real Unix socket. */
#define _GNU_SOURCE
#include "../support/loop_drive.h"
#include "../support/scratch.h"
#include "base/loop.h"
#include "ipn/ipn.h"
#include "ipn/ipn_sdnotify.h"
#include "ipn/ipn_state.h"
#include <errno.h>
#include <stddef.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static void wait_for_child(pid_t pid)
{
    int status;
    CHECK_INT(waitpid(pid, &status, 0), pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* Start each sender in a fresh process: the notifier reads its environment once. */
static void notify(const char *path, const char *disabled)
{
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        CHECK_INT(path ? setenv("NOTIFY_SOCKET", path, 1) : unsetenv("NOTIFY_SOCKET"), 0);
        CHECK_INT(disabled ? setenv("TS_DISABLE_FEATURE", disabled, 1)
                           : unsetenv("TS_DISABLE_FEATURE"),
                  0);
        ipn_sdnotify_ready();
        ipn_sdnotify_status("Needs login: %s", "https://login.example.net/auth");
        _exit(0);
    }
    wait_for_child(pid);
}

static void expect_datagram(int fd, const char *expected)
{
    char buf[128];
    ssize_t n = recv(fd, buf, sizeof buf, MSG_DONTWAIT);
    CHECK_INT(n, strlen(expected));
    CHECK(!memcmp(buf, expected, (size_t)n));
}

static void expect_empty(int fd)
{
    char byte;
    CHECK_INT(recv(fd, &byte, 1, MSG_DONTWAIT), -1);
    CHECK_INT(errno, EAGAIN);
}

static void check_backpressure(int fd, const struct sockaddr_un *addr, socklen_t len,
                               const char *path)
{
    int fill = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    CHECK(fill >= 0);
    CHECK_INT(connect(fill, (const struct sockaddr *)addr, len), 0);
    unsigned queued = 0;
    while (send(fill, "queued", 6, 0) == 6)
        queued++;
    CHECK_INT(errno, EAGAIN);
    CHECK(queued > 0);
    CHECK_INT(close(fill), 0);

    pid_t drainer = fork();
    CHECK(drainer >= 0);
    if (!drainer) {
        CHECK(!loop_init());
        loop_drive(100);
        for (unsigned i = 0; i < queued; i++)
            expect_datagram(fd, "queued");
        _exit(0);
    }
    notify(path, NULL);
    wait_for_child(drainer);
    expect_datagram(fd, "READY=1");
    expect_datagram(fd, "STATUS=Needs login: https://login.example.net/auth");
    expect_empty(fd);
}

static int state_socket;
static int saw_needs_login;
static void on_state(const struct ipn_notify *notification)
{
    if (notification->state == IPN_NEEDS_LOGIN) {
        expect_empty(state_socket);
        saw_needs_login = 1;
    }
}

static void check_state_order(int fd, const char *path)
{
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        const struct ipn_cb cb = {.notify = on_state};
        state_socket = fd;
        CHECK(!setenv("NOTIFY_SOCKET", path, 1));
        CHECK(!unsetenv("TS_DISABLE_FEATURE"));
        CHECK(!loop_init());
        CHECK(!ipn_init("mem:", 0, &cb));
        CHECK(!ipn_start(NULL, NULL));
        CHECK(saw_needs_login);
        ipn_shutdown();
        _exit(0);
    }
    wait_for_child(pid);
    expect_datagram(fd, "STATUS=Needs login: ");
    expect_empty(fd);
}

static void check_socket(const char *path)
{
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    size_t len = fmt_copy(addr.sun_path, sizeof addr.sun_path, path);
    CHECK(len < sizeof addr.sun_path);
    if (*path == '@')
        addr.sun_path[0] = 0;
    else
        len++;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0);
    socklen_t addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + len);
    CHECK_INT(bind(fd, (const struct sockaddr *)&addr, addrlen), 0);
    notify(NULL, NULL);
    expect_empty(fd);
    notify(path, "not-sdnotify,sdnotify-extra");
    expect_datagram(fd, "READY=1");
    expect_datagram(fd, "STATUS=Needs login: https://login.example.net/auth");
    expect_empty(fd);
    notify(path, "ssh, \tTS_OMIT_SDNOTIFY \t,taildrop");
    expect_empty(fd);
    if (*path != '@') {
        check_backpressure(fd, &addr, addrlen, path);
        check_state_order(fd, path);
    }
    CHECK_INT(close(fd), 0);
}

int main(void)
{
    char dir[SCRATCH_PATH_MAX], path[SCRATCH_PATH_MAX];
    scratch_unused_file(dir, path, sizeof path, "sdnotify");
    check_socket(path);
    scratch_remove(dir);
    fmt(path, sizeof path, "@subscale-sdnotify-%ld", (long)getpid());
    check_socket(path);
    fd_printf(1, "sdnotify: path, abstract and unset passed\n");
    return 0;
}
