/* Unix listener safety and nonblocking TCP socket setup. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/listener.h"
#include "../support/scratch.h"
#include "base/fmt.h"
#include "base/sock.h"
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

static void unix_test(void)
{
    char path[108];
    int temp = scratch_file(path, sizeof path, "sock");
    close(temp);
    struct stat original, kept;
    CHECK(lstat(path, &original) == 0);
    CHECK(sock_unix_listen(path) < 0 && errno == EEXIST);
    CHECK(lstat(path, &kept) == 0 && kept.st_ino == original.st_ino && S_ISREG(kept.st_mode));
    CHECK(unlink(path) == 0);
    CHECK(symlink("missing-socket-target", path) == 0);
    CHECK(sock_unix_listen(path) < 0 && errno == EEXIST);
    CHECK(lstat(path, &kept) == 0 && S_ISLNK(kept.st_mode));
    CHECK(unlink(path) == 0);
    mode_t mask = umask(077);
    int server = sock_unix_listen(path);
    CHECK(server >= 0);
    umask(mask);
    struct stat st;
    CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0666);
    CHECK(fcntl(server, F_GETFL) & O_NONBLOCK);
    CHECK(fcntl(server, F_GETFD) & FD_CLOEXEC);
    CHECK(sock_unix_listen(path) < 0 && errno == EADDRINUSE);
    int fd = sock_unix_connect(path);
    CHECK(fd >= 0 && sock_connect_result(fd) == 0);
    close(fd);
    close(server);
    server = sock_unix_listen(path);
    CHECK(server >= 0);
    close(server);
    unlink(path);
    /* An abstract name dials as it listens, as Go's net.Dial("unix", "@name"). */
    CHECK(fmt(path, sizeof path, "@subscale-unit-loop-%ld", (long)getpid()) < sizeof path);
    server = sock_unix_listen(path);
    fd = sock_unix_connect(path);
    CHECK(server >= 0 && fd >= 0 && sock_connect_result(fd) == 0);
    close(fd);
    close(server);
    fd = sock_udp_bind(AF_INET6, 0);
    CHECK(fd >= 0);
    close(fd);
}

static void assert_tcp_nodelay(int fd)
{
    int enabled;
    socklen_t len = sizeof enabled;
    CHECK(!getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, &len));
    CHECK(enabled == 1);
}
static int tcp_connect_test(const struct sockaddr *addr, socklen_t len)
{
    int fd = sock_tcp_connect(addr, len);
    CHECK(fd >= 0);
    CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK);
    CHECK(fcntl(fd, F_GETFD) & FD_CLOEXEC);
    struct pollfd p = {fd, POLLOUT, 0};
    CHECK(poll(&p, 1, 2000) == 1 && sock_connect_result(fd) == 0);
    assert_tcp_nodelay(fd);
    CHECK(sock_connect_result(-1) == EBADF);
    return fd;
}
static void tcp_accept_test(int server)
{
    union sockaddr_inet peer;
    int fd = sock_tcp_accept(server, &peer);
    CHECK(fd >= 0);
    assert_tcp_nodelay(fd);
    close(fd);
}
static void tcp_test(void)
{
    struct netaddr at = listener_loopback(AF_INET);
    int server = listener_open(&at, SOCK_CLOEXEC);
    union sockaddr_inet sa;
    socklen_t len = netaddr_sockaddr(&at, &sa);
    int fd = tcp_connect_test(&sa.sa, len);
    tcp_accept_test(server);
    close(fd);
    close(server);
}
int main(void)
{
    unix_test();
    tcp_test();
    return 0;
}
