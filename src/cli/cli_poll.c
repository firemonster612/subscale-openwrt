/* Waits on the CLI's sockets: poll(2) for one descriptor, and a TCP connect bounded by it. */
#include "cli/cli_poll.h"
#include "base/feature.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include <errno.h>
#include <sys/socket.h>
#ifdef __GLIBC__
#include <sys/poll.h>
#else
#include <poll.h>
#endif

int cli_poll(int fd, short events, int timeout_ms)
{
    struct pollfd p = {fd, events, 0};
    if (UTS_HAS_IDENTITYFEDERATION && timeout_ms > 0)
        return loop_poll_until(&p, 1, loop_now() + (unsigned)timeout_ms) < 0 ? errno : 0;
    int rc;
    do {
        rc = poll(&p, 1, timeout_ms);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0)
        return errno;
    return !rc ? ETIMEDOUT : 0;
}
int cli_tcp_connect(const struct netaddr *a, int timeout_ms, int *fd)
{
    union sockaddr_inet sa;
    socklen_t len = netaddr_sockaddr(a, &sa);
    *fd = sock_tcp_connect(&sa.sa, len);
    if (*fd < 0)
        return errno;
    int error = cli_poll(*fd, POLLOUT, timeout_ms);
    return error ? error : sock_connect_result(*fd);
}
