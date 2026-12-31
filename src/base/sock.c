/* Create nonblocking sockets and convert addresses to socket form. */
#define _GNU_SOURCE
#include "base/sock.h"
#include "base/netaddr.h"
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#ifdef __GLIBC__
#include <asm-generic/socket.h>
#endif

static uint8_t sock_rx[SOCK_RX_SIZE];

uint8_t *sock_rx_borrow(void)
{
    return sock_rx;
}

socklen_t netaddr_sockaddr(const struct netaddr *a, union sockaddr_inet *out)
{
    memset(out, 0, sizeof *out);
    if (a->family == AF_INET) {
        out->v4.sin_family = AF_INET;
        out->v4.sin_port = htons(a->port);
        memcpy(&out->v4.sin_addr, a->ip, 4);
        return sizeof out->v4;
    }
    out->v6.sin6_family = AF_INET6;
    out->v6.sin6_port = htons(a->port);
    memcpy(&out->v6.sin6_addr, a->ip, 16);
    return sizeof out->v6;
}
struct netaddr netaddr_from_sockaddr(const union sockaddr_inet *a)
{
    struct netaddr out = {.family = (uint8_t)a->sa.sa_family};
    if (out.family == AF_INET) {
        memcpy(out.ip, &a->v4.sin_addr, 4);
        out.port = ntohs(a->v4.sin_port);
    } else {
        memcpy(out.ip, &a->v6.sin6_addr, 16);
        out.port = ntohs(a->v6.sin6_port);
    }
    return out;
}

static int failed(int fd)
{
    int error = errno;
    close(fd);
    errno = error;
    return -1;
}
static void tcp_nodelay(int fd)
{
    /* Go's TCPConn disables Nagle and ignores errors from setting the option. */
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}
/* mark 0 leaves the socket unmarked; failing to set one is ignored, as without root. */
static int connect_socket(int family, const struct sockaddr *addr, socklen_t len, uint32_t mark)
{
    int fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    if (mark)
        (void)sock_set_mark(fd, mark);
    if (family == AF_INET || family == AF_INET6)
        tcp_nodelay(fd);
    if (connect(fd, addr, len) < 0 && errno != EINPROGRESS)
        return failed(fd);
    return fd;
}
int sock_tcp_connect(const struct sockaddr *addr, socklen_t len)
{
    return connect_socket(addr->sa_family, addr, len, 0);
}
int sock_tcp_connect_bypass(const struct sockaddr *addr, socklen_t len)
{
    return connect_socket(addr->sa_family, addr, len, SOCK_BYPASS_MARK);
}
int sock_tcp_accept(int listener, union sockaddr_inet *peer)
{
    socklen_t len = sizeof *peer;
    int fd = accept4(listener, &peer->sa, &len, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd >= 0)
        tcp_nodelay(fd);
    return fd;
}
int sock_connect_result(int fd)
{
    int error;
    socklen_t len = sizeof error;
    return getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) < 0 ? errno : error;
}
int sock_udp_bind(int family, uint16_t port)
{
    if (family != AF_INET && family != AF_INET6) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    union sockaddr_inet a;
    socklen_t len =
        netaddr_sockaddr(&(struct netaddr){.family = (uint8_t)family, .port = port}, &a);
    int fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    /* As Go's "udp6": the IPv4 socket owns IPv4 on the same port. */
    int one = 1;
    if (family == AF_INET6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one) < 0)
        return failed(fd);
    if (bind(fd, &a.sa, len) < 0)
        return failed(fd);
    return fd;
}
/* Size both buffers as Go's sockopts.SetBufferSize: the *BUFFORCE options pass
 * net.core.[rw]mem_max with CAP_NET_ADMIN, else the capped options apply. */
static void sock_set_buffers(int fd, int size)
{
    static const int options[][2] = {{SO_RCVBUFFORCE, SO_RCVBUF}, {SO_SNDBUFFORCE, SO_SNDBUF}};
    for (size_t i = 0; i < 2; i++)
        if (setsockopt(fd, SOL_SOCKET, options[i][0], &size, sizeof size) < 0)
            (void)setsockopt(fd, SOL_SOCKET, options[i][1], &size, sizeof size);
}
int sock_udp_open(int family, uint16_t port, uint16_t *bound)
{
    int fd = sock_udp_bind(family, port);
    if (fd < 0)
        return -1;
    (void)sock_set_mark(fd, SOCK_BYPASS_MARK);
    /* trySetUDPSocketOptions asks for 7 MiB; 1 MiB removed every receive drop
     * in the 16-upload stress and us-bulk just as well (docs/parity/data-path.md, Netstack). */
    sock_set_buffers(fd, 1 << 20);
    union sockaddr_inet a = {0};
    socklen_t len = sizeof a;
    if (getsockname(fd, &a.sa, &len) < 0)
        return failed(fd);
    *bound = netaddr_from_sockaddr(&a).port;
    return fd;
}
_Static_assert(SOCK_UNIX_PATH_MAX == sizeof(((struct sockaddr_un *)0)->sun_path) + 1,
               "an abstract name fills sun_path");
socklen_t sock_unix_address(struct sockaddr_un *a, const char *path)
{
    size_t n = strlen(path), abstract = (size_t)sock_unix_abstract(path);
    if (n + !abstract > sizeof a->sun_path) {
        errno = ENAMETOOLONG;
        return 0;
    }
    *a = (struct sockaddr_un){.sun_family = AF_UNIX};
    memcpy(a->sun_path + abstract, path + abstract, n - abstract);
    return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n + !abstract);
}
int sock_unix_connect(const char *path)
{
    struct sockaddr_un a;
    socklen_t len = sock_unix_address(&a, path);
    return len ? connect_socket(AF_UNIX, (const struct sockaddr *)&a, len, 0) : -1;
}
int sock_unix_listen(const char *path)
{
    struct sockaddr_un a;
    socklen_t len = sock_unix_address(&a, path);
    if (!len)
        return -1;
    int abstract = sock_unix_abstract(path);
    struct stat st;
    if (!abstract && lstat(path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            errno = EEXIST;
            return -1;
        }
        int probe = sock_unix_connect(path);
        if (probe >= 0) {
            close(probe);
            errno = EADDRINUSE;
            return -1;
        }
        /* A full live listener's backlog yields EAGAIN, not ECONNREFUSED. */
        if (errno != ENOENT && errno != ECONNREFUSED)
            return -1;
        if (unlink(path) < 0 && errno != ENOENT)
            return -1;
    } else if (!abstract && errno != ENOENT)
        return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    if (bind(fd, (struct sockaddr *)&a, len) < 0)
        return failed(fd);
    /* Linux safesocket uses peer credentials and explicitly chmods to 0666,
     * independent of the caller's umask. */
    if ((!abstract && chmod(path, 0666) < 0) || listen(fd, 128) < 0) {
        int error = errno;
        if (!abstract)
            unlink(path);
        errno = error;
        return failed(fd);
    }
    return fd;
}
int sock_set_mark(int fd, uint32_t mark)
{
    return setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof mark);
}
