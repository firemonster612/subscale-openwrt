/* Sockets a test binds for its own servers: a TCP listener at a port the kernel picks. */
#ifndef SUBSCALE_TEST_LISTENER_H
#define SUBSCALE_TEST_LISTENER_H
#include "base/netaddr.h"
#include "base/sock.h"
#include "check.h"
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

/* 127.0.0.1 or ::1, port 0. */
static inline struct netaddr listener_loopback(int family)
{
    struct netaddr at;
    CHECK(!netaddr_parse(&at, family == AF_INET ? "127.0.0.1" : "::1"));
    return at;
}
/* A socket of type (SOCK_STREAM or SOCK_DGRAM, with SOCK_NONBLOCK or SOCK_CLOEXEC as the test
 * needs) bound to *at, IPv6-only for an IPv6 address. Port 0 lets the kernel pick, and at->port
 * gets the port bound. Returns -1 when the address or port is unavailable, as on a machine
 * without IPv6 loopback, so the caller decides whether that fails or skips its case. */
static inline int listener_bind(struct netaddr *at, int type)
{
    int fd = socket(at->family, type, 0);
    if (fd < 0)
        return -1;
    int one = 1;
    if (at->family == AF_INET6)
        CHECK(!setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one));
    union sockaddr_inet sa;
    socklen_t len = netaddr_sockaddr(at, &sa);
    if (bind(fd, &sa.sa, len)) {
        close(fd);
        return -1;
    }
    CHECK(!getsockname(fd, &sa.sa, &len));
    at->port = netaddr_from_sockaddr(&sa).port;
    return fd;
}
/* A TCP socket listening on *at, bound as listener_bind binds it; flags are SOCK_NONBLOCK and
 * SOCK_CLOEXEC as the test needs. Fails the test when it cannot listen there. Use it for any
 * TCP server a test runs in-process or in a child; port_pair.h serves a DNS upstream instead. */
static inline int listener_open(struct netaddr *at, int flags)
{
    int fd = listener_bind(at, SOCK_STREAM | flags);
    CHECK(fd >= 0 && !listen(fd, SOMAXCONN));
    return fd;
}
#endif
