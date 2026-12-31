/* PeerAPI tests in TUN mode, and their peers' connections. */
#ifndef SUBSCALE_TEST_PEERAPI_TUN_H
#define SUBSCALE_TEST_PEERAPI_TUN_H
#include "../support/check.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include "conn/conn.h"
#include "engine/engine.h"
#include <sys/socket.h>

/* Host sockets on lo, plus the netstack the daemon's engine always starts:
 * PeerAPI's listeners take peers through it in TUN mode too. */
static inline void peerapi_tun_init(void)
{
    static const struct engine_cb cb;
    CHECK(!engine_init(NULL, 0, &cb));
    conn_init("lo");
}

/* A connection from source, a loopback address, to to; the kernel completes it even while
 * it is unaccepted. */
static inline int peerapi_test_dial(const char *source, const struct netaddr *to)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct netaddr ip;
    union sockaddr_inet addr;
    CHECK(fd >= 0 && !netaddr_parse(&ip, source));
    CHECK(!bind(fd, &addr.sa, netaddr_sockaddr(&ip, &addr)));
    CHECK(!connect(fd, &addr.sa, netaddr_sockaddr(to, &addr)));
    return fd;
}
#endif
