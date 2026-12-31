/* A UDP socket and a TCP socket on one port number, as a DNS upstream has. */
#ifndef SUBSCALE_TEST_PORT_PAIR_H
#define SUBSCALE_TEST_PORT_PAIR_H
#include "base/sock.h"
#include "check.h"
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

/* Binds *udp and *tcp to the same port and stores its address in *addr; the TCP socket is
 * bound, not yet listening, and gets tcp_flags (SOCK_NONBLOCK, SOCK_CLOEXEC) besides
 * SOCK_STREAM. The kernel picks the UDP port, and another process may already hold that TCP
 * port (the dev container shares the host's network), so a taken port means another pair. */
static inline void port_pair(int *udp, int *tcp, struct sockaddr_in *addr, int tcp_flags)
{
    for (int attempt = 0;; attempt++) {
        CHECK(attempt < 32);
        *udp = sock_udp_bind(AF_INET, 0);
        socklen_t len = sizeof *addr;
        CHECK(*udp >= 0 && !getsockname(*udp, (struct sockaddr *)addr, &len));
        *tcp = socket(AF_INET, SOCK_STREAM | tcp_flags, 0);
        CHECK(*tcp >= 0);
        if (!bind(*tcp, (const struct sockaddr *)addr, sizeof *addr))
            return;
        CHECK(errno == EADDRINUSE);
        close(*tcp);
        close(*udp);
    }
}
#endif
