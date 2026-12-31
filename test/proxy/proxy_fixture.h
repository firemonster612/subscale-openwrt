/* Loopback sockets for the proxy's tests: a client of the proxy, and one request and reply
 * over it. */
#ifndef SUBSCALE_TEST_PROXY_FIXTURE_H
#define SUBSCALE_TEST_PROXY_FIXTURE_H
#include "../support/check.h"
#include "../support/loop_drive.h"
#include "base/bytes.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include "proto/http_date.h"
#include "proxy/socks5.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>

/* A client connected to the IPv4 proxy at addr, which has had the time to accept it. */
static inline int proxy_fixture_client(const struct netaddr *addr)
{
    union sockaddr_inet sa;
    socklen_t len = netaddr_sockaddr(addr, &sa);
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0);
    int result = connect(fd, &sa.sa, len);
    CHECK(!result || errno == EINPROGRESS);
    loop_drive(10);
    return fd;
}
/* Send request over fd, run the loop, and receive the reply's first bytes into out. */
static inline size_t proxy_fixture_exchange(int fd, const void *request, size_t n, uint8_t *out,
                                            size_t cap)
{
    CHECK(send(fd, request, n, MSG_NOSIGNAL) == (ssize_t)n);
    loop_drive(20);
    ssize_t size = recv(fd, out, cap, 0);
    CHECK(size > 0);
    return (size_t)size;
}
/* A SOCKS5 greeting that offers no authentication and a CONNECT to 127.0.0.1 port, as one
 * write, in request: its size. */
static inline size_t proxy_fixture_socks_connect_loopback(uint8_t request[13], uint16_t port)
{
    static const uint8_t head[] = {SOCKS5_VERSION,
                                   1,
                                   SOCKS5_NO_AUTH_REQUIRED,
                                   SOCKS5_VERSION,
                                   SOCKS5_CONNECT,
                                   0,
                                   SOCKS5_IPV4,
                                   127,
                                   0,
                                   0,
                                   1};
    memcpy(request, head, sizeof head);
    put_be16(request + sizeof head, port);
    return sizeof head + 2;
}
/* Removes the Date header from the NUL-terminated reply after checking that it holds the
 * time now and comes just before Content-Length, where Go's server writes it. */
static inline void proxy_fixture_take_date(char *reply)
{
    char *line = strstr(reply, "\r\nDate: ");
    CHECK(line);
    line += 2;
    int64_t when, now = time(NULL);
    CHECK(!http_date_parse(line + 6, 29, &when) && when <= now && when >= now - 5);
    CHECK(!strncmp(line + 35, "\r\nContent-Length: ", 18));
    memmove(line, line + 37, strlen(line + 37) + 1);
}
/* An HTTP proxy's reply to an absolute request it cannot forward, its Date taken out: the
 * reference's empty 502 from httputil.ReverseProxy, with the Connection: close the proxy
 * sends because it closes after every error reply. */
static const char proxy_fixture_http_bad_gateway[] =
    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
/* What that client receives when the proxy's dial fails: the greeting's answer, then a
 * general failure naming the zero IPv4 endpoint. */
static const uint8_t proxy_fixture_socks_dial_failed[] = {SOCKS5_VERSION,
                                                          SOCKS5_NO_AUTH_REQUIRED,
                                                          SOCKS5_VERSION,
                                                          SOCKS5_GENERAL_FAILURE,
                                                          0,
                                                          SOCKS5_IPV4,
                                                          0,
                                                          0,
                                                          0,
                                                          0,
                                                          0,
                                                          0};
#endif
