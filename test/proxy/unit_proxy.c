/* Exercise SOCKS5, HTTP CONNECT, absolute requests, authentication and UDP over real sockets. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/listener.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/sock.h"
#include "conn/conn.h"
#include "proxy/proxy.h"
#include "proxy/socks5.h"
#include "proxy_fixture.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static struct loop_fd origin, accepted;
static char received[4096];
static size_t used;

static void origin_ready(struct loop_fd *io, uint32_t events)
{
    (void)events;
    ssize_t n = recv(io->fd, received + used, sizeof received - used - 1, 0);
    CHECK(n > 0);
    used += (size_t)n;
    received[used] = 0;
    if (!strstr(received, "\r\n\r\n"))
        return;
    const char reply[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    CHECK(send(io->fd, reply, sizeof reply - 1, MSG_NOSIGNAL) == sizeof reply - 1);
    loop_del(io);
    close(io->fd);
}
static void origin_accept(struct loop_fd *io, uint32_t events)
{
    (void)events;
    int fd = accept4(io->fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    CHECK(fd >= 0);
    accepted = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = origin_ready};
    used = 0;
    CHECK(!loop_add(&accepted));
}
static void protocols(const struct netaddr *proxy, const struct netaddr *target)
{
    uint8_t request[1024], reply[2048];
    struct socks5_addr dst = {.host = "127.0.0.1", .port = target->port};
    int fd = proxy_fixture_client(proxy);
    memcpy(request, "\5\1\0", 3);
    size_t n = socks5_reply(request + 3, 1, &dst) + 3;
    n += fmt((char *)request + n, sizeof request - n, "GET / HTTP/1.1\r\nHost: peer\r\n\r\n");
    n = proxy_fixture_exchange(fd, request, n, reply, sizeof reply - 1);
    CHECK(n > 12 && reply[0] == 5 && !reply[1] && reply[2] == 5 && !reply[3]);
    CHECK(!memcmp(reply + n - 2, "ok", 2));
    close(fd);
    fd = proxy_fixture_client(proxy);
    n = fmt(
        (char *)request, sizeof request,
        "CONNECT 127.0.0.1:%u HTTP/1.1\r\nHost: peer\r\n\r\nGET / HTTP/1.1\r\nHost: peer\r\n\r\n",
        target->port);
    n = proxy_fixture_exchange(fd, request, n, reply, sizeof reply - 1);
    reply[n] = 0;
    CHECK(strstr((char *)reply, "HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 200 OK"));
    CHECK(!memcmp(reply + n - 2, "ok", 2));
    close(fd);
    fd = proxy_fixture_client(proxy);
    n = fmt((char *)request, sizeof request,
            "GET http://127.0.0.1:%u/path?q=1 HTTP/1.1\r\nHost: wrong\r\nConnection: "
            "secret\r\nSecret: hidden\r\nProxy-Authorization: hidden\r\nX-Test: kept\r\n"
            "x-request-id: 7\r\nCONTENT-type: a\r\n\r\n",
            target->port);
    n = proxy_fixture_exchange(fd, request, n, reply, sizeof reply - 1);
    CHECK(!memcmp(reply + n - 2, "ok", 2));
    CHECK(strstr(received, "GET /path?q=1 HTTP/1.1\r\n"));
    CHECK(!strstr(received, "hidden") && !strstr(received, "wrong"));
    CHECK(strstr(received, "X-Test: kept\r\n") &&
          strstr(received, "X-Forwarded-For: 127.0.0.1\r\n"));
    /* Names reach the origin canonical, as Go's server reads them. */
    CHECK(strstr(received, "\r\nX-Request-Id: 7\r\n") &&
          strstr(received, "\r\nContent-Type: a\r\n"));
    close(fd);
    /* A request target that is neither absolute nor CONNECT gets Go's http.Error 400. The
     * proxy closes after it, so it says Connection: close though the client did not ask. */
    fd = proxy_fixture_client(proxy);
    static const char bad[] = "GET /path HTTP/1.1\r\nHost: peer\r\n\r\n";
    n = proxy_fixture_exchange(fd, bad, sizeof bad - 1, reply, sizeof reply - 1);
    reply[n] = 0;
    proxy_fixture_take_date((char *)reply);
    CHECK_STR((char *)reply,
              "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\n"
              "X-Content-Type-Options: nosniff\r\nContent-Length: 50\r\nConnection: close\r\n"
              "\r\nbogus RequestURI; must be absolute URL or CONNECT\n");
    close(fd);
}
static void udp(const struct netaddr *proxy)
{
    struct netaddr target = {.family = AF_INET, .ip = {127, 0, 0, 1}};
    int echo = listener_bind(&target, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC);
    CHECK(echo >= 0);
    int fd = proxy_fixture_client(proxy);
    uint8_t reply[1024], request[1024];
    CHECK(proxy_fixture_exchange(fd, "\5\1\0", 3, reply, sizeof reply) == 2);
    struct socks5_addr dst = {.host = "0.0.0.0"};
    size_t n = socks5_reply(request, 3, &dst);
    n = proxy_fixture_exchange(fd, request, n, reply, sizeof reply);
    struct socks5_request parsed;
    CHECK(socks5_parse(reply, n, &parsed) == (int)n && !parsed.command);
    struct netaddr relay;
    CHECK(!netaddr_parse(&relay, parsed.dst.host));
    relay.port = parsed.dst.port;
    union sockaddr_inet sa;
    socklen_t len = netaddr_sockaddr(&relay, &sa);
    int dgram = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    CHECK(dgram >= 0);
    dst.port = target.port;
    memcpy(dst.host, "127.0.0.1", sizeof "127.0.0.1");
    n = socks5_reply(request, 0, &dst);
    memset(request, 0, 3);
    memcpy(request + n, "udp", 3);
    CHECK(sendto(dgram, request, n + 3, 0, &sa.sa, len) == (ssize_t)n + 3);
    loop_drive(10);
    len = sizeof sa;
    CHECK(recvfrom(echo, reply, sizeof reply, 0, &sa.sa, &len) == 3 && !memcmp(reply, "udp", 3));
    CHECK(sendto(echo, "udp", 3, 0, &sa.sa, len) == 3);
    loop_drive(10);
    ssize_t size = recv(dgram, reply, sizeof reply, 0);
    CHECK(size == (ssize_t)n + 3 && !memcmp(reply + n, "udp", 3));
    close(fd);
    loop_drive(10);
    close(dgram);
    close(echo);
}
/* A SOCKS5 CONNECT to target named by its address type (RFC 1928 section 5), then a GET
 * through it: the origin's "ok" comes back. */
static void socks_get(const struct netaddr *proxy, uint8_t type, const void *host, size_t len,
                      uint16_t port)
{
    uint8_t request[512] = {
        SOCKS5_VERSION, 1, SOCKS5_NO_AUTH_REQUIRED, SOCKS5_VERSION, SOCKS5_CONNECT, 0, type};
    size_t n = 7;
    if (type == SOCKS5_DOMAIN_NAME)
        request[n++] = (uint8_t)len;
    memcpy(request + n, host, len);
    n += len;
    put_be16(request + n, port);
    n += 2;
    n += fmt((char *)request + n, sizeof request - n, "GET / HTTP/1.1\r\nHost: peer\r\n\r\n");
    uint8_t reply[2048];
    int fd = proxy_fixture_client(proxy);
    n = proxy_fixture_exchange(fd, request, n, reply, sizeof reply);
    CHECK(n > 12 && reply[0] == SOCKS5_VERSION && reply[1] == SOCKS5_NO_AUTH_REQUIRED);
    CHECK(reply[2] == SOCKS5_VERSION && reply[3] == SOCKS5_SUCCESS);
    CHECK(!memcmp(reply + n - 2, "ok", 2));
    close(fd);
}
/* An IPv4 address, a name, and an IPv6 address where the host has ::1. */
static int socks_address_types(const struct netaddr *proxy, const struct netaddr *target)
{
    socks_get(proxy, SOCKS5_IPV4, target->ip, 4, target->port);

    /* The proxy resolves the name itself, here from the hosts file's localhost. */
    socks_get(proxy, SOCKS5_DOMAIN_NAME, "localhost", 9, target->port);

    struct netaddr target6 = listener_loopback(AF_INET6);
    int v6 = listener_bind(&target6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (v6 < 0) {
        fd_printf(1, "SKIP socks5 IPv6 target: this host has no ::1 (%s)\n", strerror(errno));
        return 0;
    }
    CHECK(!listen(v6, SOMAXCONN));
    struct loop_fd origin6 = {.fd = v6, .events = EPOLLIN, .cb = origin_accept};
    CHECK(!loop_add(&origin6));
    socks_get(proxy, SOCKS5_IPV6, target6.ip, 16, target6.port);
    loop_del(&origin6);
    close(v6);
    return 1;
}
/* CONNECT with nothing sent after it: the 200 comes alone, and the tunnel then carries the
 * request sent after it. */
static void connect_then_request(const struct netaddr *proxy, const struct netaddr *target)
{
    char request[256];
    uint8_t reply[2048];
    int fd = proxy_fixture_client(proxy);
    size_t n = fmt(request, sizeof request, "CONNECT 127.0.0.1:%u HTTP/1.1\r\nHost: peer\r\n\r\n",
                   target->port);
    n = proxy_fixture_exchange(fd, request, n, reply, sizeof reply - 1);
    static const char established[] = "HTTP/1.1 200 OK\r\n\r\n";
    CHECK(n == sizeof established - 1 && !memcmp(reply, established, n));
    static const char get[] = "GET / HTTP/1.1\r\nHost: peer\r\n\r\n";
    n = proxy_fixture_exchange(fd, get, sizeof get - 1, reply, sizeof reply - 1);
    reply[n] = 0;
    CHECK(!strncmp((char *)reply, "HTTP/1.1 200 OK\r\n", 17) && !memcmp(reply + n - 2, "ok", 2));
    close(fd);
}
/* A target that refuses the connection: SOCKS5's general failure with the zero IPv4
 * endpoint, CONNECT's http.Error 500 naming the dial error in Tailscale-Connect-Error and
 * always closing, and an absolute request's empty 502, as the scenarios record for the
 * reference. */
static void refused_target(const struct netaddr *proxy)
{
    struct netaddr closed = listener_loopback(AF_INET);
    int bound = listener_bind(&closed, SOCK_STREAM | SOCK_CLOEXEC);
    CHECK(bound >= 0);
    uint8_t reply[1024];
    char request[256];

    uint8_t socks[13];
    int fd = proxy_fixture_client(proxy);
    size_t n = proxy_fixture_exchange(
        fd, socks, proxy_fixture_socks_connect_loopback(socks, closed.port), reply, sizeof reply);
    CHECK(n == sizeof proxy_fixture_socks_dial_failed &&
          !memcmp(reply, proxy_fixture_socks_dial_failed, n));
    close(fd);

    fd = proxy_fixture_client(proxy);
    n = fmt(request, sizeof request, "CONNECT 127.0.0.1:%u HTTP/1.1\r\nHost: peer\r\n\r\n",
            closed.port);
    n = proxy_fixture_exchange(fd, request, n, reply, sizeof reply - 1);
    reply[n] = 0;
    proxy_fixture_take_date((char *)reply);
    CHECK_STR((char *)reply,
              "HTTP/1.1 500 Internal Server Error\r\n"
              "Content-Type: text/plain; charset=utf-8\r\n"
              "Tailscale-Connect-Error: dial tcp: connection failed\r\n"
              "X-Content-Type-Options: nosniff\r\nContent-Length: 28\r\n"
              "Connection: close\r\n\r\ndial tcp: connection failed\n");
    close(fd);

    fd = proxy_fixture_client(proxy);
    n = fmt(request, sizeof request, "GET http://127.0.0.1:%u/ HTTP/1.1\r\nHost: peer\r\n\r\n",
            closed.port);
    n = proxy_fixture_exchange(fd, request, n, reply, sizeof reply - 1);
    reply[n] = 0;
    proxy_fixture_take_date((char *)reply);
    CHECK_STR((char *)reply, proxy_fixture_http_bad_gateway);
    close(fd);
    close(bound);
}
/* An origin that takes an absolute request and hangs up without a byte: the client gets the
 * same empty 502 as a failed dial, as httputil.ReverseProxy answers. */
static void silent_origin(const struct netaddr *proxy)
{
    struct netaddr silent = {.family = AF_INET, .ip = {127, 0, 0, 1}};
    int listening = listener_open(&silent, SOCK_NONBLOCK | SOCK_CLOEXEC);
    char request[256], reply[256];
    int fd = proxy_fixture_client(proxy);
    size_t n = fmt(request, sizeof request,
                   "GET http://127.0.0.1:%u/ HTTP/1.1\r\nHost: peer\r\n\r\n", silent.port);
    CHECK(send(fd, request, n, MSG_NOSIGNAL) == (ssize_t)n);
    loop_drive(20);
    int origin_fd = accept4(listening, NULL, NULL, SOCK_CLOEXEC);
    CHECK(origin_fd >= 0 && recv(origin_fd, reply, sizeof reply, 0) > 0);
    close(origin_fd);
    n = loop_drive_recv(fd, reply, sizeof reply - 1);
    reply[n] = 0;
    proxy_fixture_take_date((char *)reply);
    CHECK_STR((char *)reply, proxy_fixture_http_bad_gateway);
    close(fd);
    close(listening);
}
int main(void)
{
    CHECK(!loop_init());
    conn_init("test");
    struct netaddr target = {.family = AF_INET, .ip = {127, 0, 0, 1}}, proxy = target;
    origin = (struct loop_fd){.fd = listener_open(&target, SOCK_NONBLOCK | SOCK_CLOEXEC),
                              .events = EPOLLIN,
                              .cb = origin_accept};
    CHECK(!loop_add(&origin));
    int reserved = listener_open(&proxy, SOCK_NONBLOCK | SOCK_CLOEXEC);
    close(reserved);
    char address[NETADDR_PORT_TEXT_MAX];
    netaddr_format_port(&proxy, address, sizeof address);
    struct proxy_config config = {.socks_address = address, .http_address = address};
    CHECK(!proxy_start(&config));
    protocols(&proxy, &target);
    int have_ipv6 = socks_address_types(&proxy, &target);
    connect_then_request(&proxy, &target);
    refused_target(&proxy);
    silent_origin(&proxy);
    udp(&proxy);
    proxy_close();
    config.username = "user";
    config.password = "pass";
    CHECK(!proxy_start(&config));
    int fd = proxy_fixture_client(&proxy);
    uint8_t reply[16];
    CHECK(proxy_fixture_exchange(fd, "\5\1\0", 3, reply, sizeof reply) == 2 && reply[1] == 255);
    close(fd);
    fd = proxy_fixture_client(&proxy);
    CHECK(proxy_fixture_exchange(fd, "\5\1\2", 3, reply, sizeof reply) == 2 && reply[1] == 2);
    CHECK(proxy_fixture_exchange(fd, "\1\4user\4pass", 11, reply, sizeof reply) == 2 && !reply[1]);
    close(fd);
    proxy_close();
    loop_del(&origin);
    close(origin.fd);
    if (!have_ipv6)
        return 77;
    return 0;
}
