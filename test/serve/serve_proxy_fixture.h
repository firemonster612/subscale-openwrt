/* A Serve HTTP connection between a client socket the test holds and, for proxy handlers, a
 * backend that Serve dials on the loopback; the test checks only what those sockets see.
 * Include it after ../support/clock.h, which the test's time-dependent cases need. */
#ifndef SUBSCALE_TEST_SERVE_PROXY_FIXTURE_H
#define SUBSCALE_TEST_SERVE_PROXY_FIXTURE_H
#include "../netmap/netmap_fixture.h"
#include "../support/listener.h"
#include "../support/loop_drive.h"
#include "base/fmt.h"
#include "serve/serve.h"
#include "serve/serve_internal.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define SERVE_PROXY_TEST_NODE1 "{\"Node\":{\"Name\":\"node1.tail.test.\"}}"

static struct netmap serve_proxy_test_map;
static uint8_t serve_proxy_test_arena[8192];
static struct serve_config serve_proxy_test_config;
/* The test's sockets: the client and Serve's end of it, the loopback listener every proxy
 * handler points at, and the backend connection Serve's proxy made to it. */
static int serve_proxy_test_client, serve_proxy_test_served, serve_proxy_test_listener,
    serve_proxy_test_backend = -1;
static unsigned serve_proxy_test_backend_port;

static inline void serve_proxy_test_send_text(int fd, const char *text)
{
    size_t n = strlen(text);
    CHECK(write(fd, text, n) == (ssize_t)n);
}
static inline void serve_proxy_test_read_text(int fd, char *out, size_t cap)
{
    size_t used = 0;
    while (used + 1 < cap) {
        ssize_t n = read(fd, out + used, cap - used - 1);
        if (n <= 0) {
            CHECK(!n || errno == EAGAIN);
            break;
        }
        used += (size_t)n;
    }
    out[used] = 0;
}
/* Whether the other end of fd has closed, whatever it left unread. */
static inline int serve_proxy_test_peer_closed(int fd)
{
    struct pollfd p = {.fd = fd, .events = POLLRDHUP};
    CHECK(poll(&p, 1, 0) >= 0);
    return !!(p.revents & (POLLRDHUP | POLLHUP));
}
/* Let Serve act on everything the sockets hold, at the current time; then the clock moves
 * on 1 ms. */
static inline void serve_proxy_test_pump(void)
{
    loop_drive(1);
}
static inline void serve_proxy_test_listen_backend(void)
{
    struct netaddr at = listener_loopback(AF_INET);
    serve_proxy_test_listener = listener_open(&at, SOCK_NONBLOCK);
    serve_proxy_test_backend_port = at.port;
}
/* A client of the node at 100.64.0.1, or with SERVE_ACCEPT_FUNNEL one through Funnel, has
 * connected to port 8080 and sent nothing yet. */
static inline void serve_proxy_test_open_exchange(const char *json, const char *node,
                                                  unsigned flags)
{
    CHECK(!loop_init());
    conn_init(NULL);
    netmap_fixture(&serve_proxy_test_map, serve_proxy_test_arena, sizeof serve_proxy_test_arena,
                   node, strlen(node));
    CHECK(!serve_config_parse(&serve_proxy_test_config, json, strlen(json)));
    serve_apply(&serve_proxy_test_map, serve_config_view(&serve_proxy_test_config));
    struct conn_listener l = {.addr.port = 8080};
    struct netaddr peer;
    CHECK(!netaddr_parse(&peer, "100.64.0.1"));
    struct conn *front = serve_http_accept(&l, &peer, flags, "");
    CHECK(front);
    int fds[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fds));
    CHECK(!conn_adopt(front, fds[0]));
    serve_proxy_test_served = fds[0];
    serve_proxy_test_client = fds[1];
}
static inline void serve_proxy_test_ask(const char *request)
{
    serve_proxy_test_send_text(serve_proxy_test_client, request);
    serve_proxy_test_pump();
}
/* /api/ proxies to the backend's /base, and everything else answers "next". */
static inline void serve_proxy_test_start(const char *request)
{
    char json[256];
    fmt(json, sizeof json,
        "{\"Web\":{\"node1.tail.test:8080\":{\"Handlers\":{"
        "\"/api/\":{\"Proxy\":\"http://127.0.0.1:%u/base\"},"
        "\"/\":{\"Text\":\"next\"}}}}}",
        serve_proxy_test_backend_port);
    serve_proxy_test_open_exchange(json, SERVE_PROXY_TEST_NODE1, 0);
    serve_proxy_test_ask(request);
}
/* The request head and any body bytes Serve's proxy has written to the backend. */
static inline void serve_proxy_test_accept_backend(char *head, size_t cap)
{
    serve_proxy_test_pump();
    serve_proxy_test_backend = accept4(serve_proxy_test_listener, NULL, NULL, SOCK_NONBLOCK);
    CHECK(serve_proxy_test_backend >= 0);
    serve_proxy_test_pump();
    serve_proxy_test_read_text(serve_proxy_test_backend, head, cap);
}
static inline void serve_proxy_test_finish(void)
{
    serve_apply(NULL, (struct serve_view){0});
    CHECK(!close(serve_proxy_test_client));
    if (serve_proxy_test_backend >= 0) {
        CHECK(!close(serve_proxy_test_backend));
        serve_proxy_test_backend = -1;
    }
}
#endif
