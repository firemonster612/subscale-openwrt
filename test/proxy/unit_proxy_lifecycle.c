/* Take the proxy client's stage steps that unit_proxy's protocol runs do not: a hang-up in each
 * handshake stage, dial deadlines that pass once the target has answered, a client that resets
 * before its reply goes out, and a shutdown mid-dial. proxy_enter aborts on a step its table
 * lacks. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/listener.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "proxy/proxy.h"
#include "proxy/socks5.h"
#include "proxy_fixture.h"
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

enum {
    /* The longer of the proxy's two dial deadlines, HTTP's. */
    DIAL_DEADLINE_MS = 30000
};
/* What happens once the proxy's dial reaches the target and before the proxy hears that it
 * connected. On loopback the handshake completes inside the proxy's connect, so the target's
 * listener is ready before the dial's socket joins the loop, and its accept runs first. */
enum target_answer {
    TARGET_LATE,         /* the dial's deadline passes, then the target answers "late" */
    TARGET_CLIENT_RESET, /* the client resets its connection to the proxy */
    TARGET_SHUTDOWN      /* the daemon closes the proxy */
};
static struct {
    struct loop_fd io;
    struct netaddr addr;
    enum target_answer answer;
    int client, accepted;
} target;
static struct netaddr proxy_addr;

static void target_accept(struct loop_fd *io, uint32_t events)
{
    (void)events;
    target.accepted = accept4(io->fd, NULL, NULL, SOCK_CLOEXEC);
    CHECK(target.accepted >= 0);
    if (target.answer == TARGET_LATE)
        test_clock_skip(DIAL_DEADLINE_MS);
    else if (target.answer == TARGET_CLIENT_RESET) {
        struct linger reset = {.l_onoff = 1};
        CHECK(!setsockopt(target.client, SOL_SOCKET, SO_LINGER, &reset, sizeof reset));
        close(target.client);
    } else
        proxy_close();
}
/* A client sends request, which makes the proxy dial the target, and the target answers as
 * told: what the client receives before the proxy closes it, if it is still there. */
static size_t dial(enum target_answer answer, const void *request, size_t n, uint8_t *reply,
                   size_t cap)
{
    target.answer = answer;
    target.accepted = -1;
    target.client = proxy_fixture_client(&proxy_addr);
    CHECK(send(target.client, request, n, MSG_NOSIGNAL) == (ssize_t)n);
    loop_drive(20);
    CHECK(target.accepted >= 0);
    if (answer == TARGET_LATE)
        CHECK(send(target.accepted, "late", 4, MSG_NOSIGNAL) == 4);
    close(target.accepted);
    if (answer == TARGET_CLIENT_RESET) {
        loop_drive(20);
        return 0;
    }
    size_t got = loop_drive_recv(target.client, reply, cap);
    close(target.client);
    return got;
}
/* The deadline passes once the dial has connected. As in the reference, it bounds only the
 * dial: SOCKS5 still sends its success reply, and both protocols relay the target's answer. */
static void late_target(void)
{
    uint8_t request[64], reply[256];
    size_t n = proxy_fixture_socks_connect_loopback(request, target.addr.port);
    n = dial(TARGET_LATE, request, n, reply, sizeof reply);
    CHECK(n == 16 && reply[3] == SOCKS5_SUCCESS && !memcmp(reply + 12, "late", 4));
    n = fmt((char *)request, sizeof request, "GET http://127.0.0.1:%u/ HTTP/1.1\r\n\r\n",
            target.addr.port);
    n = dial(TARGET_LATE, request, n, reply, sizeof reply);
    CHECK(n == 4 && !memcmp(reply, "late", 4));
}
/* A client connects to the listener at addr, sends the n bytes of greeting (if any) and
 * reads the two-byte answer, then hangs up. */
static void hang_up(const struct netaddr *addr, const char *greeting, size_t n)
{
    int fd = proxy_fixture_client(addr);
    uint8_t reply[16];
    if (n)
        CHECK(proxy_fixture_exchange(fd, greeting, n, reply, sizeof reply) == 2);
    close(fd);
    loop_drive(10);
}
/* A free loopback port's address, as text for proxy_config, in addr and text. */
static void free_port(struct netaddr *addr, char text[NETADDR_PORT_TEXT_MAX])
{
    *addr = (struct netaddr){.family = AF_INET, .ip = {127, 0, 0, 1}};
    close(listener_open(addr, SOCK_NONBLOCK | SOCK_CLOEXEC));
    netaddr_format_port(addr, text, NETADDR_PORT_TEXT_MAX);
}
/* Separate SOCKS5 and HTTP listeners, with credentials: hang-ups in GREETING, AUTH and
 * HTTP_HEAD. */
static void separate_listeners(void)
{
    struct netaddr socks, http;
    char socks_text[NETADDR_PORT_TEXT_MAX], http_text[NETADDR_PORT_TEXT_MAX];
    free_port(&socks, socks_text);
    free_port(&http, http_text);
    const struct proxy_config config = {.socks_address = socks_text,
                                        .http_address = http_text,
                                        .username = "user",
                                        .password = "pass"};
    CHECK(!proxy_start(&config));
    hang_up(&socks, NULL, 0);
    hang_up(&socks, "\5\1\2", 3);
    hang_up(&http, NULL, 0);
    proxy_close();
}
int main(void)
{
    CHECK(!loop_init());
    conn_init("test");
    separate_listeners();
    target.addr = (struct netaddr){.family = AF_INET, .ip = {127, 0, 0, 1}};
    target.io = (struct loop_fd){.fd = listener_open(&target.addr, SOCK_NONBLOCK | SOCK_CLOEXEC),
                                 .events = EPOLLIN,
                                 .cb = target_accept};
    CHECK(!loop_add(&target.io));
    char address[NETADDR_PORT_TEXT_MAX];
    free_port(&proxy_addr, address);
    const struct proxy_config config = {.socks_address = address, .http_address = address};
    CHECK(!proxy_start(&config));
    hang_up(&proxy_addr, NULL, 0);
    hang_up(&proxy_addr, "\5\1\0", 3);
    late_target();
    uint8_t request[64], reply[64];
    size_t n = proxy_fixture_socks_connect_loopback(request, target.addr.port);
    dial(TARGET_CLIENT_RESET, request, n, reply, sizeof reply);
    /* The greeting's answer, then the end of the stream: this closes the proxy. */
    CHECK(dial(TARGET_SHUTDOWN, request, n, reply, sizeof reply) == 2);
    loop_del(&target.io);
    close(target.io.fd);
    return 0;
}
