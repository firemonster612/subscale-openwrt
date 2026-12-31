/* Check RFC 1928 framing, incremental parsing and RFC 1929 authentication. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/clock.h"
#include "../support/listener.h"
#include "proxy/proxy_internal.h"
#include "proxy/socks5.h"
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void framing(void)
{
    const uint8_t request[] = {5, 1, 0, 3, 4, 'p', 'e', 'e', 'r', 0, 80};
    struct socks5_request r;
    for (size_t n = 0; n < sizeof request; n++)
        CHECK(!socks5_parse(request, n, &r));
    CHECK(socks5_parse(request, sizeof request, &r) == sizeof request);
    CHECK(r.command == 1 && r.dst.port == 80 && !strcmp(r.dst.host, "peer"));
    const uint8_t greeting[] = {5, 2, 0, 2};
    CHECK(socks5_greeting(greeting, sizeof greeting, 0) == 4);
    CHECK(socks5_greeting(greeting, sizeof greeting, 2) == 4);
    CHECK(socks5_greeting(greeting, sizeof greeting, 1) < 0);
    const uint8_t auth[] = {1, 1, 'u', 1, 'p'};
    for (size_t n = 0; n < sizeof auth; n++)
        CHECK(!socks5_auth(auth, n, "u", "p"));
    CHECK(socks5_auth(auth, sizeof auth, "u", "p") == 5);
    CHECK(socks5_auth(auth, sizeof auth, "u", "x") < 0);
    uint8_t reply[SOCKS5_MAX_FRAME];
    const struct socks5_addr bound = {.host = "127.0.0.1", .port = 1080};
    CHECK(socks5_reply(reply, 0, &bound) == 10);
    const uint8_t expected[] = {5, 0, 0, 1, 127, 0, 0, 1, 4, 56};
    CHECK(!memcmp(reply, expected, sizeof expected));
    CHECK(socks5_parse(reply, sizeof expected, &r) == 10 && !strcmp(r.dst.host, bound.host));
    const uint8_t udp[] = {0, 0, 0, 1, 127, 0, 0, 1, 0, 53, 'x'};
    CHECK(socks5_udp_parse(udp, sizeof udp, &r.dst) == 10 && r.dst.port == 53);
    CHECK(socks5_udp_parse(udp, 9, &r.dst) < 0);
}

/* Make slot exhaustion deterministic, then free the slots while the clients wait. */
static void simultaneous_dials(unsigned count)
{
    CHECK(!loop_init());
    const struct proxy_config config = {.socks_address = "", .http_address = ""};
    CHECK(!proxy_start(&config));
    struct netaddr addr = listener_loopback(AF_INET);
    int backend = listener_open(&addr, 0);
    unsigned port = addr.port;
    uint8_t request[] = {5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, (uint8_t)(port >> 8), (uint8_t)port};
    uint8_t pending[PROXY_PENDING_DIALS] = {0};
    for (unsigned i = 0; i < PROXY_PENDING_DIALS; i++)
        CHECK(!proxy_pending_take(&pending[i]));
    int clients[16];
    const struct netaddr peer = {0};
    CHECK(count <= sizeof clients / sizeof *clients);
    for (unsigned i = 0; i < count; i++) {
        int pair[2];
        CHECK(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair));
        clients[i] = pair[0];
        CHECK(write(pair[0], request, sizeof request) == sizeof request);
        proxy_accept(pair[1], PROXY_SOCKS, &peer);
    }
    loop_drive(20);
    for (unsigned i = 0; i < count; i++) {
        uint8_t reply[16];
        ssize_t n = read(clients[i], reply, sizeof reply);
        if (i < PROXY_CONNECTIONS)
            CHECK(n == 2 && reply[0] == 5 && reply[1] == 0);
        else
            CHECK(!n || (n < 0 && errno == ECONNRESET));
    }
    for (unsigned i = 0; i < PROXY_PENDING_DIALS; i++)
        proxy_pending_drop(&pending[i]);
    loop_drive(20);
    for (unsigned i = 0; i < count; i++) {
        if (i < PROXY_CONNECTIONS) {
            uint8_t reply[10];
            CHECK(read(clients[i], reply, sizeof reply) == sizeof reply);
            CHECK(reply[0] == 5 && reply[1] == 0);
        }
        CHECK(!close(clients[i]));
    }
    proxy_close();
    CHECK(!close(backend));
}

int main(void)
{
    framing();
    simultaneous_dials(8);
    simultaneous_dials(16);
    return 0;
}
