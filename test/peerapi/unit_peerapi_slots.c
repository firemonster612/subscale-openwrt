/* PeerAPI's fixed slots: one peer holds at most PEERAPI_PEER_CONNECTIONS, a
 * connection without a slot waits unread instead of being reset, and request
 * headers must arrive within ten seconds of acceptance however they trickle. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/clock.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/sock.h"
#include "peerapi/peerapi_internal.h"
#include "peerapi_tun.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static struct netmap map;
static uint8_t arena[4096];
static struct netaddr server = {.family = AF_INET, .ip = {127, 0, 0, 1}};
static const char request[] = "GET / HTTP/1.1\r\nHost: peer\r\n\r\n";

static void dial_many(const char *source, int *fds, unsigned n)
{
    for (unsigned i = 0; i < n; i++)
        fds[i] = peerapi_test_dial(source, &server);
    loop_drive(50);
}
/* Open and unanswered: neither reset nor closed. */
static int waiting(int fd)
{
    char byte;
    return recv(fd, &byte, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN;
}
static int answered(int fd)
{
    char reply[2048];
    size_t n = loop_drive_recv(fd, reply, sizeof reply - 1);
    reply[n] = 0;
    return strstr(reply, "200 OK") != NULL;
}
static void ask(int fd)
{
    CHECK(send(fd, request, sizeof request - 1, MSG_NOSIGNAL) == sizeof request - 1);
}
static void reset(int fd)
{
    struct linger linger = {.l_onoff = 1};
    CHECK(!setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof linger));
    close(fd);
}
/* One byte every two seconds still ends at the ten-second header deadline. */
static void trickle(int fd)
{
    for (unsigned second = 0; second <= 12; second += 2) {
        CHECK(send(fd, request + second / 2, 1, MSG_NOSIGNAL) == 1);
        loop_drive(2000);
        char byte;
        ssize_t n = recv(fd, &byte, 1, MSG_DONTWAIT);
        if (!n) {
            CHECK(second >= 8);
            return;
        }
        CHECK(n < 0 && errno == EAGAIN);
    }
    CHECK(!"a trickled request kept its slot past the deadline");
}
int main(void)
{
    CHECK(!loop_init());
    peerapi_tun_init();
    static const char json[] =
        "{\"Node\":{\"ID\":1,\"User\":1,\"Addresses\":[\"127.0.0.1/32\"]},\"Peers\":["
        "{\"ID\":2,\"User\":2,\"Addresses\":[\"127.0.0.2/32\"]},"
        "{\"ID\":3,\"User\":3,\"Addresses\":[\"127.0.0.3/32\"]},"
        "{\"ID\":4,\"User\":4,\"Addresses\":[\"127.0.0.4/32\"]},"
        "{\"ID\":5,\"User\":5,\"Addresses\":[\"127.0.0.5/32\"]}]}";
    netmap_fixture(&map, arena, sizeof arena, json, sizeof json - 1);
    static struct ipn_prefs prefs;
    CHECK(peerapi_reconfig(&map, &prefs));
    server.port = peerapi_port(&server);
    _Static_assert(PEERAPI_PEER_CONNECTIONS * 2 == PEERAPI_CONNECTIONS, "two peers fill the slots");
    int a[PEERAPI_PEER_CONNECTIONS + PEERAPI_WAITING], b[PEERAPI_PEER_CONNECTIONS];

    /* Peer A takes its share; its next connection waits, and B is still served. */
    dial_many("127.0.0.2", a, PEERAPI_PEER_CONNECTIONS + 1);
    CHECK(waiting(a[PEERAPI_PEER_CONNECTIONS]));
    int c = peerapi_test_dial("127.0.0.4", &server);
    ask(c);
    CHECK(answered(c));
    close(c);

    /* Every slot busy: C waits, then takes the slot B frees, ahead of A at its share. */
    dial_many("127.0.0.3", b, PEERAPI_PEER_CONNECTIONS);
    c = peerapi_test_dial("127.0.0.4", &server);
    ask(c);
    loop_drive(50);
    CHECK(waiting(c));
    close(b[0]);
    CHECK(answered(c));
    close(c);
    CHECK(waiting(a[PEERAPI_PEER_CONNECTIONS]));

    /* The waiting room full too: D stays in the listen backlog, then is served. */
    dial_many("127.0.0.2", a + PEERAPI_PEER_CONNECTIONS + 1, PEERAPI_WAITING - 1);
    int d = peerapi_test_dial("127.0.0.5", &server);
    ask(d);
    loop_drive(50);
    CHECK(waiting(d));
    for (unsigned i = 0; i < PEERAPI_PEER_CONNECTIONS + PEERAPI_WAITING; i++)
        CHECK(waiting(a[i]));
    reset(a[PEERAPI_PEER_CONNECTIONS + PEERAPI_WAITING - 1]);
    CHECK(answered(d));
    close(d);

    trickle(peerapi_test_dial("127.0.0.5", &server));
    CHECK(peerapi_reconfig(NULL, NULL));
    return 0;
}
