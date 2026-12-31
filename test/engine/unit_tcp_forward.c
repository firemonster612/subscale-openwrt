/* Exercise forwarding identity, admission caps, eviction, retransmits, cancellation, IPv4-mapped
 * destinations and TUN isolation. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/check.h"
#include "../support/listener.h"
#include "../support/loop_drive.h"
#include "base/bytes.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include "conn/conn.h"
#include "engine/engine.h"
#include "engine/engine_internal.h"
#include "netmap/netmap.h"
#include "netstack/netstack.h"
#include "proto/packet.h"
#include <errno.h>
#include <sys/socket.h>
#include <unistd.h>

static uint8_t output[TAILCFG_MTU];
static void discard(size_t n)
{
    (void)n;
}
static void inject(struct netaddr dst, unsigned client, unsigned port)
{
    uint8_t syn[PACKET_TCP_HEADER_LEN] = {[PACKET_TCP_HEADER_LEN_OFFSET] =
                                              (PACKET_TCP_HEADER_LEN / 4) << 4,
                                          [PACKET_TCP_FLAGS_OFFSET] = PACKET_TCP_FLAG_SYN};
    put_be16(syn, (uint16_t)port);
    put_be16(syn + 2, dst.port);
    struct netaddr src = {.family = AF_INET, .ip = {100, 64, 0, (uint8_t)client}};
    if (dst.family == AF_INET6) {
        CHECK(!netaddr_parse(&src, "fd7a:115c:a1e0::"));
        src.ip[15] = (uint8_t)client;
    }
    const struct engine_ip header = {
        .family = dst.family, .src = src.ip, .dst = dst.ip, .proto = PROTO_TCP};
    size_t n = engine_build_ip(&header, syn, sizeof syn);
    struct packet q;
    CHECK(!packet_parse(&q, engine_ip_buffer(), n));
    CHECK(engine_tcp_forward_input(&q));
}
static unsigned connections(int fd)
{
    unsigned n = 0;
    int accepted;
    while ((accepted = accept4(fd, NULL, NULL, SOCK_CLOEXEC)) >= 0) {
        n++;
        close(accepted);
    }
    CHECK(errno == EAGAIN);
    return n;
}
/* Whether the backend accepted as fd has closed its end. */
static int closed(int fd)
{
    char b;
    return recv(fd, &b, 1, MSG_DONTWAIT) == 0;
}
static void identity_before_dial_ready(int fd, uint16_t port)
{
    static uint8_t arena[4096];
    struct netmap map;
    netmap_init(&map, arena, sizeof arena);
    const char json[] = "{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.2/32\"]}}";
    netmap_apply(&map, json, sizeof json - 1);
    CHECK(!netstack_reconfig(&map));
    const struct netaddr local = {.family = AF_INET, .ip = {100, 64, 0, 2}, .port = port};
    inject(local, 1, 1000);

    /* The kernel can accept this connection before our event loop dispatches dial_ready. */
    union sockaddr_inet peer;
    int backend = sock_tcp_accept(fd, &peer);
    CHECK(backend >= 0);
    struct netaddr accepted = netaddr_from_sockaddr(&peer), identity = accepted;
    const struct netaddr client = {.family = AF_INET, .ip = {100, 64, 0, 1}};
    CHECK(engine_forward_identity(&identity, PROTO_TCP));
    CHECK(netaddr_equal(&identity, &client));

    engine_tcp_forward_clear();
    CHECK(!engine_forward_identity(&accepted, PROTO_TCP));
    close(backend);
}
/* A client's share counts flows past their dial, so its idle relays cannot fill the table. */
static void share_counts_handshakes(int fd, struct netaddr dst)
{
    for (unsigned i = 0; i < 10; i++)
        inject(dst, 1, 1000 + i);
    loop_drive(100);
    for (unsigned i = 0; i < 6; i++)
        inject(dst, 1, 1100 + i);
    inject(dst, 2, 2000);
    CHECK_INT(connections(fd), 11);
    engine_tcp_forward_clear();
}
/* An IPv4-mapped destination never reaches a kernel connect(); gVisor drops it before its
 * forwarder sees it. */
static void mapped_destination(int fd, struct netaddr dst)
{
    struct netaddr mapped;
    CHECK(!netaddr_parse(&mapped, "::ffff:127.0.0.1"));
    mapped.port = dst.port;
    inject(mapped, 1, 3000);
    CHECK(!connections(fd));
    engine_tcp_forward_clear();
}
int main(void)
{
    CHECK(!loop_init());
    conn_init(NULL);
    netstack_init(output, discard);
    struct netaddr dst = listener_loopback(AF_INET);
    int fd = listener_open(&dst, SOCK_NONBLOCK | SOCK_CLOEXEC);
    for (unsigned i = 0; i < 12; i++) {
        inject(dst, 1, 1000 + i);
        inject(dst, 1, 1000 + i);
    }
    int first[10];
    for (unsigned i = 0; i < 10; i++)
        CHECK((first[i] = accept4(fd, NULL, NULL, SOCK_CLOEXEC)) >= 0);
    CHECK(!connections(fd));
    for (unsigned i = 0; i < 6; i++)
        inject(dst, 2, 2000 + i);
    CHECK(connections(fd) == 6);
    /* A full table evicts the oldest flow of the client that holds the most, but never to
     * give that client another. */
    inject(dst, 3, 3000);
    CHECK(connections(fd) == 1);
    CHECK(closed(first[0]) && !closed(first[1]));
    inject(dst, 1, 1000);
    CHECK(!connections(fd));
    for (unsigned i = 0; i < 10; i++)
        close(first[i]);
    engine_tcp_forward_clear();
    for (unsigned i = 0; i < 10; i++)
        inject(dst, 1, 1000 + i);
    CHECK(connections(fd) == 10);
    engine_tcp_forward_clear();
    identity_before_dial_ready(fd, dst.port);
    share_counts_handshakes(fd, dst);
    mapped_destination(fd, dst);
    conn_init("ts0");
    struct packet q = {.proto = PROTO_TCP, .flags = 2, .dst = dst};
    CHECK(!engine_tcp_forward_input(&q));
    CHECK(!connections(fd));
    close(fd);
    netstack_close();
    return 0;
}
