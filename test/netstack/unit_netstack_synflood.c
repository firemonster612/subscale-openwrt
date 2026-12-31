/* Flood listeners with bare SYNs: half-open connections stay bounded and new ones still start. */
#include "../netmap/netmap_fixture.h"
#include "base/bytes.h"
#include "base/loop.h"
#include "lwip/opt.h"
#include "lwip/prot/ip4.h"
#include "lwip/prot/tcp.h"
#include "lwip/stats.h"
#include "netstack/netstack.h"
#include "netstack/netstack_conn.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <string.h>

extern const size_t netstack_shared_heap_limit;

enum {
    BACKLOG = TCP_DEFAULT_LISTEN_BACKLOG,
    PEER_ISN = 12345,
    FLOOD_PORT = 80,
    OTHER_PORT = 22,
    FIRST_PORT = 1000,
    WATCHED_PORT = 5555
};
static uint8_t packet[TAILCFG_MTU], arena[4096];
static struct netmap map;
static char owners[NETSTACK_LISTENERS];
static unsigned listeners, synacks, accepted;
static uint32_t watched_isn; /* our ISN in the last SYN-ACK to WATCHED_PORT */
static struct netstack_conn conn;
static void output(size_t n)
{
    struct packet q;
    if (packet_parse(&q, packet, n) || q.proto != PROTO_TCP ||
        (q.flags & (TCP_SYN | TCP_ACK)) != (TCP_SYN | TCP_ACK))
        return;
    synacks++;
    if (q.dst.port == WATCHED_PORT)
        watched_isn = be32(q.b + q.offset + 4);
}
static void ready(struct netstack_conn *c, unsigned events)
{
    (void)c;
    (void)events;
}
static struct netstack_conn *accept_conn(struct conn_listener *owner, const struct netaddr *peer)
{
    (void)owner;
    (void)peer;
    accepted++;
    memset(&conn, 0, sizeof conn);
    conn.ready = ready;
    return &conn;
}
static struct netaddr address(const char *text, uint16_t port)
{
    struct netaddr a;
    CHECK(!netaddr_parse(&a, text));
    a.port = port;
    return a;
}
static void listen_on(uint16_t port)
{
    struct netaddr a = address("100.64.0.1", port);
    /* Owners are only keys; any distinct address will do. */
    CHECK(listeners < NETSTACK_LISTENERS);
    CHECK(!netstack_conn_listen(&a, accept_conn, (struct conn_listener *)&owners[listeners++]));
}
static void segment(const char *src, uint16_t sport, uint16_t dport, uint8_t flags, uint32_t ack)
{
    uint8_t b[IP_HLEN + TCP_HLEN] = {0}, pseudo[12] = {0};
    struct netaddr s = address(src, 0), d = address("100.64.0.1", 0);
    b[0] = 0x45;
    put_be16(b + 2, sizeof b);
    b[8] = 64;
    b[9] = PROTO_TCP;
    memcpy(b + 12, s.ip, 4);
    memcpy(b + 16, d.ip, 4);
    put_be16(b + 10, packet_checksum(b, IP_HLEN, 0));
    uint8_t *t = b + IP_HLEN;
    put_be16(t, sport);
    put_be16(t + 2, dport);
    put_be32(t + 4, flags & TCP_ACK ? PEER_ISN + 1 : PEER_ISN);
    put_be32(t + 8, ack);
    t[12] = 5 << 4;
    t[13] = flags;
    put_be16(t + 14, 65535);
    memcpy(pseudo, s.ip, 4);
    memcpy(pseudo + 4, d.ip, 4);
    pseudo[9] = PROTO_TCP;
    put_be16(pseudo + 10, TCP_HLEN);
    put_be16(t + 16, packet_checksum(t, TCP_HLEN, (uint16_t)~packet_checksum(pseudo, 12, 0)));
    netstack_input(b, sizeof b);
}
/* Send count SYNs from one flooding peer; each must be answered. */
static void flood(uint16_t port, unsigned count)
{
    static uint16_t sport = 1024;
    synacks = 0;
    for (unsigned i = 0; i < count; i++)
        segment("100.64.0.2", sport++, port, TCP_SYN, 0);
    CHECK(synacks == count);
}
static void expect_synack(const char *src, uint16_t sport, uint16_t dport)
{
    synacks = 0;
    segment(src, sport, dport, TCP_SYN, 0);
    CHECK(synacks == 1);
}
/* One listener: the flood holds BACKLOG entries, and another peer still gets in and stays. */
static void one_listener(void)
{
    listen_on(FLOOD_PORT);
    listen_on(OTHER_PORT);
    flood(FLOOD_PORT, BACKLOG);
    size_t at_backlog = lwip_stats.mem.used;
    flood(FLOOD_PORT, 2000);
    CHECK(lwip_stats.mem.used == at_backlog);
    expect_synack("100.64.0.3", WATCHED_PORT - 1, OTHER_PORT);
    expect_synack("100.64.0.4", WATCHED_PORT, FLOOD_PORT);
    flood(FLOOD_PORT, 2 * BACKLOG);
    segment("100.64.0.4", WATCHED_PORT, FLOOD_PORT, TCP_ACK, watched_isn + 1);
    CHECK(accepted == 1);
}
/* Listeners at their backlogs fill the heap: reclaim aborts half-open PCBs for new work. */
static void many_listeners(void)
{
    uint16_t port = FIRST_PORT;
    while (lwip_stats.mem.used + BACKLOG * 1024 < netstack_shared_heap_limit) {
        listen_on(port);
        flood(port++, BACKLOG);
    }
    for (unsigned extra = 0; extra < 8; extra++) {
        listen_on(port);
        flood(port++, BACKLOG);
    }
    CHECK(lwip_stats.mem.used <= netstack_shared_heap_limit);
    expect_synack("100.64.0.3", WATCHED_PORT + 1, OTHER_PORT);
    struct netstack_conn out = {.ready = ready};
    struct netaddr dst = address("100.64.0.9", 443);
    CHECK(!netstack_conn_dial(&out, &dst));
}
int main(void)
{
    CHECK(!loop_init());
    netmap_init(&map, arena, sizeof arena);
    netstack_init(packet, output);
    const char *json = "{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.1/32\"]}}";
    netmap_apply(&map, json, strlen(json));
    CHECK(!netstack_reconfig(&map));
    one_listener();
    many_listeners();
    return 0;
}
