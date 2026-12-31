/* Exercise connected UDP receive bounds and moving a live lwIP socket. */
#include "../netmap/netmap_fixture.h"
#include "base/bytes.h"
#include "base/loop.h"
#include "netstack/netstack.h"
#include "netstack/netstack_conn.h"
#include "proto/packet.h"
#include <errno.h>

static uint8_t output[TAILCFG_MTU], arena[4096];
static void discard(size_t n)
{
    (void)n;
}
static void send_reply(uint16_t port, uint8_t value, uint16_t len)
{
    enum {
        IP_HEADER = 20,
        UDP_HEADER = 8
    };
    uint8_t packet[IP_HEADER + UDP_HEADER + 1] = {0x45, 0, 0,   0,  0, 0, 0,   0,  64, PROTO_UDP,
                                                  0,    0, 100, 64, 0, 2, 100, 64, 0,  1};
    uint16_t n = (uint16_t)(IP_HEADER + UDP_HEADER + len);
    put_be16(packet + 2, n);
    put_be16(packet + 10, packet_checksum(packet, IP_HEADER, 0));
    put_be16(packet + IP_HEADER, 53);
    put_be16(packet + IP_HEADER + 2, port);
    put_be16(packet + IP_HEADER + 4, (uint16_t)(UDP_HEADER + len));
    packet[IP_HEADER + UDP_HEADER] = value;
    netstack_input(packet, n);
}
static void expect_reply(struct netstack_conn *c, uint8_t value)
{
    uint8_t byte = 0;
    CHECK(netstack_conn_read(c, &byte, sizeof byte) == 1 && byte == value);
}
int main(void)
{
    CHECK(!loop_init());
    netstack_init(output, discard);
    struct netmap map;
    netmap_init(&map, arena, sizeof arena);
    const char json[] = "{\"Node\":{\"Addresses\":[\"100.64.0.1/32\"]}}";
    netmap_apply(&map, json, sizeof json - 1);
    CHECK(!netstack_reconfig(&map));
    struct netaddr peer, local;
    CHECK(!netaddr_parse_port(&peer, "100.64.0.2:53"));
    struct netstack_conn original = {0}, moved = {0};
    CHECK(!netstack_conn_dial_udp(&original, &peer));
    CHECK(!netstack_conn_sockname(&original, &local));

    send_reply(local.port, 0, 0);
    for (uint8_t i = 1; i <= 5; i++)
        send_reply(local.port, i, 1);
    netstack_conn_move(&moved, &original);
    uint8_t byte;
    CHECK(netstack_conn_read(&original, &byte, sizeof byte) == -1 && errno == EAGAIN);
    for (uint8_t i = 1; i <= 4; i++)
        expect_reply(&moved, i);
    CHECK(netstack_conn_read(&moved, &byte, sizeof byte) == -1 && errno == EAGAIN);
    send_reply(local.port, 6, 1);
    expect_reply(&moved, 6);
    netstack_conn_close(&moved);
    netstack_close();
    return 0;
}
