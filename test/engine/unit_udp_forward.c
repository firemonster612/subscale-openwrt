/* Exercise UDP forwarding, identities, admission, eviction, IPv4-mapped destinations and cleanup
 * through packet and socket seams. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../prefs/routes_fixture.h"
#include "../support/loop_drive.h"
#include "base/bytes.h"
#include "base/feature.h"
#include "base/loop.h"
#include "base/sock.h"
#include "conn/conn.h"
#include "engine/engine_internal.h"
#include "netmap/netmap.h"
#include "netstack/netstack.h"
#include <errno.h>
#include <string.h>
#include <unistd.h>

static uint8_t output[TAILCFG_MTU], input[TAILCFG_MTU], arena[4096];
static unsigned replies;

static void received(size_t n)
{
    struct packet q;
    CHECK(!packet_parse(&q, output, n));
    CHECK(q.proto == PROTO_UDP && q.dst.port == 10000);
    CHECK(n == 32 && !memcmp(output + q.offset + 8, "b7!!", 4));
    replies++;
    loop_stop();
}
static struct packet flow(unsigned port, unsigned dstport)
{
    return (struct packet){
        .src = {.family = AF_INET, .ip = {100, 64, 0, 2}, .port = (uint16_t)port},
        .dst = {.family = AF_INET, .ip = {100, 64, 0, 1}, .port = (uint16_t)dstport},
        .proto = PROTO_UDP};
}
static void identity(unsigned port, int expected)
{
    struct netaddr a = {.family = AF_INET, .ip = {127, 0, 0, 1}, .port = (uint16_t)port};
    CHECK(engine_udp_forward_identity(&a) == expected);
    if (expected)
        CHECK(!memcmp(a.ip, "\144\100\0\2", 4) && !a.port);
}
static void admission_sequences(unsigned dstport)
{
    uint8_t live[80] = {0};
    unsigned count = 0;
    uint32_t seed = 0xb7;
    for (unsigned step = 0; step < 512; step++) {
        seed = seed * 1664525u + 1013904223u;
        if (!(seed % 31)) {
            engine_udp_forward_clear();
            memset(live, 0, sizeof live);
            count = 0;
        }
        unsigned slot = (seed >> 16) % 80;
        struct packet q = flow(10000 + slot, dstport);
        int admitted = live[slot] || count < 64;
        CHECK(engine_udp_forward_input(&q) == !admitted);
        if (admitted && !live[slot]) {
            live[slot] = 1;
            count++;
        }
        for (unsigned i = 0; i < 80; i++)
            identity(10000 + i, live[i]);
    }
    engine_udp_forward_clear();
}
static void inject(const struct packet *q)
{
    uint8_t udp[12] = {0};
    put_be16(udp, q->src.port);
    put_be16(udp + 2, q->dst.port);
    put_be16(udp + 4, sizeof udp);
    memcpy(udp + 8, "b7!!", 4);
    size_t n = engine_build_ip(
        &(struct engine_ip){
            .family = AF_INET, .src = q->src.ip, .dst = q->dst.ip, .proto = PROTO_UDP},
        udp, sizeof udp);
    memcpy(input, engine_ip_buffer(), n);
    netstack_input(input, n);
}
static void source_port_collision(int fd, unsigned dstport)
{
    struct packet q = flow(10000, dstport);
    q.src.ip[3] = 3;
    CHECK(!engine_udp_forward_input(&q));
    inject(&q);
    union sockaddr_inet sa;
    socklen_t len = sizeof sa;
    uint8_t data[16];
    CHECK(recvfrom(fd, data, sizeof data, 0, &sa.sa, &len) == 4);
    struct netaddr a = netaddr_from_sockaddr(&sa);
    CHECK(a.port != 10000 && engine_udp_forward_identity(&a));
    CHECK(!memcmp(a.ip, "\144\100\0\3", 4));
    identity(10000, 1);
    engine_udp_forward_clear();
}
static void via_targets(void)
{
    static struct ipn_prefs prefs;
    ipn_prefs_clear(&prefs, IPN_ROUTES_INPUT);
    routes_fixture_set(
        &prefs, "[\"fd7a:115c:a1e0:b1a:0:2a:a7b:0/120\",\"fd7a:115c:a1e0:b1a:0:2a:7f00:0/104\"]");
    engine_via_reconfig(&prefs);
    struct netaddr dest;
    CHECK(!netaddr_parse(&dest, "fd7a:115c:a1e0:b1a:0:2a:a7b:2"));
    CHECK(engine_via_advertised(&dest) == UTS_HAS_ADVERTISEROUTES);
    CHECK(engine_via_target_allowed(&dest));
    CHECK(!netaddr_parse(&dest, "fd7a:115c:a1e0:b1a:0:2a:7f00:1"));
    CHECK(engine_via_advertised(&dest) == UTS_HAS_ADVERTISEROUTES);
    CHECK(!engine_via_target_allowed(&dest));
    CHECK(!netaddr_parse(&dest, "fd7a:115c:a1e0:b1a:0:2b:a7b:2"));
    CHECK(!engine_via_advertised(&dest));
    routes_fixture_set(&prefs, "[\"fd7a:115c:a1e0:b1a:0:2b:a7b:0/120\"]");
    engine_via_reconfig(&prefs);
    CHECK(engine_via_advertised(&dest) == UTS_HAS_ADVERTISEROUTES);
    CHECK(!netaddr_parse(&dest, "fd7a:115c:a1e0:b1a:0:2a:a7b:2"));
    CHECK(!engine_via_advertised(&dest));
    engine_via_reconfig(NULL);
}
/* A full table evicts the oldest flow of the client that holds the most, but never to give
 * that client another. */
static void eviction(unsigned dstport)
{
    struct packet q;
    for (unsigned i = 0; i < 64; i++) {
        q = flow(10000 + i, dstport);
        CHECK(!engine_udp_forward_input(&q));
    }
    q = flow(20000, dstport);
    q.src.ip[3] = 3;
    CHECK(!engine_udp_forward_input(&q));
    identity(10000, 0);
    identity(10001, 1);
    q = flow(10000, dstport);
    CHECK(engine_udp_forward_input(&q));
    engine_udp_forward_clear();
}
/* An IPv4-mapped destination never reaches a kernel socket; gVisor drops it before its
 * forwarder sees it. */
static void mapped_destination(unsigned port)
{
    struct netaddr src, dst;
    CHECK(!netaddr_parse(&src, "fd7a:115c:a1e0::2"));
    CHECK(!netaddr_parse(&dst, "::ffff:127.0.0.1"));
    uint8_t udp[PACKET_UDP_HEADER_LEN] = {0};
    put_be16(udp, 10000);
    put_be16(udp + 2, (uint16_t)port);
    put_be16(udp + PACKET_UDP_LEN_OFFSET, sizeof udp);
    size_t n = engine_build_ip(
        &(struct engine_ip){.family = AF_INET6, .src = src.ip, .dst = dst.ip, .proto = PROTO_UDP},
        udp, sizeof udp);
    struct packet q;
    CHECK(!packet_parse(&q, engine_ip_buffer(), n));
    CHECK(engine_udp_forward_input(&q));
    engine_udp_forward_clear();
}
static void validate_udp6(unsigned port)
{
    struct netaddr src, dst;
    CHECK(!netaddr_parse(&src, "fd7a:115c:a1e0::2"));
    CHECK(!netaddr_parse(&dst, "fd7a:115c:a1e0::1"));
    const struct engine_ip header = {
        .family = AF_INET6, .src = src.ip, .dst = dst.ip, .proto = PROTO_UDP};
    uint8_t udp[PACKET_UDP_HEADER_LEN] = {0}, *ip = engine_ip_buffer();
    put_be16(udp, 10000);
    put_be16(udp + 2, (uint16_t)port);
    put_be16(udp + PACKET_UDP_LEN_OFFSET, sizeof udp);
    size_t n = engine_build_ip(&header, udp, sizeof udp);
    struct packet q;
    CHECK(!packet_parse(&q, ip, n));
    uint8_t *check = ip + q.offset + PACKET_UDP_CSUM_OFFSET;
    uint16_t valid = be16(check);
    put_be16(check, 0);
    CHECK(engine_udp_forward_input(&q));
    put_be16(check, valid);
    CHECK(!engine_udp_forward_input(&q));
    put_be16(check, valid == 1 ? 2 : 1);
    CHECK(engine_udp_forward_input(&q));
    put_be16(udp + PACKET_UDP_LEN_OFFSET, sizeof udp - 1);
    CHECK(engine_build_ip(&header, udp, sizeof udp) == n);
    CHECK(engine_udp_forward_input(&q));
    engine_udp_forward_clear();
}
int main(void)
{
    CHECK(!loop_init());
    conn_init(NULL);
    netstack_init(output, received);
    struct netmap map;
    netmap_init(&map, arena, sizeof arena);
    const char json[] =
        "{\"Node\":{\"ID\":1,\"Addresses\":[\"100.64.0.1/32\",\"fd7a:115c:a1e0::1/128\"]}}";
    netmap_apply(&map, json, sizeof json - 1);
    CHECK(!netstack_reconfig(&map));
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0);
    union sockaddr_inet sa = {
        .v4 = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)}};
    CHECK(!bind(fd, &sa.sa, sizeof sa.v4));
    socklen_t len = sizeof sa;
    CHECK(!getsockname(fd, &sa.sa, &len));
    unsigned dstport = ntohs(sa.v4.sin_port);
    struct packet q = flow(10000, dstport);
    CHECK(!engine_udp_forward_input(&q));
    identity(10000, 1);
    inject(&q);
    uint8_t data[16];
    len = sizeof sa;
    CHECK(recvfrom(fd, data, sizeof data, 0, &sa.sa, &len) == 4);
    CHECK(!memcmp(data, "b7!!", 4) && ntohs(sa.v4.sin_port) == 10000);
    CHECK(sendto(fd, data, 4, 0, &sa.sa, len) == 4);
    loop_drive_run(1000);
    CHECK_INT(replies, 1);
    source_port_collision(fd, dstport);
    CHECK(!engine_udp_forward_input(&q));
    for (unsigned i = 1; i < 64; i++) {
        q = flow(10000 + i, dstport);
        CHECK(!engine_udp_forward_input(&q));
        CHECK(!engine_udp_forward_input(&q));
        identity(10000 + i, 1);
    }
    q = flow(10064, dstport);
    CHECK(engine_udp_forward_input(&q));
    engine_udp_forward_clear();
    identity(10000, 0);
    CHECK(!engine_udp_forward_input(&q));
    engine_udp_forward_clear();
    admission_sequences(dstport);
    eviction(dstport);
    mapped_destination(dstport);
    validate_udp6(dstport);
    conn_init("ts0");
    CHECK(!engine_udp_forward_input(&q));
    identity(10064, 0);
    via_targets();
    close(fd);
    netstack_close();
    return 0;
}
