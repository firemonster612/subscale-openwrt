/* Exercise the production Quad100 conn handlers over IPv4/IPv6 in-memory lwIP packets. */
#define _POSIX_C_SOURCE 200809L
#include "../netmap/netmap_fixture.h"
#include "../support/loop_drive.h"
#include "../support/wrap.h"
#include "base/bytes.h"
#include "base/dnsmsg.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "engine/engine_dns.h"
#include "engine/engine_internal.h"
#include "netmap/netmap.h"
#include "netstack/netstack.h"
#include "prefs/ipn_prefs.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static uint8_t packet[TAILCFG_MTU], arena[8192], reply[4096];
static struct netmap map;
static const struct ipn_prefs dns_prefs = {.corp_dns = 1, .exit_node_id = "exit"};
static struct conn client;
static struct loop_timer pump;
static struct {
    size_t length;
    uint8_t data[TAILCFG_MTU];
} packets[32];
static unsigned head, tail, connected, closed, backend_dials;
static size_t received, awaited;

int __wrap_conn_dial_bare(struct conn *stream, const struct netaddr *dst)
{
    (void)stream;
    (void)dst;
    backend_dials++;
    errno = ECONNREFUSED;
    return -1;
}
WRAP_STUB(conn_dial_bare);

static void peer_loopback_is_host_only(void)
{
    CHECK(!setenv("TS_DEBUG_NETSTACK_LOOPBACK_PORT", "20443", 1));
    engine_quad100_init();
    conn_init("ts0");
    const uint8_t src[] = {100, 64, 0, 2}, dst[] = TAILCFG_SERVICE_IP4;
    uint8_t syn[PACKET_TCP_HEADER_LEN] = {0};
    put_be16(syn, 10000);
    put_be16(syn + 2, 20443);
    syn[PACKET_TCP_HEADER_LEN_OFFSET] = 5u << 4;
    syn[PACKET_TCP_FLAGS_OFFSET] = PACKET_TCP_FLAG_SYN;
    const struct engine_ip header = {.family = AF_INET, .src = src, .dst = dst, .proto = PROTO_TCP};
    size_t n = engine_build_ip(&header, syn, sizeof syn);
    struct packet q;
    CHECK(!packet_parse(&q, engine_ip_buffer(), n));
    CHECK(engine_quad100_loopback(&q));
    engine_netstack_peer_input(&q);
    CHECK(!backend_dials);
    conn_init(NULL);
}
static int awaited_received(void)
{
    return received >= awaited;
}

static void deliver(struct loop_timer *t)
{
    (void)t;
    for (unsigned batch = 0; head != tail && batch < 32; batch++) {
        unsigned i = head++ % 32;
        netstack_input(packets[i].data, packets[i].length);
    }
    if (head != tail)
        loop_timer_set(&pump, 0);
}
static void output(size_t n)
{
    CHECK(tail - head < 32 && n <= TAILCFG_MTU);
    unsigned i = tail++ % 32;
    memcpy(packets[i].data, packet, n);
    packets[i].length = n;
    loop_timer_set(&pump, 0);
}
static int is_peer(const struct netaddr *addr)
{
    (void)addr;
    return 1;
}
static void ready(struct conn *c, unsigned events)
{
    connected |= events & CONN_OUT;
    if (!(events & (CONN_IN | CONN_HUP)))
        return;
    ssize_t n;
    while ((n = conn_read(c, reply + received, sizeof reply - received - 1)) > 0)
        received += (size_t)n;
    CHECK(!n || errno == EAGAIN || errno == ECONNRESET || errno == ECONNREFUSED);
    closed |= n == 0 || (events & CONN_HUP);
    reply[received] = 0;
}
static void connect_to(const char *ip, unsigned port)
{
    conn_close(&client);
    connected = closed = 0;
    received = 0;
    memset(reply, 0, sizeof reply);
    struct netaddr dst;
    CHECK(!netaddr_parse(&dst, ip));
    dst.port = (uint16_t)port;
    struct packet q = {.proto = PROTO_TCP, .dst = dst};
    netstack_userspace(NULL);
    CHECK(netstack_wants(&q));
    netstack_userspace(is_peer);
    client.ready = ready;
    CHECK(!conn_dial(&client, &dst));
    loop_drive(5);
    CHECK(connected || closed);
}
static void send_bytes(const void *p, size_t n)
{
    CHECK(conn_write(&client, p, n) == (ssize_t)n);
    loop_drive(5);
}
static void dns(const char *ip, const char *update)
{
    static const uint8_t query[] = {0x12, 0x34, 1,   0,   0,   1,   0,   0, 0,   0,
                                    0,    0,    4,   'n', 'o', 'd', 'e', 7, 'e', 'x',
                                    'a',  'm',  'p', 'l', 'e', 0,   0,   1, 0,   1};
    static const uint8_t answer[] = {
        0x12, 0x34, 0x85, 0x80, 0,   1, 0, 1, 0, 0, 0, 0,   4,   'n', 'o', 'd', 'e', 7,   'e', 'x',
        'a',  'm',  'p',  'l',  'e', 0, 0, 1, 0, 1, 4, 'n', 'o', 'd', 'e', 7,   'e', 'x', 'a', 'm',
        'p',  'l',  'e',  0,    0,   1, 0, 1, 0, 0, 0, 5,   0,   4,   100, 64,  0,   1};
    connect_to(ip, 53);
    uint8_t framed[2 * (sizeof query + 2)];
    put_be16(framed, sizeof query);
    memcpy(framed + 2, query, sizeof query);
    memcpy(framed + sizeof query + 2, framed, sizeof query + 2);
    send_bytes(framed, 1);
    CHECK(!received);
    send_bytes(framed + 1, sizeof framed - 1);
    awaited = 2 * (sizeof answer + 2);
    loop_drive_until(awaited_received, 1000);
    CHECK(received == 2 * (sizeof answer + 2));
    for (unsigned i = 0; i < 2; i++) {
        const uint8_t *p = reply + i * (sizeof answer + 2);
        CHECK(be16(p) == sizeof answer && !memcmp(p + 2, answer, sizeof answer));
    }
    engine_dns_config(&map, &dns_prefs);
    if (update) {
        netmap_apply(&map, update, strlen(update));
        engine_dns_config(&map, &dns_prefs);
        loop_drive(5);
        CHECK(!closed);
    }
    received = 0;
    send_bytes(framed, sizeof query + 2);
    CHECK(received == sizeof answer + 2);
    uint32_t seed = 0xb5;
    uint8_t pipeline[16 * (sizeof query + 2)];
    for (unsigned i = 0; i < 16; i++)
        memcpy(pipeline + i * (sizeof query + 2), framed, sizeof query + 2);
    received = 0;
    for (size_t off = 0; off < sizeof pipeline;) {
        seed = seed * 1664525u + 1013904223u;
        size_t n = 1 + (seed >> 24) % 64;
        if (n > sizeof pipeline - off)
            n = sizeof pipeline - off;
        send_bytes(pipeline + off, n);
        off += n;
    }
    awaited = 16 * (sizeof answer + 2);
    loop_drive_until(awaited_received, 1000);
    CHECK(received == 16 * (sizeof answer + 2));
    for (unsigned i = 0; i < 16; i++) {
        const uint8_t *p = reply + i * (sizeof answer + 2);
        CHECK(be16(p) == sizeof answer && !memcmp(p + 2, answer, sizeof answer));
    }
}
enum checksum_case {
    CHECK_VALID,
    CHECK_OMITTED,
    CHECK_WRONG
};

static void udp_dns(const char *source, const char *service, enum checksum_case how,
                    int want_answer)
{
    struct netaddr src, dst;
    CHECK(!netaddr_parse(&src, source) && !netaddr_parse(&dst, service));
    uint8_t udp[8 + DNSMSG_QUERY_MAX], input[sizeof udp + 40];
    size_t udp_len = 8 + dnsmsg_query(udp + 8, 0x1234, "node.example", 1);
    put_be16(udp, 40000);
    put_be16(udp + 2, 53);
    put_be16(udp + 4, (uint16_t)udp_len);
    put_be16(udp + 6, 0);
    uint8_t *output = engine_ip_buffer();
    size_t len = engine_build_ip(
        &(struct engine_ip){.family = src.family, .src = src.ip, .dst = dst.ip, .proto = PROTO_UDP},
        udp, udp_len);
    memcpy(input, output, len);
    memset(output, 0, TAILCFG_MTU);
    struct packet q;
    CHECK(!packet_parse(&q, input, len));
    uint8_t *checksum = input + q.offset + 6;
    if (how == CHECK_OMITTED)
        put_be16(checksum, 0);
    if (how == CHECK_WRONG)
        put_be16(checksum, be16(checksum) == 1 ? 2 : 1);
    CHECK(engine_dns_receive(&q));
    CHECK((output[0] != 0) == want_answer);
    if (want_answer) {
        CHECK(!packet_parse(&q, output, TAILCFG_MTU) && q.proto == PROTO_UDP);
        const uint8_t *dns = output + q.offset + 8;
        CHECK(be16(dns) == 0x1234 && (dns[2] & 128) && !(dns[3] & 15) && be16(dns + 6) == 1);
    }
}
static void http(const char *ip)
{
    connect_to(ip, 80);
    const char *request = "GET / HTTP/1.1\r\nHost: " TAILCFG_SERVICE_IP4_TEXT "\r\n\r\n";
    send_bytes(request, strlen(request));
    CHECK(strstr((char *)reply, "HTTP/1.1 200 OK\r\n"));
    CHECK(strstr((char *)reply, "Content-Security-Policy: default-src 'self';\r\n"));
    CHECK(strstr((char *)reply, "<h1>Tailscale</h1>\n<p>Local addresses:</p><ul>\n"));
    CHECK(strstr((char *)reply,
                 "Content-Type: text/html; charset=utf-8\r\n"
                 "X-Frame-Options: DENY\r\n\r\n"));
    received = 0;
    request = "POST / HTTP/1.1\r\nHost: " TAILCFG_SERVICE_IP4_TEXT "\r\nConnection: close\r\n\r\n";
    send_bytes(request, strlen(request));
    CHECK(strstr((char *)reply, "HTTP/1.1 405 Method Not Allowed\r\n"));
    CHECK(strstr((char *)reply, "method not allowed\n") && closed);
    CHECK(strstr((char *)reply,
                 "Content-Type: text/plain; charset=utf-8\r\n"
                 "X-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\n"
                 "Connection: close\r\n\r\n"));
    connect_to(ip, 8080);
    loop_drive(5);
    CHECK(closed && !received);
    connect_to(ip, 853);
    CHECK(closed && !received);
}
int main(void)
{
    CHECK(!loop_init());
    pump.cb = deliver;
    netstack_init(packet, output);
    netstack_userspace(is_peer);
    conn_init(NULL);
    const char *json =
        "{\"Node\":{\"ID\":1,\"Name\":\"node.example.\",\"CapMap\":{"
        "\"disable-web-client\":[]},\"Addresses\":[\"100.64.0.1/32\",\"fd7a:115c:a1e0::1/128\"]},"
        "\"DNSConfig\":{\"Proxied\":true,\"Domains\":[\"example\"]}}";
    netmap_fixture(&map, arena, sizeof arena, json, strlen(json));
    CHECK(!netstack_reconfig(&map) && !engine_quad100_config(&map));
    peer_loopback_is_host_only();
    engine_dns_config(&map, &dns_prefs);
    udp_dns("100.64.0.1", TAILCFG_SERVICE_IP4_TEXT, CHECK_VALID, 1);
    udp_dns("fd7a:115c:a1e0::1", TAILCFG_SERVICE_IP6_TEXT, CHECK_VALID, 1);
    udp_dns("100.64.0.1", TAILCFG_SERVICE_IP4_TEXT, CHECK_OMITTED, 0);
    udp_dns("fd7a:115c:a1e0::1", TAILCFG_SERVICE_IP6_TEXT, CHECK_OMITTED, 0);
    udp_dns("100.64.0.1", TAILCFG_SERVICE_IP4_TEXT, CHECK_WRONG, 0);
    udp_dns("fd7a:115c:a1e0::1", TAILCFG_SERVICE_IP6_TEXT, CHECK_WRONG, 0);
    dns(TAILCFG_SERVICE_IP4_TEXT, NULL);
    http(TAILCFG_SERVICE_IP4_TEXT);
    dns(TAILCFG_SERVICE_IP6_TEXT,
        "{\"DNSConfig\":{\"Proxied\":true,\"Domains\":[\"search.example\"]}}");
    http(TAILCFG_SERVICE_IP6_TEXT);
    conn_close(&client);
    engine_dns_config(NULL, NULL);
    CHECK(!engine_quad100_config(NULL));
    netstack_close();
    return 0;
}
