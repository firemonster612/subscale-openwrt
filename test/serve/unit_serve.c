/* Check serve listener replacement and foreground selection through its public interface. */
#include "../netmap/netmap_fixture.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "conn/conn.h"
#include "metrics/metrics_serve.h"
#include "netstack/netstack.h"
#include "proto/packet.h"
#include "serve/serve.h"
#include <string.h>

static struct netmap map;
static uint8_t arena[4096], packet[1280];
static struct serve_config config;
static struct packet query = {.proto = PROTO_TCP};
static void configure(unsigned seed)
{
    char text[SERVE_JSON_MAX];
    size_t len = fmt(text, sizeof text, "{\"TCP\":{");
    for (unsigned i = 0; i < SERVE_TCP_MAX; i++)
        len += fmt(text + len, sizeof text - len, "%s\"%u\":{\"TCPForward\":\":9\"}", i ? "," : "",
                   seed + i);
    len += fmt(text + len, sizeof text - len, "}}");
    CHECK(!serve_config_parse(&config, text, len));
    serve_apply(&map, serve_config_view(&config));
}
static void address(const char *ip)
{
    char text[512];
    size_t len = fmt(text, sizeof text, "{\"Node\":{\"Addresses\":[\"%s/32\"]}}", ip);
    netmap_fixture(&map, arena, sizeof arena, text, len);
    CHECK(!netstack_reconfig(&map));
}
static void service_metrics(void)
{
    if (!UTS_HAS_USERMETRICS)
        return;
    for (unsigned i = 1; i <= 33; i++) {
        char name[32], text[64];
        fmt(name, sizeof name, "svc:example-%u", i);
        size_t len = fmt(text, sizeof text, "{\"Services\":{\"%s\":{}}}", name);
        CHECK(!serve_config_parse(&config, text, len));
        serve_apply(&map, serve_config_view(&config));
        metrics_serve_count(name, METRICS_SERVE_INBOUND, (ssize_t)i);
    }
    metrics_serve_count("svc:example-1", METRICS_SERVE_INBOUND, 1);
    char text[4096];
    CHECK(metrics_serve_write(text, sizeof text) < sizeof text);
    CHECK(strstr(text, "{service=\"svc:example-33\"} 33\n"));
    CHECK(!strstr(text, "{service=\"svc:example-1\"}"));
    serve_apply(NULL, (struct serve_view){0});
    CHECK(metrics_serve_write(text, sizeof text) < sizeof text);
    CHECK(!strstr(text, "{service="));
}
int main(void)
{
    CHECK(!loop_init());
    netstack_init(packet, NULL);
    conn_init(NULL);
    address("100.64.0.1");
    CHECK(!netaddr_parse(&query.dst, "100.64.0.1"));
    /* Seeded replacements exercise a full listener set, then address retirement. */
    unsigned seed = 0x5;
    for (unsigned step = 0; step < 32; step++) {
        seed = seed * 1664525u + 1013904223u;
        unsigned port = 10000 + seed % 10000;
        configure(port);
        for (unsigned i = 0; i < SERVE_TCP_MAX; i++) {
            query.dst.port = (uint16_t)(port + i);
            CHECK(netstack_wants(&query) && !conn_unfiltered(&query.dst));
        }
    }
    address("100.64.0.2");
    serve_apply(&map, serve_config_view(&config));
    CHECK(!netstack_wants(&query));
    CHECK(!netaddr_parse(&query.dst, "100.64.0.2"));
    query.dst.port = (uint16_t)(10000 + seed % 10000);
    CHECK(netstack_wants(&query));
    serve_apply(NULL, (struct serve_view){0});
    CHECK(!netstack_wants(&query));
    service_metrics();
    netstack_close();
    fd_printf(1, "size struct conn: %zu bytes\n", sizeof(struct conn));
    fd_printf(1, "size struct conn_listener: %zu bytes\n", sizeof(struct conn_listener));
    fd_printf(1, "size struct conn_splice: %zu bytes\n", sizeof(struct conn_splice));
    return 0;
}
