/* Check that Funnel clients cannot take every Serve slot and that pending connections make
 * way for newcomers, counting slots through the accept seams. */
#include "../netmap/netmap_fixture.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "conn/conn.h"
#include "netstack/netstack.h"
#include "serve/serve.h"
#include "serve/serve_http_internal.h"
#include "serveconfig/serve_config.h"
#include <string.h>

static struct netmap map;
static uint8_t arena[4096], packet[1280];
static struct serve_config config;
static struct conn_listener tailnet_listener = {.addr = {.port = 80}};

static struct serve_http_conn *http_conn(struct conn *front)
{
    return front ? container_of(front, struct serve_http_conn, stream.relay.side[SERVE_CLIENT])
                 : NULL;
}
/* A Funnel connection from the internet client at text, through the ingress seam. */
static struct serve_http_conn *funnel(const char *text)
{
    struct netaddr src;
    CHECK(!netaddr_parse_port(&src, text));
    return http_conn(serve_ingress("node1.tail.test:80", &src));
}
static struct serve_http_conn *funnel_from(unsigned source)
{
    char text[32];
    fmt(text, sizeof text, "203.0.113.%u:4000", source);
    return funnel(text);
}
static struct serve_http_conn *tailnet(unsigned peer)
{
    char text[32];
    fmt(text, sizeof text, "100.64.1.%u", peer);
    struct netaddr src;
    CHECK(!netaddr_parse(&src, text));
    return http_conn(serve_http_accept(&tailnet_listener, &src, 0, ""));
}
/* A connection answering a request, which admission never evicts. */
static void busy(struct serve_http_conn *c)
{
    CHECK(c);
    serve_http_enter(c, SERVE_HTTP_LOCAL);
}

static void funnel_limits(void)
{
    for (unsigned i = 0; i < SERVE_FUNNEL_SOURCE_CONNS; i++)
        busy(funnel_from(1));
    CHECK(!funnel("203.0.113.1:5000")); /* the source's cap, whatever its port */
    for (unsigned i = 0; i < SERVE_FUNNEL_SOURCE_CONNS; i++) {
        char text[64];
        fmt(text, sizeof text, "[2001:db8::%x]:443", i + 1);
        busy(funnel(text));
    }
    CHECK(!funnel("[2001:db8::ffff]:443")); /* one IPv6 /64 is one source */
    for (unsigned i = 2 * SERVE_FUNNEL_SOURCE_CONNS; i < SERVE_FUNNEL_CONNS; i++)
        busy(funnel_from(2 + i / SERVE_FUNNEL_SOURCE_CONNS));
    CHECK(!funnel_from(100)); /* Funnel's share is full and none of it is pending */
    for (unsigned i = SERVE_FUNNEL_CONNS; i < SERVE_CONNS; i++)
        busy(tailnet(i));
    CHECK(!tailnet(200));
    serve_http_close_all();
}
static void pending_evicted(void)
{
    struct serve_http_conn *oldest = tailnet(0);
    for (unsigned i = 1; i < SERVE_CONNS; i++)
        CHECK(tailnet(i));
    /* The pool is full of connections still waiting for their request heads. */
    struct serve_http_conn *c = tailnet(100);
    CHECK(c == oldest && c->peer.ip[3] == 100);
    serve_http_close_all();

    oldest = funnel_from(0);
    for (unsigned i = 1; i < SERVE_FUNNEL_CONNS; i++)
        CHECK(funnel_from(i / SERVE_FUNNEL_SOURCE_CONNS));
    for (unsigned i = SERVE_FUNNEL_CONNS; i < SERVE_CONNS; i++)
        busy(tailnet(i));
    /* Funnel's share is full: a Funnel newcomer replaces its oldest pending connection. */
    c = funnel_from(50);
    CHECK(c == oldest && c->peer.ip[3] == 50 && c->funnel);
    serve_http_close_all();
}
int main(void)
{
    CHECK(!loop_init());
    netstack_init(packet, NULL);
    conn_init(NULL);
    const char *node = "{\"Node\":{\"Name\":\"node1.tail.test.\","
                       "\"Addresses\":[\"100.64.0.1/32\"]}}";
    netmap_fixture(&map, arena, sizeof arena, node, strlen(node));
    CHECK(!netstack_reconfig(&map));
    const char *json = "{\"TCP\":{\"80\":{\"HTTP\":true}},"
                       "\"AllowFunnel\":{\"node1.tail.test:80\":true}}";
    CHECK(!serve_config_parse(&config, json, strlen(json)));
    serve_apply(&map, serve_config_view(&config));
    funnel_limits();
    pending_evicted();
    serve_apply(NULL, (struct serve_view){0});
    return 0;
}
