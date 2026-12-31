/* magicsock's DERP region connections over a fake derpconn: the region count reaches the
 * engine once the first dial returns, a former home closes once idle, a dropped connection
 * logs why and redials home, any packet from a peer, disco included, routes replies to its
 * region, a dial to a node other than the region's first names that one in Ideal-Node, and
 * a reply that evicts the region it arrived on. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/clock.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/log.h"
#include "base/loop.h"
#include "derp/derpconn.h"
#include "health/health.h"
#include "magic/magic_derp_internal.h"
#include "magic/magic_net_internal.h"
#include "proto/derp.h"
#include "wg/wg.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* Every connection magic_derp.c started, in order. */
struct fake {
    struct derpconn *c;
    const struct derpconn_cb *cb;
    void *ctx;
    int closed;
    char ideal[8]; /* node.ideal_node, "-" for none */
    char host[8];  /* node.hostname */
};
static struct fake fakes[16];
static unsigned nfakes;
/* As in derpconn: the connection whose packet callback runs (see deliver), and that one once
 * closed inside it, which stays busy and refuses to start until the callback has returned. */
static struct derpconn *feeding, *closing;
static unsigned starts_while_closing;
/* The last packet sent: on which connection, to whom, and its length. */
static struct derpconn *sent_on;
static struct node_public sent_to;
static size_t sent_len;
int __wrap_derpconn_start(struct derpconn *c, const struct derp_node *node,
                          const struct node_private *node_priv, const struct derpconn_cb *cb,
                          void *ctx)
{
    (void)node_priv;
    if (c == closing) {
        starts_while_closing++;
        errno = EBUSY;
        return -1;
    }
    CHECK(nfakes < sizeof fakes / sizeof *fakes);
    fakes[nfakes] = (struct fake){c, cb, ctx, 0, "-", ""};
    if (node->ideal_node)
        fmt(fakes[nfakes].ideal, sizeof fakes[nfakes].ideal, "%s", node->ideal_node);
    fmt(fakes[nfakes].host, sizeof fakes[nfakes].host, "%s", node->hostname);
    nfakes++;
    return 0;
}
WRAP_STUB(derpconn_start);
void __wrap_derpconn_close(struct derpconn *c)
{
    if (c == feeding)
        closing = c;
    for (unsigned i = 0; i < nfakes; i++)
        if (fakes[i].c == c)
            fakes[i].closed = 1;
}
WRAP_STUB(derpconn_close);
int __wrap_derpconn_busy(const struct derpconn *c)
{
    return c == closing;
}
WRAP_STUB(derpconn_busy);
int __wrap_derpconn_send(struct derpconn *c, const struct node_public *dst, const uint8_t *pkt,
                         size_t n)
{
    (void)pkt;
    sent_on = c;
    sent_to = *dst;
    sent_len = n;
    return 0;
}
WRAP_STUB(derpconn_send);
int __wrap_derpconn_note_preferred(struct derpconn *c, int preferred)
{
    (void)c;
    (void)preferred;
    return 0;
}
WRAP_STUB(derpconn_note_preferred);
/* The newest connection, now connected. */
static struct fake *connected(void)
{
    struct fake *f = &fakes[nfakes - 1];
    f->cb->state(f->ctx, 1, derpconn_error_none());
    return f;
}
/* f's packet callback, run as derpconn runs it: a close inside takes effect on return. */
static void deliver(struct fake *f, const struct node_public *src, const uint8_t *p, size_t n)
{
    feeding = f->c;
    f->cb->packet(f->ctx, src, p, n);
    feeding = closing = NULL;
}

/* Set, every packet received is answered as WireGuard answers a handshake initiation: a
 * 92-byte response to this peer. */
static const struct node_public *respond_to;
static void packet(const struct magic_src *s, uint8_t *p, size_t n)
{
    (void)s;
    (void)p;
    (void)n;
    static const uint8_t response[WG_RESPONSE_SIZE] = {2};
    if (respond_to)
        (void)magic_send(respond_to, response, sizeof response);
}
static void endpoints(const struct tailcfg_endpoint *e, size_t n)
{
    (void)e;
    (void)n;
}
static void info(const char *s)
{
    (void)s;
}
static unsigned active; /* the last region count magicsock reported to the engine */
static void derps(unsigned n)
{
    active = n;
}
/* What log_printf logs between capture_log and captured_log. */
static char log_text[2048];
static size_t log_used;
static void log_line(const char *line, size_t n)
{
    CHECK(n < sizeof log_text - log_used);
    memcpy(log_text + log_used, line, n);
    log_used += n;
    log_text[log_used] = 0;
}
static void capture_log(void)
{
    log_used = 0;
    log_text[0] = 0;
    log_printf_tap(log_line);
}
static const char *captured_log(void)
{
    log_printf_tap(NULL);
    return log_text;
}

static struct netmap nm;
static uint8_t arena[16384];
static const struct node_public peer = {{7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
                                         7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7}};
/* A second peer, whose home is region 5 in apply_five_regions. */
static const struct node_public peer_b = {{8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
                                           8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8}};
/* format, a netmap whose first %s takes peer's key and second, if any, peer_b's, given to
 * magicsock. */
static void apply(const char *format)
{
    char json[2048], key[73], key_b[73];
    key_node_text(key, &peer);
    key_node_text(key_b, &peer_b);
    size_t n = fmt(json, sizeof json, format, key, key_b);
    CHECK(n < sizeof json - 1);
    netmap_apply(&nm, json, n);
    const struct node_private priv = {{1}};
    magic_set_config(&priv, &nm);
}
static void apply_map(void)
{
    apply("{\"Node\":{\"ID\":1},\"Peers\":[{\"ID\":2,\"User\":1,\"Key\":\"%s\","
          "\"Addresses\":[\"100.65.0.2/32\"]}],\"DERPMap\":{\"Regions\":{"
          "\"1\":{\"RegionID\":1,\"Nodes\":[{\"Name\":\"1a\",\"RegionID\":1,\"HostName\":\"one\","
          "\"STUNPort\":-1}]},"
          "\"2\":{\"RegionID\":2,\"Nodes\":[{\"Name\":\"2a\",\"RegionID\":2,\"HostName\":\"two\","
          "\"STUNPort\":-1}]},"
          "\"3\":{\"RegionID\":3,\"Nodes\":[{\"Name\":\"3a\",\"RegionID\":3,\"HostName\":\"3a\","
          "\"STUNOnly\":true},{\"Name\":\"3b\",\"RegionID\":3,\"HostName\":\"three\","
          "\"STUNPort\":-1}]}}}}");
}
/* Regions 1 to 5, each with one node, and peer_b at home in region 5. */
static void apply_five_regions(void)
{
    apply("{\"Node\":{\"ID\":1},\"Peers\":["
          "{\"ID\":2,\"User\":1,\"Key\":\"%s\",\"Addresses\":[\"100.65.0.2/32\"]},"
          "{\"ID\":3,\"User\":1,\"Key\":\"%s\",\"HomeDERP\":5,\"Addresses\":[\"100.65.0.3/32\"]}"
          "],\"DERPMap\":{\"Regions\":{"
          "\"1\":{\"RegionID\":1,\"Nodes\":[{\"Name\":\"1a\",\"RegionID\":1,\"HostName\":\"one\","
          "\"STUNPort\":-1}]},"
          "\"2\":{\"RegionID\":2,\"Nodes\":[{\"Name\":\"2a\",\"RegionID\":2,\"HostName\":\"two\","
          "\"STUNPort\":-1}]},"
          "\"3\":{\"RegionID\":3,\"Nodes\":[{\"Name\":\"3a\",\"RegionID\":3,\"HostName\":\"three\","
          "\"STUNPort\":-1}]},"
          "\"4\":{\"RegionID\":4,\"Nodes\":[{\"Name\":\"4a\",\"RegionID\":4,\"HostName\":\"four\","
          "\"STUNPort\":-1}]},"
          "\"5\":{\"RegionID\":5,\"Nodes\":[{\"Name\":\"5a\",\"RegionID\":5,\"HostName\":\"five\","
          "\"STUNPort\":-1}]}}}}");
}

/* Go's derpStarted closes once the first Connect returns, when ClientInfo has been sent:
 * the dialing region counts before ServerInfo connects it. */
static void first_dial_before_server_info(void)
{
    magic_derp_set_home(1);
    CHECK_INT(active, 0);
    struct fake *home = &fakes[nfakes - 1];
    home->cb->client_info_sent(home->ctx);
    CHECK_INT(active, 1);
    CHECK(!magic_derp_connected(1));
    magic_derp_close_all();
    CHECK_INT(active, 0);
    nfakes = 0;
}

static void failed_first_dial_test(void)
{
    magic_derp_close_all();
    magic_derp_forget_home();
    magic_derp_set_home(1);
    CHECK_INT(active, 0);
    struct fake *home = &fakes[nfakes - 1];
    home->cb->state(home->ctx, 0, derpconn_error_protocol(DERP_PROTOCOL));
    CHECK_INT(active, 1);
    CHECK(!magic_derp_connected(1));
    magic_derp_close_all();
    CHECK_INT(active, 0);
    nfakes = 0;
}

/* scheduleCleanStaleDerpLocked runs for every new connection, home included, so a
 * former home closes once idle. */
static void old_home_test(void)
{
    magic_derp_close_all();
    magic_derp_forget_home();
    magic_derp_set_home(1);
    struct fake *old = connected();
    magic_derp_set_home(2);
    struct fake *home = connected();
    loop_drive(80000);
    CHECK(old->closed && !home->closed);
}

/* A dropped connection logs an errno's text, or "protocol error" for a TLS or DERP failure,
 * and the home region stays active while it redials. */
static void disconnect_test(void)
{
    struct fake *home = &fakes[nfakes - 1];
    CHECK_INT(active, 1);
    capture_log();
    home->cb->state(home->ctx, 0, derpconn_error_system(ECONNREFUSED));
    CHECK_INT(active, 1);
    unsigned dials = nfakes;
    loop_drive(100);
    CHECK(nfakes == dials + 1);
    home = connected();
    CHECK_INT(active, 1);
    home->cb->state(home->ctx, 0, derpconn_error_protocol(DERP_PROTOCOL));
    loop_drive(100);
    home = connected();
    const char *log = captured_log();
    CHECK(strstr(log, "magicsock: derp-2: connection refused\n"));
    CHECK(strstr(log, "magicsock: derp-2: protocol error\n"));
}

/* runDerpReader adds the sender's route for every received packet, before looking at it. */
static void disco_route_test(void)
{
    struct fake *home = &fakes[nfakes - 1];
    const uint8_t disco[80] = {'T', 'S', 0xf0, 0x9f, 0x92, 0xac};
    CHECK(!magic_peer_derp_route(&peer));
    home->cb->packet(home->ctx, &peer, disco, sizeof disco);
    CHECK(magic_peer_derp_route(&peer) == 2);
}

/* derphttp sends Ideal-Node, the region's first node's name, unless it dialed that node. */
static void ideal_node_test(void)
{
    const uint8_t handshake[148] = {1};
    const struct node_public other = {{9}};
    CHECK_STR(fakes[nfakes - 1].ideal, "-"); /* region 2's only node */
    CHECK(!magic_derp_send(3, &other, handshake, sizeof handshake));
    CHECK_STR(fakes[nfakes - 1].ideal, "3a");
}

/* Every slot taken, region 2 the least recently written: a WireGuard initiation arrives on
 * region 2 from a peer whose response goes to peer_b's home, region 5. Region 2's connection
 * is not started again inside its own packet callback; it dials region 5 once the callback
 * returned, the response goes out there, and no region logs an error. */
static void evict_in_callback_test(void)
{
    /* A new map runs netcheck, which without probes or a home picks a random region
     * (pick_home) and dials it: start from no region and home 1 after it. */
    apply_five_regions();
    magic_derp_close_all();
    magic_derp_forget_home();
    magic_derp_set_home(1);
    connected();
    const uint8_t initiation[WG_INITIATION_SIZE] = {1};
    const struct node_public unrouted = {{9}}; /* no learned route to override the region */
    static const char *const region_host[] = {"", "one", "two", "three", "four"};
    _Static_assert(DERPCONN_MAX < 5, "region 5 must need a slot that another region holds");
    struct fake *two = NULL;
    for (uint16_t region = 2; region <= DERPCONN_MAX; region++) {
        loop_drive(5);
        unsigned before = nfakes;
        CHECK(!magic_derp_send(region, &unrouted, initiation, sizeof initiation));
        CHECK(nfakes == before + 1 && !strcmp(fakes[before].host, region_host[region]));
        struct fake *f = connected();
        if (region == 2)
            two = f;
    }
    unsigned dials = nfakes;
    capture_log();
    respond_to = &peer_b;
    deliver(two, &peer, initiation, sizeof initiation);
    respond_to = NULL;
    const char *log = captured_log();
    CHECK(strstr(log, "magicsock: closing derp-2 for derp-5\n") && !strstr(log, "derp-2: "));
    CHECK(two->closed && nfakes == dials && !starts_while_closing);
    capture_log();
    loop_drive(50);
    sent_on = NULL;
    connected();
    log = captured_log();
    CHECK(nfakes == dials + 1 && fakes[dials].c == two->c && !strcmp(fakes[dials].host, "five"));
    CHECK(sent_on == two->c && !memcmp(&sent_to, &peer_b, sizeof peer_b) &&
          sent_len == WG_RESPONSE_SIZE);
    CHECK(!strstr(log, "derp-5: ") && !strstr(log, "not in"));
}

#ifndef UTS_OMIT_HEALTH
static void region_health_test(void)
{
    magic_set_config(NULL, NULL);
    nfakes = 0;
    magic_derp_health_check(1, 1, 1);
    loop_drive(9999);
    CHECK(!health_visible());
    loop_drive(1);
    CHECK_INT(health_visible(), HEALTH_BIT(DERP_HOME));

    apply_map();
    magic_netcheck_stop();
    magic_derp_set_home(1);
    CHECK(!health_visible());
    loop_drive(10000);
    CHECK_INT(health_visible(), HEALTH_BIT(DERP_CONNECTION));
    CHECK_STR(health_arg_at(HEALTH_DERP_CONNECTION, 1), "1");
    char text[HEALTH_TEXT_MAX];
    health_text(HEALTH_DERP_CONNECTION, text);
    CHECK_STR(text,
              "Tailscale could not connect to the relay server with ID '1'. "
              "Your Internet connection might be down, or the server might be temporarily "
              "unavailable.");
    struct fake *f = connected();
    CHECK(!health_visible());

    static const uint8_t problem[] = "no UDP";
    f->cb->health(f->ctx, problem, sizeof problem - 1);
    CHECK_INT(health_visible(), HEALTH_BIT(DERP_ERROR));
    CHECK_STR(health_arg_at(HEALTH_DERP_ERROR, 1), "no UDP");
    f->cb->health(f->ctx, NULL, 0);
    CHECK(!health_visible());

    loop_drive(125000);
    CHECK_INT(health_visible(), HEALTH_BIT(DERP_TIMEOUT));
    CHECK_STR(health_arg_at(HEALTH_DERP_TIMEOUT, 2), "2m5s");
    f->cb->message(f->ctx, &(struct derp_frame){.type = DERP_KEEP_ALIVE});
    CHECK(!health_visible());
    uint8_t long_problem[HEALTH_DERP_PROBLEM_MAX];
    memset(long_problem, 'x', sizeof long_problem);
    f->cb->health(f->ctx, long_problem, sizeof long_problem);
    f->cb->state(f->ctx, 0, derpconn_error_system(ECONNRESET));
    CHECK_INT(health_visible(), HEALTH_BIT(DERP_ERROR));
    CHECK_INT(strlen(health_arg_at(HEALTH_DERP_ERROR, 1)), sizeof long_problem);
    connected();
    CHECK(!health_visible());
    magic_derp_health_check(0, 0, 0);
}
#endif

static void (*const tests[])(void) = {
    failed_first_dial_test, old_home_test,   disconnect_test,
    disco_route_test,       ideal_node_test, evict_in_callback_test,
#ifndef UTS_OMIT_HEALTH
    region_health_test,
#endif
};

int main(void)
{
    CHECK(!setenv("TS_DISABLE_PORTMAPPER", "1", 1));
    static const struct magic_cb cb = {
        .recv = packet, .endpoints = endpoints, .netinfo = info, .derps = derps};
    CHECK(!loop_init());
    netmap_init(&nm, arena, sizeof arena);
    CHECK(!magic_init(0, &cb));
    apply_map();
    first_dial_before_server_info();
    magic_derp_init(&cb);
    for (size_t i = 0; i < sizeof tests / sizeof *tests; i++)
        tests[i]();
    magic_close();
    return 0;
}
