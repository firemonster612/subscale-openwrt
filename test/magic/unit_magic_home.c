/* Netcheck rounds and the home DERP region they pick: it stays put while control is down
 * or while its DERP connection still delivers frames, it weighs latency by
 * HomeParams.RegionScore, and a new DERP map closes only the regions it redefined. After
 * the first, full, round, rounds probe the three fastest regions and home. A late reply
 * to a first STUN request still counts, and three regions end a round early. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/clock.h"
#include "../support/listener.h"
#include "../support/wrap.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/sock.h"
#include "magic/magic_derp_internal.h"
#include "magic/magic_net_internal.h"
#include "proto/stun.h"
#include "stun_fixture.h"
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

enum {
    REGIONS = 4
};
/* The DERP frames netcheck sees: region heard_region last received one at heard_at. */
static uint16_t heard_region;
static uint64_t heard_at;
uint64_t __wrap_magic_derp_activity(uint16_t region, enum magic_derp_clock clock)
{
    return region == heard_region && clock == MAGIC_DERP_HEARD ? heard_at : 0;
}
WRAP_STUB(magic_derp_activity);
static struct netmap nm;
static uint8_t arena[32768];
static int socks[REGIONS];
static char netinfo[TAILCFG_NETINFO_JSON_MAX];

static void packet(const struct magic_src *s, uint8_t *p, size_t n)
{
    (void)s;
    (void)p;
    (void)n;
}
static void endpoints(const struct tailcfg_endpoint *e, size_t n)
{
    (void)e;
    (void)n;
}
static void info(const char *s)
{
    strcpy(netinfo, s);
}
static void derps(unsigned n)
{
    (void)n;
}
static void drain(void)
{
    uint8_t req[STUN_REQUEST_SIZE];
    for (unsigned i = 0; i < REGIONS; i++)
        while (recv(socks[i], req, sizeof req, MSG_DONTWAIT) > 0) {
        }
}
/* A DERP map of regions 1..REGIONS, each STUN on its test socket and one node whose
 * CertName is its letter in names. A nonzero derp_port is each node's DERP port, else STUN
 * only. home_params is the map's HomeParams object, or "null". */
static void apply_map_params(const char names[REGIONS], uint16_t derp_port, const char *home_params)
{
    char json[2048], derp[40] = "\"STUNOnly\":true";
    if (derp_port)
        fmt(derp, sizeof derp, "\"DERPPort\":%u", derp_port);
    drain();
    size_t n = fmt(json, sizeof json, "{\"Node\":{\"ID\":1},\"DERPMap\":{\"Regions\":{");
    for (unsigned i = 0; i < REGIONS; i++) {
        struct sockaddr_in a;
        socklen_t len = sizeof a;
        CHECK(!getsockname(socks[i], (struct sockaddr *)&a, &len));
        n += fmt(json + n, sizeof json - n,
                 "%s\"%u\":{\"RegionID\":%u,\"Nodes\":[{\"Name\":\"%u\",\"CertName\":\"%c\","
                 "\"RegionID\":%u,"
                 "\"HostName\":\"127.0.0.1\",\"IPv4\":\"127.0.0.1\",\"IPv6\":\"none\","
                 "\"STUNPort\":%u,%s}]}",
                 i ? "," : "", i + 1, i + 1, i + 1, names[i], i + 1, ntohs(a.sin_port), derp);
    }
    n += fmt(json + n, sizeof json - n, "},\"HomeParams\":%s}}", home_params);
    CHECK(n < sizeof json - 1);
    netmap_apply(&nm, json, n);
    const struct node_private priv = {{1}};
    magic_set_config(&priv, &nm);
}
static void apply_map(const char names[REGIONS], uint16_t derp_port)
{
    apply_map_params(names, derp_port, "null");
}
static void respond(const uint8_t txid[STUN_TXID_SIZE], uint16_t port)
{
    uint8_t r[32];
    stun_test_response(r, txid, port);
    struct stun_packet packet;
    CHECK(stun_packet_parse(&packet, r, sizeof r));
    magic_stun_input(&packet, NULL);
}
/* The transaction IDs of the running round's first requests, and the bits of the regions
 * it probes. */
static unsigned requests(uint8_t txid[REGIONS][STUN_TXID_SIZE])
{
    uint8_t req[STUN_REQUEST_SIZE];
    unsigned probed = 0;
    for (unsigned i = 0; i < REGIONS; i++)
        if (recv(socks[i], req, sizeof req, MSG_DONTWAIT) == STUN_REQUEST_SIZE) {
            memcpy(txid[i], req + STUN_TXID_OFFSET, STUN_TXID_SIZE);
            probed |= 1u << i;
        }
    return probed;
}
/* Finishes the running netcheck round, which must probe the regions in the bits probed:
 * region i+1 answers after ms[i] milliseconds, never for 0. */
static void round_probing(unsigned probed, const unsigned ms[REGIONS])
{
    uint8_t txid[REGIONS][STUN_TXID_SIZE];
    CHECK(requests(txid) == probed);
    unsigned done = 0, silent = 0, elapsed = 0;
    for (unsigned t = 1; t <= 3000; t++)
        for (unsigned i = 0; i < REGIONS; i++)
            if (ms[i] == t && probed & 1u << i) {
                test_clock_skip(t - elapsed);
                elapsed = t;
                respond(txid[i], 41641);
                done++;
            }
    for (unsigned i = 0; i < REGIONS; i++)
        silent += !ms[i] && probed & 1u << i;
    CHECK(done + silent == (unsigned)__builtin_popcount(probed));
    if (!silent)
        return;
    loop_drive(4000);
    drain();
}
enum {
    ALL = (1u << REGIONS) - 1,
    FIRST_THREE = 7 /* the fastest three regions, the slowest one home */
};
static void round_with(const unsigned ms[REGIONS])
{
    round_probing(FIRST_THREE, ms);
}
static unsigned preferred(void)
{
    const char *p = strstr(netinfo, "\"PreferredDERP\":");
    return p ? (unsigned)atoi(p + 16) : 0;
}

/* maybeSetNearestDERP: without control, a home is chosen only when none is set. */
static void control_test(void)
{
    apply_map("aaaa", 0);
    round_probing(ALL, (const unsigned[]){50, 100, 150, 400});
    CHECK(magic_preferred_derp() == 1 && preferred() == 1);
    magic_set_control(1);
    magic_restun("test");
    round_with((const unsigned[]){100, 20, 150, 400});
    CHECK(magic_preferred_derp() == 2 && preferred() == 2);
    magic_set_control(0);
    magic_restun("test");
    round_with((const unsigned[]){100, 150, 20, 400});
    CHECK(magic_preferred_derp() == 2 && preferred() == 2);
    magic_set_control(1);
    magic_restun("test");
    round_with((const unsigned[]){100, 150, 20, 400});
    CHECK(magic_preferred_derp() == 3 && preferred() == 3);
}
/* Whether the DERP client closed the connection the listener accepted as fd. */
static int closed(int fd)
{
    uint8_t b[512];
    ssize_t n;
    while ((n = recv(fd, b, sizeof b, MSG_DONTWAIT)) > 0) {
    }
    return n == 0;
}
/* setDERPMap closes only redefined regions; netcheck's last report keeps its home. */
static void map_change_test(void)
{
    struct netaddr at = listener_loopback(AF_INET);
    int listener = listener_open(&at, 0);
    struct timeval timeout = {.tv_sec = 1};
    CHECK(!setsockopt(listener, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout));
    uint16_t port = at.port;
    apply_map("aaaa", port); /* every region redefined: the home goes */
    CHECK(!magic_preferred_derp());
    round_with((const unsigned[]){50, 100, 150, 400});
    CHECK(magic_preferred_derp() == 1);
    int home = accept(listener, NULL, NULL);
    const struct node_public peer = {{7}};
    const uint8_t handshake[148] = {1};
    CHECK(!magic_derp_send(2, &peer, handshake, sizeof handshake));
    int other = accept(listener, NULL, NULL);
    CHECK(home >= 0 && other >= 0);
    apply_map("aaba", port);
    CHECK(magic_preferred_derp() == 1 && !closed(home) && !closed(other));
    round_with((const unsigned[]){100, 95, 150, 400});
    CHECK(magic_preferred_derp() == 1 && preferred() == 1);
    apply_map("abba", port);
    CHECK(magic_preferred_derp() == 1 && !closed(home) && closed(other));
    apply_map("bbba", port);
    CHECK(!magic_preferred_derp() && closed(home));
    apply_map("bbba", 0);
    close(home);
    close(other);
    close(listener);
}

/* A home whose STUN probes are lost stays while its DERP connection is heard from. */
static void heard_test(void)
{
    apply_map("aaaa", 0);
    round_with((const unsigned[]){50, 100, 150, 400});
    CHECK(magic_preferred_derp() == 1);
    heard_region = 1;
    heard_at = loop_now() - 2000; /* within PreferredDERPFrameTime when the round ends */
    magic_restun("test");
    round_with((const unsigned[]){0, 30, 150, 400});
    CHECK(magic_preferred_derp() == 1 && preferred() == 1);
    heard_at = loop_now() - 20000;
    magic_restun("test");
    round_with((const unsigned[]){0, 30, 150, 400});
    CHECK(magic_preferred_derp() == 2 && preferred() == 2);
    /* No latency at all: the previous region stays while heard within 2 * KeepAlive, so
     * the next round's hysteresis still has it. */
    heard_region = 2;
    heard_at = loop_now() - 60000;
    magic_restun("test");
    round_with((const unsigned[]){0, 0, 0, 0});
    heard_region = 0;
    magic_restun("test");
    /* The last report has no latency, so this round probes every region. */
    round_probing(ALL, (const unsigned[]){95, 100, 150, 400});
    CHECK(magic_preferred_derp() == 2 && preferred() == 2);
}

/* addReportHistoryAndSetPreferredDERP scales each region's latency by its score. */
static void score_test(void)
{
    CHECK(magic_preferred_derp() == 2);
    /* Scored 125, 100 and 37.5 ms; unscored, region 1 would win. */
    apply_map_params("aaaa", 0, "{\"RegionScore\":{\"1\":2.5,\"3\":0.25}}");
    round_with((const unsigned[]){50, 100, 150, 400});
    CHECK(magic_preferred_derp() == 3 && preferred() == 3);
    /* Scored 125, 100 and 50 ms; unscored, region 1 would be clearly faster than 3. */
    magic_restun("test");
    round_with((const unsigned[]){50, 100, 200, 400});
    CHECK(magic_preferred_derp() == 3 && preferred() == 3);
}

/* runProbe times a reply from its own request, the fastest region's second try goes out
 * 120% of its last latency later, and GetReport waits stunProbeTimeout. */
static void late_reply_test(void)
{
    uint8_t txid[REGIONS][STUN_TXID_SIZE], req[STUN_REQUEST_SIZE];
    apply_map("aaab", 0);
    CHECK(requests(txid) == FIRST_THREE);
    test_clock_skip(20);
    respond(txid[1], 41641);
    test_clock_skip(180);
    respond(txid[2], 41641);
    loop_drive(100); /* region 1 answered in 50 ms last time: a new request 60 ms in */
    CHECK(recv(socks[0], req, sizeof req, 0) == STUN_REQUEST_SIZE);
    CHECK(memcmp(req + STUN_TXID_OFFSET, txid[0], STUN_TXID_SIZE) != 0);
    loop_drive(1700);
    respond(txid[0], 41641); /* the first request's reply, 2 s on */
    loop_drive(1500);
    /* The home moves from 3 (scored 50 ms; the map kept its scores) to 2, so NetInfo goes
     * out with its latencies. */
    CHECK(preferred() == 2 && strstr(netinfo, "\"1-v4\":2,"));
    /* addNodeLatency: in a full round, due every fullReportInterval, three regions answered
     * end the round twice the slowest of them later. */
    drain();
    test_clock_skip(300001);
    magic_restun("test");
    CHECK(requests(txid) == ALL);
    for (unsigned i = 0; i < 3; i++) {
        test_clock_skip(10);
        respond(txid[i], 41641);
    }
    loop_drive(100);
    drain();
    magic_restun("test");
    round_with((const unsigned[]){10, 20, 30, 40});
}

int main(void)
{
    CHECK(!setenv("TS_DISABLE_PORTMAPPER", "1", 1));
    static const struct magic_cb cb = {
        .recv = packet, .endpoints = endpoints, .netinfo = info, .derps = derps};
    CHECK(!loop_init());
    for (unsigned i = 0; i < REGIONS; i++) {
        socks[i] = sock_udp_bind(AF_INET, 0);
        struct timeval timeout = {.tv_sec = 1};
        CHECK(!setsockopt(socks[i], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout));
    }
    netmap_init(&nm, arena, sizeof arena);
    CHECK(!magic_init(0, &cb));
    control_test();
    map_change_test();
    heard_test();
    score_test();
    late_reply_test();
    magic_close();
    return 0;
}
