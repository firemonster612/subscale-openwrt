/* A late STUN response cannot resurrect a region removed from the DERP map. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/loop_drive.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/sock.h"
#include "magic/magic_internal.h"
#include "magic/magic_net_internal.h"
#include "proto/stun.h"
#include "stun_fixture.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

static struct netmap nm;
static uint8_t arena[32768];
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
static void apply(const char *s)
{
    netmap_apply(&nm, s, strlen(s));
    const struct node_private priv = {{1}};
    magic_set_config(&priv, &nm);
}
int main(void)
{
    CHECK(!setenv("TS_DISABLE_PORTMAPPER", "1", 1));
    static const struct magic_cb cb = {
        .recv = packet, .endpoints = endpoints, .netinfo = info, .derps = derps};
    CHECK(!loop_init());
    int fd = sock_udp_bind(AF_INET, 0);
    CHECK(fd >= 0);
    struct sockaddr_in a;
    socklen_t len = sizeof a;
    CHECK(!getsockname(fd, (struct sockaddr *)&a, &len));
    struct timeval timeout = {.tv_sec = 1};
    CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout));
    netmap_init(&nm, arena, sizeof arena);
    CHECK(!magic_init(0, &cb));
    uint16_t before[2], after[2];
    magic_ports(before);
    const struct netlink_change change = {.any_up = 1, .rebind = 1};
    magic_network_change(&change);
    magic_ports(after);
    CHECK(before[0] == after[0] && before[1] == after[1]);
    const struct netlink_change down = {0};
    magic_network_change(&down);
    struct netaddr nowhere = {.family = AF_INET, .ip = {127, 0, 0, 1}, .port = 9};
    CHECK(magic_udp_send(&nowhere, (const uint8_t *)"x", 1) == -1 && errno == ENETDOWN);
    magic_network_change(&change);
    char json[512];
    fmt(json, sizeof json,
        "{\"Node\":{\"ID\":1},\"DERPMap\":{\"Regions\":{\"1\":{\"RegionID\":1,"
        "\"Nodes\":[{\"HostName\":\"127.0.0.1\",\"IPv4\":\"127.0.0.1\",\"IPv6\":\"none\","
        "\"STUNPort\":%u,\"DERPPort\":1}]}}}}",
        ntohs(a.sin_port));
    apply(json);
    uint8_t req[STUN_REQUEST_SIZE], response[32];
    CHECK(recv(fd, req, sizeof req, 0) == STUN_REQUEST_SIZE);
    stun_test_response(response, req + STUN_TXID_OFFSET, 9999);
    apply("{\"DERPMap\":{\"Regions\":{\"2\":{\"RegionID\":2,\"Nodes\":[{\"HostName\":\"127.0.0.1\","
          "\"IPv4\":\"127.0.0.1\",\"IPv6\":\"none\",\"STUNPort\":-1,\"DERPPort\":1}]}}}}");
    struct stun_packet packet;
    CHECK(stun_packet_parse(&packet, response, sizeof response));
    magic_stun_input(&packet, NULL);
    loop_drive(250); /* the round ends once region 2's three tries found no STUN port */
    CHECK(strstr(netinfo, "\"PreferredDERP\":2"));
    magic_network_change(&down);
    CHECK(magic_preferred_derp() == 2);
    magic_network_change(&change);
    CHECK(magic_preferred_derp() == 2);
    CHECK(!strstr(netinfo, "1-v4"));
    magic_restun("test");
    loop_drive(250);
    CHECK(strstr(netinfo, "\"PreferredDERP\":2"));
    magic_close();
    close(fd);
    return 0;
}
