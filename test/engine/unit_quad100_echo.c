/* The engine answers the host's echo requests to Quad100, IPv4 and IPv6, before netstack. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/loop_drive.h"
#include "base/bytes.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "engine/engine.h"
#include "engine_fixture.h"
#include "proto/packet.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <netinet/in.h>
#include <sched.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Sends one echo request with id and a 4-byte payload from a raw socket to Quad100 of family,
 * and checks that the reply carries the same id, sequence and payload. */
static void echo_quad100(int family)
{
    int v4 = family == AF_INET;
    int fd = socket(family, SOCK_RAW, v4 ? IPPROTO_ICMP : IPPROTO_ICMPV6);
    CHECK(fd >= 0);
    /* Echo request: type 8 (ICMPv4) or 128 (ICMPv6), code 0; the reply is type 0 or 129. */
    uint8_t request[12] = {v4 ? 8 : 128, 0, 0, 0, 0x12, 0x34, 0, 7, 'p', 'i', 'n', 'g'};
    if (v4)
        put_be16(request + 2, (uint16_t)~packet_checksum(request, sizeof request, 0));
    struct sockaddr_storage to = {.ss_family = (sa_family_t)family};
    if (v4)
        memcpy(&((struct sockaddr_in *)&to)->sin_addr, (uint8_t[])TAILCFG_SERVICE_IP4, 4);
    else
        memcpy(&((struct sockaddr_in6 *)&to)->sin6_addr, (uint8_t[])TAILCFG_SERVICE_IP6, 16);
    CHECK(sendto(fd, request, sizeof request, 0, (struct sockaddr *)&to, sizeof to) ==
          (ssize_t)sizeof request);
    uint8_t reply[128];
    size_t header = v4 ? 20 : 0; /* an IPv4 raw socket receives the IP header too */
    for (unsigned pass = 0;; pass++) {
        CHECK(pass < 3000);
        ssize_t n = recv(fd, reply, sizeof reply, MSG_DONTWAIT);
        if (n < 0) {
            CHECK(errno == EAGAIN);
            loop_drive(1);
            continue;
        }
        const uint8_t *icmp = reply + header;
        if ((size_t)n < header + 8 || icmp[0] != (v4 ? 0 : 129))
            continue; /* another ICMP message, such as a router solicitation */
        CHECK((size_t)n == header + sizeof request && !icmp[1]);
        CHECK(!memcmp(icmp + 4, request + 4, sizeof request - 4));
        break;
    }
    close(fd);
}

int main(void)
{
    CHECK(!unshare(CLONE_NEWNET));
    if (!engine_fixture_policy_routes("echo to Quad100 over the TUN"))
        return 77;
    engine_fixture_init("ts0");
    static struct netmap nm;
    static uint8_t arena[32768];
    struct node_private priv = {{1}};
    struct node_public pub;
    char key[73], json[256];
    engine_fixture_node_key(&priv, &pub, key);
    fmt(json, sizeof json,
        "{\"Node\":{\"ID\":1,\"Key\":\"%s\",\"Addresses\":[\"100.64.0.1/32\","
        "\"fd7a:115c:a1e0::1/128\"]}}",
        key);
    netmap_fixture(&nm, arena, sizeof arena, json, strlen(json));
    engine_reconfig(&nm, &priv, &(struct ipn_prefs){0});
    echo_quad100(AF_INET);
    echo_quad100(AF_INET6);
    engine_close();
    return 0;
}
