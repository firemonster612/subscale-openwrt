/* Link changes refresh exit-node LAN exclusions without a control reconfiguration. */
#define _GNU_SOURCE
#include "../netmap/netmap_fixture.h"
#include "../support/loop_drive.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/loop.h"
#include "base/netlink.h"
#include "crypto/crypto.h"
#include "engine/engine.h"
#include "engine_fixture.h"
#include "magic/magicsock.h"
#include "os/netmon.h"
#include "os/router.h"
#include <errno.h>
#include <netinet/in.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static uint16_t denied_port;
int bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (addr->sa_family == AF_INET && denied_port &&
        ((const struct sockaddr_in *)(const void *)addr)->sin_port == htons(denied_port)) {
        errno = EADDRINUSE;
        return -1;
    }
    return (int)syscall(SYS_bind, fd, addr, len);
}

static void test_rebind_firewall(void)
{
    uint16_t before[2], after[2];
    magic_ports(before);
    denied_port = before[0];
    const struct netlink_change change = {.any_up = 1, .rebind = 1};
    magic_network_change(&change);
    magic_ports(after);
    CHECK(after[0] && before[0] != after[0]);
    if (!UTS_HAS_IPTABLES)
        return;
    char command[128];
    fmt(command, sizeof command, "iptables -C ts-input -p udp --dport %u -j ACCEPT", after[0]);
    CHECK(!system(command));
    fmt(command, sizeof command, "iptables -C ts-input -p udp --dport %u -j ACCEPT 2>/dev/null",
        before[0]);
    CHECK(system(command));
}

static unsigned found, expected;

static int route(struct nlmsghdr *h, void *ctx)
{
    (void)ctx;
    if (h->nlmsg_type != RTM_NEWROUTE)
        return 0;
    const struct rtmsg *r = NLMSG_DATA(h);
    if (r->rtm_family != AF_INET || r->rtm_table != 52 || r->rtm_type != RTN_THROW ||
        r->rtm_dst_len != 24)
        return 0;
    size_t left = h->nlmsg_len - NLMSG_LENGTH(sizeof *r);
    for (struct rtattr *a = (void *)(r + 1); RTA_OK(a, left); a = RTA_NEXT(a, left))
        if (a->rta_type == RTA_DST && RTA_PAYLOAD(a) == 4 &&
            !memcmp(RTA_DATA(a), (uint8_t[]){203, 0, 113, 0}, 4))
            found++;
    return 0;
}
static int routes_expected(void)
{
    found = 0;
    CHECK(!netlink_dump(RTM_GETROUTE, sizeof(struct rtmsg), route, NULL));
    return found == expected;
}
static void wait_routes(unsigned want)
{
    expected = want;
    loop_drive_until(routes_expected, 3000);
}
int main(void)
{
    CHECK(!unshare(CLONE_NEWNET));
    if (!engine_fixture_policy_routes("live LAN throws"))
        return 77;
    engine_fixture_init("ts0");
    static struct netmap nm;
    static uint8_t arena[32768];
    struct node_private priv = {{1}};
    struct node_public pub;
    char hex[73], json[256];
    engine_fixture_node_key(&priv, &pub, hex);
    fmt(json, sizeof json, "{\"Node\":{\"ID\":1,\"Key\":\"%s\",\"Addresses\":[\"100.64.0.1/32\"]}}",
        hex);
    netmap_fixture(&nm, arena, sizeof arena, json, strlen(json));
    const struct ipn_prefs prefs = {.exit_node_id = "missing", .exit_node_allow_lan_access = 1};
    const struct netfilter_prefs firewall = {.mode = NETFILTER_ON, .kind = "iptables"};
    router_netfilter_prefs(&firewall);
    engine_reconfig(&nm, &priv, &prefs);
    test_rebind_firewall();
    CHECK(!netmon_start("ts0"));
    CHECK(!system("ip link add lan-change type dummy && ip link set lan-change up && "
                  "ip addr add 203.0.113.1/24 dev lan-change"));
    wait_routes(1);
    /* Crowding the monitor leaves existing LAN exclusions in force. */
    CHECK(!system("for i in $(seq 1 64); do ip link add extra$i type dummy; done"));
    loop_drive(1100);
    wait_routes(1);
    CHECK(!system("ip link del lan-change"));
    wait_routes(0);
    netmon_close();
    engine_close();
    return 0;
}
