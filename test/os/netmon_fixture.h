/* Fake kernel netlink dumps and events for netmon and router rule tests. */
#ifndef SUBSCALE_TEST_NETMON_FIXTURE_H
#define SUBSCALE_TEST_NETMON_FIXTURE_H
#include "../support/check.h"
#include "../support/clock.h"
#include "base/loop.h"
#include "fake_netlink.h"
#include "os/netmon.h"
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static int netmon_fixture_monitor_fd = -1, netmon_fixture_transmit_fd;
static unsigned netmon_fixture_request, netmon_fixture_replies, netmon_fixture_groups;
static uint32_t netmon_fixture_sequence, netmon_fixture_route_index = 1;
static unsigned netmon_fixture_rules_added;
static bool netmon_fixture_wan_up = true, netmon_fixture_extra_link, netmon_fixture_metadata,
            netmon_fixture_renewed, netmon_fixture_tunnel_changed, netmon_fixture_tunnel_mtu;
_Alignas(struct nlmsghdr) static uint8_t netmon_fixture_response[NETLINK_DATAGRAM_MAX];
static size_t netmon_fixture_used;
static bool netmon_fixture_interrupted, netmon_fixture_crowded, netmon_fixture_lose;
static uint32_t netmon_fixture_event_length, netmon_fixture_dump_length;
static size_t netmon_fixture_rule_width = sizeof(uint32_t);
static bool netmon_fixture_rule_trailing, netmon_fixture_mwan3;
static uint32_t netmon_fixture_rule_priority = 5210;

int access(const char *path, int mode)
{
    if (netmon_fixture_mwan3 && mode == F_OK &&
        (!strcmp(path, "/etc/openwrt_version") || !strcmp(path, "/etc/config/mwan3")))
        return 0;
    return (int)syscall(SYS_faccessat, AT_FDCWD, path, mode);
}

#ifdef __GLIBC__
char *if_indextoname(unsigned index, char name[IFNAMSIZ])
#else
char *if_indextoname(unsigned index, char *name)
#endif
{
    const char *known = index == 1 ? "eth0" : index == 3 ? "unrelated" : "uplink";
    return strcpy(name, known);
}
int socket(int family, int type, int protocol)
{
    CHECK(family == AF_NETLINK && protocol == NETLINK_ROUTE);
    if (!(type & SOCK_NONBLOCK))
        return FAKE_NETLINK_FD;
    int pair[2];
    CHECK(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair));
    netmon_fixture_monitor_fd = pair[0];
    netmon_fixture_transmit_fd = pair[1];
    return netmon_fixture_monitor_fd;
}
int bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    CHECK((fd == FAKE_NETLINK_FD || fd == netmon_fixture_monitor_fd) &&
          len == sizeof(struct sockaddr_nl));
    if (fd == netmon_fixture_monitor_fd)
        netmon_fixture_groups = ((const struct sockaddr_nl *)addr)->nl_groups;
    return 0;
}
int setsockopt(int fd, int level, int option, const void *value, socklen_t len)
{
    CHECK(fd == FAKE_NETLINK_FD && level == SOL_SOCKET && option == SO_RCVTIMEO && value && len);
    return 0;
}
int close(int fd)
{
    return fd == FAKE_NETLINK_FD ? 0 : (int)syscall(SYS_close, fd);
}
ssize_t sendto(int fd, const void *data, size_t len, int flags, const struct sockaddr *addr,
               socklen_t addrlen)
{
    CHECK(fd == FAKE_NETLINK_FD && !flags && addr && addrlen);
    const struct nlmsghdr *h = data;
    netmon_fixture_request = h->nlmsg_type;
    netmon_fixture_sequence = h->nlmsg_seq;
    netmon_fixture_replies = 0;
    if (netmon_fixture_request == RTM_NEWRULE)
        netmon_fixture_rules_added++;
    return (ssize_t)len;
}
static struct nlmsghdr *netmon_fixture_message(unsigned type, const void *body, size_t size)
{
    CHECK(netmon_fixture_used + NLMSG_SPACE(size) <= sizeof netmon_fixture_response);
    struct nlmsghdr *h = (void *)(netmon_fixture_response + netmon_fixture_used);
    memset(h, 0, NLMSG_SPACE(size));
    h->nlmsg_len = (uint32_t)NLMSG_LENGTH(size);
    h->nlmsg_type = (uint16_t)type;
    h->nlmsg_seq = netmon_fixture_sequence;
    if (size)
        memcpy(NLMSG_DATA(h), body, size);
    netmon_fixture_used += NLMSG_SPACE(size);
    return h;
}
static void netmon_fixture_attribute(struct nlmsghdr *h, unsigned type, const void *value,
                                     size_t size)
{
    struct rtattr *a = (void *)(netmon_fixture_response + netmon_fixture_used);
    CHECK(netmon_fixture_used + RTA_ALIGN(RTA_LENGTH(size)) <= sizeof netmon_fixture_response);
    a->rta_type = (uint16_t)type;
    a->rta_len = (uint16_t)RTA_LENGTH(size);
    memcpy(RTA_DATA(a), value, size);
    size_t padded = RTA_ALIGN(a->rta_len);
    memset((uint8_t *)a + a->rta_len, 0, padded - a->rta_len);
    netmon_fixture_used += padded;
    h->nlmsg_len += (uint32_t)padded;
}
static struct nlmsghdr *netmon_fixture_rule_record(unsigned type)
{
    const struct fib_rule_hdr rule = {0};
    struct nlmsghdr *h = netmon_fixture_message(type, &rule, sizeof rule);
    const uint32_t priority[] = {netmon_fixture_rule_priority, 0}, mark = 1;
    netmon_fixture_attribute(h, FRA_PRIORITY, priority, netmon_fixture_rule_width);
    netmon_fixture_attribute(h, FRA_FWMARK, &mark, sizeof mark);
    if (netmon_fixture_rule_trailing) {
        CHECK(netmon_fixture_used + 4 <= sizeof netmon_fixture_response);
        memset(netmon_fixture_response + netmon_fixture_used, 0, 4);
        netmon_fixture_used += 4;
        h->nlmsg_len++;
    }
    return h;
}
static void netmon_fixture_link_record(int index, const char *name, bool up)
{
    struct ifinfomsg link = {.ifi_index = index, .ifi_flags = up ? IFF_UP : 0};
    struct nlmsghdr *h = netmon_fixture_message(RTM_NEWLINK, &link, sizeof link);
    netmon_fixture_attribute(h, 3, name, strlen(name) + 1);
    uint32_t mtu = (index == 2 ? netmon_fixture_tunnel_mtu : netmon_fixture_metadata) ? 1400 : 1500;
    netmon_fixture_attribute(h, 4, &mtu, sizeof mtu);
}
static void netmon_fixture_address_record(unsigned index, unsigned final)
{
    struct ifaddrmsg address = {.ifa_index = index, .ifa_family = AF_INET, .ifa_prefixlen = 24};
    struct nlmsghdr *h = netmon_fixture_message(RTM_NEWADDR, &address, sizeof address);
    uint8_t ip[] = {10, 0, 0, (uint8_t) final};
    if (index == 2) {
        ip[0] = 100;
        ip[1] = 64;
    }
    netmon_fixture_attribute(h, IFA_ADDRESS, ip, sizeof ip);
}
static void netmon_fixture_dump(void)
{
    netmon_fixture_used = 0;
    if (netmon_fixture_request == RTM_NEWRULE) {
        int error = 0;
        netmon_fixture_message(NLMSG_ERROR, &error, sizeof error);
        return;
    }
    if (!netmon_fixture_replies++) {
        if (netmon_fixture_request == RTM_GETRULE) {
            netmon_fixture_rule_record(RTM_NEWRULE);
        } else if (netmon_fixture_request == RTM_GETLINK) {
            netmon_fixture_link_record(1, "eth0", netmon_fixture_wan_up);
            netmon_fixture_link_record(2, "ts0", true);
            if (netmon_fixture_extra_link)
                netmon_fixture_link_record(3, "unrelated", true);
            if (netmon_fixture_crowded) {
                for (int i = 3; i <= 64; i++) {
                    char name[IFNAMSIZ];
                    fmt(name, sizeof name, "dummy%u", (unsigned)i);
                    netmon_fixture_link_record(i, name, false);
                }
                netmon_fixture_link_record(65, "backup", true);
                netmon_fixture_link_record(66, "uplink", true);
            }
        } else if (netmon_fixture_request == RTM_GETADDR) {
            netmon_fixture_address_record(1, netmon_fixture_renewed ? 2 : 1);
            netmon_fixture_address_record(2, netmon_fixture_tunnel_changed ? 2 : 1);
            if (netmon_fixture_crowded) {
                for (unsigned i = 0; i < 128; i++)
                    netmon_fixture_address_record(30, i + 10);
                netmon_fixture_address_record(65, 3);
                netmon_fixture_address_record(66, netmon_fixture_renewed ? 5 : 4);
            }
        } else {
            CHECK(netmon_fixture_request == RTM_GETROUTE);
            if (netmon_fixture_wan_up || netmon_fixture_crowded) {
                struct rtmsg route = {
                    .rtm_family = AF_INET, .rtm_table = RT_TABLE_MAIN, .rtm_type = RTN_UNICAST};
                struct nlmsghdr *h = netmon_fixture_message(RTM_NEWROUTE, &route, sizeof route);
                netmon_fixture_attribute(h, RTA_OIF, &netmon_fixture_route_index,
                                         sizeof netmon_fixture_route_index);
            }
        }
    }
    if (!netmon_fixture_used)
        netmon_fixture_message(NLMSG_DONE, NULL, 0)->nlmsg_flags =
            netmon_fixture_interrupted && netmon_fixture_request == RTM_GETADDR ? NLM_F_DUMP_INTR
                                                                                : 0;
}
ssize_t recvfrom(int fd, void *data, size_t len, int flags, struct sockaddr *addr,
                 socklen_t *addrlen)
{
    CHECK(flags == MSG_TRUNC && *addrlen >= sizeof(struct sockaddr_nl));
    memset(addr, 0, sizeof(struct sockaddr_nl));
    *addrlen = sizeof(struct sockaddr_nl);
    if (fd == netmon_fixture_monitor_fd) {
        ssize_t got = syscall(SYS_recvfrom, fd, data, len, flags, NULL, NULL);
        if (netmon_fixture_lose && got >= 0) {
            netmon_fixture_lose = false;
            errno = ENOBUFS;
            return -1;
        }
        return got;
    }
    CHECK(fd == FAKE_NETLINK_FD);
    netmon_fixture_dump();
    if (netmon_fixture_dump_length)
        ((struct nlmsghdr *)(void *)netmon_fixture_response)->nlmsg_len =
            netmon_fixture_dump_length;
    CHECK(netmon_fixture_used <= len);
    memcpy(data, netmon_fixture_response, netmon_fixture_used);
    return (ssize_t)netmon_fixture_used;
}
static void netmon_fixture_drive_for(unsigned type, uint64_t duration)
{
    netmon_fixture_used = 0;
    struct fib_rule_hdr rule = {0};
    struct nlmsghdr *h = type == RTM_DELRULE ? netmon_fixture_rule_record(type)
                                             : netmon_fixture_message(type, &rule, sizeof rule);
    if (netmon_fixture_event_length)
        h->nlmsg_len = netmon_fixture_event_length;
    CHECK(write(netmon_fixture_transmit_fd, netmon_fixture_response, netmon_fixture_used) ==
          (ssize_t)netmon_fixture_used);
    loop_drive(duration);
}
#endif
