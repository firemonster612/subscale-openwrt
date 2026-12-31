/* Fake kernel netlink responses for OS and engine route tests. */
#ifndef SUBSCALE_TEST_ROUTER_FIXTURE_H
#define SUBSCALE_TEST_ROUTER_FIXTURE_H
#include "../support/check.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "fake_netlink.h"
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static unsigned router_fixture_request_type, router_fixture_request_family, router_fixture_closed,
    router_fixture_fail_type, router_fixture_rule_deletes, router_fixture_route_deletes,
    router_fixture_route_adds;
static uint32_t router_fixture_request_seq;
static unsigned router_fixture_fail_once_type;
static int router_fixture_dump_error;
static unsigned router_fixture_dump_family, router_fixture_dump_failures, router_fixture_queries[2],
    router_fixture_route_tables[2];
static unsigned router_fixture_defaults4, router_fixture_defaults6, router_fixture_adds4[33];
/* Addresses the RTM_GETADDR dump finds on tailscale0, as a previous instance left them; a
 * successful RTM_DELADDR of the first removes it. */
static struct netprefix router_fixture_dump_addrs[4];
static unsigned router_fixture_dump_addr_count;
static int router_fixture_deleting_dumped;
/* FNV-1a over every request but its sequence number and port id, so a test can pin the exact
 * kernel requests a refactor must keep. */
static uint64_t router_fixture_request_hash = 14695981039346656037u;

static void router_fixture_request_hash_bytes(const void *data, size_t len)
{
    const uint8_t *p = data;
    for (size_t i = 0; i < len; i++)
        router_fixture_request_hash = (router_fixture_request_hash ^ p[i]) * 1099511628211u;
}

/* IPv6 and its policy routing are enabled by default. Tests can disable IPv6 globally. */
static const char router_fixture_ipv6_off_env[] = "UTS_TEST_ROUTER_IPV6_OFF";

static int router_fixture_ipv6_sysctl(const char *value)
{
    int fd[2];
    CHECK(pipe2(fd, O_CLOEXEC) == 0);
    CHECK(write(fd[1], value, 2) == 2);
    CHECK(close(fd[1]) == 0);
    return fd[0];
}

int open(const char *path, int flags, ...)
{
    if (!strcmp(path, "/proc/sys/net/ipv6/conf/all/disable_ipv6"))
        return router_fixture_ipv6_sysctl(getenv(router_fixture_ipv6_off_env) ? "1\n" : "0\n");
    if (!strcmp(path, "/proc/sys/net/ipv6/conf/all/disable_policy") ||
        !strcmp(path, "/proc/sys/net/ipv6/conf/tailscale0/disable_ipv6"))
        return router_fixture_ipv6_sysctl("0\n");
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, 0);
}
unsigned if_nametoindex(const char *name)
{
    CHECK_STR(name, "tailscale0");
    return 1;
}
int socket(int family, int type, int protocol)
{
    CHECK(family == AF_NETLINK && type == (SOCK_RAW | SOCK_CLOEXEC) && protocol == 0);
    return FAKE_NETLINK_FD;
}
int bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    CHECK(fd == FAKE_NETLINK_FD && addr && len);
    return 0;
}
int setsockopt(int fd, int level, int option, const void *value, socklen_t len)
{
    CHECK(fd == FAKE_NETLINK_FD && level == SOL_SOCKET && option == SO_RCVTIMEO && value && len);
    return 0;
}
int close(int fd)
{
    if (fd != FAKE_NETLINK_FD)
        return (int)syscall(SYS_close, fd);
    router_fixture_closed++;
    return 0;
}
/* The first attribute after an address message's ifaddrmsg. */
static struct rtattr *router_fixture_ifaddr_attrs(struct ifaddrmsg *ifa)
{
    return (void *)((uint8_t *)ifa + NLMSG_ALIGN(sizeof *ifa));
}
ssize_t sendto(int fd, const void *data, size_t len, int flags, const struct sockaddr *addr,
               socklen_t addrlen)
{
    CHECK(fd == FAKE_NETLINK_FD && len >= NLMSG_LENGTH(sizeof(struct ifaddrmsg)) && !flags &&
          addr && addrlen);
    const struct nlmsghdr *h = data;
    /* Every request's body opens as an rtmsg does: family, then destination prefix length.
     * ifaddrmsg and fib_rule_hdr share that start. */
    const struct rtmsg *body = NLMSG_DATA(h);
    router_fixture_request_hash_bytes(h, offsetof(struct nlmsghdr, nlmsg_seq));
    router_fixture_request_hash_bytes(body, len - sizeof *h);
    router_fixture_request_type = h->nlmsg_type;
    router_fixture_request_seq = h->nlmsg_seq;
    router_fixture_request_family = body->rtm_family;
    if (router_fixture_request_type == RTM_NEWROUTE) {
        router_fixture_route_adds++;
        router_fixture_route_tables[body->rtm_family == AF_INET6] = body->rtm_table;
        router_fixture_defaults4 += !body->rtm_dst_len && body->rtm_family == AF_INET;
        router_fixture_defaults6 += !body->rtm_dst_len && body->rtm_family == AF_INET6;
        if (body->rtm_family == AF_INET && body->rtm_dst_len <= 32)
            router_fixture_adds4[body->rtm_dst_len]++;
    }
    router_fixture_rule_deletes += router_fixture_request_type == RTM_DELRULE;
    router_fixture_route_deletes += router_fixture_request_type == RTM_DELROUTE;
    if (router_fixture_request_type == RTM_GETRULE)
        router_fixture_queries[router_fixture_request_family == AF_INET6]++;
    const struct rtattr *local = router_fixture_ifaddr_attrs((void *)body);
    router_fixture_deleting_dumped = router_fixture_request_type == RTM_DELADDR &&
        router_fixture_dump_addr_count &&
        len >= NLMSG_LENGTH(sizeof(struct ifaddrmsg)) + RTA_LENGTH(4) &&
        !memcmp(RTA_DATA(local), router_fixture_dump_addrs[0].ip,
                netaddr_ip_len(router_fixture_dump_addrs[0].family));
    return (ssize_t)len;
}
/* One RTM_NEWADDR of p on tailscale0 (index 1) at out, as the kernel dumps it; its length. */
static size_t router_fixture_put_ifaddr(uint8_t *out, const struct netprefix *p)
{
    unsigned ip = netaddr_ip_len(p->family);
    struct nlmsghdr *h = (void *)out;
    struct ifaddrmsg *ifa = NLMSG_DATA(h);
    struct rtattr *local = router_fixture_ifaddr_attrs(ifa);
    *h = (struct nlmsghdr){.nlmsg_len = (uint32_t)(NLMSG_LENGTH(sizeof *ifa) + RTA_LENGTH(ip)),
                           .nlmsg_type = RTM_NEWADDR,
                           .nlmsg_seq = router_fixture_request_seq};
    *ifa = (struct ifaddrmsg){.ifa_family = p->family, .ifa_prefixlen = p->bits, .ifa_index = 1};
    *local = (struct rtattr){.rta_len = (uint16_t)RTA_LENGTH(ip), .rta_type = IFA_LOCAL};
    memcpy(RTA_DATA(local), p->ip, ip);
    return h->nlmsg_len;
}
ssize_t recvfrom(int fd, void *data, size_t len, int flags, struct sockaddr *addr,
                 socklen_t *addrlen)
{
    CHECK(fd == FAKE_NETLINK_FD && flags == MSG_TRUNC);
    memset(addr, 0, *addrlen);
    int err = 0;
    if (router_fixture_request_type == RTM_GETRULE &&
        router_fixture_request_family == router_fixture_dump_family &&
        router_fixture_dump_failures) {
        router_fixture_dump_failures--;
        err = router_fixture_dump_error;
    }
    if (router_fixture_request_type == router_fixture_fail_once_type) {
        router_fixture_fail_once_type = 0;
        err = EPERM;
    }
    if (router_fixture_request_type == router_fixture_fail_type)
        err = EPERM;
    if (err == EMSGSIZE)
        return (ssize_t)len + 1;
    if (err == EPROTO)
        return 1;
    if (router_fixture_deleting_dumped && !err)
        memmove(router_fixture_dump_addrs, router_fixture_dump_addrs + 1,
                --router_fixture_dump_addr_count * sizeof *router_fixture_dump_addrs);
    uint8_t *p = data;
    if (router_fixture_request_type == RTM_GETADDR && !err)
        for (unsigned i = 0; i < router_fixture_dump_addr_count; i++)
            p += router_fixture_put_ifaddr(p, &router_fixture_dump_addrs[i]);
    /* A dump ends in NLMSG_DONE, any other request in an NLMSG_ERROR acknowledgement; both
     * carry the negated errno, 0 for success. */
    bool dump =
        router_fixture_request_type == RTM_GETRULE || router_fixture_request_type == RTM_GETADDR;
    struct nlmsghdr *h = (void *)p;
    *h = (struct nlmsghdr){.nlmsg_len = NLMSG_LENGTH(sizeof err),
                           .nlmsg_type = dump ? NLMSG_DONE : NLMSG_ERROR,
                           .nlmsg_seq = router_fixture_request_seq};
    err = -err;
    memcpy(NLMSG_DATA(h), &err, sizeof err);
    return p + h->nlmsg_len - (uint8_t *)data;
}

#endif
