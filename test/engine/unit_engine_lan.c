/* Exercise bounded LAN enumeration through the kernel netlink socket seam. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "base/fmt.h"
#include "base/netlink.h"
#include "engine/engine_internal.h"
#include "engine/engine_lan.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static unsigned entries, received;
static bool distinct_prefixes, distinct_hosts;
static uint32_t sequence;

int socket(int family, int type, int protocol)
{
    if (family == AF_NETLINK) {
        CHECK(protocol == NETLINK_ROUTE);
        return 900;
    }
    return (int)syscall(SYS_socket, family, type, protocol);
}
int bind(int fd, const struct sockaddr *addr, socklen_t len)
{
    CHECK(fd == 900 && addr && len);
    return 0;
}
int setsockopt(int fd, int level, int option, const void *value, socklen_t len)
{
    CHECK(fd == 900 && level == SOL_SOCKET && option == SO_RCVTIMEO && value && len);
    return 0;
}
int close(int fd)
{
    return fd == 900 ? 0 : (int)syscall(SYS_close, fd);
}
ssize_t sendto(int fd, const void *data, size_t len, int flags, const struct sockaddr *addr,
               socklen_t addrlen)
{
    CHECK(fd == 900 && !flags && addr && addrlen);
    const struct nlmsghdr *h = data;
    CHECK(h->nlmsg_type == RTM_GETADDR);
    sequence = h->nlmsg_seq;
    received = 0;
    return (ssize_t)len;
}
ssize_t recvfrom(int fd, void *data, size_t len, int flags, struct sockaddr *addr,
                 socklen_t *addrlen)
{
    CHECK(fd == 900 && flags == MSG_TRUNC && len >= 64);
    memset(addr, 0, *addrlen);
    *addrlen = sizeof(struct sockaddr_nl);
    struct nlmsghdr *h = data;
    memset(data, 0, 64);
    h->nlmsg_seq = sequence;
    h->nlmsg_type = received == entries ? NLMSG_DONE : RTM_NEWADDR;
    h->nlmsg_len = NLMSG_LENGTH(0);
    if (received == entries)
        return (ssize_t)h->nlmsg_len;
    struct ifaddrmsg *ifa = NLMSG_DATA(h);
    *ifa = (struct ifaddrmsg){.ifa_family = AF_INET, .ifa_prefixlen = 24, .ifa_index = 2};
    struct rtattr *a = (void *)(ifa + 1);
    a->rta_type = IFA_LOCAL;
    a->rta_len = RTA_LENGTH(4);
    uint8_t network = (uint8_t)(distinct_prefixes    ? received
                                    : distinct_hosts ? 0
                                                     : received == entries - 1);
    uint8_t host = (uint8_t)(distinct_hosts ? received + 1 : 1);
    uint8_t ip[] = {198, 18, network, host};
    memcpy(RTA_DATA(a), ip, sizeof ip);
    h->nlmsg_len = NLMSG_LENGTH(sizeof *ifa) + RTA_ALIGN(a->rta_len);
    received++;
    return (ssize_t)h->nlmsg_len;
}
int main(void)
{
    struct engine_lan lan;
    entries = ENGINE_LAN_MAX + 8;
    CHECK(!engine_lan_scan(&lan));
    CHECK(lan.nexternal == 1 && lan.nhosts == 2);
    struct netaddr last;
    CHECK(!netaddr_parse(&last, "198.18.1.1"));
    CHECK(prefix_contains(&lan.external[0], &last));
    entries = ENGINE_LAN_MAX + 1;
    distinct_hosts = true;
    CHECK(!engine_lan_scan(&lan));
    CHECK(lan.nexternal == 1 && lan.nhosts == ENGINE_LAN_MAX);
    CHECK(!netaddr_parse(&last, "198.18.0.33"));
    CHECK(prefix_contains(&lan.external[0], &last));
    struct netprefix out[256];
    CHECK(!engine_lan_shrink_default(&lan, AF_INET, out, 256));

    distinct_hosts = false;
    distinct_prefixes = true;
    CHECK(engine_lan_scan(&lan) == ENOSPC);
    CHECK(!lan.ninternal && !lan.nexternal && !lan.nhosts);
    CHECK(!engine_lan_shrink_default(&lan, AF_INET, out, 256));
    CHECK(!engine_lan_shrink_default(&lan, AF_INET6, out, 256));
    fd_printf(1, "size struct engine_lan: %zu bytes\n", sizeof lan);
    return 0;
}
