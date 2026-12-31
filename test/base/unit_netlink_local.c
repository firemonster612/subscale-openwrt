/* Exercise endpoint collection when a kernel address dump stops partway through. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "base/fmt.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include <errno.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>

static int dump_error;
static uint32_t sequence;
static bool reply_sent;

#ifdef __GLIBC__
char *if_indextoname(unsigned index, char name[IFNAMSIZ])
#else
char *if_indextoname(unsigned index, char *name)
#endif
{
    CHECK(index == 1);
    return strcpy(name, "eth0");
}
#ifdef __GLIBC__
int ioctl(int fd, unsigned long request, ...)
#else
int ioctl(int fd, int request, ...)
#endif
{
    va_list args;
    va_start(args, request);
    struct ifreq *ifr = va_arg(args, struct ifreq *);
    va_end(args);
    CHECK(fd >= 0 && request == SIOCGIFFLAGS && !strcmp(ifr->ifr_name, "eth0"));
    ifr->ifr_flags = IFF_UP;
    return 0;
}
ssize_t sendto(int fd, const void *data, size_t len, int flags, const struct sockaddr *addr,
               socklen_t addrlen)
{
    const struct nlmsghdr *h = data;
    CHECK(fd >= 0 && len >= sizeof *h && !flags && addr && addrlen && h->nlmsg_type == RTM_GETADDR);
    sequence = h->nlmsg_seq;
    reply_sent = false;
    return (ssize_t)len;
}
ssize_t recvfrom(int fd, void *data, size_t len, int flags, struct sockaddr *addr,
                 socklen_t *addrlen)
{
    CHECK(fd >= 0 && flags == MSG_TRUNC && *addrlen == sizeof(struct sockaddr_nl));
    memset(addr, 0, *addrlen);
    if (reply_sent) {
        struct {
            struct nlmsghdr header;
            int status;
        } done = {
            .header = {.nlmsg_type = NLMSG_DONE, .nlmsg_len = sizeof done, .nlmsg_seq = sequence},
            .status = -dump_error,
        };
        CHECK(len >= sizeof done);
        memcpy(data, &done, sizeof done);
        return sizeof done;
    }
    reply_sent = true;
    struct {
        struct nlmsghdr header;
        struct ifaddrmsg address;
        struct rtattr local;
        uint8_t ip[4];
    } record = {
        .header = {.nlmsg_type = RTM_NEWADDR, .nlmsg_len = sizeof record, .nlmsg_seq = sequence},
        .address = {.ifa_family = AF_INET, .ifa_index = 1, .ifa_prefixlen = 24},
        .local = {.rta_type = IFA_LOCAL, .rta_len = RTA_LENGTH(4)},
        .ip = {192, 0, 2, 1},
    };
    CHECK(len >= sizeof record);
    memcpy(data, &record, sizeof record);
    return sizeof record;
}
int main(void)
{
    struct netaddr out[1] = {0};
    size_t count = 1;
    dump_error = EINTR;
    CHECK(netlink_local_addresses(out, 1, &count) == EINTR && !count);
    CHECK(!out[0].family);
    dump_error = 0;
    CHECK(!netlink_local_addresses(out, 1, &count) && count == 1);
    CHECK(out[0].family == AF_INET && !memcmp(out[0].ip, (const uint8_t[]){192, 0, 2, 1}, 4));
    return 0;
}
