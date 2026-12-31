/* netlink_ifaddr: IFA_LOCAL wins over IFA_ADDRESS in either order, payloads must be exact,
 * and a malformed message yields nothing. */
#include "../support/check.h"
#include "base/fmt.h"
#include "base/netlink.h"
#include <stdint.h>
#include <string.h>

static union {
    struct nlmsghdr h;
    uint8_t bytes[256];
} msg;

static void start(uint8_t family, uint8_t bits)
{
    memset(&msg, 0, sizeof msg);
    msg.h = (struct nlmsghdr){.nlmsg_type = RTM_NEWADDR,
                              .nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg))};
    *(struct ifaddrmsg *)NLMSG_DATA(&msg.h) =
        (struct ifaddrmsg){.ifa_family = family, .ifa_prefixlen = bits, .ifa_index = 7};
}
static void attr(unsigned type, const void *value, size_t size)
{
    struct rtattr *a = (void *)(msg.bytes + NLMSG_ALIGN(msg.h.nlmsg_len));
    *a = (struct rtattr){.rta_type = (uint16_t)type, .rta_len = (uint16_t)RTA_LENGTH(size)};
    memcpy(RTA_DATA(a), value, size);
    msg.h.nlmsg_len = NLMSG_ALIGN(msg.h.nlmsg_len) + RTA_ALIGN(a->rta_len);
}

int main(void)
{
    static const uint8_t peer[4] = {10, 0, 0, 2}, local[4] = {10, 0, 0, 1};
    static const uint8_t v6[16] = {0x20, 1, 0xd, 0xb8, [15] = 1};
    struct netlink_address a;

    start(AF_INET, 32);
    attr(IFA_ADDRESS, peer, 4);
    attr(IFA_LOCAL, local, 4);
    CHECK(netlink_ifaddr(&msg.h, &a) && a.index == 7 && a.prefix.family == AF_INET &&
          a.prefix.bits == 32 && !memcmp(a.prefix.ip, local, 4));
    start(AF_INET, 32);
    attr(IFA_LOCAL, local, 4);
    attr(IFA_ADDRESS, peer, 4);
    CHECK(netlink_ifaddr(&msg.h, &a) && !memcmp(a.prefix.ip, local, 4));

    start(AF_INET6, 64);
    attr(IFA_ADDRESS, v6, 16);
    CHECK(netlink_ifaddr(&msg.h, &a) && a.prefix.family == AF_INET6 && a.prefix.bits == 64 &&
          !memcmp(a.prefix.ip, v6, 16));
    /* An IPv6 point-to-point link: the local end, not the peer, as for IPv4. */
    static const uint8_t v6_peer[16] = {0x20, 1, 0xd, 0xb8, [15] = 2};
    start(AF_INET6, 128);
    attr(IFA_ADDRESS, v6_peer, 16);
    attr(IFA_LOCAL, v6, 16);
    CHECK(netlink_ifaddr(&msg.h, &a) && !memcmp(a.prefix.ip, v6, 16));

    start(AF_INET, 24);
    attr(IFA_LOCAL, v6, 16); /* wrong size for IPv4: skipped */
    attr(IFA_ADDRESS, peer, 4);
    CHECK(netlink_ifaddr(&msg.h, &a) && !memcmp(a.prefix.ip, peer, 4));
    start(AF_INET, 24);
    attr(IFA_ADDRESS, peer, 3);
    CHECK(!netlink_ifaddr(&msg.h, &a));
    start(AF_INET, 33);
    attr(IFA_ADDRESS, peer, 4);
    CHECK(!netlink_ifaddr(&msg.h, &a));
    start(AF_INET, 24);
    attr(IFA_ADDRESS, peer, 4);
    msg.h.nlmsg_len += 2; /* trailing bytes that are no attribute */
    CHECK(!netlink_ifaddr(&msg.h, &a));
    start(AF_INET, 24);
    attr(IFA_ADDRESS, peer, 4);
    msg.h.nlmsg_type = RTM_DELADDR;
    CHECK(!netlink_ifaddr(&msg.h, &a));
    return 0;
}
