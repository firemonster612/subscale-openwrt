/* The rtnetlink client shared by routing, netcheck and port mapping, with the UAPI
 * layouts and constants it needs, because musl's libc-only sysroots omit kernel headers.
 * Every call that can fail returns 0 or a positive errno. A caller's misuse (a request
 * started inside a visit callback, a fixed header bigger than the buffer) aborts. */
#ifndef SUBSCALE_NETLINK_H
#define SUBSCALE_NETLINK_H
#include "base/netaddr.h"
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/uio.h>
struct sockaddr_nl {
    sa_family_t nl_family;
    uint16_t nl_pad;
    uint32_t nl_pid, nl_groups;
};
struct nlmsghdr {
    uint32_t nlmsg_len;
    uint16_t nlmsg_type, nlmsg_flags;
    uint32_t nlmsg_seq, nlmsg_pid;
};
struct rtattr {
    uint16_t rta_len, rta_type;
};
struct fib_rule_hdr {
    uint8_t family, dst_len, src_len, tos, table, res1, res2, action;
    uint32_t flags;
};
struct ifaddrmsg {
    uint8_t ifa_family, ifa_prefixlen, ifa_flags, ifa_scope;
    uint32_t ifa_index;
};
struct ifinfomsg {
    uint8_t ifi_family, pad;
    uint16_t ifi_type;
    int32_t ifi_index;
    uint32_t ifi_flags, ifi_change;
};
struct rtmsg {
    uint8_t rtm_family, rtm_dst_len, rtm_src_len, rtm_tos, rtm_table, rtm_protocol, rtm_scope,
        rtm_type;
    uint32_t rtm_flags;
};
enum {
    NETLINK_ROUTE = 0,
    NETLINK_NETFILTER = 12,
    NLMSG_ERROR = 2,
    NLMSG_DONE = 3,
    NLM_F_REQUEST = 1,
    NLM_F_ACK = 4,
    NLM_F_DUMP_INTR = 16,
    NLM_F_REPLACE = 0x100,
    NLM_F_EXCL = 0x200,
    NLM_F_CREATE = 0x400,
    NLM_F_APPEND = 0x800,
    NLM_F_DUMP = 0x300,
    RTM_NEWLINK = 16,
    RTM_DELLINK = 17,
    RTM_GETLINK = 18,
    RTM_NEWADDR = 20,
    RTM_DELADDR = 21,
    RTM_GETADDR = 22,
    RTM_NEWROUTE = 24,
    RTM_DELROUTE = 25,
    RTM_GETROUTE = 26,
    RTM_NEWRULE = 32,
    RTM_DELRULE = 33,
    RTM_GETRULE = 34,
    FRA_PRIORITY = 6,
    FRA_FWMARK = 10,
    FRA_FLOW = 11,
    FRA_FWMASK = 16,
    FR_ACT_UNSPEC = 0,
    FR_ACT_TO_TBL = 1,
    FR_ACT_UNREACHABLE = 7,
    RTPROT_UNSPEC = 0,
    RTPROT_BOOT = 3,
    RT_TABLE_DEFAULT = 253,
    RT_TABLE_MAIN = 254,
    RT_TABLE_LOCAL = 255,
    RTN_UNSPEC = 0,
    RTN_UNICAST = 1,
    RTN_LOCAL = 2,
    RTN_BROADCAST = 3,
    RTN_MULTICAST = 5,
    RTN_THROW = 9,
    RTM_F_CLONED = 0x200,
    IFA_ADDRESS = 1,
    IFA_LOCAL = 2,
    IFA_BROADCAST = 4,
    IFLA_ADDRESS = 1,
    IFLA_IFNAME = 3,
    IFLA_MTU = 4,
    RTA_DST = 1,
    RTA_IIF = 3,
    RTA_OIF = 4,
    RTA_GATEWAY = 5,
    RTA_PRIORITY = 6,
    RTA_PREFSRC = 7,
    RTA_TABLE = 15,
    NLA_F_NESTED = 0x8000,
    RTMGRP_LINK = 0x1,
    RTMGRP_IPV4_IFADDR = 0x10,
    RTMGRP_IPV4_ROUTE = 0x40,
    RTMGRP_IPV4_RULE = 0x80,
    RTMGRP_IPV6_IFADDR = 0x100,
    RTMGRP_IPV6_ROUTE = 0x400
};
/* Borrowed network snapshot records and deltas, shared across layer boundaries. */
struct netlink_address {
    struct netprefix prefix;
    uint32_t index;
};
struct netlink_change {
    const struct netlink_address *addresses;
    size_t address_count;
    uint64_t jump_ms;
    uint32_t default_index;
    uint8_t rebind, any_up, default_changed, ips_changed, protocols_changed, initial;
};
#define NLMSG_ALIGN(n) (((n) + 3u) & ~3u)
#define NLMSG_LENGTH(n) (sizeof(struct nlmsghdr) + (n))
#define NLMSG_SPACE(n) NLMSG_ALIGN(NLMSG_LENGTH(n))
#define NLMSG_DATA(h) ((void *)((uint8_t *)(h) + sizeof(struct nlmsghdr)))
#define NLMSG_OK(h, n) \
    ((n) >= sizeof *(h) && (h)->nlmsg_len >= sizeof *(h) && (h)->nlmsg_len <= (n) && \
     NLMSG_ALIGN((h)->nlmsg_len) <= (n))
#define NLMSG_NEXT(h, n) \
    ((n) -= NLMSG_ALIGN((h)->nlmsg_len), \
     (struct nlmsghdr *)((uint8_t *)(h) + NLMSG_ALIGN((h)->nlmsg_len)))
#define RTA_ALIGN(n) NLMSG_ALIGN(n)
#define RTA_LENGTH(n) (sizeof(struct rtattr) + (n))
#define RTA_DATA(a) ((void *)((uint8_t *)(a) + sizeof(struct rtattr)))
#define RTA_PAYLOAD(a) ((a)->rta_len - sizeof(struct rtattr))
#define RTA_OK(a, n) \
    ((n) >= sizeof *(a) && (a)->rta_len >= sizeof *(a) && RTA_ALIGN((a)->rta_len) <= (n))
#define RTA_NEXT(a, n) \
    ((n) -= RTA_ALIGN((a)->rta_len), (struct rtattr *)((uint8_t *)(a) + RTA_ALIGN((a)->rta_len)))
/* The attributes after h's fixed header of `header` bytes: the first one, with *left
 * set to their length for RTA_OK and RTA_NEXT, or to 0 when h is shorter than that. */
static inline const struct rtattr *netlink_attrs(const struct nlmsghdr *h, size_t header,
                                                 size_t *left)
{
    size_t start = NLMSG_LENGTH(NLMSG_ALIGN(header));
    *left = h->nlmsg_len > start ? h->nlmsg_len - start : 0;
    return (const void *)((const uint8_t *)h + start);
}
/* Open *fd as a bound NETLINK_ROUTE socket with a 2 s receive timeout (-1 on failure). */
int netlink_open(int *fd);
/* Same timeout and binding, for another Linux netlink protocol. */
int netlink_open_protocol(int protocol, int *fd);
/* Start a request of `size` zeroed payload bytes in the shared buffer; returns its header.
 * size is a fixed header's: one bigger than the buffer aborts. */
struct nlmsghdr *netlink_message(unsigned type, unsigned flags, size_t size);
/* Append one attribute to the request. One that does not fit leaves the request unsendable:
 * sending or queueing it returns EMSGSIZE. */
void netlink_attr(unsigned type, const void *value, size_t size);
/* Open/close nested attributes in the shared request. Nesting is caller-balanced. */
size_t netlink_nest(unsigned type);
void netlink_end(size_t offset);
/* Takes one reply message, readable until it returns. An exchange's or a dump's replies sit in
 * the shared buffer, so their visit must not start another request: netlink_message aborts if
 * it does. Returns 0, or an errno for the caller to report once the reply is drained. */
typedef int netlink_visit_fn(struct nlmsghdr *h, void *ctx);
/* Send the request and pass each reply message to visit (may be NULL). Returns the first
 * error once the reply is drained, so the socket stays usable. */
int netlink_exchange(int fd, netlink_visit_fn *visit, void *ctx);
/* The shared request, or NULL when an attribute did not fit it. */
const struct nlmsghdr *netlink_request(void);
/* Send parts as one datagram holding count ACKed operations numbered from seq, inside any
 * framing the protocol wants, and wait for their ACKs; after an error, drain those already
 * queued. Returns the first error. */
int netlink_exchange_acked(int fd, const struct iovec *parts, size_t n, uint32_t seq,
                           unsigned count);
/* Caller-owned queue, bounded to 4 KiB of operations sent as one ACKed transaction. */
struct netlink_batch {
    size_t size;
    uint32_t data[1024];
};
/* Append the shared request, or return EMSGSIZE without sending anything. */
int netlink_batch_add(struct netlink_batch *batch);
/* One interface address from an RTM_NEWADDR message, as Go's net package reads it: IFA_LOCAL
 * (the local end of a point-to-point link) wins, otherwise IFA_ADDRESS, each exactly 4 or
 * 16 bytes. False for another message, family or a malformed one. */
int netlink_ifaddr(const struct nlmsghdr *h, struct netlink_address *out);
/* Open, drain and close one AF_UNSPEC dump. */
int netlink_dump(unsigned type, size_t size, netlink_visit_fn *visit, void *ctx);
/* Visits each address of an up, non-loopback interface. The records and names are borrowed. */
typedef void netlink_local_visit_fn(void *ctx, const char *name,
                                    const struct netlink_address *address);
int netlink_local_visit(netlink_local_visit_fn *visit, void *ctx);
/* netmon.LocalAddresses (netlink_local.c): addresses of interfaces that are up and not
 * loopback or competing overlays, minus Tailscale's own; link-local IPv4 and ULA IPv6
 * only when nothing else exists. At most min(cap, NETLINK_LOCAL_MAX), sorted IPv4 first, ports zero.
 * On failure sets count to zero and leaves out untouched. */
enum {
    NETLINK_LOCAL_MAX = 16
};
int netlink_local_addresses(struct netaddr *out, size_t cap, size_t *count);

enum {
    NETLINK_DATAGRAM_MAX = 8192 /* NLMSG_GOODSIZE even on 64 KiB-page kernels */
};
struct netlink_cursor {
    uint64_t deadline;
    size_t offset, len;
    int fd;
    uint32_t seq, data[NETLINK_DATAGRAM_MAX / sizeof(uint32_t)];
};
/* A private dump socket and one retained datagram, stepped without blocking.
 * EINPROGRESS from a step means another step is needed. Close after a successful open, even on early exit. */
int netlink_cursor_open(struct netlink_cursor *c, unsigned type, size_t size);
int netlink_cursor_step(struct netlink_cursor *c, unsigned max, netlink_visit_fn *visit, void *ctx);
void netlink_cursor_close(struct netlink_cursor *c);
#endif
