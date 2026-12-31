/* Read the kernel's TUN transmit-drop count at startup and every 15 seconds. */
#include "os/tun_stats.h"
#include "base/feature.h"
#include "base/loop.h"
#include "base/netlink.h"
#include "metrics/metrics.h"
#include <errno.h>
#include <net/if.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

/* Linux if_stats_msg, of which the family and padding bytes are all zero. */
struct tun_stats_request {
    uint32_t family, ifindex, filter_mask;
};
enum {
    TUN_STATS_INTERVAL_MS = 15000,
    TUN_STATS_DEADLINE_MS = 2000,
    TUN_STATS_REPLY_MAX = 512,
    RTM_NEWSTATS = 92,
    RTM_GETSTATS = 94,
    IFLA_STATS_LINK_64 = 1,
    TX_DROPPED_INDEX = 7 /* rtnl_link_stats64: eighth uint64_t field */
};

static void poll_stats(struct loop_timer *timer);
static void stats_ready(struct loop_fd *io, uint32_t events);
static struct loop_timer stats_timer = {.cb = poll_stats};
static struct loop_fd stats_io = {.fd = -1, .events = EPOLLIN, .cb = stats_ready};
static unsigned stats_index;
static uint32_t stats_seq;
static uint64_t stats_drops;
static int stats_pending;

static int read_stats(const struct nlmsghdr *h, uint64_t *drops)
{
    if (h->nlmsg_type != RTM_NEWSTATS ||
        h->nlmsg_len < NLMSG_LENGTH(sizeof(struct tun_stats_request)))
        return EPROTO;
    size_t n;
    size_t offset = TX_DROPPED_INDEX * sizeof(uint64_t);
    for (const struct rtattr *a = netlink_attrs(h, sizeof(struct tun_stats_request), &n);
         RTA_OK(a, n); a = RTA_NEXT(a, n))
        if (a->rta_type == IFLA_STATS_LINK_64 && RTA_PAYLOAD(a) >= offset + sizeof(uint64_t)) {
            const uint8_t *data = RTA_DATA(a);
            memcpy(drops, data + offset, sizeof *drops);
            return 0;
        }
    return EPROTO;
}

static void stats_ready(struct loop_fd *io, uint32_t events)
{
    (void)events;
    uint32_t data[TUN_STATS_REPLY_MAX / sizeof(uint32_t)];
    struct sockaddr_nl from = {0};
    socklen_t from_len = sizeof from;
    ssize_t n = recvfrom(io->fd, data, sizeof data, MSG_TRUNC, (void *)&from, &from_len);
    if ((n < 0 && (errno == EAGAIN || errno == EINTR)) || from.nl_pid || !stats_pending)
        return;
    const struct nlmsghdr *h = (const void *)data;
    if (n < 0 || (size_t)n > sizeof data || !NLMSG_OK(h, (size_t)n)) {
        tun_stats_stop();
        return;
    }
    if (h->nlmsg_seq != stats_seq)
        return;
    uint64_t drops;
    if (read_stats(h, &drops)) {
        tun_stats_stop();
        return;
    }
    metrics_tun_txq_drops(drops - stats_drops);
    stats_drops = drops;
    stats_pending = 0;
    loop_timer_set(&stats_timer, TUN_STATS_INTERVAL_MS);
}

static void poll_stats(struct loop_timer *timer)
{
    if (stats_pending) {
        tun_stats_stop();
        return;
    }
    struct nlmsghdr *h = netlink_message(RTM_GETSTATS, 0, sizeof(struct tun_stats_request));
    struct tun_stats_request *request = NLMSG_DATA(h);
    request->ifindex = stats_index;
    request->filter_mask = 1u << (IFLA_STATS_LINK_64 - 1);
    const struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    if (sendto(stats_io.fd, h, h->nlmsg_len, 0, (const void *)&kernel, sizeof kernel) < 0) {
        tun_stats_stop();
        return;
    }
    stats_seq = h->nlmsg_seq;
    stats_pending = 1;
    loop_timer_set(timer, TUN_STATS_DEADLINE_MS);
}

void tun_stats_start(const char *name)
{
    if (!UTS_HAS_CLIENTMETRICS || stats_io.fd >= 0)
        return;
    stats_index = if_nametoindex(name);
    if (!stats_index)
        return;
    stats_io.fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (stats_io.fd < 0)
        return;
    if (loop_add(&stats_io)) {
        tun_stats_stop();
        return;
    }
    stats_drops = 0;
    poll_stats(&stats_timer);
}

void tun_stats_stop(void)
{
    if (!UTS_HAS_CLIENTMETRICS)
        return;
    loop_timer_stop(&stats_timer);
    loop_close(&stats_io);
    stats_pending = 0;
}
