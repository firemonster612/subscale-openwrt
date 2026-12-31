/* The TUN stats request returns to the loop before its reply or deadline. */
#define _GNU_SOURCE
#include "../support/check.h"
#include "../support/loop_drive.h"
#include "../support/wrap.h"
#include "base/feature.h"
#include "base/netlink.h"
#include "metrics/metrics.h"
#include "os/tun_stats.h"
#include <fcntl.h>
#include <net/if.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int sockets[2];
static uint32_t seq;

unsigned __wrap_if_nametoindex(const char *name)
{
    CHECK_STR(name, "tun-test");
    return 7;
}
WRAP_STUB(if_nametoindex);

int __wrap_socket(int domain, int type, int protocol)
{
    CHECK(domain == AF_NETLINK && (type & SOCK_NONBLOCK) && protocol == NETLINK_ROUTE);
    CHECK(!socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, sockets));
    return sockets[0];
}
WRAP_STUB(socket);

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *addr,
                      socklen_t addrlen)
{
    (void)flags;
    (void)addr;
    (void)addrlen;
    const struct nlmsghdr *h = buf;
    CHECK(fd == sockets[0] && NLMSG_OK(h, len) && h->nlmsg_type == 94);
    seq = h->nlmsg_seq;
    return (ssize_t)len;
}
WRAP_STUB(sendto);

static void reply(void)
{
    uint32_t data[24] = {0};
    struct nlmsghdr *h = (void *)data;
    *h = (struct nlmsghdr){.nlmsg_len = sizeof data, .nlmsg_type = 92, .nlmsg_seq = seq};
    struct rtattr *a = (void *)(data + 7);
    *a = (struct rtattr){.rta_type = 1, .rta_len = RTA_LENGTH(8 * sizeof(uint64_t))};
    uint64_t drops = 9;
    memcpy((char *)RTA_DATA(a) + 7 * sizeof drops, &drops, sizeof drops);
    CHECK(write(sockets[1], data, sizeof data) == sizeof data);
}
static int timed_out(void)
{
    return fcntl(sockets[0], F_GETFD) == -1 && errno == EBADF;
}
static int exported(void)
{
    static char scrape[65536];
    CHECK(metrics_client(scrape, sizeof scrape) < sizeof scrape);
    return strstr(scrape, "tundev_txq_drops 9\n") != NULL;
}

int main(void)
{
    if (!UTS_HAS_CLIENTMETRICS)
        return 0;
    CHECK(!loop_init());
    tun_stats_start("tun-test");
    CHECK(seq && !exported());
    loop_drive(1);
    CHECK(!timed_out() && !exported());
    loop_drive_until(timed_out, 5000);
    CHECK(!exported());
    close(sockets[1]);

    tun_stats_start("tun-test");
    reply();
    loop_drive_until(exported, 500);
    tun_stats_stop();
    CHECK(timed_out());
    close(sockets[1]);
    return 0;
}
