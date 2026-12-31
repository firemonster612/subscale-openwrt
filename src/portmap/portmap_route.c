/* Decode bounded kernel route dumps for the event-loop portmapper. */
#include "base/bytes.h"
#include "base/netaddr.h"
#include "base/netlink.h"
#include "base/sock.h"
#include "portmap/portmap_internal.h"
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* netlink_dump has validated and sequenced the enclosing datagram. */
static int route_visit(struct nlmsghdr *h, void *ctx)
{
    struct portmap_state *p = ctx;
    if (h->nlmsg_type != RTM_NEWROUTE)
        return 0;
    if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg)))
        return EPROTO;
    struct rtmsg *r = NLMSG_DATA(h);
    if (r->rtm_family != AF_INET || r->rtm_dst_len || r->rtm_src_len || r->rtm_type != RTN_UNICAST)
        return 0;
    struct netaddr gw = {.family = AF_INET};
    uint8_t src[4] = {0};
    uint32_t metric = 0, table = r->rtm_table;
    size_t left;
    const struct rtattr *a = netlink_attrs(h, sizeof *r, &left);
    while (left) {
        if (!RTA_OK(a, left))
            return EPROTO;
        if (a->rta_type == RTA_GATEWAY || a->rta_type == RTA_PREFSRC ||
            a->rta_type == RTA_PRIORITY || a->rta_type == RTA_TABLE) {
            if (RTA_PAYLOAD(a) != 4)
                return EPROTO;
            if (a->rta_type == RTA_GATEWAY)
                memcpy(gw.ip, RTA_DATA(a), 4);
            if (a->rta_type == RTA_PREFSRC)
                memcpy(src, RTA_DATA(a), 4);
            if (a->rta_type == RTA_PRIORITY)
                memcpy(&metric, RTA_DATA(a), 4);
            if (a->rta_type == RTA_TABLE)
                memcpy(&table, RTA_DATA(a), 4);
        }
        a = RTA_NEXT(a, left);
    }
    if ((table == RT_TABLE_MAIN || table == RT_TABLE_DEFAULT) && netaddr_is_private(&gw) &&
        (!p->route_gateway.family || metric < p->metric)) {
        p->route_gateway.family = AF_INET;
        memcpy(p->route_gateway.ip, gw.ip, 4);
        p->route_self.family = be32(src) ? AF_INET : 0;
        memcpy(p->route_self.ip, src, 4);
        p->metric = metric;
    }
    return 0;
}

int portmap_route_lookup(struct portmap_state *p)
{
    if (p->diagnostic && p->diagnostic->gateway.family) {
        p->route_gateway = p->diagnostic->gateway;
        p->route_self = p->diagnostic->self;
    } else {
        p->route_gateway = p->route_self = (struct netaddr){0};
        p->metric = UINT32_MAX;
        int error = netlink_dump(RTM_GETROUTE, sizeof(struct rtmsg), route_visit, p);
        if (error)
            return error;
    }
    if (!p->route_gateway.family)
        return ENETUNREACH;
    if (p->route_self.family)
        return 0;

    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return errno;
    (void)sock_set_mark(fd, SOCK_BYPASS_MARK);
    union sockaddr_inet sa;
    struct netaddr gw = p->route_gateway;
    gw.port = PORTMAP_PXP_PORT;
    socklen_t len = netaddr_sockaddr(&gw, &sa);
    struct sockaddr_in self;
    socklen_t size = sizeof self;
    int rc = connect(fd, &sa.sa, len) || getsockname(fd, (void *)&self, &size);
    int error = errno;
    close(fd);
    if (rc)
        return error;
    p->route_self.family = AF_INET;
    memcpy(p->route_self.ip, &self.sin_addr, 4);
    return 0;
}

int portmap_route_changed(const struct portmap_state *p)
{
    return !netaddr_equal(&p->gateway, &p->route_gateway) ||
        !netaddr_equal(&p->self, &p->route_self);
}
