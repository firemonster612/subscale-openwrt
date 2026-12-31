/* Resolve a DERP node and race a TCP dial per enabled address family. */
#include "derp/derp_dial.h"
#include "base/feature.h"
#include "base/fmt.h"
#include "base/go_errno.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "base/sock.h"
#include "derp/derpconn.h"
#include "outproxy/outproxy.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

enum {
    DIAL_TIMEOUT_MS = 1500
};

static void ready4(struct loop_fd *fd, uint32_t events);
static void ready6(struct loop_fd *fd, uint32_t events);

void derp_dial_cancel(struct derp_dial *d)
{
    if (!d->done)
        return;
    d->done = NULL;
    if (d->resolving) {
        resolve_cancel(d);
        d->resolving = 0;
    }
    loop_timer_stop(&d->timer);
    for (unsigned i = 0; i < NETADDR_SLOTS; i++)
        loop_close(&d->io[i]);
}

static void finish(struct derp_dial *d, int fd, int error)
{
    derp_dial_done *done = d->done;
    void *ctx = d->ctx;
    d->error = error;
    derp_dial_cancel(d);
    done(ctx, fd, error);
}

static int no_sockets(const struct derp_dial *d)
{
    return d->io[NETADDR_V4].fd < 0 && d->io[NETADDR_V6].fd < 0;
}

static void timeout(struct loop_timer *timer)
{
    struct derp_dial *d = container_of(timer, struct derp_dial, timer);
    if (no_sockets(d) && !d->resolving) {
        finish(d, -1, d->error);
        return;
    }
    d->failed_address = (struct netaddr){0};
    finish(d, -1, ETIMEDOUT);
}

static struct netaddr dial_address(const struct derp_dial *d, enum netaddr_slot slot, unsigned i)
{
    struct netaddr a = slot == NETADDR_V6 ? d->addresses.v6[i] : d->addresses.v4[i];
    a.port = UTS_HAS_USEPROXY && d->proxy ? d->proxy->port : derp_node_port(d->node);
    return a;
}

static void remember_error(struct derp_dial *d, int error, enum netaddr_slot slot)
{
    d->error = error;
    if (!d->first_error) {
        d->first_error = error;
        d->failed_address = dial_address(d, slot, d->next[slot] - 1);
    }
}

static void dial(struct derp_dial *d, enum netaddr_slot slot)
{
    int v6 = slot == NETADDR_V6;
    unsigned count = v6 ? d->addresses.n6 : d->addresses.n4;
    struct loop_fd *fd = &d->io[slot];
    while (d->next[slot] < count) {
        struct netaddr a = dial_address(d, slot, d->next[slot]++);
        union sockaddr_inet addr;
        socklen_t len = netaddr_sockaddr(&a, &addr);
        *fd = (struct loop_fd){.fd = sock_tcp_connect_bypass(&addr.sa, len),
                               .events = EPOLLOUT,
                               .cb = v6 ? ready6 : ready4};
        if (fd->fd >= 0 && !loop_add(fd))
            return;
        remember_error(d, errno, slot);
        loop_close(fd);
    }
}

static void ready(struct derp_dial *d, enum netaddr_slot slot)
{
    struct loop_fd *f = &d->io[slot];
    int error = sock_connect_result(f->fd);
    if (error) {
        loop_close(f);
        remember_error(d, error, slot);
        dial(d, slot);
        if (no_sockets(d))
            finish(d, -1, error);
        return;
    }
    int fd = f->fd;
    loop_del(f);
    f->fd = -1;
    finish(d, fd, 0);
}

static void ready4(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    ready(container_of(fd, struct derp_dial, io[NETADDR_V4]), NETADDR_V4);
}

static void ready6(struct loop_fd *fd, uint32_t events)
{
    (void)events;
    ready(container_of(fd, struct derp_dial, io[NETADDR_V6]), NETADDR_V6);
}

static void resolved(void *ctx, int error, const struct resolve_result *r)
{
    struct derp_dial *d = ctx;
    d->resolving = 0;
    if (!error && r) {
        if ((UTS_HAS_USEPROXY && d->proxy) || derp_node_looks_up(d->node, AF_INET)) {
            d->addresses.n4 = r->n4;
            memcpy(d->addresses.v4, r->v4, sizeof r->v4);
        }
        if ((UTS_HAS_USEPROXY && d->proxy) || derp_node_looks_up(d->node, AF_INET6)) {
            d->addresses.n6 = r->n6;
            memcpy(d->addresses.v6, r->v6, sizeof r->v6);
        }
    }
    if (error && r)
        d->addresses.error_server = r->error_server;
    d->error = error ? error : EHOSTUNREACH;
    dial(d, NETADDR_V4);
    dial(d, NETADDR_V6);
    if (no_sockets(d))
        loop_timer_set(&d->timer, 0);
    else if (!d->timer.when)
        loop_timer_set(&d->timer, DIAL_TIMEOUT_MS);
}

void derp_dial_start(struct derp_dial *d, const struct derp_node *node, uint64_t deadline,
                     const struct outproxy *proxy, derp_dial_done *done, void *ctx)
{
    *d = (struct derp_dial){.io = {{.fd = -1}, {.fd = -1}},
                            .timer.cb = timeout,
                            .node = node,
                            .proxy = UTS_HAS_USEPROXY ? proxy : NULL,
                            .done = done,
                            .ctx = ctx};
    if (deadline) {
        uint64_t now = loop_now();
        uint64_t ms = deadline > now ? deadline - now : 0;
        loop_timer_set(&d->timer, ms < DIAL_TIMEOUT_MS ? ms : DIAL_TIMEOUT_MS);
    }
    if (UTS_HAS_USEPROXY && d->proxy) {
        d->resolving = 1;
        if (resolve_start(d->proxy->host, resolved, d))
            resolved(d, errno, NULL);
        return;
    }
    struct netaddr a;
    if (node->ipv4 && !netaddr_parse(&a, node->ipv4) && a.family == AF_INET) {
        d->addresses.v4[0] = a;
        d->addresses.n4 = 1;
    }
    if (node->ipv6 && !netaddr_parse(&a, node->ipv6) && a.family == AF_INET6) {
        d->addresses.v6[0] = a;
        d->addresses.n6 = 1;
    }
    if (derp_node_looks_up(node, AF_INET) || derp_node_looks_up(node, AF_INET6)) {
        d->resolving = 1;
        if (resolve_start(node->hostname, resolved, d))
            resolved(d, errno, NULL);
    } else
        resolved(d, 0, NULL);
}

const char *derp_dial_error_detail(const struct derp_dial *d, char *out, size_t cap)
{
    if (d->failed_address.family) {
        char addr[NETADDR_PORT_TEXT_MAX];
        netaddr_format_port(&d->failed_address, addr, sizeof addr);
        if (UTS_HAS_USEPROXY && d->proxy)
            fmt(out, cap, "dial tcp %s: connect: %s", addr, go_errno_text(d->first_error));
        else
            fmt(out, cap, "dial tcp%u %s: connect: %s",
                d->failed_address.family == AF_INET6 ? 6u : 4u, addr,
                go_errno_text(d->first_error));
        return out;
    }
    if (d->error == ETIMEDOUT)
        return "context deadline exceeded";
    if (UTS_HAS_USEPROXY && d->proxy) {
        resolve_format_error(out, cap, d->proxy->host, d->error, &d->addresses.error_server);
        return out;
    }
    int v4 = derp_node_looks_up(d->node, AF_INET);
    if (!v4 && !derp_node_looks_up(d->node, AF_INET6))
        return "both IPv4 and IPv6 are explicitly disabled for node";
    size_t n = fmt(out, cap, "dial tcp%u: ", v4 ? 4u : 6u);
    if (n < cap)
        resolve_format_error(out + n, cap - n, d->node->hostname, d->error,
                             &d->addresses.error_server);
    return out;
}
