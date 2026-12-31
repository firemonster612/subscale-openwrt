/* Relay bounded SOCKS5 UDP associations through kernel sockets or lwIP. */
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/resolve.h"
#include "base/sock.h"
#include "conn/conn.h"
#include "netstack/netstack_udp.h"
#include "proxy/proxy_internal.h"
#include "proxy/socks5.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

enum {
    PROXY_UDP_IDLE_MS = 120000,
    PROXY_UDP_DNS_MS = 5000
};
struct proxy_udp_target {
    struct proxy_client *client;
    size_t length;
    struct netstack_udp lwip;
    struct loop_fd io;
    struct loop_timer timer;
    struct socks5_addr dst;
    uint8_t pending, kernel;
    uint8_t packet[TAILCFG_MTU];
};
static struct proxy_udp_target proxy_udp_targets[PROXY_UDP_TARGETS];
static uint8_t proxy_udp_scratch[SOCKS5_MAX_FRAME + TAILCFG_MTU];

static void forget(struct proxy_udp_target *t)
{
    proxy_resolve_cancel(t);
    loop_timer_stop(&t->timer);
    proxy_pending_drop(&t->pending);
    if (t->kernel) {
        loop_del(&t->io);
        close(t->io.fd);
    }
    netstack_udp_close(&t->lwip);
    t->client = NULL;
    t->kernel = 0;
}
void proxy_udp_close(struct proxy_client *c)
{
    for (unsigned i = 0; i < PROXY_UDP_TARGETS; i++)
        if (proxy_udp_targets[i].client == c)
            forget(&proxy_udp_targets[i]);
    if (c->udp_open) {
        loop_del(&c->udp);
        close(c->udp.fd);
        c->udp_open = 0;
    }
}
static void expired(struct loop_timer *timer)
{
    forget(container_of(timer, struct proxy_udp_target, timer));
}
static void response(struct proxy_udp_target *t, const void *data, size_t n)
{
    if (n > TAILCFG_MTU)
        return;
    size_t head = socks5_reply(proxy_udp_scratch, SOCKS5_SUCCESS, &t->dst);
    memset(proxy_udp_scratch, 0, 3);
    memcpy(proxy_udp_scratch + head, data, n);
    union sockaddr_inet sa;
    socklen_t len = netaddr_sockaddr(&t->client->udp_peer, &sa);
    (void)sendto(t->client->udp.fd, proxy_udp_scratch, head + n, MSG_NOSIGNAL, &sa.sa, len);
    loop_timer_set(&t->timer, PROXY_UDP_IDLE_MS);
}
static void lwip_response(struct netstack_udp *u, const void *data, size_t n)
{
    response(container_of(u, struct proxy_udp_target, lwip), data, n);
}
static void kernel_response(struct loop_fd *io, uint32_t events)
{
    (void)events;
    struct proxy_udp_target *t = container_of(io, struct proxy_udp_target, io);
    for (unsigned i = 0; i < PROXY_BATCH; i++) {
        uint8_t data[TAILCFG_MTU];
        ssize_t n = recv(io->fd, data, sizeof data, MSG_TRUNC);
        if (n < 0) {
            if (errno != EAGAIN && errno != EINTR)
                forget(t);
            return;
        }
        if ((size_t)n <= sizeof data)
            response(t, data, (size_t)n);
    }
}
static void transmit(struct proxy_udp_target *t, const void *data, size_t n)
{
    if (t->kernel)
        (void)send(t->io.fd, data, n, MSG_NOSIGNAL);
    else
        netstack_udp_send(&t->lwip, data, n);
    loop_timer_set(&t->timer, PROXY_UDP_IDLE_MS);
}
static void resolved(void *ctx, int error, const struct resolve_result *r)
{
    struct proxy_udp_target *t = ctx;
    proxy_pending_drop(&t->pending);
    if (error || (!r->n4 && !r->n6)) {
        forget(t);
        return;
    }
    struct netaddr dst = r->n4 ? r->v4[0] : r->v6[0];
    dst.port = t->dst.port;
    t->lwip.receive = lwip_response;
    if (conn_uses_netstack(&dst)) {
        if (netstack_udp_dial(&t->lwip, &dst)) {
            forget(t);
            return;
        }
    } else {
        union sockaddr_inet sa;
        socklen_t len = netaddr_sockaddr(&dst, &sa);
        int fd = socket(dst.family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            forget(t);
            return;
        }
        t->io = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = kernel_response};
        if (connect(fd, &sa.sa, len) || loop_add(&t->io)) {
            close(fd);
            forget(t);
            return;
        }
        t->kernel = 1;
    }
    transmit(t, t->packet, t->length);
    t->length = 0;
}
static void request(struct proxy_client *c, const uint8_t *data, size_t n)
{
    struct socks5_addr dst;
    int head = socks5_udp_parse(data, n, &dst);
    if (head < 0 || n - (size_t)head > TAILCFG_MTU)
        return;
    struct proxy_udp_target *free = NULL;
    for (unsigned i = 0; i < PROXY_UDP_TARGETS; i++) {
        struct proxy_udp_target *t = &proxy_udp_targets[i];
        if (!t->client)
            free = t;
        if (t->client == c && t->dst.port == dst.port && !strcmp(t->dst.host, dst.host)) {
            if (!t->pending)
                transmit(t, data + head, n - (size_t)head);
            return;
        }
    }
    if (!free)
        return;
    memset(free, 0, sizeof *free);
    if (proxy_pending_take(&free->pending))
        return;
    free->client = c;
    free->dst = dst;
    free->length = n - (size_t)head;
    memcpy(free->packet, data + head, free->length);
    free->timer.cb = expired;
    loop_timer_set(&free->timer, PROXY_UDP_DNS_MS);
    proxy_resolve(&free->dst, resolved, free);
}
static void receive(struct loop_fd *io, uint32_t events)
{
    (void)events;
    struct proxy_client *c = container_of(io, struct proxy_client, udp);
    for (unsigned batch = 0; batch < PROXY_BATCH; batch++) {
        union sockaddr_inet sa;
        socklen_t len = sizeof sa;
        ssize_t n =
            recvfrom(io->fd, proxy_udp_scratch, sizeof proxy_udp_scratch, MSG_TRUNC, &sa.sa, &len);
        if (n < 0)
            return;
        if ((size_t)n > sizeof proxy_udp_scratch)
            continue;
        c->udp_peer = netaddr_from_sockaddr(&sa);
        request(c, proxy_udp_scratch, (size_t)n);
    }
}
int proxy_udp_start(struct proxy_client *c)
{
    struct netaddr bindaddr;
    if (conn_sockname(&c->relay.side[PROXY_CLIENT], &bindaddr))
        return -1;
    bindaddr.port = 0;
    union sockaddr_inet sa;
    socklen_t len = netaddr_sockaddr(&bindaddr, &sa);
    int fd = socket(bindaddr.family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    c->udp = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = receive};
    if (bind(fd, &sa.sa, len) || getsockname(fd, &sa.sa, &len) || loop_add(&c->udp)) {
        close(fd);
        return -1;
    }
    c->udp_open = 1;
    bindaddr = netaddr_from_sockaddr(&sa);
    struct socks5_addr bound;
    if (netaddr_format(&bindaddr, bound.host, sizeof bound.host)) {
        proxy_udp_close(c);
        return -1;
    }
    bound.port = bindaddr.port;
    c->relay.buffer[PROXY_CLIENT].used = 0;
    struct stream_buffer *out = proxy_handshake_out(c);
    out->used = socks5_reply(out->data, SOCKS5_SUCCESS, &bound);
    proxy_reply(c, PROXY_UDP);
    loop_timer_stop(&c->timer);
    return 0;
}
