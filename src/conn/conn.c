/* Own bounded kernel listeners and dispatch caller-owned streams on the event loop: kernel
 * sockets here, lwIP's through conn_lwip.c. conn_wake.c runs the wakeups owners request. */
#define _GNU_SOURCE
#include "conn/conn.h"
#include "base/feature.h"
#include "base/go_errno.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/sock.h"
#include "conn/conn_internal.h"
#include "netstack/netstack.h"
#include "netstack/netstack_conn.h"
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#ifdef __GLIBC__
#include <asm-generic/socket.h>
#endif
#include <unistd.h>

struct conn_kernel_listener {
    struct loop_fd io;
    struct conn_listener *owner;
};
static struct conn_kernel_listener conn_listeners[CONN_LISTENERS];
struct conn conn_refuse;
/* Listeners fill from slot 0; per-packet scans stop at one past the highest in use. */
static unsigned conn_listeners_end;
static const char *conn_interface;
static unsigned conn_count, conn_dns_count;
static unsigned conn_dns_lwip_count;
#define CONN_KERNEL_EVENTS (EPOLLIN | EPOLLRDHUP | EPOLLET)

int conn_intercepted(const struct conn *c)
{
    return conn_is_lwip(c);
}
int conn_has_room(void)
{
    return conn_count < CONN_CONNECTIONS;
}
void conn_attached(struct conn *c, uint8_t kind)
{
    c->err = 0;
    c->kind = kind;
    if (c->dns && kind != CONN_LWIP)
        conn_dns_count++;
    else
        conn_count++;
    if (UTS_HAS_NETSTACK && c->dns && kind == CONN_LWIP)
        conn_dns_lwip_count++;
}
static void detached(struct conn *c)
{
    if (c->dns && !conn_is_lwip(c))
        conn_dns_count--;
    else
        conn_count--;
    if (c->dns && conn_is_lwip(c))
        conn_dns_lwip_count--;
    c->kind = 0;
}
void conn_init(const char *tun)
{
    conn_interface = tun;
}
int conn_userspace(void)
{
    return !conn_interface;
}
static void kernel_ready(struct loop_fd *io, uint32_t events)
{
    struct conn *c = container_of(io, struct conn, u.io);
    unsigned ready = 0;
    if (c->kind == CONN_CONNECTING) {
        c->err = errno_save(sock_connect_result(io->fd));
        c->kind = CONN_KERNEL;
    }
    if (events & EPOLLOUT) {
        if (loop_mod(io, CONN_KERNEL_EVENTS))
            c->err = errno_save(errno);
        ready |= CONN_OUT;
    }
    if (events & EPOLLIN)
        ready |= CONN_IN;
    if (events & (EPOLLRDHUP | EPOLLHUP))
        ready |= CONN_IN | CONN_HUP;
    if (events & EPOLLERR) {
        if (!c->err)
            c->err = errno_save(sock_connect_result(io->fd));
        ready |= CONN_HUP;
    }
    if (c->err)
        ready = CONN_HUP;
    c->ready(c, ready);
}
static int attach(struct conn *c, int fd, uint8_t kind)
{
    if (c->dns ? conn_dns_count == CONN_DNS_CONNECTIONS : !conn_has_room()) {
        close(fd);
        errno = ENOSPC;
        return -1;
    }
    c->u.io = (struct loop_fd){.fd = fd, .events = CONN_KERNEL_EVENTS, .cb = kernel_ready};
    c->err = 0;
    if (kind == CONN_CONNECTING)
        c->u.io.events |= EPOLLOUT;
    if (loop_add(&c->u.io)) {
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }
    conn_attached(c, kind);
    return 0;
}
static void reset_socket(int fd)
{
    struct linger reset = {.l_onoff = 1};
    (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
    close(fd);
}
static void accept_ready(struct loop_fd *io, uint32_t events)
{
    (void)events;
    struct conn_kernel_listener *slot = container_of(io, struct conn_kernel_listener, io);
    struct conn_listener *l = slot->owner;
    /* conn_pause stops polling (io.events 0) mid-batch too. */
    for (unsigned batch = 0; batch < CONN_CONNECTIONS && slot->owner == l && io->events; batch++) {
        union sockaddr_inet addr = {0};
        int fd = sock_tcp_accept(io->fd, &addr);
        if (fd < 0)
            return;
        struct netaddr peer = netaddr_from_sockaddr(&addr);
        struct conn *c = conn_has_room() ? l->accept(l, &peer) : NULL;
        if (!c || c == CONN_REFUSE) {
            if (c)
                close(fd);
            else
                reset_socket(fd);
            continue;
        }
        if (attach(c, fd, CONN_KERNEL)) {
            c->err = errno_save(errno);
            c->ready(c, CONN_HUP);
        }
    }
}
static int listen_socket(struct conn_listener *l)
{
    int fd = socket(l->addr.family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    int one = 1;
    struct netaddr local = l->addr;
    if (!conn_interface)
        memset(local.ip, 0, sizeof local.ip);
    /* peerapi_linux.go initListenConfigTun: the tunnel, or with none lo, since
     * userspace peers arrive through netstack; nothing from the LAN reaches it. */
    const char *device = conn_interface ? conn_interface : "lo";
    union sockaddr_inet addr;
    socklen_t len = netaddr_sockaddr(&local, &addr);
    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, device, strlen(device) + 1) ||
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) ||
        (local.family == AF_INET6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one)) ||
        bind(fd, &addr.sa, len) || listen(fd, CONN_CONNECTIONS) ||
        getsockname(fd, &addr.sa, &len)) {
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }
    l->addr.port = ntohs(local.family == AF_INET ? addr.v4.sin_port : addr.v6.sin6_port);
    return fd;
}
int conn_listen(struct conn_listener *l)
{
    if (l->addr.family != AF_INET && l->addr.family != AF_INET6) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    struct conn_kernel_listener *free = NULL;
    for (unsigned i = 0; i < conn_listeners_end; i++) {
        if (conn_listeners[i].owner == l) {
            errno = EALREADY;
            return -1;
        }
        if (!conn_listeners[i].owner && !free)
            free = &conn_listeners[i];
    }
    if (!free && conn_listeners_end < CONN_LISTENERS)
        free = &conn_listeners[conn_listeners_end];
    if (!free) {
        errno = ENOSPC;
        return -1;
    }
    int host = l->mode != CONN_LISTEN_NETSTACK;
    int fd = host ? listen_socket(l) : -1;
    if (host && fd < 0)
        return -1;
    if (conn_lwip_listen(l)) {
        int error = errno;
        if (fd >= 0)
            close(fd);
        errno = error;
        return -1;
    }
    free->io = (struct loop_fd){.fd = fd, .events = EPOLLIN, .cb = accept_ready};
    if (fd >= 0 && loop_add(&free->io)) {
        netstack_conn_unlisten(l);
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }
    free->owner = l;
    unsigned end = (unsigned)(free - conn_listeners) + 1;
    if (end > conn_listeners_end)
        conn_listeners_end = end;
    return 0;
}
void conn_unlisten(struct conn_listener *l)
{
    for (unsigned i = 0; i < conn_listeners_end; i++) {
        struct conn_kernel_listener *slot = &conn_listeners[i];
        if (slot->owner != l)
            continue;
        if (slot->io.fd >= 0) {
            loop_del(&slot->io);
            close(slot->io.fd);
        }
        netstack_conn_unlisten(l);
        slot->owner = NULL;
    }
    while (conn_listeners_end && !conn_listeners[conn_listeners_end - 1].owner)
        conn_listeners_end--;
}
/* A paused kernel listener polls for nothing (io.events 0); the backlog holds the rest. */
static void poll_listener(struct conn_listener *l, uint32_t events)
{
    for (unsigned i = 0; i < conn_listeners_end; i++) {
        struct conn_kernel_listener *slot = &conn_listeners[i];
        if (slot->owner == l && slot->io.fd >= 0 && slot->io.events != events)
            (void)loop_mod(&slot->io, events);
    }
}
void conn_pause(struct conn_listener *l)
{
    poll_listener(l, 0);
    netstack_conn_pause(l);
}
void conn_resume(struct conn_listener *l)
{
    poll_listener(l, EPOLLIN);
    netstack_conn_resume(l);
}
int conn_listening(const struct conn_listener *l)
{
    for (unsigned i = 0; i < conn_listeners_end; i++)
        if (conn_listeners[i].owner == l)
            return 1;
    return 0;
}
int conn_unfiltered(const struct netaddr *dst)
{
    for (unsigned i = 0; i < conn_listeners_end; i++) {
        const struct conn_listener *l = conn_listeners[i].owner;
        if (l && l->unfiltered && netaddr_equal(dst, &l->addr))
            return 1;
    }
    return 0;
}
int conn_uses_netstack(const struct netaddr *dst)
{
    return conn_userspace() && netstack_is_peer(dst);
}
/* Which of conn_dial, conn_dial_bypass and conn_dial_bare dials. */
enum dial_type {
    DIAL_DEFAULT,
    DIAL_BYPASS,
    DIAL_BARE
};
static int lwip_room(const struct conn *c)
{
    if (conn_has_room() && (!c->dns || conn_dns_lwip_count < CONN_DNS_LWIP_CONNECTIONS))
        return 1;
    errno = ENOSPC;
    return 0;
}
static int dial(struct conn *c, const struct netaddr *dst, enum dial_type type, uint32_t scope)
{
    if (c->kind) {
        errno = EALREADY;
        return -1;
    }
    if (type == DIAL_DEFAULT && conn_uses_netstack(dst))
        return lwip_room(c) ? conn_lwip_dial(c, dst) : -1;
    union sockaddr_inet addr;
    socklen_t len = netaddr_sockaddr(dst, &addr);
    if (scope)
        addr.v6.sin6_scope_id = scope;
    int fd = type == DIAL_BYPASS ? sock_tcp_connect_bypass(&addr.sa, len)
                                 : sock_tcp_connect(&addr.sa, len);
    return fd < 0 ? -1 : attach(c, fd, CONN_CONNECTING);
}
int conn_dial(struct conn *c, const struct netaddr *dst)
{
    return dial(c, dst, DIAL_DEFAULT, 0);
}
int conn_dial_scoped(struct conn *c, const struct netaddr *dst, uint32_t scope)
{
    return dial(c, dst, DIAL_BARE, scope);
}
int conn_dial_bypass(struct conn *c, const struct netaddr *dst)
{
    return dial(c, dst, DIAL_BYPASS, 0);
}
int conn_dial_bare(struct conn *c, const struct netaddr *dst)
{
    return dial(c, dst, DIAL_BARE, 0);
}
int conn_dial_udp_kernel(struct conn *c, const struct netaddr *dst, uint32_t scope, uint32_t mark)
{
    union sockaddr_inet addr;
    socklen_t len = netaddr_sockaddr(dst, &addr);
    if (dst->family == AF_INET6)
        addr.v6.sin6_scope_id = scope;
    int fd = socket(dst->family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    if (mark)
        (void)sock_set_mark(fd, mark);
    if (connect(fd, &addr.sa, len)) {
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }
    if (conn_adopt(c, fd))
        return -1;
    conn_wake(c);
    return 0;
}
int conn_dial_udp(struct conn *c, const struct netaddr *dst)
{
    if (c->kind) {
        errno = EALREADY;
        return -1;
    }
    if (conn_uses_netstack(dst))
        return lwip_room(c) ? conn_lwip_dial_udp(c, dst) : -1;
    return conn_dial_udp_kernel(c, dst, 0, 0);
}
int conn_adopt(struct conn *c, int fd)
{
    if (c->kind) {
        close(fd);
        errno = EALREADY;
        return -1;
    }
    return attach(c, fd, CONN_KERNEL);
}
int conn_sockname(const struct conn *c, struct netaddr *addr)
{
    if (conn_is_lwip(c))
        return netstack_conn_sockname(CONN_LWIP_STREAM(c), addr);
    if (c->err) {
        errno = c->err;
        return -1;
    }
    if (c->kind != CONN_KERNEL && c->kind != CONN_CONNECTING) {
        errno = ENOTSOCK;
        return -1;
    }
    union sockaddr_inet sa;
    socklen_t len = sizeof sa;
    if (getsockname(c->u.io.fd, &sa.sa, &len))
        return -1;
    *addr = netaddr_from_sockaddr(&sa);
    netaddr_unmap(addr);
    return 0;
}
/* Whether a kernel stream call fails at once, with errno set: on a saved error, or with no
 * stream attached (closed or never opened), whose descriptor may now be another's. */
static int kernel_unusable(const struct conn *c)
{
    if (!c->err && c->kind)
        return 0;
    errno = c->err ? c->err : EBADF;
    return 1;
}
static ssize_t receive(struct conn *c, void *buf, size_t cap, int flags)
{
    if (conn_is_lwip(c))
        return netstack_conn_read(CONN_LWIP_STREAM(c), buf, cap);
    if (kernel_unusable(c))
        return -1;
    ssize_t n;
    do {
        n = recv(c->u.io.fd, buf, cap, flags);
    } while (n < 0 && errno == EINTR);
    return n;
}
ssize_t conn_read(struct conn *c, void *buf, size_t cap)
{
    return receive(c, buf, cap, 0);
}
ssize_t conn_read_datagram(struct conn *c, void *buf, size_t cap)
{
    return receive(c, buf, cap, MSG_TRUNC);
}
ssize_t conn_write(struct conn *c, const void *buf, size_t n)
{
    if (conn_is_lwip(c))
        return netstack_conn_write(CONN_LWIP_STREAM(c), buf, n);
    if (kernel_unusable(c))
        return -1;
    ssize_t sent;
    do {
        sent = send(c->u.io.fd, buf, n, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0 && errno == EAGAIN && loop_mod(&c->u.io, CONN_KERNEL_EVENTS | EPOLLOUT))
        return -1;
    return sent;
}
void conn_shutdown(struct conn *c)
{
    if (conn_is_lwip(c))
        netstack_conn_shutdown(CONN_LWIP_STREAM(c));
    else if (c->kind)
        (void)shutdown(c->u.io.fd, SHUT_WR);
}
void conn_close(struct conn *c)
{
    conn_unwake(c);
    if (!c->kind)
        return;
    if (conn_is_lwip(c))
        netstack_conn_close(CONN_LWIP_STREAM(c));
    else {
        loop_del(&c->u.io);
        close(c->u.io.fd);
    }
    detached(c);
}
void conn_move(struct conn *dst, struct conn *src)
{
    conn_unwake(src);
    dst->kind = src->kind;
    dst->err = src->err;
    dst->dns = src->dns;
    src->kind = src->dns = 0;
    if (conn_is_lwip(dst))
        netstack_conn_move(CONN_LWIP_STREAM(dst), CONN_LWIP_STREAM(src));
    else if (dst->kind) {
        /* Re-adding reports a stream that is already readable. */
        loop_del(&src->u.io);
        dst->u.io = src->u.io;
        if (loop_add(&dst->u.io)) {
            dst->err = errno_save(errno);
            close(dst->u.io.fd);
            detached(dst);
        }
    }
    if (dst->kind)
        conn_wake(dst);
    else
        dst->ready(dst, CONN_HUP);
}
