/* Own lwIP connection handles and queue readiness outside lwIP callbacks. */
#include "netstack/netstack_conn.h"
#include "base/go_errno.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "lwip/arch.h"
#include "lwip/err.h"
#include "lwip/ip_addr.h"
#include "lwip/pbuf.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/tcp.h"
#include "lwip/tcpbase.h"
#include "lwip/udp.h"
#include "netstack/netstack.h"
#include "netstack/netstack_internal.h"
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

static struct netstack_conn *netstack_connections[NETSTACK_CONNECTIONS];
struct netstack_conn netstack_refuse;
static struct loop_timer netstack_ready;
static uint8_t netstack_arg;

void netstack_conn_init(void)
{
    netstack_arg = tcp_ext_arg_alloc_id();
}
static void destroyed(u8_t id, void *arg)
{
    (void)id;
    struct netstack_conn *c = arg;
    if (c)
        c->pcb = NULL;
}
static const struct tcp_ext_arg_callbacks netstack_lifetime = {.destroy = destroyed};

static int error_number(err_t error)
{
    switch (error) {
    case ERR_MEM:
        return EAGAIN;
    case ERR_USE:
        return EADDRINUSE;
    case ERR_RTE:
        return EHOSTUNREACH;
    case ERR_RST:
        return ECONNRESET;
    case ERR_CLSD:
        return EPIPE;
    case ERR_ABRT:
        return ECONNABORTED;
    default:
        return EIO;
    }
}
int netstack_fail(err_t error)
{
    errno = error_number(error);
    return -1;
}
static void dispatch(struct loop_timer *timer)
{
    (void)timer;
    for (unsigned i = 0; i < NETSTACK_CONNECTIONS; i++) {
        struct netstack_conn *c = netstack_connections[i];
        if (!c || !c->pending)
            continue;
        unsigned events = c->pending;
        c->pending = 0;
        c->ready(c, c->error ? NETSTACK_HUP : events);
    }
}
void netstack_conn_notify(struct netstack_conn *c, unsigned events)
{
    c->pending |= (uint8_t)events;
    netstack_ready.cb = dispatch;
    loop_timer_set(&netstack_ready, 0);
}
static struct netstack_conn **free_connection(void)
{
    for (unsigned i = 0; i < NETSTACK_CONNECTIONS; i++)
        if (!netstack_connections[i])
            return &netstack_connections[i];
    errno = ENOSPC;
    return NULL;
}
static err_t received(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t error)
{
    (void)pcb;
    (void)error;
    struct netstack_conn *c = arg;
    if (!p) {
        c->eof = 1;
        netstack_conn_notify(c, NETSTACK_IN | NETSTACK_HUP);
    } else {
        if (c->rx)
            pbuf_cat(c->rx, p);
        else
            c->rx = p;
        netstack_conn_notify(c, NETSTACK_IN);
    }
    return ERR_OK;
}
static void failed(void *arg, err_t error)
{
    struct netstack_conn *c = arg;
    c->pcb = NULL;
    if (error == ERR_CLSD) {
        c->eof = 1;
        netstack_conn_notify(c, NETSTACK_IN | NETSTACK_HUP);
        return;
    }
    int code = error == ERR_RST && c->connecting ? ECONNREFUSED : error_number(error);
    c->error = errno_save(code);
    netstack_conn_notify(c, NETSTACK_HUP);
}
static err_t writable(void *arg, struct tcp_pcb *pcb)
{
    struct netstack_conn *c = arg;
    if (c->shutdown == NETSTACK_SHUTDOWN_PENDING && tcp_shutdown(pcb, 0, 1) == ERR_OK)
        c->shutdown = NETSTACK_SHUTDOWN_DONE;
    if (c->blocked && tcp_sndbuf(pcb)) {
        c->blocked = 0;
        netstack_conn_notify(c, NETSTACK_OUT);
    }
    return ERR_OK;
}
static err_t sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    (void)len;
    return writable(arg, pcb);
}
static void attach(struct netstack_conn *c, struct tcp_pcb *pcb, struct netstack_conn **slot)
{
    *slot = c;
    c->pcb = pcb;
    tcp_nagle_disable(pcb);
    tcp_ext_arg_set(pcb, netstack_arg, c);
    tcp_ext_arg_set_callbacks(pcb, netstack_arg, &netstack_lifetime);
    tcp_arg(pcb, c);
    tcp_recv(pcb, received);
    tcp_sent(pcb, sent);
    tcp_err(pcb, failed);
    tcp_poll(pcb, writable, 1);
}
err_t netstack_conn_accept(struct tcp_pcb *pcb,
                           struct netstack_conn *(*accept)(struct conn_listener *,
                                                           const struct netaddr *),
                           struct conn_listener *owner)
{
    struct netstack_conn **slot = free_connection();
    struct netaddr peer = netstack_netaddr(&pcb->remote_ip, pcb->remote_port);
    struct netstack_conn *c = slot ? accept(owner, &peer) : NULL;
    if (c == NETSTACK_REFUSE && tcp_close(pcb) == ERR_OK)
        return ERR_OK;
    if (!c || c == NETSTACK_REFUSE) {
        tcp_abort(pcb);
        return ERR_ABRT;
    }
    attach(c, pcb, slot);
    return ERR_OK;
}
int netstack_tcp_in_use(const struct netaddr *dst)
{
    ip_addr_t ip;
    netstack_ip(&ip, dst);
    if (netstack_tcp_listener(dst))
        return 1;
    /* A connection's PCB was bound before it attached, so it is on one of these. */
    if (!tcp_bound_pcbs && !tcp_active_pcbs && !tcp_tw_pcbs)
        return 0;
    for (unsigned i = 0; i < NETSTACK_CONNECTIONS; i++) {
        const struct netstack_conn *c = netstack_connections[i];
        const struct tcp_pcb *p = c && !c->datagram ? c->pcb : NULL;
        if (p && p->local_port == dst->port && ip_addr_cmp(&p->local_ip, &ip))
            return 1;
    }
    return 0;
}
static err_t connected(void *arg, struct tcp_pcb *pcb, err_t error)
{
    (void)pcb;
    (void)error;
    struct netstack_conn *c = arg;
    c->connecting = 0;
    netstack_conn_notify(c, NETSTACK_OUT);
    return ERR_OK;
}
int netstack_conn_dial(struct netstack_conn *c, const struct netaddr *dst)
{
    struct netstack_conn **slot = free_connection();
    if (!slot)
        return -1;
    ip_addr_t remote, local;
    netstack_ip(&remote, dst);
    if (netstack_source(dst->family, &local)) {
        errno = EADDRNOTAVAIL;
        return -1;
    }
    struct tcp_pcb *pcb = netstack_budget_pcb() ? tcp_new_ip_type(IP_GET_TYPE(&remote)) : NULL;
    if (!pcb)
        return netstack_fail(ERR_MEM);
    err_t error = tcp_bind(pcb, &local, 0);
    if (error == ERR_OK)
        error = tcp_connect(pcb, &remote, dst->port, connected);
    if (error != ERR_OK) {
        tcp_abort(pcb);
        return netstack_fail(error);
    }
    attach(c, pcb, slot);
    c->connecting = 1;
    netstack_arm_timer();
    return 0;
}
int netstack_conn_dial_udp(struct netstack_conn *c, const struct netaddr *dst)
{
    struct netstack_conn **slot = free_connection();
    if (!slot || netstack_udp_conn_open(c, dst))
        return -1;
    *slot = c;
    c->datagram = 1;
    netstack_conn_notify(c, NETSTACK_OUT);
    return 0;
}
int netstack_conn_sockname(const struct netstack_conn *c, struct netaddr *addr)
{
    const struct tcp_pcb *pcb = c->pcb;
    if (!pcb) {
        errno = ENOTCONN;
        return -1;
    }
    if (c->datagram) {
        const struct udp_pcb *udp = c->pcb;
        *addr = netstack_netaddr(&udp->local_ip, udp->local_port);
    } else
        *addr = netstack_netaddr(&pcb->local_ip, pcb->local_port);
    return 0;
}
ssize_t netstack_conn_read(struct netstack_conn *c, void *buf, size_t cap)
{
    if (c->error) {
        errno = c->error;
        return -1;
    }
    if (!cap)
        return 0;
    struct pbuf *p = c->rx;
    if (!p) {
        if (c->eof)
            return 0;
        errno = EAGAIN;
        return -1;
    }
    if (c->datagram)
        return netstack_udp_conn_read(c, buf, cap);
    size_t n = p->tot_len;
    if (n > cap)
        n = cap;
    n = pbuf_copy_partial(p, buf, (u16_t)n, 0);
    if (c->pcb)
        tcp_recved(c->pcb, (u16_t)n);
    c->rx = pbuf_free_header(p, (u16_t)n);
    return (ssize_t)n;
}
ssize_t netstack_conn_write(struct netstack_conn *c, const void *buf, size_t n)
{
    if (c->error || c->shutdown || !c->pcb) {
        errno = c->error ? c->error : EPIPE;
        return -1;
    }
    if (!n)
        return 0;
    if (c->datagram)
        return netstack_udp_conn_write(c, buf, n);
    struct tcp_pcb *pcb = c->pcb;
    size_t available = tcp_sndbuf(pcb);
    n = netstack_budget_send(pcb, n < available ? n : available);
    err_t error = ERR_MEM;
    if (n)
        error = tcp_write(pcb, buf, (u16_t)n, TCP_WRITE_FLAG_COPY);
    if (error != ERR_OK) {
        if (error == ERR_MEM)
            c->blocked = 1;
        return netstack_fail(error);
    }
    (void)tcp_output(pcb);
    return (ssize_t)n;
}
void netstack_conn_shutdown(struct netstack_conn *c)
{
    if (c->datagram)
        c->shutdown = NETSTACK_SHUTDOWN_DONE;
    else if (c->pcb && !c->shutdown) {
        c->shutdown = NETSTACK_SHUTDOWN_PENDING;
        (void)writable(c, c->pcb);
    }
}
void netstack_conn_close(struct netstack_conn *c)
{
    for (unsigned i = 0; i < NETSTACK_CONNECTIONS; i++)
        if (netstack_connections[i] == c)
            netstack_connections[i] = NULL;
    struct tcp_pcb *pcb = c->pcb;
    if (c->datagram)
        udp_remove(c->pcb);
    else if (pcb) {
        tcp_ext_arg_set(pcb, netstack_arg, NULL);
        tcp_arg(pcb, NULL);
        tcp_recv(pcb, NULL);
        tcp_sent(pcb, NULL);
        tcp_err(pcb, NULL);
        tcp_poll(pcb, NULL, 0);
        if (c->rx || tcp_close(pcb) != ERR_OK)
            tcp_abort(pcb);
    }
    if (c->rx)
        pbuf_free(c->rx);
    memset(c, 0, sizeof *c);
}
void netstack_conn_move(struct netstack_conn *dst, struct netstack_conn *src)
{
    *dst = *src;
    for (unsigned i = 0; i < NETSTACK_CONNECTIONS; i++)
        if (netstack_connections[i] == src)
            netstack_connections[i] = dst;
    if (dst->datagram)
        netstack_udp_conn_rebind(dst);
    else if (dst->pcb) {
        tcp_ext_arg_set(dst->pcb, netstack_arg, dst);
        tcp_arg(dst->pcb, dst);
    }
    memset(src, 0, sizeof *src);
}
