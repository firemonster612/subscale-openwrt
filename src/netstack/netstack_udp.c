/* Exchange datagrams with an exact peer flow through lwIP. */
#include "netstack/netstack_udp.h"
#include "base/netaddr.h"
#include "lwip/arch.h"
#include "lwip/err.h"
#include "lwip/ip.h"
#include "lwip/ip_addr.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/prot/ip4.h"
#include "lwip/prot/ip6.h"
#include "lwip/prot/udp.h"
#include "lwip/udp.h"
#include "netstack/netstack_conn.h"
#include "netstack/netstack_internal.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

static uint8_t netstack_udp_buffer[TAILCFG_MTU];

enum {
    UDP_CONN_RX_DATAGRAMS = 4
};

static void receive(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *src,
                    u16_t port)
{
    (void)pcb;
    (void)src;
    (void)port;
    struct netstack_udp *u = arg;
    if (p->tot_len <= sizeof netstack_udp_buffer &&
        pbuf_copy_partial(p, netstack_udp_buffer, p->tot_len, 0) == p->tot_len)
        u->receive(u, netstack_udp_buffer, p->tot_len);
    pbuf_free(p);
}
static struct udp_pcb *open_pcb(const struct netaddr *remote, const struct netaddr *local)
{
    ip_addr_t local_ip, remote_ip;
    netstack_ip(&local_ip, local);
    netstack_ip(&remote_ip, remote);
    struct udp_pcb *pcb = netstack_budget_pcb() ? udp_new_ip_type(IP_GET_TYPE(&local_ip)) : NULL;
    if (!pcb) {
        errno = ENOSPC;
        return NULL;
    }
    ip_set_option(pcb, SOF_REUSEADDR);
    if (udp_bind(pcb, &local_ip, local->port) != ERR_OK ||
        udp_connect(pcb, &remote_ip, remote->port) != ERR_OK) {
        udp_remove(pcb);
        errno = EADDRINUSE;
        return NULL;
    }
    return pcb;
}
static int attach(struct netstack_udp *u, struct udp_pcb *pcb)
{
    if (!pcb)
        return -1;
    udp_recv(pcb, receive, u);
    u->pcb = pcb;
    return 0;
}
int netstack_udp_open(struct netstack_udp *u, const struct netaddr *remote,
                      const struct netaddr *local)
{
    return attach(u, open_pcb(remote, local));
}
static struct udp_pcb *dial_pcb(const struct netaddr *dst)
{
    ip_addr_t ip;
    if (netstack_source(dst->family, &ip)) {
        errno = EADDRNOTAVAIL;
        return NULL;
    }
    struct netaddr local = netstack_netaddr(&ip, 0);
    return open_pcb(dst, &local);
}
int netstack_udp_dial(struct netstack_udp *u, const struct netaddr *dst)
{
    return attach(u, dial_pcb(dst));
}
int netstack_udp_in_use(const struct netaddr *src, const struct netaddr *dst)
{
    ip_addr_t local, remote;
    netstack_ip(&local, dst);
    netstack_ip(&remote, src);
    for (const struct udp_pcb *pcb = udp_pcbs; pcb; pcb = pcb->next)
        if (pcb->local_port == dst->port && pcb->remote_port == src->port &&
            ip_addr_cmp(&pcb->local_ip, &local) && ip_addr_cmp(&pcb->remote_ip, &remote))
            return 1;
    return 0;
}
static ssize_t send_datagram(struct udp_pcb *pcb, const void *data, size_t n)
{
    struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)n, PBUF_RAM);
    if (!p) {
        errno = ENOBUFS;
        return -1;
    }
    err_t error = ERR_BUF;
    if (pbuf_take(p, data, (u16_t)n) == ERR_OK)
        error = udp_sendto_if_src(pcb, p, &pcb->remote_ip, pcb->remote_port, netif_default,
                                  &pcb->local_ip);
    pbuf_free(p);
    if (error == ERR_OK)
        return (ssize_t)n;
    errno = error == ERR_MEM || error == ERR_BUF ? ENOBUFS : EIO;
    return -1;
}
void netstack_udp_send(struct netstack_udp *u, const void *data, size_t n)
{
    struct udp_pcb *pcb = u->pcb;
    if (n <= (size_t)(IP_IS_V6_VAL(pcb->local_ip) ? TAILCFG_MTU : TAILCFG_MTU - IP_HLEN - UDP_HLEN))
        (void)send_datagram(pcb, data, n);
}
void netstack_udp_close(struct netstack_udp *u)
{
    if (u->pcb)
        udp_remove(u->pcb);
    u->pcb = NULL;
}

static void conn_receive(void *arg, struct udp_pcb *pcb, struct pbuf *p, const ip_addr_t *src,
                         u16_t port)
{
    (void)pcb;
    (void)src;
    (void)port;
    struct netstack_conn *c = arg;
    /* Input allocates a single PBUF_RAM per packet and disables reassembly. Keep
     * tot_len unchanged so every entry still describes one datagram. Empty
     * datagrams carry no bytes for the stream adapters. */
    if (p->next || !p->len || c->datagrams == UDP_CONN_RX_DATAGRAMS) {
        pbuf_free(p);
        return;
    }
    struct pbuf *tail = c->rx;
    if (tail) {
        while (tail->next)
            tail = tail->next;
        tail->next = p;
    } else
        c->rx = p;
    c->datagrams++;
    netstack_conn_notify(c, NETSTACK_IN);
}
int netstack_udp_conn_open(struct netstack_conn *c, const struct netaddr *dst)
{
    c->pcb = dial_pcb(dst);
    if (!c->pcb)
        return -1;
    netstack_udp_conn_rebind(c);
    return 0;
}
void netstack_udp_conn_rebind(struct netstack_conn *c)
{
    udp_recv(c->pcb, conn_receive, c);
}
ssize_t netstack_udp_conn_read(struct netstack_conn *c, void *buf, size_t cap)
{
    struct pbuf *p = c->rx;
    size_t n = p->len < cap ? p->len : cap;
    memcpy(buf, p->payload, n);
    c->rx = p->next;
    c->datagrams--;
    p->next = NULL;
    pbuf_free(p);
    return (ssize_t)n;
}
ssize_t netstack_udp_conn_write(struct netstack_conn *c, const void *buf, size_t n)
{
    struct udp_pcb *pcb = c->pcb;
    if (n > TAILCFG_MTU - (IP_IS_V6_VAL(pcb->local_ip) ? IP6_HLEN : IP_HLEN) - UDP_HLEN) {
        errno = EMSGSIZE;
        return -1;
    }
    return send_datagram(pcb, buf, n);
}
