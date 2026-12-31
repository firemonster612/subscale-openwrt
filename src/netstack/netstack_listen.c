/* Own exact-address TCP listeners and pause admission before a handshake. */
#include "base/bitset.h"
#include "base/netaddr.h"
#include "lwip/err.h"
#include "lwip/ip.h"
#include "lwip/ip_addr.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/prot/tcp.h"
#include "lwip/tcp.h"
#include "lwipopts.h"
#include "netstack/netstack_conn.h"
#include "netstack/netstack_internal.h"
#include "proto/packet.h"
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* A listener slot is free while its pcb is NULL; owner is only the key its caller chose. */
static struct netstack_listener {
    struct tcp_pcb *pcb;
    struct conn_listener *owner;
    struct netstack_conn *(*accept)(struct conn_listener *owner, const struct netaddr *peer);
} netstack_listeners[NETSTACK_LISTENERS];
/* lwIP holds pointers into the table. Fill holes without moving live slots. */
static unsigned netstack_listeners_end;
/* Bit i: netstack_listeners[i] is paused, kept apart so each entry stays 24 bytes. Only an
 * occupied slot's bit is set, as netstack_paused reads its pcb: pause marks owned slots alone,
 * and unlisten clears an owner's bits before freeing its slots. */
static uint8_t netstack_paused_bits[BITSET_BYTES(NETSTACK_LISTENERS)];
static bool owned_by(const struct netstack_listener *l, const struct conn_listener *owner)
{
    return l->pcb && l->owner == owner;
}
void netstack_conn_pause(const struct conn_listener *owner)
{
    for (unsigned i = 0; i < netstack_listeners_end; i++)
        if (owned_by(&netstack_listeners[i], owner))
            bitset_set(netstack_paused_bits, i);
}
void netstack_conn_resume(const struct conn_listener *owner)
{
    for (unsigned i = 0; i < netstack_listeners_end; i++)
        if (owned_by(&netstack_listeners[i], owner))
            bitset_clear(netstack_paused_bits, i);
}
int netstack_paused(const struct packet *q)
{
    if (q->proto != PROTO_TCP || (q->flags & (TCP_SYN | TCP_ACK | TCP_RST)) != TCP_SYN)
        return 0;
    ip_addr_t local;
    netstack_ip(&local, &q->dst);
    for (unsigned i = 0; i < netstack_listeners_end; i++) {
        const struct netstack_listener *l = &netstack_listeners[i];
        if (bitset_test(netstack_paused_bits, i) && l->pcb->local_port == q->dst.port &&
            ip_addr_cmp(&l->pcb->local_ip, &local))
            return 1;
    }
    return 0;
}
static err_t accepted(void *arg, struct tcp_pcb *pcb, err_t error)
{
    (void)error;
    struct netstack_listener *l = arg;
    return netstack_conn_accept(pcb, l->accept, l->owner);
}
int netstack_conn_listen(struct netaddr *addr,
                         struct netstack_conn *(*accept)(struct conn_listener *owner,
                                                         const struct netaddr *peer),
                         struct conn_listener *owner)
{
    struct netstack_listener *slot = NULL;
    for (unsigned i = 0; i < netstack_listeners_end; i++) {
        if (owned_by(&netstack_listeners[i], owner)) {
            errno = EALREADY;
            return -1;
        }
        if (!slot && !netstack_listeners[i].pcb)
            slot = &netstack_listeners[i];
    }
    if (!slot && netstack_listeners_end < NETSTACK_LISTENERS)
        slot = &netstack_listeners[netstack_listeners_end];
    if (!slot) {
        errno = ENOSPC;
        return -1;
    }
    ip_addr_t ip;
    netstack_ip(&ip, addr);
    struct tcp_pcb *pcb = netstack_budget_pcb() ? tcp_new_ip_type(IP_GET_TYPE(&ip)) : NULL;
    if (!pcb)
        return netstack_fail(ERR_MEM);
    ip_set_option(pcb, SOF_REUSEADDR);
    err_t error = tcp_bind(pcb, &ip, addr->port);
    if (error != ERR_OK) {
        tcp_abort(pcb);
        return netstack_fail(error);
    }
    struct tcp_pcb *listen =
        tcp_listen_with_backlog_and_err(pcb, TCP_DEFAULT_LISTEN_BACKLOG, &error);
    if (!listen) {
        tcp_abort(pcb);
        return netstack_fail(error);
    }
    *slot = (struct netstack_listener){.pcb = listen, .owner = owner, .accept = accept};
    if (slot == &netstack_listeners[netstack_listeners_end])
        netstack_listeners_end++;
    addr->port = listen->local_port;
    tcp_arg(listen, slot);
    tcp_accept(listen, accepted);
    return 0;
}
void netstack_conn_unlisten(const struct conn_listener *owner)
{
    for (unsigned i = 0; i < netstack_listeners_end; i++) {
        struct netstack_listener *l = &netstack_listeners[i];
        if (!owned_by(l, owner))
            continue;
        bitset_clear(netstack_paused_bits, i);
        (void)tcp_close(l->pcb);
        l->pcb = NULL;
    }
    while (netstack_listeners_end && !netstack_listeners[netstack_listeners_end - 1].pcb)
        netstack_listeners_end--;
}
struct tcp_pcb_listen *netstack_tcp_listener(const struct netaddr *dst)
{
    ip_addr_t ip;
    netstack_ip(&ip, dst);
    for (struct tcp_pcb_listen *l = tcp_listen_pcbs.listen_pcbs; l; l = l->next)
        if (l->local_port == dst->port && ip_addr_cmp(&l->local_ip, &ip))
            return l;
    return NULL;
}
