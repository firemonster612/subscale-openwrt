/* conn's lwIP backend: how lwIP's accepted and dialed streams become conns, for userspace
 * networking and for PeerAPI and serve interception with a TUN. Not built without netstack
 * (ts_omit_netstack); conn.c calls netstack for the rest. */
#include "base/loop.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "conn/conn_internal.h"
#include "netstack/netstack_conn.h"
#include <stddef.h>

_Static_assert(CONN_IN == (int)NETSTACK_IN && CONN_OUT == (int)NETSTACK_OUT &&
                   CONN_HUP == (int)NETSTACK_HUP,
               "backend event values");
static void lwip_ready(struct netstack_conn *stream, unsigned events)
{
    struct conn *c = container_of(stream, struct conn, u.lwip);
    c->err = stream->error;
    c->ready(c, events);
}
static struct netstack_conn *lwip_accept(struct conn_listener *l, const struct netaddr *peer)
{
    struct conn *c = conn_has_room() ? l->accept(l, peer) : NULL;
    if (!c || c == CONN_REFUSE)
        return c ? NETSTACK_REFUSE : NULL;
    c->u.lwip = (struct netstack_conn){.ready = lwip_ready};
    conn_attached(c, CONN_LWIP);
    return &c->u.lwip;
}
int conn_lwip_listen(struct conn_listener *l)
{
    if (!conn_userspace() && l->mode == CONN_LISTEN_HOST)
        return 0;
    return netstack_conn_listen(&l->addr, lwip_accept, l);
}
int conn_lwip_dial(struct conn *c, const struct netaddr *dst)
{
    c->u.lwip = (struct netstack_conn){.ready = lwip_ready};
    if (netstack_conn_dial(&c->u.lwip, dst))
        return -1;
    conn_attached(c, CONN_LWIP);
    return 0;
}
int conn_lwip_dial_udp(struct conn *c, const struct netaddr *dst)
{
    c->u.lwip = (struct netstack_conn){.ready = lwip_ready};
    if (netstack_conn_dial_udp(&c->u.lwip, dst))
        return -1;
    conn_attached(c, CONN_LWIP);
    return 0;
}
