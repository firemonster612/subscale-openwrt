/* Private helpers shared by the conn module's files. */
#ifndef SUBSCALE_CONN_INTERNAL_H
#define SUBSCALE_CONN_INTERNAL_H
#include "base/feature.h"
#include "base/netaddr.h"
#include "conn/conn.h"
#include "netstack/netstack_conn.h"
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* struct conn's kind: unused (0), a kernel socket, connected or connecting, or lwIP. */
enum {
    CONN_KERNEL = 1,
    CONN_CONNECTING = 2,
    CONN_LWIP = 3
};
/* Drop c from conn_wake's queue, if it is waiting there. */
void conn_unwake(struct conn *c);
/* conn.c, for conn_lwip.c: whether another stream fits CONN_CONNECTIONS, and counting c's
 * new stream of kind against it, with no error. */
int conn_has_room(void);
void conn_attached(struct conn *c, uint8_t kind);

/* The lwIP backend: conn_lwip.c turns lwIP's streams into conns, and conn.c passes a stream
 * of kind CONN_LWIP to netstack_conn's calls as CONN_LWIP_STREAM(c). Without netstack
 * (ts_omit_netstack) no stream is lwIP's, so those calls are never made, and only a listener
 * with a kernel socket can listen: on that alone. */
static inline int conn_is_lwip(const struct conn *c)
{
    return UTS_HAS_NETSTACK && c->kind == CONN_LWIP;
}
#ifndef UTS_OMIT_NETSTACK
#define CONN_LWIP_STREAM(c) (&(c)->u.lwip)
/* Register l's exact lwIP listener, unless l has a kernel socket alone, which userspace
 * networking never has. */
int conn_lwip_listen(struct conn_listener *l);
/* Dial dst through lwIP into unused c. */
int conn_lwip_dial(struct conn *c, const struct netaddr *dst);
int conn_lwip_dial_udp(struct conn *c, const struct netaddr *dst);
#else
#define CONN_LWIP_STREAM(c) ((struct netstack_conn *)NULL)
static inline int conn_lwip_listen(struct conn_listener *l)
{
    if (l->mode != CONN_LISTEN_NETSTACK)
        return 0;
    errno = EOPNOTSUPP;
    return -1;
}
static inline int conn_lwip_dial(struct conn *c, const struct netaddr *dst)
{
    (void)c;
    (void)dst;
    errno = EOPNOTSUPP;
    return -1;
}
static inline int conn_lwip_dial_udp(struct conn *c, const struct netaddr *dst)
{
    return conn_lwip_dial(c, dst);
}
#endif
#endif
