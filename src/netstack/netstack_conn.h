/* Nonblocking sockets over lwIP, with caller-owned handles and deferred events. A call
 * that can fail returns -1 with errno set, as the socket calls conn wraps for kernel streams
 * do. */
#ifndef SUBSCALE_NETSTACK_CONN_H
#define SUBSCALE_NETSTACK_CONN_H
#include "base/feature.h"
#include "base/go_errno.h"
#include "base/netaddr.h"
#include "tailcfg/tailcfg.h"
#include <errno.h>
#include <stdint.h>
#include <sys/types.h>

/* The daemon's listener and connection budgets, which conn uses for kernel sockets too.
 * Listeners: PeerAPI 8, SSH 8 and others, and with serve its share, which serve asserts
 * holds every port it serves on every self address. */
enum {
    NETSTACK_LISTENERS_SERVE = 2048,
    NETSTACK_LISTENERS_VIP = 2048,
    NETSTACK_LISTENERS = 32 + UTS_HAS_SERVE * (NETSTACK_LISTENERS_SERVE + NETSTACK_LISTENERS_VIP),
    NETSTACK_CONNECTIONS = 64
};
enum {
    NETSTACK_IN = 1,
    NETSTACK_OUT = 2,
    NETSTACK_HUP = 4
};
/* netstack_conn's shutdown: not asked, asked while lwIP's send queue was full, or done. */
enum {
    NETSTACK_SHUTDOWN_NONE,
    NETSTACK_SHUTDOWN_PENDING,
    NETSTACK_SHUTDOWN_DONE
};
struct netstack_conn {
    void (*ready)(struct netstack_conn *, unsigned);
    void *pcb, *rx;
    saved_errno error; /* 0 for none */
    uint8_t eof, blocked, shutdown, pending, connecting, datagram, datagrams;
};
/* Accept returns zeroed storage with ready set, NETSTACK_REFUSE to close the
 * connection in order, or NULL to reset it. */
extern struct netstack_conn netstack_refuse;
#define NETSTACK_REFUSE (&netstack_refuse)
/* The conn listener that owns a netstack listener: netstack keeps it as the listener's key and
 * hands it to accept, and never reads it. */
struct conn_listener;
#ifndef UTS_OMIT_NETSTACK
int netstack_conn_listen(struct netaddr *addr,
                         struct netstack_conn *(*accept)(struct conn_listener *owner,
                                                         const struct netaddr *peer),
                         struct conn_listener *owner);
void netstack_conn_unlisten(const struct conn_listener *owner);
/* Drop SYNs for owner's listeners unanswered, so peers resend them, or stop. */
void netstack_conn_pause(const struct conn_listener *owner);
void netstack_conn_resume(const struct conn_listener *owner);
int netstack_conn_dial(struct netstack_conn *c, const struct netaddr *dst);
int netstack_conn_dial_udp(struct netstack_conn *c, const struct netaddr *dst);
int netstack_conn_sockname(const struct netstack_conn *c, struct netaddr *addr);
ssize_t netstack_conn_read(struct netstack_conn *c, void *buf, size_t cap);
ssize_t netstack_conn_write(struct netstack_conn *c, const void *buf, size_t n);
void netstack_conn_shutdown(struct netstack_conn *c);
void netstack_conn_close(struct netstack_conn *c);
/* Rebind src's stream, callbacks and pending events to dst, and zero src. */
void netstack_conn_move(struct netstack_conn *dst, struct netstack_conn *src);
#else
/* Without netstack there are no lwIP listeners or streams: nothing to stop, and a stream
 * call fails as one on a closed descriptor would. */
static inline void netstack_conn_unlisten(const struct conn_listener *owner)
{
    (void)owner;
}
static inline void netstack_conn_pause(const struct conn_listener *owner)
{
    (void)owner;
}
static inline void netstack_conn_resume(const struct conn_listener *owner)
{
    (void)owner;
}
static inline int netstack_conn_sockname(const struct netstack_conn *c, struct netaddr *addr)
{
    (void)c;
    (void)addr;
    errno = ENOTSOCK;
    return -1;
}
static inline ssize_t netstack_conn_read(struct netstack_conn *c, void *buf, size_t cap)
{
    (void)c;
    (void)buf;
    (void)cap;
    errno = EBADF;
    return -1;
}
static inline ssize_t netstack_conn_write(struct netstack_conn *c, const void *buf, size_t n)
{
    (void)c;
    (void)buf;
    (void)n;
    errno = EBADF;
    return -1;
}
static inline void netstack_conn_shutdown(struct netstack_conn *c)
{
    (void)c;
}
static inline void netstack_conn_close(struct netstack_conn *c)
{
    (void)c;
}
static inline void netstack_conn_move(struct netstack_conn *dst, struct netstack_conn *src)
{
    (void)dst;
    (void)src;
}
#endif
#endif
