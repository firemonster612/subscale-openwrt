/* Caller-owned nonblocking streams and listeners, independent of the network backend.
 * A call that can fail returns -1 with errno set, as the socket calls it wraps do. */
#ifndef SUBSCALE_CONN_H
#define SUBSCALE_CONN_H
#include "base/feature.h"
#include "base/go_errno.h"
#include "base/loop.h"
#include "base/netaddr.h"
#include "base/stream.h"
#include "netstack/netstack_conn.h"
#include <errno.h>
#include <sys/types.h>
struct netmap;

/* The daemon's stream budgets, whichever backend carries a stream; serve's listeners fit in
 * CONN_LISTENERS_SERVE of CONN_LISTENERS. */
enum {
    CONN_LISTENERS = NETSTACK_LISTENERS,
    CONN_LISTENERS_SERVE = NETSTACK_LISTENERS_SERVE,
    CONN_LISTENERS_VIP = NETSTACK_LISTENERS_VIP,
    /* Each Serve stream can dial a kernel backend in addition to its front connection. */
    CONN_SERVE_BACKENDS = 48,
    CONN_CONNECTIONS = NETSTACK_CONNECTIONS + UTS_HAS_SERVE * CONN_SERVE_BACKENDS,
    /* Kernel DNS forwarding previously owned its descriptors outside conn. */
    CONN_DNS_CONNECTIONS = 64,
    CONN_DNS_LWIP_CONNECTIONS = NETSTACK_CONNECTIONS / 4
};

enum {
    CONN_IN = 1,
    CONN_OUT = 2,
    CONN_HUP = 4,
    CONN_WAKE = 8
};
struct conn {
    void (*ready)(struct conn *c, unsigned events);
    union {
        struct loop_fd io;
#ifndef UTS_OMIT_NETSTACK
        struct netstack_conn lwip;
#endif
    } u;
    struct conn *wake_next;
    uint8_t kind;
    saved_errno err; /* 0 for none */
    uint8_t waking;
    uint8_t dns; /* Set before dialing a DNS upstream to use its quota. */
};
/* An accept callback returns this to close the connection in order, as a server that
 * accepts and closes it; NULL resets it instead. */
extern struct conn conn_refuse;
#define CONN_REFUSE (&conn_refuse)
/* Where a listener takes connections. In userspace mode lwIP always takes them too. */
enum conn_listen_mode {
    CONN_LISTEN_NETSTACK,         /* lwIP alone */
    CONN_LISTEN_HOST,             /* a kernel socket */
    CONN_LISTEN_HOST_AND_NETSTACK /* both: lwIP intercepts peers' connections in TUN mode */
};
struct conn_listener {
    struct netaddr addr;
    enum conn_listen_mode mode;
    uint8_t unfiltered; /* inbound TCP to it skips the packet filter (PeerAPI only) */
    struct conn *(*accept)(struct conn_listener *l, const struct netaddr *peer);
};
/* Borrow the TUN name for host sockets; NULL selects userspace wildcard sockets on lo.
 * Call once before registering listeners. Streams and listeners must initially be zeroed. */
void conn_init(const char *tun);
int conn_userspace(void);
/* Whether this attached stream came through lwIP instead of a host socket. */
int conn_intercepted(const struct conn *c);
/* Port zero is replaced with the selected port. lwIP listeners are exact; the kernel socket
 * binds the address on the TUN. */
int conn_listen(struct conn_listener *l);
void conn_unlisten(struct conn_listener *l);
/* Whether l is listening: conn_listen succeeded and conn_unlisten has not run since. */
int conn_listening(const struct conn_listener *l);
/* Leave l's new connections queued, as an owner without room does: the kernel
 * keeps them in its listen backlog and lwIP drops their SYNs for the peer to
 * resend. conn_resume takes them again. Both are idempotent. */
void conn_pause(struct conn_listener *l);
void conn_resume(struct conn_listener *l);
/* Whether dst is exactly a registered listener marked unfiltered. */
int conn_unfiltered(const struct netaddr *dst);
/* A service's listeners, one per single-IP self address. bind registers a free
 * entry whose address is set: 0, or -1 to leave it free. */
struct conn_listener_set {
    struct conn_listener *listeners;
    unsigned count;
    int (*bind)(struct conn_listener *l);
};
enum {
    CONN_LISTEN_CHANGED = 1,
    CONN_LISTEN_FAILED = 2
};
/* Retire entries whose address left self in map (NULL: all), then bind the new
 * ones. In userspace mode one wildcard socket serves every address, so later
 * entries share its port on exact lwIP listeners, and any retirement rebinds the set.
 * Returns flags for listener changes and failed binds. */
int conn_listen_self(const struct conn_listener_set *set, const struct netmap *map);
/* Completion calls ready with CONN_OUT or CONN_HUP, never inline on success. */
int conn_dial(struct conn *c, const struct netaddr *dst);
/* Dial a scoped IPv6 address through the kernel. */
int conn_dial_scoped(struct conn *c, const struct netaddr *dst, uint32_t scope);
/* Kernel dial with LinuxBypassMark, for system transport probes. */
int conn_dial_bypass(struct conn *c, const struct netaddr *dst);
/* Kernel dial without bypassing the host routing table. */
int conn_dial_bare(struct conn *c, const struct netaddr *dst);
/* Whether dst is a tailnet peer dialed inside this daemon in userspace mode. */
int conn_uses_netstack(const struct netaddr *dst);
/* A successful UDP dial can be used immediately. A ready callback is deferred. */
int conn_dial_udp(struct conn *c, const struct netaddr *dst);
/* Force a kernel UDP socket, with an optional IPv6 zone and socket mark. */
int conn_dial_udp_kernel(struct conn *c, const struct netaddr *dst, uint32_t scope, uint32_t mark);
/* Attach a connected, nonblocking kernel socket; on failure fd is closed. */
int conn_adopt(struct conn *c, int fd);
static inline int conn_active(const struct conn *c)
{
    return c->kind != 0;
}
/* The attached stream's local endpoint, including its assigned port. */
int conn_sockname(const struct conn *c, struct netaddr *addr);
/* Readable notifications are edges: drain until EAGAIN or EOF. HUP may accompany
 * readable bytes; an error HUP comes alone. Writes after EAGAIN receive CONN_OUT;
 * errors preserve errno. An accept callback returns unused storage with ready
 * set, CONN_REFUSE or NULL. */
ssize_t conn_read(struct conn *c, void *buf, size_t cap);
/* Receive a datagram, returning even a truncated kernel datagram's original length.
 * A buffer of TAILCFG_MTU bytes fits every lwIP datagram. */
ssize_t conn_read_datagram(struct conn *c, void *buf, size_t cap);
ssize_t conn_write(struct conn *c, const void *buf, size_t n);
/* Call ready(c, CONN_WAKE) from the loop, once however often it is asked, so an
 * owner can resume work it deferred. Closing cancels it. */
void conn_wake(struct conn *c);
/* Finish sending while keeping the receive side open. */
void conn_shutdown(struct conn *c);
void conn_close(struct conn *c);
/* Hand src's attached stream to dst, unused storage with ready set, leaving src
 * closed. dst then receives CONN_WAKE, or CONN_HUP if the move failed. */
void conn_move(struct conn *dst, struct conn *src);

/* Two attached streams relayed both ways, each read only when its buffer is
 * empty. buffer[i] holds bytes read from side[i]; bit i of received is set once
 * side[i] has sent a byte. */
struct conn_splice {
    struct conn side[2];
    struct stream_buffer buffer[2];
    void (*done)(struct conn_splice *s);
    uint8_t eof, half_close, received;
};
/* Relay buffered bytes first. The first EOF or error calls done, which owns
 * both streams and closes them, as LocalAPI dial does. */
void conn_splice(struct conn_splice *s, void (*done)(struct conn_splice *s));
/* Preserve each TCP half-close until both sides reach EOF, as netstack.forwardTCP does. */
void conn_splice_tcp(struct conn_splice *s, void (*done)(struct conn_splice *s));
#endif
