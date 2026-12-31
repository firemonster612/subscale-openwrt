/* What Serve's modules share: the applied config, a served stream's admission and teardown,
 * backend dialing, and the TCPForward and HTTP pools serve.c dispatches to. */
#ifndef SUBSCALE_SERVE_INTERNAL_H
#define SUBSCALE_SERVE_INTERNAL_H
#include "base/loop.h"
#include "base/resolve.h"
#include "base/stream.h"
#include "conn/conn.h"
#include "serveconfig/serve_config.h"
#include <stdint.h>

enum {
    SERVE_CONNS = CONN_SERVE_BACKENDS,
    /* Funnel streams, from the internet, take at most half the slots, so tailnet Serve and
     * TCPForward keep the other half whatever Funnel clients do. */
    SERVE_FUNNEL_CONNS = SERVE_CONNS / 2,
    /* Slots one Funnel source (an IPv4 address or IPv6 /64) holds: a browser's six HTTP/1.1
     * connections fit, and it takes three sources to fill Funnel's share. */
    SERVE_FUNNEL_SOURCE_CONNS = 8,
    /* Steps one readiness event runs on a stream before it yields to the others. */
    SERVE_BATCH = 16,
    /* How long a backend has to resolve and accept a connection, all addresses together. */
    SERVE_DIAL_MS = 10000,
    /* How long a client has to finish a TLS handshake, and Serve to obtain its certificate. */
    SERVE_TLS_HANDSHAKE_MS = 60000
};
/* The netmap serve_apply last applied, or NULL while Serve is off, and its config in
 * *config. Both stay borrowed until the next serve_apply. */
const struct netmap *serve_current(struct serve_view *config);

/* What one step of a served exchange did. DONE: it finished and the caller moves on.
 * WAIT: it needs another readiness event, or it handed the stream on (an error reply, the
 * splice). FAILED: the caller closes the stream. */
enum serve_step {
    SERVE_STEP_FAILED = -1,
    SERVE_STEP_WAIT,
    SERVE_STEP_DONE
};
/* What serve_stream_read found: unsent bytes, a read that would block, or EOF or an error. */
enum serve_read {
    SERVE_READ_END = -1,
    SERVE_READ_BLOCKED,
    SERVE_READ_READY
};

/* The two sides of a served stream's relay: the client that connected, and the backend
 * Serve dialed for it. */
enum serve_side {
    SERVE_CLIENT,
    SERVE_BACKEND
};
static inline enum serve_side serve_other_side(enum serve_side side)
{
    return side == SERVE_CLIENT ? SERVE_BACKEND : SERVE_CLIENT;
}
struct serve_tls;
/* The part of a served stream both pools share: the client and backend sides with each
 * side's TLS (NULL while plaintext; serve_tls.c sets and clears it), the deadline, the port
 * it arrived on, whether it holds one of SERVE_CONNS slots, and the backend's resolved
 * addresses with the next one to dial. Its owner sets pending while the client has yet to
 * finish its TLS handshake or start a request; admission may then run the deadline early
 * to free the slot for a newcomer, so the deadline must close a pending stream. */
struct serve_stream {
    struct conn_splice relay;
    struct serve_tls *tls[2];
    struct loop_timer timer;
    struct resolve_result backend;
    char service[SERVE_KEY_MAX];
    uint16_t port, backend_port;
    uint8_t active, next, prefer_ipv6, pending;
};
/* s's connection to side, and its buffer of bytes read from side. Each side's bytes run from
 * sent to used; serve_stream_read and serve_stream_splice are what move them. */
static inline struct conn *serve_stream_side(struct serve_stream *s, enum serve_side side)
{
    return &s->relay.side[side];
}
static inline struct stream_buffer *serve_stream_buffer(struct serve_stream *s,
                                                        enum serve_side side)
{
    return &s->relay.buffer[side];
}
/* Move side's unsent bytes to the front of its buffer, then read more if it was empty. */
enum serve_read serve_stream_read(struct serve_stream *s, enum serve_side side);
/* Ready s for another exchange on its client: close the backend and drop its bytes, and
 * keep the client's unsent bytes, moved to the front. */
void serve_stream_next(struct serve_stream *s);
/* Relay s both ways through Serve's TLS-aware transport, unsent bytes first, until either
 * side ends; then done. */
void serve_stream_splice(struct serve_stream *s, void (*done)(struct conn_splice *s));
/* Take a slot and initialize s: 0, or -1 when no slot is left. funnel_client is the internet
 * client of a Funnel stream and NULL for any other. A full pool or Funnel share evicts the
 * oldest pending stream it holds. */
int serve_stream_open(struct serve_stream *s, uint16_t port, const char *service,
                      const struct netaddr *funnel_client);
/* Make room for serve_stream_open as it would, evicting if needed: 0, or -1 when it would
 * fail. A pool whose storage only eviction can free calls this before looking for storage. */
int serve_stream_admit(const struct netaddr *funnel_client);
/* Close both sides, stop the deadline and the backend lookup (whose ctx is s), free the slot. */
void serve_stream_close(struct serve_stream *s);
/* Whether retiring port's listener closes s: a kernel-mode stream that arrived on it. */
int serve_stream_retired(const struct serve_stream *s, uint16_t port);

/* Dial s's next backend address on its backend side: 0 when a dial started, -1 when no
 * address is left. */
int serve_stream_dial(struct serve_stream *s);
/* A resolve_cb's result for s: dial its first address, or -1 on error or none left. */
int serve_stream_resolved(struct serve_stream *s, int error, const struct resolve_result *result);

enum {
    SERVE_ACCEPT_TLS = 1,
    /* Arrived through a Funnel ingress peer, from the internet client peer. */
    SERVE_ACCEPT_FUNNEL = 2
};
/* The internet client of a stream accepted with flags, or NULL when it is not Funnel's. */
static inline const struct netaddr *serve_funnel_client(const struct netaddr *peer, unsigned flags)
{
    return flags & SERVE_ACCEPT_FUNNEL ? peer : NULL;
}
struct conn *serve_tcp_accept(struct conn_listener *l, const struct netaddr *peer, unsigned flags,
                              struct serve_view handler, const char *service);
void serve_tcp_close_all(void);
void serve_tcp_retire(uint16_t port);
struct conn *serve_http_accept(struct conn_listener *l, const struct netaddr *peer, unsigned flags,
                               const char *service);
struct conn *serve_dispatch(struct conn_listener *l, const struct netaddr *peer, unsigned flags,
                            struct serve_view handler, const char *service);
struct serve_view serve_vip_web(struct serve_view config, const struct netmap *map,
                                const char *service, uint16_t port);
void serve_http_close_all(void);
void serve_http_retire(uint16_t port);
#endif
